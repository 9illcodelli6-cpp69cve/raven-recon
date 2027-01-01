"""The scan order (breadth first, exclusive checks alone at the end) and the measured coverage matrix."""
import json
import threading
import time

import pytest

from raven.active import coverage, engine, registry
from raven.active.coverage import ANY, HOST, NOTHING, PROVEN, REQUEST, Coverage, Mark, Place
from raven.active.engine import Scanner, ScanOptions, request_key, stages
from raven.active.http import Client, Req
from raven.active.model import Check, CheckInfo
from raven.active.oob import Interaction, Oob
from raven.active.report import to_markdown, to_sarif
from raven.active.session import Session
from tests.active.lab import Lab


def check(cid, run=None, scope="point", **info):
    """A check from a function; by default one that sends a quote and finds nothing."""
    def default(self, ctx, target, baseline=None):
        ctx.send(Req(target) if scope == "host" else target if scope == "request" else target.append("'"))
        return ()
    return type("C", (Check,), {"info": CheckInfo(cid, cid, scope=scope, **info), f"run_{scope}": run or default})()


@pytest.fixture
def use(monkeypatch):
    def put(*checks):
        monkeypatch.setattr(registry, "_CHECKS", {c.info.id: c for c in checks})
        monkeypatch.setattr(registry, "_LOADED", True)
    return put


def offline(answer=lambda d: {}, *, budget=10_000, **kw):
    """A session without a network. ``session.log_of``: every request sent."""
    sent = []

    def send(d):
        sent.append(d)
        return {"ok": True, "status": 200, "headers": {"content-type": "text/html"}, "body": "<p>page</p>", **answer(d)}
    s = Session(Client(send, allows_url=lambda u: "out.test" not in u, rate=1e6, max_requests=budget), None, **kw)
    s.sent = sent
    return s


def scan(session, seeds, **opt):
    return Scanner(session, ScanOptions(**{"passive": False, "workers": 1, "oob_wait": 0, **opt})).run(seeds)


def results(report, cid):
    """{(path, point): (outcome, reason)} of one check."""
    return {("/" + w.endpoint.split("/", 3)[-1].split("?")[0], w.point): (m.outcome, m.reason)
            for c, w, m in report.coverage.rows() if c == cid}


# ── outcomes ─────────────────────────────────────────────────────────────────

def test_clean_needs_an_answer_that_is_no_refusal(use):
    quote = lambda r: "'" in r.query.get("q", "")

    def drop(r):
        if quote(r):
            raise ConnectionResetError      # the handler dies, the client sees a closed connection
        return "ok"
    use(check("t.quote"), check("access.quote"))
    lab = Lab({"/fine": lambda r: "ok", "/error": lambda r: (500, {}, "boom") if quote(r) else "ok",
               "/filter": lambda r: (403, {}, "no") if quote(r) else "ok",
               "/limit": lambda r: (429, {"Retry-After": "0"}, "slow down") if r.query.get("q", "") != "1" else "ok",
               "/page": lambda r: "<h1>Attention required</h1>" if quote(r) else "ok",
               "/help": lambda r: "<h1>What to do when a request was blocked</h1>",
               "/closed": lambda r: (403, {}, "no"), "/member": lambda r: (302, {"Location": "/sso/login"}, "") if quote(r) else "ok",
               "/login": lambda r: (401, {}, "wrong password"), "/drop": drop})
    lab.server.handle_error = lambda *a: None
    with lab.session() as s:
        paths = ("fine", "error", "filter", "limit", "page", "help", "closed", "member", "login", "drop")
        report = scan(s, [lab.url(f"/{p}?q=1") for p in paths], workers=4)
    got = {path: v for (path, _), v in results(report, "t.quote").items()}
    assert {p for p, (o, _) in got.items() if o == "clean"} == {"/fine", "/error", "/help", "/login"}
    assert got["/filter"] == ("refused", "every probe met 403 (normal: 200 text/html)")
    assert "429" in got["/limit"][1] and "a block page" in got["/page"][1] and "a redirect to the login" in got["/member"][1]
    assert got["/closed"] == ("refused", "the request without a payload already gets 403")
    assert got["/drop"] == ("no_answer", "every probe got no answer")
    # A closed door is what an access check has to see; a rate limit is not.
    got = {path: o for (path, _), (o, _) in results(report, "access.quote").items()}
    assert got["/closed"] == got["/filter"] == "clean" and got["/limit"] == "refused"
    text = "\n".join(report.skipped)
    assert "refused: every probe met 403 (normal: 200 text/html): 1 tests on GET " + lab.url("/filter?q") in text
    assert "no check came to a result" in text and "/drop?q" in text


def test_one_lost_or_refused_probe_of_many_is_not_clean(use):
    def three(self, ctx, point, baseline):
        for i in range(3):
            ctx.send(point.build(str(i)))
        return ()
    use(check("t.three", three))
    s = offline(lambda d: {"status": 406} if "a=2" in d["url"] else {"ok": False, "status": 0} if "b=1" in d["url"] else {})
    got = results(scan(s, ["http://in.test/p?a=x&b=y"]), "t.three")
    assert got == {("/p", "query:a"): ("refused", "some probes met 406 (normal: 200 text/html)"),
                   ("/p", "query:b"): ("no_answer", "some probes got no answer")}


def test_crash_silence_remark_and_nothing_to_do_are_told_apart(use):
    def crash(self, ctx, point, baseline):
        ctx.send(point.append("'"))
        raise RuntimeError("boom")

    def unsure(self, ctx, point, baseline):
        ctx.send(point.append("'"))
        ctx.note("too noisy to measure")
        return ()

    def finds(self, ctx, point, baseline):
        yield self.finding(url=point.request.url, evidence="e", confidence="firm", point=point)
    use(check("t.crash", crash), check("t.unsure", unsure), check("t.finds", finds), check("t.idle", lambda *a: ()),
        check("t.req", scope="request"), check("t.host", scope="host"), check("t.noisy", risk="intrusive"),
        check("t.blind", needs_oob=True), check("t.other"))
    s = offline(lambda d: {"ok": False, "status": 0} if "/dead" in d["url"] else {})
    report = scan(s, ["http://in.test/p?a=1", "http://in.test/dead?a=1", Req("http://in.test/w", "POST", body="a=1")], exclude=("t.other",))
    row = {c: results(report, c) for c in registry.load()}
    assert row["t.crash"]["/p", "query:a"] == ("error", "failed in RAVEN itself: RuntimeError")
    assert row["t.unsure"]["/p", "query:a"] == ("error", "no verdict: too noisy to measure")
    assert row["t.finds"]["/p", "query:a"][0] == "found" and row["t.idle"]["/p", "query:a"] == ("not_run", NOTHING)
    assert row["t.req"]["/p", REQUEST][0] == row["t.host"]["/", HOST][0] == "clean"
    assert row["t.crash"]["/dead", ANY][0] == "no_answer" and row["t.crash"]["/w", ANY][0] == "held"
    assert [m for c, w, m in report.coverage.rows() if c == "t.noisy"][0][:2] == ("not_run", "needs --allow intrusive")
    assert [m for c, w, m in report.coverage.rows() if c == "t.blind"][0].outcome == "not_run"
    assert not row["t.other"]
    assert "1 checks not run, risk class intrusive is not allowed: t.noisy" in report.skipped
    assert report.skipped.count("too noisy to measure") == 1 and not any("no verdict" in x for x in report.skipped) and not s.notes
    assert any("no response: GET http://in.test/dead" in x for x in report.skipped) and report.coverage.summary()["endpoints"] == 3


def test_inputs_over_the_limit_are_named(use):
    use(check("t.a"))
    report = scan(offline(), ["http://in.test/p?" + "&".join(f"k{i}=1" for i in range(45))])
    got = results(report, "t.a")
    assert report.points == 40 and [o for o, _ in got.values()].count("clean") == 40
    assert got["/p", "query:k44"] == ("cut", "over the limit of 40 inputs per request")
    assert any("over the limit of 40 inputs per request: 5 tests on GET http://in.test/p" in x for x in report.skipped)


def test_a_callback_turns_the_cell_into_a_finding(use):
    class Server(Oob):
        def poll(self):
            return [Interaction(t, "dns") for t, h in self.handles.items() if h.finding.param == "a"]

    def blind(self, ctx, point, baseline):
        handle = ctx.oob.new()
        handle.finding = self.finding(url=point.request.url, evidence="e", confidence="tentative", point=point)
        ctx.send(point.build(handle.url))
        return ()
    use(check("t.blind", blind, needs_oob=True))
    s = offline(oob=Server("oob.test"))
    report = scan(s, ["http://in.test/p?a=1&b=1"])
    assert {k[1]: v[0] for k, v in results(report, "t.blind").items()} == {"query:a": "found", "query:b": "clean"}
    assert [f.param for f in report.findings] == ["a"] and "new" not in vars(s.oob)
    # Ended before anyone asked for callbacks: silence proves nothing.
    s = offline(oob=Oob("oob.test"), budget=4)
    got = results(scan(s, ["http://in.test/p?a=1&b=1", "http://in.test/q?a=1"]), "t.blind")
    assert {v[0] for v in got.values()} == {"cut"} and "callbacks" in got["/p", "query:a"][1]


# ── order ────────────────────────────────────────────────────────────────────

def test_a_small_budget_touches_every_endpoint_of_every_host(use):
    use(check("xss.reflected"), check("sqli.error"), *(check(f"t.deep{i}", severity="critical") for i in range(20)),
        check("t.big", lambda self, ctx, base: [ctx.send(Req(base + str(i))) for i in range(30)] and (), scope="host"))
    seeds = [f"http://h{h}.test/{p}?a=1&b=1" for h in "xyz" for p in ("list", "item", "page", "view")]
    s = offline(budget=12 * 2 + 24 * 2 + 10)
    report = scan(s, seeds)
    assert "budget" in report.stopped
    for cid in ("xss.reflected", "sqli.error"):
        assert {o for o, _ in results(report, cid).values()} == {"clean"} and len(results(report, cid)) == 8
    assert report.coverage.summary()["endpoints_untested"] == 0
    assert {d["url"].split("/")[2] for d in s.sent[:12]} == {"hx.test", "hy.test", "hz.test"}       # hosts take turns


def test_what_the_budget_left_out_is_named(use):
    use(check("t.a"), check("t.b"))
    report = scan(offline(budget=13), [f"http://in.test/{p}?a=1" for p in "abcdefgh"])
    assert report.requests_sent == 13
    s = report.coverage.summary()
    assert s["endpoints"] == 8 and s["endpoints_tested"] + s["endpoints_untested"] == 8 and s["endpoints_untested"]
    assert s["outcomes"]["clean"] + s["outcomes"]["cut"] == 16 and all("budget" in u["reason"] for u in s["untested"])
    md, sarif = to_markdown(report), to_sarif(report)
    for u in s["untested"]:
        assert f"`{u['endpoint']}`: cut, request budget reached (13)" in md
    run, = sarif["runs"]
    assert run["invocations"][0]["executionSuccessful"] is False
    notes = [n["message"]["text"] for n in run["invocations"][0]["toolExecutionNotifications"]]
    assert notes[0].startswith(f"{s['endpoints_tested']} of 8 endpoints") and any("cut: request budget" in n for n in notes)
    assert json.loads(json.dumps(report.to_dict()))["coverage"]["endpoints_untested"] == s["endpoints_untested"]


def test_no_input_waits_for_the_many_inputs_of_another_request(use):
    use(check("t.a"))
    s = offline()
    scan(s, ["http://in.test/wide?" + "&".join(f"k{i}=1" for i in range(30)), "http://in.test/small?a=1&b=1"])
    probes = [d["url"] for d in s.sent if "%27" in d["url"]]
    assert all("/small" in u for u in (probes[1], probes[3]))


def test_a_cookie_seen_before_is_tested_last(use):
    use(check("xss.reflected"), check("t.deep"))
    s = offline()
    report = scan(s, [Req(f"http://in.test/{p}?a=1", headers={"Cookie": "theme=dark"}) for p in "abc"])
    probes = [d for d in s.sent if "%27" in d["url"] + str(d["headers"])]
    assert len(probes) == 12 and all("%27" in str(d["headers"]) for d in probes[-4:])      # two checks, two repeats
    assert report.coverage.summary()["outcomes"] == {"clean": 12}


def test_exclusive_checks_run_alone_after_all_others(use):
    active, peak, order, lock = [0], [], [], threading.Lock()

    def timed(self, ctx, point, baseline):
        with lock:
            active[0] += 1
            peak.append((self.info.exclusive, active[0]))
            order.append(self.info.exclusive)
        ctx.send(point.append("'"))
        time.sleep(0.005)
        with lock:
            active[0] -= 1
        return ()
    use(check("t.time", timed, exclusive=True, severity="critical"), *(check(f"t.n{i}", timed) for i in range(4)),
        check("t.hosttime", lambda self, ctx, base: order.append(True) or (), scope="host", exclusive=True))
    report = scan(offline(), [f"http://in.test/{p}?a=1&b=1" for p in "abcdef"], workers=8)
    assert max(n for alone, n in peak if alone) == 1 and max(n for alone, n in peak if not alone) > 1
    assert order == sorted(order) and order.count(True) == 13 and len(results(report, "t.time")) == 12


def test_the_server_sees_nothing_beside_a_timed_request(use):
    """A server that answers one request at a time (PHP with file sessions) would make every neighbour look slow."""
    now, beside, lock = [0], [], threading.Lock()

    def app(r):
        with lock:
            now[0] += 1
            if "sleep" in r.raw_path:
                beside.append(now[0])
        time.sleep(0.01)
        with lock:
            now[0] -= 1
        return "ok"
    use(check("t.time", lambda self, ctx, point, baseline: ctx.send(point.build("sleep")) and (), exclusive=True),
        check("t.a"), check("t.b", scope="request"), check("t.c", scope="host"))
    lab = Lab({"/*": app})
    with lab.session() as s:
        scan(s, [lab.url(f"/{p}?a=1&b=1&c=1") for p in "pq"], workers=8)
    assert beside == [1] * 6 and ["sleep" in h.raw_path for h in lab.hits[-6:]] == [True] * 6


def test_every_real_check_has_a_place_in_the_order():
    checks = list(registry.load().values())
    order = stages(checks)
    assert sorted(c.info.id for part in order for c in part) == sorted(registry.load())
    assert all(any(c.info.id.startswith(name) for c in checks) for part in engine.STAGES + (engine.RARE,) for name in part)
    assert all(c.info.risk == "safe" for part in order[:-2] for c in part)
    at = {c.info.id: n for n, part in enumerate(order) for c in part}
    assert at["xss.reflected"] < at["host.reflection"] < at["ssti.eval"] < at["sqli.boolean"] < at["cmdi.echo"] < at["nosqli.error"] < at["ldapi.error"]


# ── going on where the last scan ended ───────────────────────────────────────

def test_a_second_run_goes_to_new_ground(use):
    use(check("t.a"), check("t.b"), check("t.host", scope="host"))
    seeds = [f"http://in.test/{p}?a=1" for p in "abcdefgh"]
    known = Coverage()
    sent = []
    for _ in range(4):
        s = offline(budget=17)
        report = scan(s, seeds, known=known)
        known.merge(report.coverage)
        sent.append([d["url"] for d in s.sent if "%27" in d["url"]])
    assert len(set(sum(sent, []))) == 8 and len(sum(sent, [])) == 16 and not sent[3]      # each test once, over all runs
    assert known.summary()["outcomes"] == {"clean": 17}
    assert not report.stopped and any("17 tests not repeated: clean in an earlier run" in x for x in report.skipped)


def test_a_changed_answer_or_version_opens_the_cell_again(use):
    use(check("t.a"))
    first = scan(offline(), ["http://in.test/p?a=1"]).coverage
    assert scan(offline(), ["http://in.test/p?a=1"], known=first).coverage.reused == 1
    other = scan(offline(lambda d: {"headers": {"content-type": "application/json"}}), ["http://in.test/p?a=1"], known=first)
    assert other.coverage.reused == 0 and other.requests_sent == 3
    signed = offline()
    signed.client.headers = (("Cookie", "sid=1"),)
    assert scan(signed, ["http://in.test/p?a=1"], known=first).coverage.reused == 0       # clean for a guest says nothing of a user
    first.raven = "another"
    assert scan(offline(), ["http://in.test/p?a=1"], known=first).coverage.reused == 0


@pytest.mark.parametrize("old,new,kept", [("clean", "cut", "clean"), ("clean", "refused", "clean"), ("found", "clean", "clean"),
                                          ("refused", "cut", "cut"), ("cut", "clean", "clean"), ("clean", "found", "found")])
def test_merge_keeps_what_says_more(old, new, kept):
    at, a, b = Place("GET", "http://in.test/", "", "query:a", "anonymous"), Coverage(), Coverage()
    a.set("t.a", at, old)
    b.set("t.a", at, new)
    assert a.merge(b).get("t.a", at).outcome == kept


def test_merge_drops_the_placeholder_once_inputs_are_known():
    at, a, b = Place("GET", "http://in.test/p?a", "", ANY, "anonymous"), Coverage(), Coverage()
    a.set("t.a", at, "cut", "budget")
    b.set("t.a", at._replace(point="query:a"), "clean")
    assert a.merge(b).summary()["outcomes"] == {"clean": 1}
    c = Coverage()
    c.set("t.a", at, "cut", "budget")
    assert a.merge(c).summary()["outcomes"] == {"clean": 1}


def test_same_address_with_another_body_is_another_place():
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    a, b, c = (coverage.place(request_key(Req("http://in.test/p", "POST", form, body)), "form:x", "s") for body in ("x=1&y=2", "x=1", "x=9&y=8"))
    assert a != b and a == c


# ── files ────────────────────────────────────────────────────────────────────

def test_file_round_trip_holds_no_values(use, tmp_path):
    use(check("t.a"), check("t.idle", lambda *a: ()))
    url = "http://user:hunter2pw@in.test/u/4711/p?token=s3cretvalue&q=private"
    cov = scan(offline(), [url]).coverage
    path = tmp_path / "c.json"
    coverage.save(path, cov)
    text = path.read_text()
    assert path.stat().st_mode & 0o077 == 0 and not any(x in text for x in ("4711", "s3cret", "private", "hunter2"))
    again = coverage.load(path)
    assert list(again.rows()) == list(cov.rows()) and not list(tmp_path.glob(".c.json*"))
    assert list(coverage.load(tmp_path / "none.json").rows()) == []


@pytest.mark.parametrize("damage", [
    lambda d: d.update(raven_coverage=9), lambda d: d.pop("marks"), lambda d: d["marks"][0].update(outcome="proved"),
    lambda d: d["places"][0].update(cells={"7": [0]}), lambda d: d["places"][0].update(cells={"0": [99]}),
    lambda d: d["places"][0].update(endpoint=5), lambda d: d["places"][0].update(cells=[1]), lambda d: d.update(checks=["a", "a"])])
def test_a_broken_file_is_refused(damage, tmp_path):
    cov = Coverage()
    cov.set("t.a", Place("GET", "http://in.test/", "", "query:a", "anonymous"), "clean")
    data = cov.to_dict()
    damage(data)
    (tmp_path / "c.json").write_text(json.dumps(data))
    with pytest.raises(ValueError, match="c.json"):
        coverage.load(tmp_path / "c.json")


def test_size_is_bounded(monkeypatch):
    monkeypatch.setattr(coverage, "MAX_PLACES", 10)
    monkeypatch.setattr(coverage, "MAX_MARKS", 5)
    cov = Coverage()
    for i in range(30):
        cov.set("t.a", Place("GET", f"http://in.test/{i}", "", "query:a", "x"), "error", f"reason {i}")
    assert len(cov.places) == 10 and cov.dropped == 20 and len(cov._marks) <= 6
    assert cov.summary()["outcomes"] == {"error": 10} and "about 20 tests are not in the coverage data" in cov.gaps()[-1]


def test_long_lists_say_how_much_is_missing(use):
    use(check("t.a"))
    seeds = [Req(f"http://in.test/{a}{b}", "POST", body="a=1") for a in "abcdefghijklmnop" for b in "abcdefghijklmnop"]
    report = scan(offline(), [*seeds, *(f"http://out.test/{i}" for i in range(250))])
    skipped = report.to_dict()["skipped"]
    assert len(skipped) == 201 and skipped[-1].startswith("... and ") and len(report.skipped) < 410
    assert any("56 more requests" in x for x in report.skipped) and any("out of scope: 50 more" in x for x in report.skipped)


def test_cli_coverage_file(use, tmp_path, capsys):
    from raven.active.cli import main
    use(check("t.a"))
    lab, path = Lab({"/*": lambda r: "x"}), tmp_path / "cov.json"
    args = ["scan", "--scope", f"127.0.0.1:{lab.port}", "--allow-private", "--rate", "9999", "-q", "--coverage", str(path), lab.url("/p?q=1")]
    sent = []
    for extra in ([], [], ["--retest"]):
        before = len(lab.hits)
        assert main([*args, *extra]) == 0
        sent.append(len(lab.hits) - before)
    lab.close()
    out = capsys.readouterr().out
    assert sent == [3, 2, 3] and "coverage: 1 of 1 endpoints have at least one finished test. Tests: 1 clean." in out
    path.write_text("{}")
    assert main(args) == 2 and path.read_text() == "{}"
    assert main([*args[:-3], "--retest", args[-1]]) == 2 and "--retest needs --coverage" in capsys.readouterr().err
    assert Mark("clean") == ("clean", "", "", "", "")


def test_what_is_proven_is_not_measured_again(use):
    """A delay test costs half a minute of waiting. Where a check of the same kind has confirmed the flaw it says nothing new."""
    measured = []

    def prove(confidence):
        def run(self, ctx, point, baseline):
            if point.name == "a":
                yield self.finding(url=point.request.url, point=point, confidence=confidence, evidence="x")
        return run

    def timed(self, ctx, point, baseline):
        measured.append((self.info.id, point.name))
        return ()

    for confidence, expected in (("confirmed", [("t.time", "b"), ("u.time", "a"), ("u.time", "b")]),
                                 ("firm", [("t.time", "a"), ("t.time", "b"), ("u.time", "a"), ("u.time", "b")])):
        measured.clear()
        use(check("t.echo", prove(confidence)), check("t.time", timed, exclusive=True), check("u.time", timed, exclusive=True))
        report = scan(offline(), ["http://in.test/p?a=1&b=2"])
        assert sorted(measured) == expected
        rows = {(c, w.point): m for c, w, m in report.coverage.rows()}
        if confidence == "confirmed":
            assert (rows["t.time", "query:a"].outcome, rows["t.time", "query:a"].reason) == ("not_run", PROVEN + "t.echo")
            assert not any("already confirmed" in line for line in report.skipped)


def test_a_callback_that_came_during_the_scan_spares_the_measurement(use):
    class Server(Oob):
        def poll(self):
            return [Interaction(t, "dns") for t, h in self.handles.items() if h.finding and h.finding.param == "a"]
    measured = []

    def blind(self, ctx, point, baseline):
        handle = ctx.oob.new()
        handle.finding = self.finding(url=point.request.url, evidence="e", confidence="tentative", point=point)
        return ()
    use(check("t.oob", blind, needs_oob=True), check("t.time", lambda self, ctx, point, baseline: measured.append(point.name) or (), exclusive=True))
    report = scan(offline(oob=Server("oob.test")), ["http://in.test/p?a=1&b=1"])
    assert measured == ["b"] and [(f.param, f.confidence) for f in report.findings] == [("a", "confirmed")]


# ── each request with its own checks ─────────────────────────────────────────

def test_wanted_gives_each_request_its_own_checks_in_one_order(use):
    use(check("t.a"), check("t.b", severity="critical"), check("t.page", scope="request"), check("t.host", scope="host"))
    a, b, c = (Req(f"http://in.test/{p}?q=1") for p in "abc")
    wanted = {request_key(a): {"t.a", "t.b"}, request_key(b): {"t.b", "t.page"}, ("GET", "http://in.test/", ()): {"t.host"}}
    s = offline()
    report = scan(s, [a, b, c], wanted=wanted)
    ran = {(cid, "/" + w.endpoint.split("/", 3)[-1].split("?")[0]) for cid, w, m in report.coverage.rows()}
    assert ran == {("t.a", "/a"), ("t.b", "/a"), ("t.b", "/b"), ("t.page", "/b"), ("t.host", "/")}
    assert not [d for d in s.sent if "/c" in d["url"]]                     # nothing wanted there: not even its normal answer
    probes = [d["url"].split("/")[-1][0] for d in s.sent if "%27" in d["url"]]
    assert probes == ["a", "b", "a"]                                       # the critical one on every request before the other one
    cut = scan(offline(budget=3), [a, b, c], wanted=wanted)
    assert cut.stopped and {(cid, "/" + w.endpoint.split("/", 3)[-1].split("?")[0]) for cid, w, m in cut.coverage.rows()} <= ran
