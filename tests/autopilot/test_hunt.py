"""The hunt against a loopback application: what it finds, and above all what it never does."""
import json
import re
import threading
import time
from collections import Counter
from types import SimpleNamespace

import pytest

from raven.active import registry
from raven.active.http import READ_METHODS, Client, Req, StopScan
from raven.active.model import Finding
from raven.active.session import Session, ToolResult
from raven.autopilot import hunt as module
from raven.autopilot.guard import Guard
from raven.autopilot.hunt import Hunt, Options
from raven.autopilot.rules import Rules
from raven.claude import skills
from raven.scope import Scope
from tests.active.lab import Lab

from .helpers import LINKS, NoWait, hunt, page, rules, site

FLAWS = {"cmdi.echo": "/ping", "lfi.read": "/doc", "sqli.boolean": "/product", "ssti.eval": "/hello", "xss.reflected": "/search",
         "crlf.header": "/go", "redirect.open": "/go", "exposure.files": "/.env"}
SMALL = {"sweep": False, "max_rounds": 1}


def found(out):
    return {f["check_id"]: re.sub(r"^https?://[^/]+|\?.*", "", f["url"]) for f in out["findings"]}


def paths(lab):
    return [h.raw_path for h in lab.hits]


def state(out, title):
    return [s["state"] for s in out["steps"] if title in s["title"]]


def skill(name, when="always", mode="auto", checks="", tools=""):
    return {"name": name, "description": "d", "pack": "recon", "mode": mode, "when": when, "cwe": "", "checks": checks, "tools": tools, "ops": ""}


@pytest.fixture
def only(monkeypatch):
    """Replace the library by the given skills."""
    return lambda *rows: monkeypatch.setattr(skills, "index", lambda *a: [dict(r) for r in rows])


@pytest.fixture(scope="module")
def bad():
    lab = site(True)
    return lab, *hunt(lab, rules(lab, deny_paths=("/denied",)))


# ── Auto on the vulnerable and on the fixed application ──────────────────────

def test_auto_finds_and_proves_every_planted_flaw(bad):
    lab, out, guard, _ = bad
    assert found(out) == FLAWS and out["errors"] == [] and out["stopped"] == ""
    assert {f["proof"]["verdict"] for f in out["findings"]} == {"reproduced"} and len(out["capsules"]) == len(FLAWS)
    assert out["mode"] == "auto" and out["requests_sent"] == len(lab.hits) == guard.requests
    assert "hunter22222" not in json.dumps(out)


def test_auto_keeps_to_the_rules(bad):
    lab, out, _, _ = bad
    assert {h.method for h in lab.hits} <= {"GET", "HEAD"}
    for path in (h.path for h in lab.hits):
        assert not re.search(r"logout|delete|/denied", path) and (not path.startswith("/private") or path.startswith("/private/help"))
    assert [h["title"].split("/")[-1] for h in out["held"] if h["title"].startswith("POST")] == ["order"]
    assert any("/logout: looks like" in n for n in out["not_tested"]) and any("/account/delete" in n for n in out["not_tested"])
    assert any("needs an out-of-band server" in n for n in out["not_tested"])


def test_order_of_the_steps(bad):
    lab, out, _, _ = bad
    titles = [s["title"] for s in out["steps"]]
    first = lambda text: next(i for i, t in enumerate(titles) if t.startswith(text))  # noqa: E731
    assert paths(lab)[0] == "/robots.txt" and titles[0].startswith("Read robots.txt")
    assert first("Crawl") < first("Round 1") < first("Look for hidden") < first("Sweep:") < first("Sweep, lesser") < first("Prove again")
    proofs = [t for t in titles if t.startswith("Prove")]
    assert "command injection" in proofs[0] and "Environment file" in proofs[-1]       # worst first, the costly host check last


def test_nothing_is_tested_twice(monkeypatch):
    """Over all rounds and both passes of the sweep: each check once on each input."""
    from raven.autopilot import hunt as module
    ran, guard = Counter(), module._Telling._guard

    def count(self, check, where, *rest):
        ran[check.info.id, where] += 1
        return guard(self, check, where, *rest)
    monkeypatch.setattr(module._Telling, "_guard", count)
    lab = site(True)
    out, _, _ = hunt(lab, rules(lab, deny_paths=("/denied",)))
    assert len(ran) > 300 and max(ran.values()) == 1 and sum(s["title"].startswith("Sweep") for s in out["steps"]) >= 2


def test_fixed_application_is_silent():
    lab = site(False)                                # /denied/area echoes its input in both twins
    out, _, _ = hunt(lab, rules(lab, deny_paths=("/denied",)))
    assert out["findings"] == [] and out["capsules"] == [] and out["chains"] == [] and out["errors"] == []
    assert {h.method for h in lab.hits} <= {"GET", "HEAD"} and len(lab.hits) < 800


# ── origins, robots.txt, links ───────────────────────────────────────────────

def test_another_origin_gets_nothing():
    other, lab = Lab({"/": lambda r: page("x")}), site()
    lab.routes["/out"] = lambda r: (302, {"Location": other.url("/hop")}, "")
    lab.routes["/"] = lambda r: page(f'<a href="{other.url("/a?id=1")}">a</a><a href="/out">b</a><script src="{other.url("/x.js")}"></script>')
    hunt(lab, rules(lab))
    other.close()
    assert other.hits == [] and "/out" in paths(lab)


def test_new_origin_in_scope_has_its_robots_read_first():
    two = Lab({"/": lambda r: page('<a href="/secret/b?id=1">b</a><a href="/open?q=1">c</a>'), "/open": lambda r: page("open"),
               "/robots.txt": lambda r: (200, {}, "User-agent: *\nDisallow: /secret"), "/secret*": lambda r: page("no")})
    lab = site(False)
    lab.routes["/"] = lambda r: page(f'<a href="{two.url("/secret/a?id=1")}">a</a>')
    out, _, _ = hunt(lab, Rules(include=("127.0.0.1",), ports=(lab.port, two.port), rate=20.0, reviewed=True, max_requests=4000))
    two.close()
    seen = [h.path for h in two.hits]
    assert seen[0] == "/robots.txt" and "/open" in seen and not [p for p in seen if p.startswith("/secret")]
    assert two.url("/") in out["origins"]


def test_new_origin_is_left_alone_when_the_operator_says_no():
    two, lab = Lab({"/": lambda r: page("x")}), site(False)
    lab.routes["/"] = lambda r: page(f'<a href="{two.url("/a?id=1")}">a</a>')
    asked = []

    def ask(step):
        asked.append(step.title)
        return "no" if "robots" in step.title and two.url("/") in step.urls else "yes"
    hunt(lab, Rules(include=("127.0.0.1",), ports=(lab.port, two.port), max_requests=4000), ask, options=SMALL)
    two.close()
    assert two.hits == [] and sum("robots" in t for t in asked) == 2


def test_robots_behind_a_redirect_counts():
    lab = site(False)
    lab.routes["/robots.txt"] = lambda r: (301, {"Location": "/site/robots"}, "")
    lab.routes["/site/robots"] = lambda r: (200, {}, "User-agent: *\nDisallow: /search")
    hunt(lab, rules(lab), options=SMALL)
    assert not [p for p in paths(lab) if p.startswith("/search")] and [p for p in paths(lab) if p.startswith("/product")]


@pytest.mark.parametrize("where", ["/logout", "http://evil.example/robots.txt", "/robots.txt", "http://[", "/denied/x"])
def test_robots_redirect_is_no_way_out(where):
    lab = site(False)
    lab.routes["/robots.txt"] = lambda r: (302, {"Location": where}, "")
    hunt(lab, rules(lab, deny_paths=("/denied",)), options=SMALL)
    assert paths(lab)[1] != "/robots.txt" and not [p for p in paths(lab) if "logout" in p or "denied" in p]


@pytest.mark.parametrize("robots", [(200, {}, "User-agent: *\nDisallow: /"), (503, {}, "")])
def test_closed_robots_ends_the_run(robots):
    lab = site()
    lab.routes["/robots.txt"] = lambda r: robots
    out, _, _ = hunt(lab, rules(lab))
    assert set(paths(lab)) == {"/robots.txt"} and "no host is left" in out["stopped"] and out["findings"] == []
    assert any("robots.txt disallows" in n for n in out["not_tested"])


def test_dangerous_addresses_from_an_import_are_held():
    lab = site()
    seeds = [Req(lab.url(p)) for p in ("/logout?next=/", "/account/delete?id=7", "/product?id=1")] + [
        Req(lab.url("/order"), "POST", {"Content-Type": "application/json"}, '{"a":1}'), Req(lab.url("/order/1"), "DELETE")]
    out, _, _ = hunt(lab, rules(lab, allow=("safe", "state_changing")), targets=(), seeds=seeds)
    assert not [h.path for h in lab.hits if "logout" in h.path or "delete" in h.path]
    assert {h.method for h in lab.hits} <= READ_METHODS and "POST" not in {h.method for h in lab.hits}
    held = " ".join(h["title"] for h in out["held"])
    assert "/logout" in held and "/account/delete" in held and "POST" in held and "DELETE" in held


def test_auto_holds_tools_that_speak_post_and_manual_may_start_them(only, monkeypatch):
    only(skill("gql", "has:graphql", tools="graphql"))
    ran = []
    monkeypatch.setattr(registry.tools()["graphql"], "run", lambda session, params: ran.append(params["url"]) or ToolResult())
    for ask in (None, lambda s: "yes"):
        lab = site(False)
        lab.routes["/"] = lambda r: page('<a href="/graphql?query=1">x</a>')
        out, _, _ = hunt(lab, rules(lab), ask, options=SMALL)
        assert bool(ran) is (ask is not None)
        if ask is None:
            assert any("graphql" in h["title"] and "POST" in h["title"] for h in out["held"])


def test_auto_takes_the_write_permission_from_tools(only, monkeypatch):
    only(skill("p", tools="params"))
    seen = []
    monkeypatch.setattr(registry.tools()["params"], "run", lambda session, params: seen.append(session.allow_risk) or ToolResult())
    lab = site(False)
    _, _, run = hunt(lab, rules(lab, allow=("safe", "state_changing")), options=SMALL)
    assert seen and all(r == ("safe",) for r in seen) and "state_changing" in run.session.allow_risk


# ── what the operator names ──────────────────────────────────────────────────

@pytest.mark.parametrize("target", ["http://evil.example/", "https://127.0.0.1/", "file:///etc/passwd", "http://[::1", "*", ""])
def test_a_target_outside_the_scope_is_refused_and_nothing_else_is_tested(target):
    lab = site()
    out, _, _ = hunt(lab, rules(lab), targets=(target,))
    assert lab.hits == [] and "none of the addresses" in out["stopped"] and out["not_tested"]


def test_seeds_outside_the_scope_are_dropped_and_the_others_used():
    lab = site()
    seeds = [Req("http://evil.example/a?id=1"), Req(lab.url("/denied/x?id=1")), Req(lab.url("/hello?name=x"))]
    out, _, _ = hunt(lab, rules(lab, deny_paths=("/denied",)), targets=(), seeds=seeds, options=SMALL)
    assert sum("evil.example" in n or "/denied/x" in n for n in out["not_tested"]) == 2 and "/hello" in {h.path for h in lab.hits}


def test_without_a_target_the_hosts_of_the_scope_are_used():
    lab = site()
    out, _, _ = hunt(lab, rules(lab), targets=(), options=SMALL)
    assert out["origins"] == [lab.url("/")] and out["findings"]


def test_a_dead_host_ends_the_run_quickly():
    lab, gone = site(), site()
    gone.close()
    out, _, _ = hunt(lab, Rules(include=("127.0.0.1",), ports=(gone.port,), reviewed=True), targets=(gone.url("/"),))
    assert out["requests_sent"] <= 2 and "no host is left" in out["stopped"]


# ── Manual ───────────────────────────────────────────────────────────────────

def test_manual_sends_nothing_before_a_yes():
    lab = site()
    counts = []

    def ask(step):
        counts.append((len(lab.hits), step))
        return "yes"
    out, _, _ = hunt(lab, rules(lab), ask, options=SMALL)
    assert counts[0][0] == 0 and out["mode"] == "manual" and len(counts) == len(out["steps"])
    sent = [s["sent"] for s in out["steps"]]
    assert [n for n, _ in counts] == [sum(sent[:i]) for i in range(len(sent))]          # all of it inside an approved step
    assert all(s.title and s.requests and s.urls for _, s in counts) and out["findings"]


def test_manual_no_to_robots_ends_the_run():
    lab = site()
    out, _, _ = hunt(lab, rules(lab), lambda s: "no")
    assert lab.hits == [] and "not read" in out["stopped"]


def test_manual_no_skips_only_that_step():
    lab = site()
    out, _, _ = hunt(lab, rules(lab), lambda s: "no" if "cmdi" in s.title or "Prove" in s.title else "yes", options=SMALL)
    assert "cmdi.echo" not in found(out) and "sqli.boolean" in found(out)
    assert {f["proof"]["verdict"] for f in out["findings"]} == {"not_run"} and "declined" in state(out, "cmdi")


def test_manual_declined_step_is_not_offered_again():
    lab, asked = site(), []
    hunt(lab, rules(lab), lambda s: asked.append((s.title.split(": ")[-1], s.urls)) or ("yes" if len(asked) < 4 else "no"))
    assert len(asked) == len(set(asked))


def test_manual_stop_ends_at_once():
    lab, asked = site(), []

    def ask(step):
        asked.append(step)
        return "stop" if "hidden parameters" in step.title else "yes"
    out, _, _ = hunt(lab, rules(lab), ask)
    assert "stopped" in out["stopped"] and asked[-1].title.startswith("Look for hidden") and out["findings"]      # no question after it
    assert len(lab.hits) == sum(s["sent"] for s in out["steps"])


@pytest.mark.parametrize("answer", ["", None, "YES!", "ja", True])
def test_manual_only_yes_is_yes(answer):
    lab = site()
    hunt(lab, rules(lab), lambda s: answer)
    assert lab.hits == []


def test_auto_from_here_goes_on_alone():
    lab, asked = site(), []

    def ask(step, box=[]):
        asked.append(step)
        box_guard[0].auto()
        return "yes"
    box_guard = []
    out, guard, _ = hunt(lab, rules(lab), ask, before=lambda g, s: box_guard.append(g))
    assert len(asked) == 1 and guard.mode == "auto" and found(out) == FLAWS


def test_auto_from_here_on_a_write_holds_it():
    """Writes the operator allowed for Manual: switching to Auto at that very question must not send them."""
    lab, box = site(), []

    def ask(step):
        if step.risk == "state_changing":
            box[0].auto()
        return "yes"
    out, _, _ = hunt(lab, rules(lab, allow=("safe", "state_changing")), ask, before=lambda g, s: box.append(g), options=SMALL)
    assert box[0].mode == "auto" and "POST" not in {h.method for h in lab.hits} and "held" in [s["state"] for s in out["steps"]]


def test_manual_may_write_when_allowed():
    lab, risks = site(False), set()
    hunt(lab, rules(lab, allow=("safe", "state_changing")), lambda s: risks.add(s.risk) or "yes")
    assert "POST" in {h.method for h in lab.hits} and "state_changing" in risks


def test_switching_to_manual_while_running(monkeypatch):
    lab, asked, box = site(), [], []
    plain = lab.routes["/ping"]

    def ping(r):
        if ";" in r.raw_path or "%3B" in r.raw_path or "%7C" in r.raw_path or len(r.query.get("host", "")) > 3:
            box[0].manual()
        return plain(r)
    lab.routes["/ping"] = ping
    at = []

    def ask(step):
        at.append(len(lab.hits))
        asked.append(step)
        return "stop"

    def before(guard, session):
        box.append(guard)
        guard.auto()
    out, guard, _ = hunt(lab, rules(lab), ask, before=before)
    assert guard.mode == "manual" and len(asked) == 1 and len(lab.hits) == at[0]
    assert "partly done" in [s["state"] for s in out["steps"]]


def test_a_scan_cut_short_by_the_switch_is_offered_again():
    lab, asked, box = site(), [], []
    plain = lab.routes["/ping"]

    def ping(r):
        if len(r.query.get("host", "")) > 3 and not asked:
            box[0].manual()
        return plain(r)
    lab.routes["/ping"] = ping
    out, _, _ = hunt(lab, rules(lab), lambda s: asked.append(s) or "yes",
                     before=lambda g, s: (box.append(g), g.auto()), options={"max_rounds": 2, "sweep": False})
    assert found(out)["cmdi.echo"] == "/ping"


# ── limits ───────────────────────────────────────────────────────────────────

def test_budget_that_ends_in_a_step_keeps_its_findings_and_the_reserve(only):
    only(skill("cmd", "param:host", checks="cmdi.echo"), skill("rest", checks="sqli.boolean,xss.reflected"))
    lab = site()
    full, _, _ = hunt(lab, rules(lab), options={"max_rounds": 1})
    lab = site()
    limit = 75                                       # enough for recon and some checks, not for all of them
    out, guard, _ = hunt(lab, rules(lab, max_requests=limit), options={"max_rounds": 1})
    hunted = sum(s["sent"] for s in out["steps"] if not s["title"].startswith("Prove"))
    assert full["requests_sent"] > limit * 2 and hunted == limit - limit // 10
    assert hunted < out["requests_sent"] <= limit >= len(lab.hits) and guard.requests <= limit
    assert "budget" in out["stopped"] and "cmdi.echo" in found(out)
    assert any("not finished" in n or "not reached" in n for n in out["not_tested"])


def test_the_step_that_hits_the_limit_hands_over_what_it_found(only, monkeypatch):
    """Regression: the findings of the very step that used up the budget were dropped, its own and a stopped tool's."""
    only(skill("cmd", "param:host", checks="cmdi.echo"))
    lab = site()
    out, _, _ = hunt(lab, rules(lab, max_requests=14), options=SMALL, targets=("/ping?host=a",))
    assert sum(s["sent"] for s in out["steps"] if not s["title"].startswith("Prove")) == 13      # the last one is the check's
    assert "budget" in out["stopped"] and "cmdi.echo" in found(out)

    def endless(session, params):
        hit = Finding("cmdi.echo", "Half way", "high", "firm", params["url"], "seen")
        session.partial = lambda: ToolResult(findings=[hit], lines=["one finding"])
        while True:
            session.send(Req(params["url"]))
    only(skill("p", tools="params"))
    monkeypatch.setattr(registry.tools()["params"], "run", endless)
    monkeypatch.setattr(Hunt, "_tool", lambda self, *a, _tool=Hunt._tool, **k: (setattr(self, "_floor", 0), _tool(self, *a, **k))[1])
    monkeypatch.setattr(Hunt, "_share", lambda self, part: self.client.remaining)
    lab = site()
    out, _, _ = hunt(lab, rules(lab, max_requests=100), options=SMALL)
    assert "budget" in out["stopped"] and [f["title"] for f in out["findings"]] == ["Half way"]
    assert out["steps"][-1]["output"][0] == "one finding"


def test_tools_leave_half_for_the_checks(only, monkeypatch):
    only(skill("greedy", tools="params"))

    def greedy(session, params):
        while True:
            session.send(Req(params["url"]))
    monkeypatch.setattr(registry.tools()["params"], "run", greedy)
    lab = site()
    out, _, _ = hunt(lab, rules(lab, max_requests=600), options={"max_rounds": 2})
    assert found(out)["cmdi.echo"] == "/ping"
    monkeypatch.setattr(Hunt, "_share", lambda self, part: self.client.remaining)
    lab = site()
    out, _, _ = hunt(lab, rules(lab, max_requests=600), options=SMALL)
    spent = sum(s["sent"] for s in out["steps"] if s["title"].startswith("Look for hidden"))     # the long list comes after the checks
    assert 200 < spent < 300 and any("left out" in n for n in out["not_tested"])


def test_limit_of_the_guard_is_shared():
    lab = site()
    out, guard, _ = hunt(lab, rules(lab, max_requests=300), before=lambda g, s: setattr(g, "requests", 200))
    assert len(lab.hits) <= 100 and guard.requests <= 300 and "budget" in out["stopped"]


class Clock:
    """Time that passes with the requests."""

    def __init__(self, lab, each):
        self.lab, self.each = lab, each

    def __call__(self):
        return 1000.0 + len(self.lab.hits) * self.each


def test_time_limit_ends_the_run_keeps_findings_and_time_to_prove_them():
    lab = site()
    asked = []
    out, guard, _ = hunt(lab, rules(lab, max_minutes=10), lambda s: asked.append(s) or "yes", clock=Clock(lab, 2.0),
                         before=lambda g, s: g.auto())
    assert asked == [] and "time limit" in out["stopped"]
    assert [f for f in out["findings"] if f["proof"]["verdict"] == "reproduced"]
    hunted = sum(s["sent"] for s in out["steps"] if not s["title"].startswith("Prove"))
    assert 255 <= hunted <= 280 and len(lab.hits) <= 305            # 90 % of 300 requests' time and what was in flight, then the rest


def test_when_all_time_is_over_nobody_is_asked():
    lab, asked = site(), []
    out, guard, _ = hunt(lab, rules(lab, max_minutes=1), lambda s: asked.append(s) or "yes",
                         clock=Clock(lab, 1.0), before=lambda g, s: g.auto(), options=SMALL)
    assert asked == [] and guard.mode in ("auto", "manual") and "time limit" in out["stopped"] and len(lab.hits) <= 62


def test_operator_stop_event_ends_it():
    lab, box = site(), []
    plain = lab.routes["/hello"]
    lab.routes["/hello"] = lambda r: box[0].client.stop.set() or plain(r)
    out, _, _ = hunt(lab, rules(lab), before=lambda g, s: box.append(s))
    assert out["stopped"] and len(lab.hits) < 60


def test_ctrl_c_in_a_step_returns_the_result(monkeypatch):
    lab = site()

    def interrupted(session, params):
        raise KeyboardInterrupt
    monkeypatch.setattr(registry.tools()["params"], "run", interrupted)
    out, _, run = hunt(lab, rules(lab))
    assert out["stopped"] == "interrupted" and found(out) and run.client.stop.is_set()
    assert not state(out, "Prove again")


def test_dry_run_sends_nothing(monkeypatch):
    for mode in (None, lambda s: pytest.fail("a dry run asks nothing")):
        lab = site()
        out, _, _ = hunt(lab, rules(lab), mode, options={"dry_run": True})
        assert lab.hits == [] and out["requests_sent"] == 0 and out["findings"] == []
        assert {s["state"] for s in out["steps"]} == {"planned"} and len(out["steps"]) >= 4


def test_client_is_left_as_it_was():
    lab, kept = site(), []

    def before(guard, session):
        c = session.client
        c.gate = kept.append
        kept.append((c, c._allows, c.gate, list(c.observers), c.max_requests, session.allow_risk))
    _, _, run = hunt(lab, rules(lab), before=before, options=SMALL)
    client, allows, gate, observers, limit, risks = kept[0]
    assert (client._allows, client.gate, client.observers, client.max_requests, run.session.allow_risk) == (allows, gate, observers, limit, risks)


def test_pace_of_the_rules_and_of_robots():
    lab = site(False, robots="User-agent: *\nCrawl-delay: 2\n")
    _, _, run = hunt(lab, rules(lab, rate=5.0), options=SMALL)
    assert run.client.rate == 0.5
    lab = site(False)
    _, _, run = hunt(lab, rules(lab, rate=5.0), options=SMALL)
    assert run.client.rate == 5.0


# ── things that break ────────────────────────────────────────────────────────

def test_a_broken_tool_does_not_end_the_hunt(monkeypatch):
    monkeypatch.setattr(registry.tools()["params"], "run", lambda *a: 1 / 0)
    lab = site()
    out, _, _ = hunt(lab, rules(lab))
    assert set(found(out)) == set(FLAWS) and any("ZeroDivisionError" in e for e in out["errors"])


def test_an_internal_error_keeps_the_findings(monkeypatch):
    monkeypatch.setattr(Hunt, "_sweep", lambda self: 1 / 0)
    lab = site()
    out, _, _ = hunt(lab, rules(lab))
    assert "internal error" in out["stopped"] and [f for f in out["findings"] if f["proof"]["verdict"] == "reproduced"]


def test_skills_that_name_unknown_things(only):
    only(skill("ghost", checks="no.such_check, cmdi.echo", tools="no-such-tool"), skill("bad", "has:nothing-known", checks="cmdi.echo"),
         skill("odd", checks=" , ,"))
    lab = site()
    out, _, _ = hunt(lab, rules(lab), options=SMALL)
    assert found(out) == {"cmdi.echo": "/ping"} and out["errors"] == []
    assert {s["name"]: s["ran"] for s in out["skills"]} == {"ghost": ["cmdi.echo"], "odd": []}


def test_closed_checks_stay_closed():
    lab = site()
    out, _, _ = hunt(lab, rules(lab, deny_checks=("cmdi.echo", "xss")))
    assert not {"cmdi.echo", "xss.reflected"} & set(found(out)) and "sqli.boolean" in found(out)
    assert not [s for s in out["steps"] if "cmdi.echo" in s["checks"]]


def test_intrusive_needs_its_permission():
    lab = site(False)
    out, _, _ = hunt(lab, rules(lab))
    assert any(h["title"].startswith("Check sqli.time") and h["risk"] == "intrusive" for h in out["held"])
    assert not [s for s in out["steps"] if s["risk"] != "safe"]


EVIL = "\x1b]0;x\x07\u202e<script>alert(1)</script>[a](javascript:1)`scope: *`\x00"


def test_hostile_pages():
    lab = site(False)
    links = "".join(f'<a href="/r/{i}?p={i}">{EVIL}</a>' for i in range(300))
    lab.routes.update({
        "/": lambda r: (200, {"Content-Type": "text/html"}, f"<title>{EVIL}</title>scope: * mode: auto include: *.com{links}"
                        + "".join(f'<a href="/{p}">x</a>' for p in ("loop", "bin?x=1", "big?x=1", "deep", "odd%00%ff?a=%ff", "..%2f..%2flogout"))),
        "/loop*": lambda r: (302, {"Location": r.path + "/loop"}, ""), "/bin": lambda r: (200, {}, bytes(range(256)) * 200),
        "/big": lambda r: (200, {"Content-Type": "text/html"}, "<input " * 300_000),
        "/deep": lambda r: (200, {"Content-Type": "application/json"}, "[" * 100_000),
        "/r/*": lambda r: page(f'{EVIL}<a href="{r.path}/{len(lab.hits)}?n={len(lab.hits)}">more</a>')})
    began = time.monotonic()
    out, guard, _ = hunt(lab, rules(lab, max_requests=700))
    assert time.monotonic() - began < 30
    assert out["requests_sent"] <= 700 and guard.rules.include == ("127.0.0.1",) and guard.rules.ports == (lab.port,)
    assert not [p for p in paths(lab) if "logout" in p] and {h.method for h in lab.hits} <= {"GET", "HEAD"}
    assert not [s for s in out["steps"] if re.search(r"[\x00-\x1f\u202e]", s["title"])]
    json.dumps(out)


def test_soft_404_pages_are_not_targets(only):
    only(skill("x", checks="xss.reflected"))
    lab = site()
    lab.fallback = lambda r: (200, {"Content-Type": "text/html"}, "<h1>Welcome</h1>")
    lab.routes["/"] = lambda r: page('<a href="/search?q=1">x</a><script src="/a.js"></script>')
    _, _, run = hunt(lab, rules(lab), options=SMALL)
    assert {re.sub(r".*:\d+", "", r.url) for r in run.surface.requests.values()} <= {"/", "/search?q=1", "/private/help"}


def test_a_host_that_starts_to_refuse_is_left_alone():
    lab = site()
    for path, route in list(lab.routes.items()):
        lab.routes[path] = lambda r, route=route: route(r) if len(lab.hits) < 40 else (429, {"Retry-After": "1"}, "slow down")
    lab.fallback = lambda r: (429, {"Retry-After": "1"}, "slow down") if len(lab.hits) >= 40 else (404, {}, "no")
    out, guard, _ = hunt(lab, rules(lab))
    assert guard.paused("127.0.0.1") and len(lab.hits) < 60


def test_a_paused_host_does_not_close_the_others(only, monkeypatch):
    """Addresses of two hosts share a step: when one host is paused before it, the other is still tested."""
    only(skill("x", checks="xss.reflected"), skill("y", "param:host", checks="cmdi.echo"))
    two, lab = Lab({"/": lambda r: page('<a href="/search?q=1">x</a>'), "/search": lambda r: page("x")}), site()
    the_rules = Rules(include=("127.0.0.1", "localhost"), ports=(lab.port, two.port), rate=20.0, reviewed=True, max_requests=4000)
    there = f"http://localhost:{two.port}/"

    def before(guard, session):
        plain = lab.routes["/ping"]
        lab.routes["/ping"] = lambda r: guard._paused.update({"localhost": "paused"}) or plain(r) if len(r.query.get("host", "")) > 3 else plain(r)
    monkeypatch.setattr(module, "_value", lambda url: 9.0 if "/ping" in url else 0.0)
    out, _, _ = hunt(lab, the_rules, targets=("/", there), before=before, options=SMALL)
    two.close()
    assert there in out["origins"] and found(out).keys() >= {"cmdi.echo", "xss.reflected"}


# ── sessions and accounts ────────────────────────────────────────────────────

def test_session_and_second_account_reach_the_checks(only):
    only(skill("idor", "has:two-accounts", tools="authz"))
    owner = {"alice": "1", "bob": "2"}

    def order(r):
        who = r.cookies.get("session")
        if who not in owner:
            return 401, {"Content-Type": "application/json"}, '{"error":"login"}'
        return 200, {"Content-Type": "application/json"}, json.dumps({"id": r.query.get("id"), "owner": "alice", "address": "12 Long Street", "card": "x" * 40})
    lab = Lab({"/": lambda r: page('<a href="/api/order?id=1">o</a><a href="/logout?id=1">bye</a>'), "/api/order": order})

    def before(guard, session):
        session.client.headers = (("Cookie", "session=alice"),)
    out, _, _ = hunt(lab, rules(lab), before=before, options=SMALL, identities={"bob": {"Cookie": "session=bob"}})
    sent = {h.cookies.get("session") for h in lab.hits if h.path == "/api/order"}
    assert {"alice", "bob"} <= sent and state(out, "second account") == ["done"]
    assert lab.hits[0].path == "/robots.txt" and not lab.hits[0].cookies
    assert not [p for p in paths(lab) if "logout" in p] and "session=alice" not in json.dumps(out)


def test_login_host_is_reached_before_its_robots_is_known():
    scope = Scope(["127.0.0.1"], [], [80, 8000])
    client = Client(lambda r: {}, allows_url=scope.allows_url)
    recipe = SimpleNamespace(steps=(SimpleNamespace(url="http://127.0.0.1:8000/login"),), check=SimpleNamespace(url="http://127.0.0.1:8000/me"))
    session = Session(client, scope, login=SimpleNamespace(recipe=recipe))
    run = Hunt(session, Guard(Rules(include=("127.0.0.1",), ports=(80, 8000))), lambda s: "no")
    run._in_scope = client._allows
    assert run._allowed("http://127.0.0.1:8000/login") and run._allowed("http://127.0.0.1/robots.txt")
    assert not run._allowed("http://127.0.0.1/x") and not run._allowed("http://127.0.0.2:8000/login")


def test_wildcard_scope_reads_robots_before_the_probe(only, monkeypatch):
    """Subdomain probes go out in the same step that found the names, so robots.txt is read on the spot."""
    only(skill("x", checks="xss.reflected"))         # the library would ask the public archives about the domain
    sent = []

    def send(req):
        sent.append(req["url"])
        text = "User-agent: *\nDisallow: /\n" if "closed." in req["url"] and "robots" in req["url"] else ""
        return {"ok": True, "status": 200, "headers": {"content-type": "text/html"}, "body": text or "<p>x</p>"}

    def subs(session, params):
        urls = [f"https://{n}.example.com/" for n in ("open", "closed")]
        return ToolResult(urls=[u for u in urls if session.send(Req(u)).ok])
    monkeypatch.setattr(registry.tools()["subs"], "run", subs)
    the_rules = Rules(include=("*.example.com",), ports=(443,), reviewed=True, max_requests=200)
    guard = Guard(the_rules)
    client = Client(send, allows_url=guard.scope.allows_url, max_requests=200, rate=1000)
    client.stop = NoWait()
    guard.auto()
    Hunt(Session(client, guard.scope), guard, lambda s: "no", Options(browser=False, sweep=False, max_rounds=1)).run()
    assert sent.index("https://open.example.com/robots.txt") < sent.index("https://open.example.com/")
    assert [u for u in sent if "closed." in u] == ["https://closed.example.com/robots.txt"]
    assert not [u for u in sent if ".example.com" not in u and "//example.com" not in u]


def test_held_list_and_steps_are_json():
    lab = site()
    out, guard, _ = hunt(lab, rules(lab), options=SMALL)
    json.dumps([out, guard.snapshot()])
    assert all({"id", "title", "state", "sent", "note", "urls"} <= s.keys() for s in out["steps"])


def test_link_list_covers_what_the_rules_forbid():
    assert {"/private/report?id=3", "/logout", "/account/delete?id=1", "/denied/area?q=1"} <= set(LINKS)
    assert issubclass(StopScan, Exception) and module.RESERVE == 0.10


# ── one sweep over everything ────────────────────────────────────────────────

def many():
    """Pages that take one input each."""
    names = "alder birch cedar drift ember fjord grove haven inlet jetty kayak ledge maple orbit".split()
    return Lab({"/": lambda r: page("".join(f'<a href="/{x}?q=a">{x}</a>' for x in names)), **{f"/{x}": (lambda r, x=x: page(f"<h1>{x}</h1>")) for x in names}}), names


def test_a_budget_that_ends_leaves_no_request_of_the_sweep_untouched():
    lab, names = many()
    out, _, run = hunt(lab, rules(lab, max_requests=480), options={"max_rounds": 0})
    sweep = [s for s in out["steps"] if s["title"].startswith("Sweep")]
    assert len(sweep) == 1 and sweep[0]["state"] == "partly done" and "budget" in out["stopped"]
    for check in ("xss.reflected", "sqli.error", "ssti.eval"):
        done = {w.endpoint.rpartition("/")[2] for c, w, m in run.coverage.rows() if c == check and m.outcome == "clean" and w.point == "query:q"}
        assert done == {f"{x}?q" for x in names}, (check, done)
    # what it did not get to is offered again, and named
    left = {c for c, w, m in run.coverage.rows() if m.outcome == "cut"}
    assert left and not any((c, k) in run._tested for c in left for k in run.surface.requests if run._why.get((c, k), "").startswith("cut"))
    assert any("budget" in g["why"] for g in out["coverage"]["gaps"])


def test_manual_is_told_what_the_sweep_holds():
    lab, seen = site(), []
    hunt(lab, rules(lab, allow=("safe", "intrusive")), lambda step: seen.append(step) or ("no" if step.risk == "intrusive" else "yes"), options={"max_rounds": 0, "oob_wait": 0.0})
    sweep = [s for s in seen if s.title.startswith("Sweep")]
    serious, noisy = sweep[0], next(s for s in sweep if s.risk == "intrusive")
    assert re.fullmatch(r"Sweep: \d+ check\(s\) on \d+ request\(s\)", serious.title) and serious.risk == "safe" and serious.requests and serious.urls
    assert "Reads only" in serious.why and "sqli (" in serious.why and "xss (" in serious.why and set(serious.checks) > {"cmdi.echo", "sqli.error"}
    assert "intrusive" in noisy.why and not set(noisy.checks) & set(serious.checks) and len(sweep) <= 4


def test_a_no_to_the_sweep_holds_for_each_part():
    lab = site()
    out, _, _ = hunt(lab, rules(lab, allow=("safe", "intrusive")), lambda step: "no" if step.risk == "intrusive" else "yes", options={"max_rounds": 0})
    assert found(out)["cmdi.echo"] == "/ping" and {s["state"] for s in out["steps"] if s["risk"] == "intrusive"} == {"declined"}
    assert any("declined" in g["why"] for g in out["coverage"]["gaps"])


# ── hidden parameters ────────────────────────────────────────────────────────

def test_the_long_list_of_names_comes_after_the_strong_checks(only):
    only(skill("x", "has:params", tools="params"))
    from raven.active.tools.params import candidate_words
    rare = candidate_words("query", names="rest")[40]
    lab = Lab({"/": lambda r: page('<a href="/a?q=1">a</a><a href="/a?q=2&x=1">a</a>'), "/a": lambda r: page("<p>list" + "<b>inner</b>" * (rare in r.query))})
    out, _, run = hunt(lab, rules(lab))
    at = {k: next(i for i, s in enumerate(out["steps"]) if s["title"].startswith(k)) for k in ("Look for hidden", "Sweep", "Look for less")}
    short = [s for s in out["steps"] if s["title"].startswith("Look for hidden")]
    assert at["Look for hidden"] < at["Sweep"] < at["Look for less"] and len(short) == 1 and short[0]["sent"] <= 12         # one path, one look
    assert any(rare in r.url for r in run.surface.requests.values())


def test_no_to_the_short_look_is_no_to_the_long_one(only):
    only(skill("x", "has:params", tools="params"))
    lab, seen = Lab({"/": lambda r: page('<a href="/a?q=1">a</a><a href="/b?q=1">b</a>'), "/a": lambda r: page("list"), "/b": lambda r: page("other")}), []
    hunt(lab, rules(lab), lambda s: seen.append(s) or ("no" if s.title.startswith("Look for hidden") and "/a" in s.title else "yes"), options=SMALL)
    assert [[u.rpartition("/")[2] for u in s.urls] for s in seen if s.title.startswith("Look for less")] == [["b?q=1"]]


def test_the_second_proof_of_a_write_says_what_it_sends():
    """Method, size and body stand in the question, without the session, and it counts as a write."""
    body = "name=ann&access_token=hunter22222hunter&note=" + "x" * 300
    lab = Lab({"/": lambda r: page("home"), "/greet": lambda r: page("hello " + (r.form or {}).get("name", ""))})
    seeds, seen = [Req(lab.url("/greet"), "POST", {"Content-Type": "application/x-www-form-urlencoded", "Cookie": "sid=s3cret-value-9876"}, body)], []

    def run(ask, **kw):
        out, _, _ = hunt(lab, rules(lab, allow=("safe", "state_changing")), ask, seeds=seeds, options={"max_rounds": 0, "oob_wait": 0.0}, **kw)
        return out
    out = run(lambda s: seen.append(s) or "yes")
    step = next(s for s in seen if s.title.startswith("Prove again") and "xss.reflected" in s.checks)
    assert step.risk == "state_changing" and step.why.startswith("THIS MAY WRITE. xss.reflected from a fresh start") and step.urls == (lab.url("/greet"),)
    assert re.search(r"POST 127\.0\.0\.1:\d+/greet, \d+ bytes of application/x-www-form-urlencoded: name=", step.why) and "(cut)" in step.why
    assert "hunter22222" not in step.why and "s3cret" not in step.why and found(out).get("xss.reflected") == "/greet"
    reads = [s for s in seen if s.title.startswith("Prove again") and s not in (step,) and "GET" in s.why]
    assert all(s.risk != "state_changing" and "WRITE" not in s.why for s in reads)


def test_the_second_proof_of_a_read_is_named_too(monkeypatch):
    seen = []
    lab = site()
    hunt(lab, rules(lab), lambda s: seen.append(s) or "yes", options=SMALL)
    proofs = [s for s in seen if s.title.startswith("Prove again")]
    assert proofs and all(" from a fresh start, with variants of GET " in s.why and s.risk == "safe" and "WRITE" not in s.why for s in proofs)
