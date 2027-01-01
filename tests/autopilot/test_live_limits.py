"""Limits that get stricter while a hunt runs, and the comparison of rules behind it and behind ``--resume``."""
import json
import re
from dataclasses import replace

import pytest

from raven.active import cli
from raven.autopilot import rules as rules_module
from raven.autopilot.guard import Audit, Guard, verify_audit
from raven.autopilot.rules import Rules, both, covers, load_profile, looser, restored
from raven.autopilot.saved import hand_over

from .helpers import hunt, rules, site
from .test_resume import part

BASE = Rules(include=("*.a.com", "b.com"), ports=(443,), exclude=("x.a.com",), rate=2, max_requests=100, max_minutes=30, deny_paths=("/p",),
             deny_checks=("race",), headers=(("X-Bug", "me"),), window="08:00-18:00", blockers=("open question",), reviewed=True)


@pytest.mark.parametrize("change,why", [
    ({"include": ("*.a.com", "b.com", "c.com")}, "gets c.com"), ({"include": ("a.com",)}, "gets a.com"), ({"include": ("*.b.com",)}, r"gets \*.b.com"),
    ({"ports": (443, 80)}, "port 80"), ({"exclude": ()}, "x.a.com is no longer"), ({"rate": 3}, "rate goes from 2 to 3"), ({"max_requests": 101}, "budget"),
    ({"max_minutes": 31}, "time goes"), ({"deny_paths": ()}, "/p is no longer"), ({"deny_checks": ()}, "race is no longer"),
    ({"allow": ("safe", "intrusive")}, "intrusive"), ({"headers": ()}, "X-Bug is missing"), ({"window": "07:00-18:00"}, "testing hours"),
    ({"window": None}, "testing hours"), ({"respect_robots": False}, "robots.txt"), ({"blockers": ()}, "open question")])
def test_looser(change, why):
    new = replace(BASE, **change)
    assert re.search(why, "; ".join(looser(BASE, new)))
    if "include" not in change or "c.com" in change["include"]:
        assert looser(BASE, both(BASE, new)) == []


def test_stricter_is_not_looser():
    for change in ({"include": ("m.a.com",)}, {"include": ("*.m.a.com", "b.com")}, {"exclude": ("*.a.com", "x.a.com")}, {"exclude": ("x.a.com", "y.a.com")},
                   {"rate": 1}, {"window": "09:00-10:00"}, {"deny_paths": ("/p", "/q")}, {"automation": "forbidden"}, {"reviewed": False}):
        new = replace(BASE, **change)
        assert looser(BASE, new) == [] and both(BASE, new).fingerprint() == replace(both(BASE, new)).fingerprint()
    assert looser(replace(BASE, automation="forbidden"), BASE)
    night = replace(BASE, window="22:00-04:00")
    assert looser(night, replace(BASE, window="23:00-02:00")) == [] and looser(night, BASE)
    with pytest.raises(ValueError, match="testing hours"):
        both(BASE, night)
    with pytest.raises(ValueError, match="scopes"):
        both(BASE, replace(BASE, include=("c.com",)))
    assert restored(json.loads(json.dumps(BASE.to_dict()))) == BASE


def test_a_wildcard_is_no_host_of_its_own_name():
    """A profile for a.com used to let ``--scope *.a.com`` through."""
    assert covers("*.a.com", "x.a.com") and covers("*.a.com", "*.x.a.com") and covers("*.a.com", "*.a.com") and covers("a.com", "a.com")
    for wide, name in (("a.com", "*.a.com"), ("*.a.com", "a.com"), ("*.a.com", "xa.com"), ("*.x.a.com", "*.a.com"), ("*.a.com", "*.xa.com")):
        assert not covers(wide, name)
    with pytest.raises(ValueError, match="not in the scope of the profile"):
        load_profile('{"include": ["a.com"]}', include=["*.a.com"])


def test_tighten_keeps_auto_on_and_refuses_the_rest(tmp_path):
    now = [0.0]
    audit = Audit(tmp_path / "a.jsonl")
    guard = Guard(Rules(include=("*.a.com",), rate=5, max_requests=100, max_minutes=60, reviewed=True), audit=audit, clock=lambda: now[0])
    guard.auto()
    assert guard.scope.allows_url("https://m.a.com/billing/1")
    guard.tighten(rate=2, max_requests=50, max_minutes=10, deny_paths=["/billing"], exclude=["s.a.com"])
    assert guard.is_auto() and guard.seconds_left == 600 and guard.rate() == 2
    assert not guard.scope.allows_url("https://m.a.com/billing/1") and not guard.scope.allows_url("https://s.a.com/") and guard.scope.allows_url("https://m.a.com/")
    before = guard.rules
    for bad in ({"rate": 3}, {"max_requests": 51}, {"max_minutes": 11}, {"rate": 0}, {"deny_paths": ["nonsense"]}, {"exclude": ["http://x/"]},
                {"rate": 1, "max_requests": 60}):
        with pytest.raises(ValueError):
            guard.tighten(**bad)
        assert guard.rules is before and guard.is_auto()
    guard.tighten(rate=2)                            # nothing new: no line, no change
    assert guard.rules is before
    now[0] = 300
    guard.tighten(max_minutes=4)
    assert not guard.is_auto() and "time limit" in guard.reason
    text = (tmp_path / "a.jsonl").read_text()
    assert verify_audit(text) == "" and text.count("limits tightened") == 2


def test_a_running_hunt_leaves_a_path_alone_from_now_on():
    lab = site(False)
    box = {}

    def before(guard, session):
        box["guard"] = guard
    normal = lab.routes["/product"]

    def product(r):
        if "guard" in box and len(lab.hits) > 60:    # in the middle of a scan
            box.pop("guard").tighten(deny_paths=["/product"], rate=4)
            box["at"] = len(lab.hits)
        return normal(r)
    lab.routes["/product"] = product
    out, guard, run = hunt(lab, rules(lab), before=before)
    assert "at" in box and guard.is_auto() and run.client.rate == 4
    late = [h for h in lab.hits[box["at"]:] if h.path.startswith("/product")]
    assert len(late) <= 3                            # what the other workers had already sent
    assert any("the rules exclude /product" in g["why"] for g in out["coverage"]["gaps"]) and out["stopped"] == ""
    assert any(r["url"].endswith("/product?id=1") and "the rules exclude" in r["why"] for r in out["endpoints"]["never_probed"]) or \
        any("/product" in e for g in out["coverage"]["gaps"] for e in g["examples"])


def test_a_smaller_budget_keeps_its_share_for_proving():
    lab = site()
    box = {}
    plain = lab.routes["/search"]

    def search(r):
        if "guard" in box and len(lab.hits) > 120:
            box.pop("guard").tighten(max_requests=300)
        return plain(r)
    lab.routes["/search"] = search
    out, guard, _ = hunt(lab, rules(lab), before=lambda g, s: box.update(guard=g))
    assert len(lab.hits) == guard.requests <= 300 and "budget" in out["stopped"]
    assert [s for s in out["steps"] if s["title"].startswith("Prove again") and s["sent"]]


def test_another_terminal_tightens_a_hunt(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(rules_module, "MAX_RATE", 1e5)
    lab = site(False)
    log, codes = [], []
    plain = lab.routes["/hello"]

    def hello(r):
        if not codes:
            codes.append(cli.main(["auto", "--tighten", str(tmp_path), "--deny-path", "/search", "--budget", "500"]))
            codes.append(cli.main(["auto", "--tighten", str(tmp_path), "--rate", "99999"]))        # looser: refused there
            (tmp_path / "resume" / "tighten-9.json").write_text('{"include": ["*"]}')              # and this one here
            codes.append(len(lab.hits))
        return plain(r)
    lab.routes["/hello"] = hello
    with part(lab, tmp_path, options={"sweep": False}, log=log.append) as (h, run):
        h.saved._looked = -1e9
        out = run()
    lab.close()
    assert codes[:2] == [0, 2] and "handed over" in capsys.readouterr().out
    assert h.guard.rules.deny_paths == ("/search",) and h.guard.rules.max_requests == 500 and h.guard.rules.include == ("127.0.0.1",)
    assert any("limits tightened" in line for line in log) and any("limits not changed" in line for line in log)
    saved = json.loads((tmp_path / "resume" / "hunt.json").read_text())["rules"]
    assert saved["deny_paths"] == ["/search"] and not list((tmp_path / "resume").glob("tighten-*")) and out["errors"] == []
    assert hand_over(tmp_path / "resume", {"rate": 1}) is False and list((tmp_path / "resume").glob("tighten-*"))      # waits for --resume
    with part(lab, tmp_path, ask=lambda step: "stop") as (h, run):
        run()
    assert h.guard.rules.rate == 1


def test_tighten_needs_a_limit_and_a_hunt(tmp_path, capsys):
    assert cli.main(["auto", "--tighten", str(tmp_path)]) == 2 and cli.main(["auto", "--tighten", str(tmp_path), "--rate", "1"]) == 2
    assert "holds no hunt" in capsys.readouterr().err
