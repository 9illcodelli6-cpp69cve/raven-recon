"""Several hunts of one target: the coverage file, the ledger of findings, an app package as a source, and the list of
endpoints that were not really tested."""
import json

import pytest

from raven.active import cli, coverage
from raven.active.http import Req
from raven.autopilot import rules as rules_module
from raven.autopilot.report import summary_lines, to_markdown
from raven.sec_ai import cli as sender

from .helpers import hunt, page, rules, site

AUTO = ("--mode", "auto", "--rules-reviewed", "--no-browser", "--allow-private")


@pytest.fixture
def auto(monkeypatch, capsys):
    monkeypatch.setattr(rules_module, "MAX_RATE", 1e5)
    make = sender.make_sender                         # kept connections cost 40 ms each on loopback (delayed ACK)
    monkeypatch.setattr(sender, "make_sender", lambda *a, reuse=False, **kw: make(*a, **kw))

    def go(lab, *args):
        sent = len(lab.hits)
        code = cli.main(["auto", "--scope", f"127.0.0.1:{lab.port}", "--rate", "100000", *AUTO, "--rounds", "1", *args, lab.url("/")])
        shown = capsys.readouterr()
        return code, lab.hits[sent:], shown.out + shown.err
    return go


# ── coverage ─────────────────────────────────────────────────────────────────

def test_clean_tests_are_not_sent_again(auto, tmp_path):
    lab, file, out = site(), tmp_path / "c.json", tmp_path / "r.json"
    code, first, _ = auto(lab, "--coverage", str(file))
    assert code == 1 and oct(file.stat().st_mode)[-3:] == "600"
    code, second, _ = auto(lab, "--coverage", str(file), "--json", str(out))
    data = json.loads(out.read_text())
    lab.close()
    assert code == 1 and len(second) < 0.8 * len(first)                # findings are tested and proven again
    assert {f["proof"]["verdict"] for f in data["findings"]} == {"reproduced"} and len(data["findings"]) == 9
    assert any("not repeated: clean in an earlier run" in n for n in data["not_tested"])
    table = coverage.load(file)
    assert table.summary(0)["outcomes"]["clean"] > 50


def test_scan_and_hunt_share_the_file(auto, tmp_path):
    lab, file = site(False), tmp_path / "c.json"
    assert cli.main(["scan", "--scope", f"127.0.0.1:{lab.port}", "--allow-private", "--rate", "100000", "--coverage", str(file),
                     "--check", "xss.reflected", lab.url("/search?q=chair")]) == 0
    _, hits, _ = auto(lab, "--coverage", str(file), "--no-sweep")
    lab.close()
    assert not [h for h in hits if h.path == "/search" and "rvx" in h.raw_path.lower()] and coverage.load(file).summary(0)["endpoints"] > 3


def test_a_signed_out_session_does_not_spoil_the_file(auto, tmp_path):
    lab, file = site(False), tmp_path / "c.json"
    state = {"valid": True}

    def mine(r):
        if r.headers.get("cookie") == "sid=mine" and state["valid"]:
            return page("my page " + r.query.get("q", ""))
        return 302, {"Location": "/login"}, ""
    lab.routes["/mine"] = mine
    lab.routes["/"] = lambda r: page('<a href="/mine?q=1">m</a><a href="/search?q=a">s</a>')
    _, _, text = auto(lab, "--coverage", str(file), "--no-sweep", "-H", "Cookie: sid=mine")
    assert file.exists() and "signed in" not in text
    good = file.read_bytes()
    plain = lab.routes["/search"]
    lab.routes["/search"] = lambda r: state.update(valid=len(lab.hits) < at) or plain(r)
    at = len(lab.hits) + 15
    out = tmp_path / "r.json"
    auto(lab, "--coverage", str(file), "--no-sweep", "-H", "Cookie: sid=mine", "--json", str(out))
    lab.close()
    notes = json.loads(out.read_text())["not_tested"]
    assert not state["valid"] and "account A is not signed in" in notes[0] and "was not updated" in notes[1] and file.read_bytes() == good


def test_a_broken_coverage_file_ends_it_before_any_request(auto, tmp_path):
    lab = site(False)
    (tmp_path / "c.json").write_text("{}")
    code, hits, text = auto(lab, "--coverage", str(tmp_path / "c.json"))
    lab.close()
    assert code == 2 and hits == [] and "coverage" in text


# ── ledger ───────────────────────────────────────────────────────────────────

def test_ledger_over_three_hunts(auto, tmp_path, capsys):
    lab, folder, out = site(), tmp_path / "ledger", tmp_path / "r.json"
    assert "ledger: 9 new" in auto(lab, "--ledger", str(folder))[2]
    fixed = site(False)
    lab.routes["/hello"] = fixed.routes["/hello"]                      # one flaw is repaired
    _, _, text = auto(lab, "--ledger", str(folder), "--json", str(out))
    assert "ledger: 8 seen before" in text and "1 no longer there" in text
    assert {f["detail"]["ledger"]["ledger"] for f in json.loads(out.read_text())["findings"]} == {"seen before"}
    assert cli.main(["ledger", str(folder)]) == 0
    row = next(line for line in capsys.readouterr().out.splitlines() if "Open redirect" in line)
    assert cli.main(["ledger", str(folder), "--dismiss", row.split()[0]]) == 0
    capsys.readouterr()
    _, _, text = auto(lab, "--ledger", str(folder), "--json", str(out))
    lab.close(), fixed.close()
    data = json.loads(out.read_text())
    assert "redirect.open" not in {f["check_id"] for f in data["findings"]} and any("dismissed earlier" in n for n in data["not_tested"])


# ── an app package ───────────────────────────────────────────────────────────

def test_routes_of_an_app_are_visited_inside_the_scope_only(tmp_path, monkeypatch, capsys):
    from raven.autopilot import cli as module
    from raven.autopilot.guard import Guard
    from raven.autopilot.rules import Rules
    from tests.active.test_mobile_routes import DexBuilder, api, apk
    from types import SimpleNamespace as NS
    b = DexBuilder()
    api(b)
    app = tmp_path / "app.apk"
    app.write_bytes(apk(extra={"classes.dex": b.build()}))
    args = NS(imports=[], app=[app])
    for include, deny, want in ((("api.corp.io",), (), ["https://api.corp.io/v2/items?sort=new&q=", "https://api.corp.io/v2/"]),
                                (("api.corp.io",), ("/v2/items",), ["https://api.corp.io/v2/"]), (("other.example",), (), [])):
        guard, notes = Guard(Rules(include=include, deny_paths=deny)), []
        assert [r.url for r in module._imported(args, guard, {}, notes)] == want and guard.rules.include == include
        assert bool(notes) is not bool(want)
    assert "GET addresses inside the scope" in capsys.readouterr().err


def test_app_seeds_reach_the_hunt(auto, tmp_path, monkeypatch):
    from raven.active.tools import mobile
    lab, app = site(False), tmp_path / "app.apk"
    app.write_bytes(b"x")
    monkeypatch.setattr(mobile, "app_requests", lambda data, scope: [Req(u) for u in (lab.url("/only-in-the-app?id=1"),) if scope.allows_url(u)])
    lab.routes["/only-in-the-app"] = lambda r: page("hi")
    _, hits, _ = auto(lab, "--app", str(app), "--no-sweep")
    lab.close()
    assert sum(h.path == "/only-in-the-app" for h in hits) > 2


def test_a_file_that_is_no_app_ends_it(auto, tmp_path):
    lab, app = site(False), tmp_path / "app.apk"
    app.write_bytes(b"not a package")
    code, hits, _ = auto(lab, "--app", str(app))
    lab.close()
    assert code == 2 and hits == []


# ── endpoints nobody tested ──────────────────────────────────────────────────

def test_endpoints_without_a_probe_and_with_one_account():
    lab = site(False)
    lab.routes["/robots.txt"] = lambda r: (404, {}, "")
    lab.routes["/me/orders"] = lambda r: page("yours") if "cookie" in r.headers else (401, {}, "")
    lab.routes["/"] = lambda r: page('<a href="/me/orders?id=1">o</a><a href="/hello?name=x">h</a><form method="post" action="/order"><input name="i"></form>')
    import raven.active.http as http

    def before(guard, session):
        session.client.headers = http._pairs({"Cookie": "sid=mine"})
    out, guard, _ = hunt(lab, rules(lab), before=before)
    ends = out["endpoints"]
    short = lambda rows: {r["url"].removeprefix(lab.base): r for r in rows}  # noqa: E731
    assert ends["accounts"] == ["session"] and short(ends["never_probed"])["/order"]["method"] == "POST"
    assert "held" in short(ends["never_probed"])["/order"]["why"]
    assert short(ends["one_account"])["/me/orders?id=1"]["as"] == "session" and ends["found"] == ends["never_probed_total"] + ends["one_account_total"]
    text = to_markdown(out, guard.snapshot())
    assert "Endpoints found but never probed (1 of" in text and "only as your session" in text and "tried as one account only" in "\n".join(summary_lines(out))


def test_two_accounts_are_two(monkeypatch):
    out, _, run = hunt(lab := site(False), rules(lab), options={"sweep": False, "max_rounds": 1})
    assert out["endpoints"]["accounts"] == [] and out["endpoints"]["one_account"] == []
    assert "anonymous visitor only" in to_markdown(out, run.guard.snapshot())
    key = next(k for k, r in run.surface.requests.items() if "/hello" in r.url)
    run.session.identities["b"] = {"Cookie": "x"}
    run._replays[key] = {"who": ["b", "session"]}
    rows = run._endpoints()
    assert not [r for r in rows["one_account"] if "/hello" in r["url"]] and [r for r in rows["one_account"] if "/search" in r["url"]]


def test_a_cut_hunt_lists_what_it_did_not_reach():
    lab = site(False)
    out, _, _ = hunt(lab, rules(lab, max_requests=45))
    rows = out["endpoints"]["never_probed"]
    assert out["endpoints"]["never_probed_total"] == len(rows) >= 4 and all("budget" in r["why"] for r in rows if r["method"] == "GET")
