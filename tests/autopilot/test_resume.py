"""A hunt that is killed, stopped or left alone: nothing is lost, and ``--resume`` goes on without doing anything twice."""
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter
from contextlib import contextmanager
from pathlib import Path

import pytest

from raven.active import cli, proof
from raven.active.http import Client, Req, StopScan
from raven.active.session import Session
from raven.autopilot import rules as rules_module
from raven.autopilot.guard import Audit, Guard, verify_audit
from raven.autopilot.hunt import Hunt, Options
from raven.autopilot.saved import Saved
from raven.sec_ai.cli import make_sender

from .helpers import NoWait, hunt, page, rules, site

ROOT = Path(__file__).resolve().parents[2]
SESSION = "sid=owner-session-value-123456"
FOUND = {"cmdi.echo", "crlf.header", "exposure.files", "lfi.read", "redirect.open", "sqli.boolean", "ssti.eval", "xss.reflected"}
NONE = {"headers": [], "identities": [], "login": False}


class Killed(BaseException):
    """Ends a hunt in the middle of a request as a kill does: no code of the hunt runs after it."""


@contextmanager
def part(lab, folder, the_rules=None, *, kill=0, ask=None, options=None, seeds=(), headers=None, accounts=NONE, auto=True, log=None, **session_kw):
    """One process's share of a hunt, in this process. Yields ``(hunt, run)``."""
    saved = None
    if (folder / "resume").exists():
        saved = Saved.open(folder / "resume")
        saved.same_accounts(accounts)
        guard = Guard(the_rules or saved.rules(), audit=saved.audit())
        saved.take_up(guard)
    else:
        guard = Guard(the_rules or rules(lab), audit=Audit(folder / "audit-1.jsonl"))
        saved = Saved.new(folder / "resume", guard, options={}, targets=[lab.url("/")], accounts=accounts)
    client = Client(make_sender(guard.scope, allow_private=True, timeout=10), allows_url=guard.scope.allows_url, max_requests=guard.rules.max_requests,
                    rate=1e6, headers=headers)
    client.stop = NoWait()
    session = Session(client, guard.scope, allow_risk=guard.rules.allow, allow_private=True, log=log or (lambda text: None), **session_kw)
    try:
        if auto and ask is None:
            guard.auto()
    except ValueError:
        saved.release()
        raise
    run = Hunt(session, guard, ask or (lambda step: "no"), Options(**{"browser": False, "oob_wait": 0.0, **(options or {})}), saved=saved)
    send, count = client._send, [0]

    def until(wire):
        count[0] += 1
        if kill and count[0] > kill:
            raise Killed
        return send(wire)
    client._send = until
    try:
        yield run, lambda: run.run([lab.url("/")], seeds).to_dict()
    finally:
        saved.release()


def killed(lab, folder, at, **kw):
    with part(lab, folder, kill=at, **kw) as (_, run), pytest.raises(Killed):
        run()


def whole(lab, folder, **kw):
    with part(lab, folder, **kw) as (h, run):
        return run(), h


def log(folder):
    return [json.loads(line) for line in next(folder.glob("audit-*.jsonl")).read_text().splitlines()]


def cells(folder):
    """(check, place) of every test that came to a result, as often as it did."""
    return Counter((row[0], *row[1:6]) for row in map(json.loads, (folder / "resume" / "cells.jsonl").read_text().splitlines())
                   if row[6] in ("found", "clean"))


# ── killed ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("at", [3, 110, 420])
def test_a_killed_hunt_goes_on_where_it_was(tmp_path, at):
    lab = site()
    killed(lab, tmp_path, at)
    first = {json.loads(line)["check_id"] for line in (tmp_path / "resume" / "findings.jsonl").read_text().splitlines()} \
        if (tmp_path / "resume" / "findings.jsonl").exists() else set()
    done = [s["title"] for s in json.loads((tmp_path / "resume" / "state.json").read_text())["result"]["steps"]]
    sent = len(lab.hits)
    out, h = whole(lab, tmp_path)
    lab.close()
    assert {f["check_id"] for f in out["findings"]} == FOUND and out["stopped"] == "" and out["errors"] == []
    assert {f["proof"]["verdict"] for f in out["findings"]} == {"reproduced"} and len(out["capsules"]) == len(out["findings"])
    assert first <= FOUND and len(first) >= (0 if at < 110 else 3)
    titles = [s["title"] for s in out["steps"]]
    assert titles[:len(done)] == done                                  # what was finished is in the report, in its order
    later = Counter(titles[len(done):]) & Counter(t for t in done if not t.startswith("Read robots.txt"))
    assert not later                                                   # and was not run again
    assert max(cells(tmp_path).values()) == 1                          # no test came to a result twice
    # A request counts before it leaves, so what was on its way is used up. (This kill lets queued work run into it, too.)
    assert len(lab.hits) <= out["requests_sent"] == h.guard.requests and sent >= at
    audit = (tmp_path / "audit-1.jsonl").read_text()
    assert verify_audit(audit, h.guard.audit.head) == "" and [r["event"] for r in log(tmp_path)].count("resumed") == 1


def test_signals_of_a_scan_that_was_cut_are_kept(tmp_path):
    lab, small, file = site(False), {"max_rounds": 1, "sweep": False}, tmp_path / "resume" / "signals.jsonl"
    leak = "-----BEGIN RSA PRIVATE KEY-----\n" + "MIIEowIBAAKCAQEA7" * 20 + "\n-----END RSA PRIVATE KEY-----"
    lab.routes["/hello"] = lambda r: page(leak)
    with part(lab, tmp_path, options=small) as (h, run):
        send = h.client._send

        def until(wire):
            if file.exists() and "secrets." in file.read_text():
                raise Killed
            return send(wire)
        h.client._send = until
        with pytest.raises(Killed):
            run()
    state = json.loads((tmp_path / "resume" / "state.json").read_text())
    assert "MIIEow" not in file.read_text() and not [s for s in state["signals"] if s["kind"].startswith("secrets.")]
    lab.routes["/hello"] = lambda r: page("gone")
    out, _ = whole(lab, tmp_path, options=small)
    lab.close()
    assert [s for s in out["signals"] if s["kind"].startswith("secrets.")]


def test_it_costs_no_more_than_one_run(tmp_path):
    lab = site()
    out, _, _ = hunt(lab, rules(lab))
    lab = site()
    for at in (60, 160):                             # killed twice
        killed(lab, tmp_path, at)
    again, _ = whole(lab, tmp_path)
    lab.close()
    assert {f["check_id"] for f in again["findings"]} == {f["check_id"] for f in out["findings"]}
    assert len(lab.hits) <= out["requests_sent"] * 1.15                # robots.txt, and the steps that were cut


def test_kill_minus_nine(tmp_path, monkeypatch, capsys):
    """A real process and a real SIGKILL, then the command line."""
    lab = site()
    start = "import sys; import raven.autopilot.rules as r; r.MAX_RATE = 1e5; import raven.sec_ai.cli as s; m = s.make_sender; " \
            "s.make_sender = lambda *a, reuse=False, **k: m(*a, **k); from raven.active import cli; sys.exit(cli.main(sys.argv[1:]))"
    command = [sys.executable, "-c", start, "auto", "--allow-private"]
    auto = ["--mode", "auto", "--rules-reviewed"]
    run = subprocess.Popen([*command, "--scope", f"127.0.0.1:{lab.port}", "--rate", "100000", *auto, "--out", str(tmp_path / "h"), "--no-browser", "--no-sweep",
                            "--rounds", "1", lab.url("/")], cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    end = time.monotonic() + 60
    while len(lab.hits) < 90 and time.monotonic() < end and run.poll() is None:
        time.sleep(0.002)
    run.kill()
    assert run.wait() == -9
    folder = tmp_path / "h" / "resume"
    assert (folder / "findings.jsonl").stat().st_size and oct(folder.stat().st_mode)[-3:] == "700"
    assert {oct(p.stat().st_mode)[-3:] for p in folder.iterdir()} == {"600"} and not (tmp_path / "h" / "result.json").exists()
    assert proof.load((folder / "findings.jsonl").read_text())[0]                 # verify --content reads it as it is
    used = int((folder / "spent").read_text().split()[0])
    assert len(lab.hits) <= used <= len(lab.hits) + 4

    # A new hunt does not run over it, and without a word about the mode it asks: nobody there, nothing sent.
    monkeypatch.setattr(rules_module, "MAX_RATE", 1e5)
    sent = len(lab.hits)
    assert cli.main(["auto", "--allow-private", "--scope", f"127.0.0.1:{lab.port}", *auto, "--out", str(tmp_path / "h"), lab.url("/")]) == 2
    monkeypatch.setattr("builtins.input", lambda *a: (_ for _ in ()).throw(EOFError()))
    capsys.readouterr()
    assert cli.main(["auto", "--allow-private", "--resume", str(tmp_path / "h")]) == 0 and len(lab.hits) == sent
    told = capsys.readouterr().err
    assert "run it?" in told and "raven-active auto --resume" in told
    data = json.loads((tmp_path / "h" / "result.json").read_text())
    assert data["paused"] and data["findings"] and data["mode"] == "manual" and data["requests_sent"] == used

    done = subprocess.run([*command, "--resume", str(tmp_path / "h"), *auto], cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=90)
    lab.close()
    data = json.loads((tmp_path / "h" / "result.json").read_text())
    assert done.returncode == 1 and {f["check_id"] for f in data["findings"]} == FOUND - {"exposure.files"} and data["stopped"] == "" and "resumed" in done.stderr
    assert len(lab.hits) <= data["requests_sent"] <= len(lab.hits) + 4
    audit, = (tmp_path / "h").glob("audit-*.jsonl")
    assert verify_audit(audit.read_text(), data["guard"]["audit"]["head"]) == ""
    assert not (folder / "state.json").exists() and not (folder / "cells.jsonl").exists()                  # requests and ids are not kept longer
    assert cli.main(["auto", "--allow-private", "--resume", str(tmp_path / "h")]) == 2


def test_a_tool_that_was_cut_runs_again_and_a_finished_one_does_not(tmp_path):
    lab = site(False)
    killed(lab, tmp_path, 130, options={"sweep": False})
    done = {s["title"] for s in json.loads((tmp_path / "resume" / "state.json").read_text())["result"]["steps"]}
    last = [r["title"] for r in log(tmp_path) if r["event"] == "step"][-1]
    assert last not in done and last.startswith("Look for hidden parameters")
    out, _ = whole(lab, tmp_path, options={"sweep": False})
    lab.close()
    titles = Counter(s["title"] for s in out["steps"])
    assert titles[last] == 1 and [s["state"] for s in out["steps"] if s["title"] == last] == ["done"]
    assert {n for t, n in titles.items() if not t.startswith("Read robots")} == {1}


# ── limits do not start again ────────────────────────────────────────────────

def test_budget_and_time_go_on(tmp_path):
    lab = site()
    killed(lab, tmp_path, 100, the_rules=rules(lab, max_requests=160, max_minutes=10))
    (tmp_path / "resume" / "spent").write_text("000000000101 000000000500.000\n")
    with part(lab, tmp_path) as (h, run):
        assert 0 < h.guard.seconds_left <= 100 and h.guard.requests == 101
        out = run()
    assert "budget" in out["stopped"] and len(lab.hits) <= 160 and out["requests_sent"] <= 160
    (tmp_path / "resume" / "spent").write_text("000000000160 000000000600.000\n")
    with pytest.raises(ValueError, match="its time is used up"):
        with part(lab, tmp_path):
            pass
    sent = len(lab.hits)
    with part(lab, tmp_path, ask=lambda step: "yes") as (_, run):       # Manual has no clock, but the budget is gone
        assert "budget" in run()["stopped"]
    lab.close()
    assert len(lab.hits) == sent


def test_a_paused_host_stays_paused(tmp_path):
    lab = site()
    killed(lab, tmp_path, 60)
    state = json.loads((tmp_path / "resume" / "state.json").read_text())
    state["paused"] = {"127.0.0.1": "127.0.0.1 keeps refusing: paused, not pushed"}
    (tmp_path / "resume" / "state.json").write_text(json.dumps(state))
    sent = len(lab.hits)
    out, h = whole(lab, tmp_path)
    lab.close()
    assert len(lab.hits) == sent and h.guard.paused("127.0.0.1") and out["stopped"]


def test_robots_are_read_again_and_count(tmp_path):
    lab = site()
    killed(lab, tmp_path, 60)
    lab.routes["/robots.txt"] = lambda r: (200, {}, "User-agent: *\nDisallow: /product\nDisallow: /private")
    sent = len(lab.hits)
    out, _ = whole(lab, tmp_path)
    lab.close()
    assert lab.hits[sent].path == "/robots.txt" and not [h for h in lab.hits[sent:] if h.path.startswith("/product")]
    assert any("robots.txt disallows" in g["why"] for g in out["coverage"]["gaps"])


def test_a_paused_host_is_lifted_by_the_operator_only(stopped):
    lab, out, auto, _ = stopped
    state = json.loads((out / "resume" / "state.json").read_text())
    state["paused"] = {"127.0.0.1": "127.0.0.1 keeps refusing: paused, not pushed"}
    (out / "resume" / "state.json").write_text(json.dumps(state))
    resume = ("--resume", str(out), "--mode", "auto", "--rules-reviewed")
    assert auto(*resume, "--lift-pause", "other.example")[:2] == (2, 0) and auto(*resume)[1] == 0
    assert auto(*resume, "--lift-pause", "127.0.0.1")[1] > 0 and "--resume" in auto("--lift-pause", "127.0.0.1")[2]


# ── nobody answers ───────────────────────────────────────────────────────────

def test_an_unanswered_step_puts_the_hunt_aside(tmp_path):
    lab = site(False)
    asked = []

    def ask(step):
        asked.append(step.title)
        return "yes" if len(asked) < 4 else "later"
    out, _ = whole(lab, tmp_path, ask=ask)
    assert out["paused"] and "nobody answered" in out["stopped"] and out["steps"][-1]["state"] == "waiting"
    left, sent = asked[-1], len(lab.hits)
    asked.clear()
    again, _ = whole(lab, tmp_path, ask=lambda step: asked.append(step.title) or ("yes" if len(asked) < 3 else "stop"))
    lab.close()
    assert asked[0].startswith("Read robots.txt") and asked[1] == left and len(lab.hits) > sent      # the same question comes back
    assert not again["paused"] and again["stopped"] == "the operator stopped the run"


def test_a_no_is_remembered(tmp_path):
    lab = site(False)
    seen = []

    def ask(step):
        seen.append(step.title)
        return "no" if "hidden parameters" in step.title else "stop" if step.title.startswith("Sweep") else "yes"
    whole(lab, tmp_path, ask=ask)
    no = {t for t in seen if "hidden parameters" in t}
    seen.clear()
    whole(lab, tmp_path, ask=ask)
    lab.close()
    assert no and not no & set(seen) and seen[-1].startswith("Sweep")


# ── sessions ─────────────────────────────────────────────────────────────────

def test_no_session_value_is_saved(tmp_path):
    lab = site(False)
    lab.routes["/mine"] = lambda r: page(f'<a href="/search?q={r.headers.get("x-token", "")}">{r.headers.get("cookie", "")}</a>')
    accounts = {"headers": ["cookie"], "identities": ["b"], "login": False}
    seeds = [Req(lab.url("/mine?q=1")), Req(lab.url("/hello?name=x"), headers={"X-Token": "imported-token-value-99", "X-Tenant": "7"})]
    kw = dict(headers={"Cookie": SESSION}, identities={"b": {"Cookie": "sid=other-session-value-654321"}}, accounts=accounts, options={"sweep": False})
    killed(lab, tmp_path, 120, seeds=seeds, **kw)
    text = b"".join(p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()).decode()
    assert "owner-session-value" not in text and "other-session-value" not in text and "imported-token" not in text and "x-token" in text
    for wrong in (NONE, {**accounts, "identities": []}, {**accounts, "login": True}):
        with pytest.raises(ValueError, match="ran with these sessions"):
            with part(lab, tmp_path, **{**kw, "accounts": wrong}):
                pass
    sent = len(lab.hits)
    out, h = whole(lab, tmp_path, **kw)                # the import is not given again
    assert not [x for x in lab.hits[sent:] if x.path == "/hello" and "x-tenant" in x.headers]
    assert any("carried a session of their own" in n for n in out["not_tested"])
    assert any(x.headers.get("cookie") == SESSION for x in lab.hits[sent:])
    lab.close()


def test_an_import_brings_its_sessions_back(tmp_path):
    lab = site(False)
    seeds = [Req(lab.url("/hello?name=x"), headers={"X-Token": "imported-token-value-99"})]
    killed(lab, tmp_path, 40, seeds=seeds)
    sent = len(lab.hits)
    out, _ = whole(lab, tmp_path, seeds=seeds)
    lab.close()
    assert {x.headers.get("x-token") for x in lab.hits[sent:] if x.path == "/hello" and "name=" in x.raw_path} >= {"imported-token-value-99"}
    assert not any("carried a session of their own" in n for n in out["not_tested"])


# ── refused ──────────────────────────────────────────────────────────────────

@pytest.fixture
def stopped(tmp_path, monkeypatch, capsys):
    """A hunt of the command line that ran out of its budget, and what to start it with."""
    monkeypatch.setattr(rules_module, "MAX_RATE", 1e5)
    lab = site(False)
    out = tmp_path / "h"
    (tmp_path / "p.json").write_text(json.dumps({"include": ["127.0.0.1"], "ports": [lab.port], "rate": 1000, "max_requests": 40, "max_minutes": 9,
                                                 "deny_paths": ["/denied"], "headers": {"X-Bug-Bounty": "me"}}))

    def auto(*args):
        sent = len(lab.hits)
        code = cli.main(["auto", "--allow-private", "--no-browser", *args])
        return code, len(lab.hits) - sent, capsys.readouterr().err
    assert auto("--profile", str(tmp_path / "p.json"), "--mode", "auto", "--rules-reviewed", "--out", str(out), lab.url("/"))[1] <= 40
    yield lab, out, auto, tmp_path
    lab.close()


def test_looser_rules_are_refused(stopped):
    lab, out, auto, tmp = stopped
    resume = ("--resume", str(out), "--mode", "auto", "--rules-reviewed")
    wider = {"include": ["127.0.0.1", "other.example"], "ports": [lab.port]}
    (tmp / "w.json").write_text(json.dumps(wider))
    (tmp / "r.json").write_text(json.dumps({"include": ["127.0.0.1"], "ports": [lab.port], "respect_robots": False}))
    for args, why in ((("--rate", "2000"), "the rate goes from 1000 to 2000"), (("--budget", "41"), "budget goes from 40 to 41"),
                      (("--minutes", "10"), "the time goes from 9 to 10"), (("--allow", "intrusive"), "risk class intrusive is new"),
                      (("--scope", "127.0.0.1", "--scope", "b.example"), "the scope gets b.example"), (("--profile", str(tmp / "w.json")), "other.example"),
                      (("--scope", "127.0.0.1:81"), "port 81 is new"), (("--profile", str(tmp / "r.json")), "robots.txt would be ignored"),
                      (("--session-all-hosts",), "--session-all-hosts"), (("-H", "Cookie: a=b"), "ran with these sessions"),
                      ((lab.url("/x"),), "no URL"), (("--out", str(tmp / "else")), "other --out"), (("--dry-run",), "--dry-run")):
        code, sent, err = auto(*resume, *args)
        assert code == 2 and sent == 0 and why in err, (args, err)
    code, sent, err = auto("--resume", str(out), "--mode", "auto")
    assert code == 2 and "confirm that you read the program's rules" in err             # the word is asked for again
    header = json.loads((out / "resume" / "hunt.json").read_text())
    assert header["state"] == "stopped" and header["rules"]["max_requests"] == 40
    assert {oct(p.stat().st_mode)[-3:] for p in out.iterdir() if p.is_file()} == {"600"}


def test_stricter_rules_are_taken_and_stay(stopped):
    lab, out, auto, _ = stopped
    header = lambda: json.loads((out / "resume" / "hunt.json").read_text())["rules"]  # noqa: E731
    auto("--resume", str(out), "--rate", "500", "--deny-path", "/billing", "--exclude", "x.example")
    assert header()["rate"] == 500 and header()["deny_paths"] == ["/denied", "/billing"] and header()["exclude"] == ["x.example"]
    assert header()["headers"] == [["X-Bug-Bounty", "me"]]
    code, _, err = auto("--resume", str(out), "--rate", "1000")
    assert code == 2 and "the rate goes from 500 to 1000" in err


def test_a_damaged_or_edited_folder_is_refused(stopped):
    lab, out, auto, tmp = stopped
    resume, audit = ("--resume", str(out), "--mode", "auto", "--rules-reviewed"), next(out.glob("audit-*.jsonl"))
    header, log_text, state = out / "resume" / "hunt.json", audit.read_text(), out / "resume" / "state.json"
    good, good_state = header.read_text(), state.read_text()

    def refused(why):
        code, sent, err = auto(*resume)
        assert (code, sent) == (2, 0) and why in err, err
        header.write_text(good), audit.write_text(log_text), state.write_text(good_state)
    header.write_text(good.replace('"max_requests": 40', '"max_requests": 4000')), refused("not the ones in the audit log")
    header.write_text("{"), refused("damaged")
    audit.write_text(log_text.replace('"GET"', '"HEAD"', 1)), refused("audit log of this hunt was changed")
    audit.write_text("".join(log_text.splitlines(True)[:5])), refused("lines are missing")
    state.write_text("[1"), refused("damaged")
    state.write_text('{"surface": {}}'), refused("damaged")
    assert auto("--resume", str(tmp / "nothing"))[0] == 2
    with_lock = Saved.open(out / "resume")
    refused("running in another process")
    with_lock.release()
    audit.unlink()
    assert auto(*resume)[:2] == (2, 0)


def test_a_half_written_line_is_cut_and_told(tmp_path):
    log_ = Audit(tmp_path / "a.jsonl")
    for i in range(3):
        log_.write("x", i=i)
    with open(log_.path, "ab") as fh:
        fh.write(b'{"event": "requ')
    again = Audit.resume(log_.path, log_.head)
    again.write("resumed", cut_bytes=again.cut)
    text = log_.path.read_text()
    assert verify_audit(text, again.head) == "" and json.loads(text.splitlines()[-1])["cut_bytes"] == 15 and json.loads(text.splitlines()[-1])["n"] == 3
    with pytest.raises(ValueError, match="lines are missing"):
        Audit.resume(log_.path, "f" * 64)


def test_a_full_disk_does_not_end_the_hunt(tmp_path, monkeypatch):
    from raven.autopilot import saved as module

    def full(*a):
        raise OSError(28, "No space left on device")
    lab = site(False)
    monkeypatch.setattr(module, "_replace", full)
    out, _ = whole(lab, tmp_path, options={"sweep": False, "max_rounds": 1})
    lab.close()
    assert out["stopped"] == "" and [e for e in out["errors"] if "could not be saved" in e and "No space" in e] and len(out["errors"]) == 1


def test_without_a_folder_nothing_is_written(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    lab = site(False)
    hunt(lab, rules(lab), options={"sweep": False, "max_rounds": 1})
    assert os.listdir(tmp_path) == []


def test_the_time_of_auto_counts_over_all_its_parts():
    now = [0.0]
    guard = Guard(rules_module.Rules(include=("a.example.com",), reviewed=True, max_minutes=10), clock=lambda: now[0])
    guard.auto()
    now[0] = 240
    guard.manual()
    now[0] = 900                                     # Manual costs nothing
    guard.auto()
    assert guard.seconds_left == 360 and guard.auto_seconds == 240
    now[0] = 1260
    assert not guard.is_auto() and guard.auto_seconds == 600
    with pytest.raises(ValueError, match="time is used up"):
        guard.auto()
    with pytest.raises(StopScan):
        guard._alone = True
        guard.before("a.example.com")


def test_state_file_keeps_everything(tmp_path):
    """What is written and what is read are the same hunt."""
    from raven.autopilot import saved as module
    lab = site()
    with part(lab, tmp_path, options={"max_rounds": 1}) as (h, run):
        run()
    with part(lab, tmp_path, options={"max_rounds": 1}) as (again, _):
        module.load(again, again.saved, [])
        for name in ("_tested", "_why", "_tools_done", "_seen", "_ran", "_proof", "_status", "_met", "_later", "_number"):
            assert getattr(again, name) == getattr(h, name), name
        assert again.surface.requests == h.surface.requests and again.surface._facts == h.surface._facts and again.surface.given == h.surface.given
        mine, theirs = ({(f.key(), re.sub(r"\W", "", json.dumps(f.to_dict(), default=str, sort_keys=True))) for f in x._findings} for x in (h, again))
        assert mine <= theirs
    lab.close()
