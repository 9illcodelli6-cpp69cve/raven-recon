"""``raven-active auto``: flags, questions, exit codes, files."""
import builtins
import io
import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from raven.active import cli as active
from raven.autopilot import rules as rules_module
from raven.autopilot.cli import asker, rules_from
from raven.autopilot.guard import Guard, verify_audit
from raven.autopilot.hunt import Step
from raven.autopilot.rules import Rules

from .helpers import site

ROOT = Path(__file__).resolve().parents[2]
QUICK = ("--no-browser", "--no-sweep", "--rounds", "1")
AUTO = ("--mode", "auto", "--rules-reviewed")


@pytest.fixture
def lab(monkeypatch):
    monkeypatch.setattr(rules_module, "MAX_RATE", 10_000.0)
    lab = site()
    yield lab
    lab.close()


@pytest.fixture
def answers(monkeypatch):
    """Answers typed at the questions; when they run out the terminal is gone."""
    def give(*lines):
        left = iter(lines)

        def read(*_):
            try:
                return next(left)
            except StopIteration:
                raise EOFError from None
        monkeypatch.setattr(builtins, "input", read)
    return give


def auto(lab, *args, target="/"):
    return active.main(["auto", "--scope", f"127.0.0.1:{lab.port}", "--allow-private", "--rate", "10000", *QUICK, *args,
                        *([lab.url(target)] if target else [])])


def test_auto_run_writes_its_files_and_ends_with_1(lab, tmp_path, capsys):
    out = tmp_path / "new" / "run"
    assert auto(lab, *AUTO, "--out", str(out), "--json", str(tmp_path / "r.json"), "--md", str(tmp_path / "r.md"), "--deny-path", "/denied") == 1
    shown = capsys.readouterr()
    assert "proven again" in shown.out and "CRITICAL reproduced" in shown.out and "limits" in shown.err
    data = json.loads((out / "result.json").read_text())
    assert data["mode"] == "auto" and data["guard"]["rules"]["reviewed"] and (out / "report.md").read_text().startswith("# RAVEN hunt")
    assert json.loads((out / "capsules.json").read_text()) and json.loads((tmp_path / "r.json").read_text())["findings"]
    audit, = out.glob("audit-*.jsonl")
    assert verify_audit(audit.read_text(encoding="utf-8")) == ""
    assert sum('"event": "request"' in line for line in audit.read_text().splitlines()) == data["requests_sent"] == len(lab.hits)
    assert not [h for h in lab.hits if h.path.startswith("/denied") or h.method not in ("GET", "HEAD")]


def test_nothing_found_ends_with_0(monkeypatch, capsys):
    monkeypatch.setattr(rules_module, "MAX_RATE", 10_000.0)
    lab = site(False)
    try:
        assert auto(lab, *AUTO, "--deny-path", "/denied") == 0
    finally:
        lab.close()
    assert capsys.readouterr().out.startswith("0 findings")


@pytest.mark.parametrize("scope", ["*.com", "*.co.uk", "*.github.io", "*"])
def test_auto_refuses_a_scope_that_is_nobodys(scope, capsys):
    assert active.main(["auto", "--scope", scope, *AUTO]) == 2
    assert "ERROR" in capsys.readouterr().err


def test_auto_needs_the_reviewed_rules(lab, tmp_path, capsys):
    assert auto(lab, "--mode", "auto") == 2 and "Auto stays off" in capsys.readouterr().err
    policy = tmp_path / "rules.txt"
    policy.write_text("Automated scanning is strictly prohibited.")
    assert auto(lab, *AUTO, "--policy", str(policy)) == 2
    assert lab.hits == []


@pytest.mark.parametrize("args", [
    ["auto"], ["auto", "--scope", "127.0.0.1", "--rate", "0"], ["auto", "--scope", "127.0.0.1", "--budget", "-1"],
    ["auto", "--scope", "127.0.0.1", "--minutes", "0"], ["auto", "--scope", "127.0.0.1", "--policy", "/no/such/file"],
    ["auto", "--scope", "127.0.0.1", "--profile", "/no/such/file"], ["auto", "--scope", "127.0.0.1", "--import", "/no/such/file"],
    ["auto", "--scope", "127.0.0.1", "--deny-path", "nonsense"], ["auto", "--scope", "127.0.0.1", "--sarif", "x.sarif"],
    ["auto", "--scope", "127.0.0.1", "https://evil.example/"], ["auto", "--scope", "127.0.0.1", "http://["],
    ["auto", "--scope", "127.0.0.1", "--deny-path", "/a", "https://127.0.0.1/a/b"]])
def test_usage_errors_end_with_2(args, answers, capsys):
    answers()
    assert active.main(args) == 2
    assert "ERROR" in capsys.readouterr().err


def test_unknown_mode_is_refused():
    with pytest.raises(SystemExit) as exc:
        active.main(["auto", "--scope", "a.example.com", "--mode", "yolo"])
    assert exc.value.code == 2


# ── Manual ───────────────────────────────────────────────────────────────────

def test_manual_is_the_default_and_no_terminal_means_no(lab, answers, capsys):
    answers()
    assert auto(lab) == 0
    shown = capsys.readouterr()
    assert lab.hits == [] and "run it?" in shown.err and "no answer" in shown.err and shown.err.count("run it?") == 1


def test_closed_standard_input(lab):
    """The same with a real process."""
    done = subprocess.run([sys.executable, "-m", "raven.active", "auto", "--scope", f"127.0.0.1:{lab.port}", "--allow-private", lab.url("/")],
                          cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0 and lab.hits == [] and "stopped" in done.stdout


def test_answers(lab, answers):
    answers("", "what", "Y", "no", "q")
    assert auto(lab) == 0
    assert [h.path for h in lab.hits][:1] == ["/robots.txt"] and len(lab.hits) == 1


def test_auto_from_here(lab, answers, capsys):
    answers("a")
    assert auto(lab, "--rules-reviewed") == 1 and len(lab.hits) > 50
    assert capsys.readouterr().err.count("run it?") == 1


def test_auto_from_here_keeps_its_conditions(lab, answers, capsys):
    answers("a", "q")
    assert auto(lab) == 0
    assert lab.hits == [] and "Auto stays off" in capsys.readouterr().err


def test_nonsense_does_not_ask_for_ever():
    asked = []
    ask = asker(Guard(Rules(include=("a.example.com",))), read=lambda: asked.append(1) or "maybe")
    assert ask(Step("s1", "x")) == "stop" and ask(Step("s2", "y")) == "stop" and len(asked) == 20


def test_question_shows_no_terminal_codes(capsys):
    ask = asker(Guard(Rules(include=("a.example.com",))), read=lambda: "n")
    assert ask(Step("s1", "t\x1b]0;x\x07\x1b[31m", "w\x1b[2J", ("https://a.example.com/\x1b[1m",) * 8, requests=3)) == "no"
    shown = capsys.readouterr().err
    assert "\x1b" not in shown and "\x07" not in shown and "and 3 more" in shown and "up to 3 requests" in shown


def test_login_waits_for_a_yes_in_manual(lab, answers, tmp_path, monkeypatch, capsys):
    recipe = tmp_path / "login.json"
    recipe.write_text(json.dumps({"steps": [{"method": "POST", "url": lab.url("/signin"), "form": {"u": "me", "p": "${env:RAVEN_T}"}}],
                                  "session": {"cookies": ["session"]}, "check": {"url": lab.url("/me"), "status": 200}}))
    monkeypatch.setenv("RAVEN_T", "not-a-real-one")
    lab.routes["/signin"] = lambda r: (302, {"Set-Cookie": "session=alice", "Location": "/"}, "")
    lab.routes["/me"] = lambda r: (200, {}, "me") if r.cookies.get("session") == "alice" else (401, {}, "no")
    for given in ((), ("q",), ("n",)):
        answers(*given)
        assert auto(lab, "--login", str(recipe)) == 0 and lab.hits == []
    assert auto(lab, "--login", str(recipe), "--dry-run") == 0 and lab.hits == []
    answers("y", "y", "y", "q")
    assert auto(lab, "--login", str(recipe)) == 0
    assert any(h.path == "/signin" and h.method == "POST" for h in lab.hits) and "password" in capsys.readouterr().err
    assert [h for h in lab.hits if h.path == "/" and h.cookies.get("session") == "alice"]


# ── other flags ──────────────────────────────────────────────────────────────

def test_dry_run_sends_nothing(lab, capsys, monkeypatch):
    from raven.active import interactsh
    monkeypatch.setattr(interactsh.InteractshOob, "register", lambda *a, **k: pytest.fail("a dry run registers nothing"))
    for mode in ((), ("--mode", "auto")):
        assert auto(lab, "--dry-run", "--oob-server", "oob.example", *mode) == 0
        shown = capsys.readouterr()
        assert lab.hits == [] and "dry run: nothing was sent" in shown.out and "robots.txt" in shown.out and "auto needs" in shown.err


def test_json_on_standard_output_is_only_json(lab, capsys):
    assert auto(lab, *AUTO, "-q", "--json", "-") == 1
    assert json.loads(capsys.readouterr().out)["findings"]


def test_one_bad_output_does_not_lose_the_others(lab, tmp_path, capsys):
    assert auto(lab, *AUTO, "--json", str(tmp_path / "no" / "x.json"), "--md", str(tmp_path / "r.md")) == 1
    shown = capsys.readouterr()
    assert "was not written" in shown.err and (tmp_path / "r.md").exists() and "proven again" in shown.out


def test_import_and_budget(lab, tmp_path):
    urls = tmp_path / "urls.txt"
    urls.write_text(lab.url("/hello?name=x") + "\nhttp://evil.example/a\n")
    assert auto(lab, *AUTO, "--import", str(urls), "--budget", "60", "--out", str(tmp_path), target="") in (0, 1)
    data = json.loads((tmp_path / "result.json").read_text())
    assert len(lab.hits) <= 60 and any("evil.example" in n for n in data["not_tested"]) and "budget" in data["stopped"]


def _args(**kw):
    return SimpleNamespace(**{"scope": ["a.example.com"], "exclude": [], "profile": None, "policy": None, "rules_reviewed": False, "allow": [],
                              "deny_path": [], "rate": None, "budget": None, "minutes": None, "header": [], **kw})


def test_rules_from_flags_profile_and_policy(tmp_path):
    profile, policy = tmp_path / "p.json", tmp_path / "t.txt"
    profile.write_text(json.dumps({"include": ["b.example.com"], "rate": 2, "deny_paths": ["/x"], "headers": {"X-Bug-Bounty": "me"}}))
    policy.write_text("Do not send more than 1 request per second.\nDo not test /billing")
    r = rules_from(_args(scope=[], profile=profile, policy=policy, deny_path=["/y"], budget=50, allow=["intrusive"]))
    assert r.include == ("b.example.com",) and r.rate == 1 and r.max_requests == 50 and r.allow == ("safe", "intrusive")
    assert {"/x", "/y", "/billing"} <= set(r.deny_paths) and r.headers == (("X-Bug-Bounty", "me"),) and not r.reviewed
    assert rules_from(_args(header=[("X-Hacker", "me"), ("X-Api-Key", "k"), ("Cookie", "a=b")])).headers == (("X-Hacker", "me"),)
    with pytest.raises(ValueError, match="--scope or --profile"):
        rules_from(_args(scope=[]))


def test_ctrl_c_ends_the_run_with_its_report(lab, tmp_path):
    """A real process, a real signal: the report and the audit log are there afterwards."""
    plain = lab.routes["/"]
    lab.routes["/"] = lambda r: time.sleep(0.05) or plain(r)
    run = subprocess.Popen([sys.executable, "-m", "raven.active", "auto", "--scope", f"127.0.0.1:{lab.port}", "--allow-private", *AUTO, "--no-browser",
                            "--out", str(tmp_path), lab.url("/")], cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    end = time.monotonic() + 30
    while len(lab.hits) < 5 and time.monotonic() < end:
        time.sleep(0.05)
    run.send_signal(signal.SIGINT)
    out, err = run.communicate(timeout=30)
    assert run.returncode in (0, 1) and "Traceback" not in err and "stopped" in out
    assert (tmp_path / "report.md").exists() and json.loads((tmp_path / "result.json").read_text())["stopped"]


@pytest.mark.skipif(threading.current_thread() is not threading.main_thread(), reason="signals need the main thread")
def test_ctrl_c_at_a_question(lab, monkeypatch, capsys):
    monkeypatch.setattr(builtins, "input", lambda *_: os.kill(os.getpid(), signal.SIGINT) or time.sleep(1) or "y")
    before = signal.getsignal(signal.SIGINT)
    assert auto(lab) == 0 and lab.hits == [] and signal.getsignal(signal.SIGINT) is before
    assert "stopped" in capsys.readouterr().out


def test_printed_results_hold_no_terminal_codes(lab, monkeypatch):
    lab.routes["/"] = lambda r: (200, {"Content-Type": "text/html"}, "<title>\x1b]0;x\x07</title><a href='/search?q=\x1b[31m'>x</a>")
    out, err = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "stdout", out), monkeypatch.setattr(sys, "stderr", err)
    auto(lab, *AUTO)
    assert "\x1b" not in out.getvalue() + err.getvalue()
