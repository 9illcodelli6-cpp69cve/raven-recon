"""Hunts of the app that are put aside, resumed or tightened, and its messages to the operator."""
import json

import pytest

from raven import notify
from raven.autopilot import app
from raven.autopilot.guard import verify_audit
from tests.active.app_env import OWNER, files_text, wait
from tests.active.test_app_routes import call

from .test_app import AUTO, BASE, busy_auto, ended, env, live, pending, rescope  # noqa: F401


@pytest.fixture
def said(monkeypatch):
    """What would have gone to the webhook."""
    out = []
    monkeypatch.setattr(notify.Notifier, "_post", lambda self, kind, text, counts: out.append((kind, text, counts)))
    return out


HOOK = {"webhook": "https://ntfy.example/topic"}


def yes(n=1):
    for _ in range(n):
        first = pending()
        app.decide({"action_id": first["id"], "answer": "yes"})
        wait(lambda: (app.status()["run"]["pending"] or first)["id"] != first["id"] or not app._live(next(iter(app._RUNS.values()))))


def saved_hunt(env, monkeypatch, **kw):  # noqa: F811
    """A Manual hunt nobody answered any more, after its first step."""
    app.set_mode({"mode": "manual", "rate": 20, "deny_paths": ["/p2"]})
    job = env.start(**kw)
    yes()
    monkeypatch.setattr(app, "ASK_TIMEOUT", 0)
    run = ended(job)
    monkeypatch.setattr(app, "ASK_TIMEOUT", 1800)
    return run


def test_an_unanswered_hunt_waits_to_be_resumed(env, monkeypatch, said):  # noqa: F811
    run = saved_hunt(env, monkeypatch, notify=HOOK, headers={"X-Session": OWNER})
    result = run["result"]
    assert run["state"] == "DONE" and result["paused"] and "can be resumed" in result["stopped"] and len(env.lab.hits) == 1
    row, = app.status()["resumable"]
    assert row["id"] == result["resume"] and row["state"] == "waiting" and row["accounts"]["headers"] == ["x-session"]
    wait(lambda: said)
    assert [k for k, _, _ in said] == ["unanswered"] and "127.0.0.1" not in str(said) and OWNER.encode() not in files_text(env.root)

    for bad in ({}, {"headers": {"X-Session": OWNER}, "urls": [env.url]}, {"headers": {"X-Session": OWNER}, "session_all_hosts": True},
                {"headers": {"X-Session": OWNER}, "rounds": 1}):
        with pytest.raises(ValueError):
            app.start({"resume": row["id"], **bad})
    for name in ("hunt-x", "../one", 5, "", ["a"]):
        with pytest.raises(ValueError):
            app.start({"resume": name})
    assert app.start({"resume": row["id"], "headers": {"X-Session": "a-renewed-value-987"}})["mode"] == "manual"
    first = pending()
    assert first["title"].startswith("Read robots.txt") and app.status()["resumable"] == [] and len(env.lab.hits) == 1
    assert app.status()["rules"]["deny_paths"] == ["/p2"] and app.status()["requests"] == 1
    yes()
    assert pending()["title"].startswith("Fingerprint")                # the step that had waited
    assert app.set_mode({"mode": "auto", "reviewed": True})["mode"] == "auto"           # the hunt keeps its own limits
    assert app.status()["rules"]["deny_paths"] == ["/p2"]
    del app.active.registry._CHECKS["t.slow"]
    run = ended(app.status()["run"]["job_id"])
    assert run["result"]["stopped"] == "" and app.status()["resumable"] == [] and run["result"]["requests_sent"] == len(env.lab.hits)
    for log in env.root.rglob("audit-*.jsonl"):
        assert verify_audit(log.read_text()) == ""


def test_after_a_restart(env, monkeypatch):  # noqa: F811
    """The process ends in the middle: a new one finds the hunt, in Manual."""
    job = busy_auto(env)
    env.scheduler.emergency_stop()
    ended(job)
    env.scheduler.clear_stop()
    monkeypatch.setattr(app, "_GUARDS", {})
    monkeypatch.setattr(app, "_RUNS", {})
    row, = app.status()["resumable"]
    sent = len(env.lab.hits)
    app.start({"resume": row["id"]})
    pending()
    got = app.status()
    assert got["mode"] == "manual" and got["requests"] >= sent == len(env.lab.hits) and got["run"]["steps"]
    with pytest.raises(ValueError, match="already running"):
        app.start({"resume": row["id"]})
    assert env.scheduler.cancel(app.status()["run"]["job_id"])
    wait(lambda: app.status()["resumable"])
    # Another program was opened: its hunts are its own.
    env.open_workspace("two")
    assert app.status()["resumable"] == []
    with pytest.raises(ValueError, match="holds no hunt"):
        app.start({"resume": row["id"]})


def test_a_narrower_workspace_narrows_a_resumed_hunt(env, monkeypatch):  # noqa: F811
    name = saved_hunt(env, monkeypatch)["result"]["resume"]
    rescope(env, exclude=["a.example"])
    app.start({"resume": name})
    pending()
    assert app.status()["rules"]["exclude"] == ["a.example"]


def test_tighten_route(live):  # noqa: F811
    env = live  # noqa: F811
    path = BASE + "tighten"
    assert call(env, "POST", path, {"rate": 1}, token=False)[0] == 403 and call(env, "POST", path, {"rate": 1}, Origin="http://evil.example")[0] == 403
    for body in ({}, {"rate": 10 ** 6}, {"rate": "1"}, {"rate": True}, {"max_requests": 1.5}, {"deny_paths": "/a"}, {"deny_paths": [1]},
                 {"include": ["*"]}, {"mode": "auto"}, {"exclude": ["http://a/"]}, [1]):
        status, data = call(env, "POST", path, body)
        assert status == 400 and data["error"], body
    busy_auto(env)
    guard = app._RUNS[app._server()._capture_context().workspace_key].guard
    status, data = call(env, "POST", path, {"deny_paths": ["/p"], "rate": 10})
    assert status == 200 and data["mode"] == "auto" and data["rules"]["deny_paths"] == ["/p"] and data["rules"]["rate"] == 10
    at = len(env.lab.hits) + 1
    wait(lambda: not app._live(next(iter(app._RUNS.values()))) or len(env.lab.hits) > at + 3)
    assert not [h for h in env.lab.hits[at:] if h.path == "/p"] and call(env, "POST", path, {"rate": 20})[0] == 400
    assert guard.rules.rate == 10
    app.set_mode({"mode": "manual"})
    if app._live(next(iter(app._RUNS.values()))):
        assert app.set_mode(AUTO)["rules"]["rate"] == 10                # the page still shows the first limits: the tighter ones stay
    env.scheduler.emergency_stop()


def test_messages_are_off_unless_asked_for(env, monkeypatch, said):  # noqa: F811
    shown = []
    monkeypatch.setattr(notify.Notifier, "_desktop", lambda self, kind, text, counts: shown.append(kind))
    monkeypatch.setattr(notify, "AFTER", 0.05)
    for bad in (1, {"webhook": "http://a.example/"}, {"webhook": "/etc/passwd"}, {"webhook": 5}, {"desktop": "yes"}, {"mail": "x"}, {"webhook": "https://127.0.0.1/x"}):
        with pytest.raises(ValueError):
            env.start(notify=bad)
    job = env.start()
    app.decide({"action_id": pending()["id"], "answer": "stop"})
    ended(job)
    assert shown == said == []
    app.set_mode(AUTO)
    job = env.start(sweep=True, notify={"desktop": True, **HOOK})
    wait(lambda: env.lab.hits)
    app.set_mode({"mode": "manual"})
    app.decide({"action_id": pending()["id"], "answer": "stop"})
    ended(job)
    wait(lambda: len(shown) >= 2 and len(said) >= 2)
    assert shown[0] == "auto off" and shown[-1] == "stopped" and [k for k, _, _ in said] == shown
    assert "127.0.0.1" not in json.dumps(said) and set(said[-1][2]) == {"findings", "proven", "held", "requests"}


def test_a_question_that_waits_is_told(env, monkeypatch, said):  # noqa: F811
    real = notify.Notifier.__init__
    monkeypatch.setattr(notify.Notifier, "__init__", lambda self, *a, **k: real(self, *a, **{**k, "after": 0.05}))
    job = env.start(notify=HOOK)
    pending()
    wait(lambda: said)
    assert said[0][:2] == ("waiting", "A step waits for your answer.")
    env.scheduler.cancel(job)


def test_an_import_is_needed_again_for_its_sessions(env, monkeypatch):  # noqa: F811
    sent = {"import_text": f"curl {env.root_url}q?q=1 -H 'Cookie: sid={OWNER}'", "import_format": "curl"}
    name = saved_hunt(env, monkeypatch, **sent)["result"]["resume"]
    assert OWNER.encode() not in files_text(env.root)
    for extra, there in (({}, False), (sent, True)):
        app.start({"resume": name, **extra})
        pending()
        run = next(iter(app._RUNS.values()))
        assert any(r.url.endswith("/q?q=1") for r in run.hunt.surface.requests.values()) is there
        assert any("session of their own" in n for n in run.hunt.result.not_tested) is not there
        monkeypatch.setattr(app, "ASK_TIMEOUT", 0)
        ended(app.status()["run"]["job_id"])
        monkeypatch.setattr(app, "ASK_TIMEOUT", 1800)
