"""The Manual/Auto switch inside the running app: its routes, what ends Auto, and the hunt as a job."""
import json
import sys
import threading
import time
from http.server import ThreadingHTTPServer
from types import SimpleNamespace as NS

import pytest

from raven.active import registry
from raven.active.http import Req
from raven.active.session import ToolResult
from raven.api import server
from raven.autopilot import app
from raven.autopilot.guard import verify_audit
from tests.active.app_env import OWNER, TERMINAL, TOOL, files_text, running_app, wait
from tests.active.test_app_routes import call

BASE = "/api/v7/autopilot/"
POSTS = [BASE + p for p in ("mode", "start", "decide", "resume-host")]
AUTO = {"mode": "auto", "reviewed": True, "rate": 20}


def _fingerprint(session, params):
    rows = []
    for url in params["urls"]:
        resp = session.send(Req(url))
        rows.append({"ok": resp.ok, "url": url, "final_url": url, "status": resp.status})
    return ToolResult(data={"results": rows})


@pytest.fixture
def env(tmp_path, monkeypatch):
    with running_app(tmp_path, monkeypatch) as e:
        monkeypatch.setattr(app, "_GUARDS", {})
        monkeypatch.setattr(app, "_RUNS", {})
        fake = NS(__doc__="F.", NAME="fingerprint", HELP="technology", PARAMS=(), run=_fingerprint)
        monkeypatch.setattr(registry, "tools", lambda: {"faketool": TOOL, "fingerprint": fake})
        e.root_url = e.lab.url("/")
        e.start = lambda **kw: app.start({"urls": [e.url], "subdomains": False, "browser": False, "sweep": False, **kw})["job_id"]
        yield e


@pytest.fixture
def live(env):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    env.port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    yield env
    httpd.shutdown()
    httpd.server_close()


def rescope(env, exclude=(), **kw):
    server.set_scope({"name": "one", "include": ["127.0.0.1"], "exclude": list(exclude), "ports": [env.lab.port],
                      "allow_private": True, **kw})


def pending():
    wait(lambda: app.status()["run"]["pending"])
    return app.status()["run"]["pending"]


def ended(job_id):
    wait(lambda: app.status()["run"]["state"] in TERMINAL)
    return app.status()["run"]


def busy_auto(env):
    """A hunt that Auto lets run and that does not end by itself (t.slow in the sweep)."""
    app.set_mode(AUTO)
    job = env.start(sweep=True)
    wait(lambda: any("n=" in h.raw_path for h in env.lab.hits))
    return job


# ── the switch ───────────────────────────────────────────────────────────────

def test_manual_is_the_default_and_auto_needs_the_operators_word(env):
    got = app.status()
    assert got["mode"] == "manual" and got["run"] is None and app.agent_guard() is None
    for change in ({}, {"reviewed": False}, {"reviewed": True, "policy": "Automated scanning is not allowed."}):
        with pytest.raises(ValueError, match="Auto stays off"):
            app.set_mode({"mode": "auto", **change})
        assert app.status()["mode"] == "manual"
    got = app.set_mode(AUTO)
    assert got["mode"] == "auto" and 0 < got["seconds_left"] <= 120 * 60 and app.agent_guard()
    assert app.set_mode({"mode": "manual"})["mode"] == "manual" and app.agent_guard() is None


def test_public_authority_and_wide_wildcards_keep_auto_off(env):
    for name, host in (("gov", "portal.health.gov"), ("wide", "*.github.io")):
        env.open_workspace(name, [host])
        with pytest.raises(ValueError, match="Auto stays off"):
            app.set_mode(AUTO)


def test_preview_changes_nothing(env):
    got = app.set_mode({"mode": "auto", "preview": True, "policy": "At most 1 request per second."})
    assert got["preview"] is True and got["blockers"] and got["rules"]["rate"] == 1.0 and set(got) == {"preview", "blockers", "rules"}
    assert app.status()["mode"] == "manual" and not app._RUNS
    app.set_mode(AUTO)
    before = app.current()
    app.set_mode({"mode": "manual", "preview": True})         # also a preview of Manual
    app.set_mode({"mode": "auto", "preview": True, "rate": 1})
    assert app.current() is before and before.is_auto() and before.rules.rate == 20
    with pytest.raises(ValueError, match="preview"):
        app.set_mode({**AUTO, "preview": "yes"})
    assert env.lab.hits == []


def test_the_request_only_makes_the_run_smaller(env, monkeypatch):
    monkeypatch.setattr(env.scheduler, "default_rate", 4.0)
    rules = app.set_mode({**AUTO, "rate": 1000, "max_requests": 10 ** 30, "exclude": ["sub.example.com"], "deny_paths": ["/x"]})["rules"]
    assert rules["rate"] == 4.0 and rules["max_requests"] == 5000 and rules["allow"] == ["safe"]
    assert rules["include"] == ["127.0.0.1"] and rules["ports"] == [env.lab.port] and rules["exclude"] == ["sub.example.com"]
    for extra in ("include", "ports", "scope", "automation", "allow", "blockers", "deny_checks", "allow_private", "until"):
        with pytest.raises(ValueError, match="unknown parameter: " + extra):
            app.set_mode({**AUTO, extra: ["*"]})
    with pytest.raises(ValueError, match="max_minutes"):
        app.set_mode({**AUTO, "max_minutes": 24 * 60 + 1})
    for extra in ("rate", "budget", "allow", "scope", "ports", "mode", "confirm_state_changing", "checks"):
        with pytest.raises(ValueError, match="unknown parameter"):
            env.start(**{extra: 1})
    with pytest.raises(ValueError, match="outside the scope"):
        env.start(urls=["http://elsewhere.test/"])


def test_manual_takes_limits_too_and_still_switches_when_they_are_refused(env):
    app.set_mode(AUTO)
    with pytest.raises(ValueError):
        app.set_mode({"mode": "manual", "rate": "fast"})
    assert app.status()["mode"] == "manual"
    app.set_mode({"mode": "manual", "deny_paths": ["/p"], "rate": 20})
    with pytest.raises(ValueError, match="exclude /p"):
        env.start()                                            # a Manual hunt keeps to them
    env.start(urls=[env.root_url])
    assert app.status()["rules"]["deny_paths"] == ["/p"] and app.status()["mode"] == "manual"


BAD = [("rate", v) for v in (True, "5", [1], {}, 0, -1, 10 ** 400, float("nan"), float("inf"), 1e-9)] \
    + [("max_requests", v) for v in (True, False, 0, -5, 1.5, "9", [1], float("nan"))] \
    + [("max_minutes", v) for v in (True, 0, "9", [[]], 10 ** 400, float("inf"))] \
    + [("window", v) for v in (5, ["08:00", "09:00"], [1, 2], "nope", {"a": 1}, True)] \
    + [("headers", v) for v in ([["a", "b"]], {"A": 1}, {"A": "x\r\ny"}, {"Host": "evil"}, {"Cookie": "a=b"}, {"X-Session": "s"}, "x")] \
    + [("policy", v) for v in (5, ["x"], "x" * 2_000_001)] + [("exclude", v) for v in ("a.com", [5], ["http://a/"], {"a": 1}, ["x"] * 501)] \
    + [("deny_paths", v) for v in ("/a", [5], ["nope"])] + [(k, v) for k in ("reviewed", "intrusive", "respect_robots", "preview") for v in (1, "true", None, [])] \
    + [("mode", v) for v in (None, 1, [], {}, "AUTO")] + [("surprise", 1)]


def test_bad_values_are_400_and_switch_nothing(live):
    for name, value in BAD:
        status, data = call(live, "POST", BASE + "mode", {**AUTO, name: value})
        assert status == 400 and data["error"] and "invalid request" not in data["error"], (name, str(value)[:40], data)
    for body in ({"urls": 5}, {"urls": [5]}, {"max_pages": True}, {"max_pages": False}, {"rounds": 0}, {"rounds": "x"}, {"sweep": 1}, {"browser": None},
                 {"headers": []}, {"identities": {"a": 1}}, {"identities": [1]}, {"import_format": ["har"]}, {"import_format": "x"},
                 {"import_text": {"a": 1}}, {"import_text": "{" * 5000, "import_format": "har"}, {"session_all_hosts": 1}, {"urls": ["http://[::1"]}):
        status, data = call(live, "POST", BASE + "start", body)
        assert status == 400 and "invalid request" not in data["error"], (body, data)
    for path, bodies in (("decide", ({}, {"action_id": 1, "answer": "yes"}, {"action_id": "x", "answer": "auto"}, {"action_id": "x", "answer": ["yes"]},
                                     {"action_id": "x", "answer": "yes", "mode": "auto"})),
                         ("resume-host", ({}, {"host": 5}, {"host": ["a"]}, {"host": "127.0.0.1"}))):
        for body in bodies:
            assert call(live, "POST", BASE + path, body)[0] == 400
    assert call(live, "GET", BASE + "status")[1]["mode"] == "manual" and not live.scheduler.jobs and live.lab.hits == []
    assert not list(live.root.rglob("audit-*"))


@pytest.mark.parametrize("method,path", [("GET", BASE + "status"), *(("POST", p) for p in POSTS)])
def test_route_gates(live, method, path):
    body = None if method == "GET" else dict(AUTO) if path.endswith("mode") else {}
    assert call(live, method, path, body, token=False)[0] == 403
    assert call(live, method, path, body, Host="evil.example")[0] == 403
    if method == "POST":
        assert call(live, method, path, body, Origin="http://evil.example")[0] == 403
        assert call(live, "GET", path)[0] == 404
        assert call(live, method, path, [1])[0] == 400
    assert app.status()["mode"] == "manual" and not live.scheduler.jobs


# ── what ends Auto ───────────────────────────────────────────────────────────

def test_emergency_stop_ends_auto_even_when_nobody_looked(live):
    assert call(live, "POST", BASE + "mode", AUTO)[1]["mode"] == "auto"
    call(live, "POST", "/api/emergency-stop", {})
    try:
        assert call(live, "POST", BASE + "mode", AUTO)[0] == 409 and call(live, "POST", BASE + "start", {})[0] == 409
        assert call(live, "POST", BASE + "mode", {"mode": "manual"})[0] == 200
    finally:
        call(live, "POST", "/api/clear-stop", {})
    assert app.set_mode(AUTO)["mode"] == "auto"
    call(live, "POST", "/api/emergency-stop", {})
    call(live, "POST", "/api/clear-stop", {})                  # no status or agent call in between
    assert app.agent_guard() is None
    got = app.status()
    assert got["mode"] == "manual" and got["reason"] == "Emergency Stop"


def test_another_workspace_and_back_ends_auto(env):
    app.set_mode({**AUTO, "deny_paths": ["/left-alone"]})
    env.open_workspace("two")
    assert app.status()["mode"] == "manual" and app.status()["rules"]["deny_paths"] == []
    rescope(env)
    got = app.status()
    assert got["mode"] == "manual" and "workspace" in got["reason"] and got["rules"]["deny_paths"] == ["/left-alone"]


def test_a_changed_scope_ends_auto_and_keeps_the_operators_limits(env):
    app.set_mode({**AUTO, "deny_paths": ["/left-alone"], "exclude": ["b.example"]})
    rescope(env, exclude=["a.example"])
    got = app.status()
    assert got["mode"] == "manual" and got["reason"] == "the scope changed" and app.agent_guard() is None
    assert got["rules"]["exclude"] == ["a.example", "b.example"] and got["rules"]["deny_paths"] == ["/left-alone"]
    rescope(env)
    assert app.status()["rules"]["exclude"] == ["b.example"]
    app.set_mode(AUTO)
    rescope(env, allow_private=False)
    assert app.status()["reason"] == "the scope changed"


def test_the_time_limit_ends_auto(env):
    app.set_mode({**AUTO, "max_minutes": 1})
    app.current()._clock = lambda: time.monotonic() + 61
    got = app.status()
    assert got["mode"] == "manual" and "time limit" in got["reason"] and got["seconds_left"] == 0


@pytest.mark.parametrize("how", ["manual", "time", "scope", "workspace"])
def test_a_running_hunt_goes_back_to_asking(env, how):
    busy_auto(env)
    guard = app._RUNS[app._server()._capture_context().workspace_key].guard
    if how == "manual":
        app.set_mode({"mode": "manual"})
    elif how == "time":
        guard._clock = lambda: time.monotonic() + 9000
    elif how == "scope":
        rescope(env, exclude=["a.example"])
    else:
        env.open_workspace("two")
    wait(lambda: not guard.is_auto())
    run = next(iter(app._RUNS.values()))
    wait(lambda: run.pending or not app._live(run))
    sent = len(env.lab.hits)
    threading.Event().wait(0.2)
    assert len(env.lab.hits) == sent                           # nothing goes out while it asks
    env.scheduler.cancel(run.job_id)
    wait(lambda: not app._live(run))


def test_emergency_stop_and_cancel_end_a_running_hunt(env):
    job = busy_auto(env)
    env.scheduler.emergency_stop()
    assert ended(job)["state"] == "CANCELLED"
    env.scheduler.clear_stop()
    assert app.status()["mode"] == "manual"
    job = env.start()
    pending()
    assert env.scheduler.cancel(job) and ended(job)["state"] == "CANCELLED" and app.status()["run"]["pending"] is None


def test_new_limits_end_work_under_the_old_ones(env):
    app.set_mode(AUTO)
    old = app.current()
    app.set_mode({**AUTO, "rate": 1})
    assert not old.is_auto() and app.current().is_auto()
    app.set_mode({"mode": "manual"})
    assert not app.current().is_auto()


# ── the hunt ─────────────────────────────────────────────────────────────────

def test_manual_hunt_asks_step_by_step(env):
    app.set_mode({"mode": "manual", "rate": 20})
    job = env.start()
    first = pending()
    assert first["title"].startswith("Read robots.txt") and first["step"] == "s1" and env.lab.hits == []
    assert not app.decide({"action_id": "nope", "answer": "yes"})
    assert app.decide({"action_id": first["id"], "answer": "yes"})
    assert not app.decide({"action_id": first["id"], "answer": "no"})      # one answer per question
    wait(lambda: (app.status()["run"]["pending"] or first)["id"] != first["id"])
    second = pending()
    assert [h.path for h in env.lab.hits] == ["/robots.txt"] and not app.decide({"action_id": first["id"], "answer": "yes"})
    assert app.decide({"action_id": second["id"], "answer": "no"})
    wait(lambda: (app.status()["run"]["pending"] or second)["id"] != second["id"])
    with pytest.raises(ValueError, match="already running"):
        env.start()
    assert app.decide({"action_id": pending()["id"], "answer": "stop"})
    run = ended(job)
    assert run["state"] == "DONE" and run["result"]["stopped"] == "the operator stopped the run"
    assert [s["state"] for s in run["steps"]][:3] == ["done", "declined", "declined"] and len(env.lab.hits) == 1
    log, = list(env.root.rglob("audit-*.jsonl"))
    assert verify_audit(log.read_text()) == "" and '"answer": "stop"' in log.read_text()


def test_switch_to_auto_while_a_step_waits_and_back(env):
    app.set_mode({"mode": "manual", "rate": 20})
    env.start(sweep=True)
    pending()
    with pytest.raises(ValueError, match="other limits"):
        app.set_mode({**AUTO, "rate": 10})
    assert app.status()["mode"] == "manual"
    assert app.set_mode(AUTO)["mode"] == "auto"
    wait(lambda: len(env.lab.hits) > 3)
    app.set_mode({"mode": "manual"})
    pending()
    assert app.status()["mode"] == "manual"


def test_a_waiting_step_that_auto_let_through_ends_with_auto(env, monkeypatch):
    """The step itself was asked in Manual, so the hunt does not count it as Auto's own."""
    env.lab.routes["/robots.txt"] = lambda r: (404, {}, "")
    monkeypatch.setattr(registry.tools()["fingerprint"], "run", lambda s, p: [s.send(Req(env.lab.url(f"/f?n={i}"))) for i in range(500)])
    app.set_mode({"mode": "manual", "rate": 20})
    env.start()
    app.decide({"action_id": pending()["id"], "answer": "yes"})
    wait(lambda: (app.status()["run"]["pending"] or {}).get("title", "").startswith("Fingerprint"))
    app.set_mode(AUTO)
    wait(lambda: any(h.path == "/f" for h in env.lab.hits))
    app.set_mode({"mode": "manual"})
    at = len(env.lab.hits)
    pending()
    assert len(env.lab.hits) <= at + 1 and [s["state"] for s in app.status()["run"]["steps"]][-1] == "partly done"


def test_yes_is_refused_once_the_scope_changed(env):
    env.start()
    action = pending()["id"]
    rescope(env, exclude=["a.example"])
    with pytest.raises(ValueError, match="scope changed"):
        app.decide({"action_id": action, "answer": "yes"})
    with pytest.raises(ValueError, match="stop it first"):
        app.set_mode(AUTO)
    assert app.decide({"action_id": action, "answer": "stop"}) and env.lab.hits == []


def test_pause_holds_an_auto_hunt(env):
    job = busy_auto(env)
    assert env.scheduler.pause(job)
    threading.Event().wait(0.15)
    sent = len(env.lab.hits)
    threading.Event().wait(0.2)
    assert len(env.lab.hits) == sent and app.status()["run"]["state"] == "PAUSED"
    with pytest.raises(ValueError, match="already running"):
        env.start()
    env.scheduler.resume(job)
    wait(lambda: len(env.lab.hits) > sent)


def test_auto_hunt_from_start_to_result(env):
    env.lab.routes["/robots.txt"] = lambda r: (200, {"Content-Type": "text/plain"}, "User-agent: *\nDisallow: /secret\n")
    env.lab.routes["/"] = lambda r: f'<html><a href="/secret/a">a</a><a href="/p?q=2">b</a>{r.headers.get("x-session", "")}</html>'
    app.set_mode({**AUTO, "headers": {"X-Bug-Bounty": "me"}})
    sent = {"headers": {"X-Session": OWNER}, "import_text": f"curl {env.root_url}p?q={OWNER} -H 'Cookie: sid={OWNER}'", "import_format": "curl"}
    checks = registry._CHECKS
    del checks["t.slow"]
    got = app.start({"urls": [env.root_url], "subdomains": False, "browser": False, **sent})
    assert got["mode"] == "auto" and set(got) == {"job_id", "state", "mode"}
    run = ended(got["job_id"])
    assert run["state"] == "DONE" and any(f["check_id"] == "t.echo" for f in run["result"]["findings"])
    assert {h.path for h in env.lab.hits} >= {"/robots.txt", "/p"} and not any(h.path.startswith("/secret") for h in env.lab.hits)
    assert all(h.headers.get("x-bug-bounty") == "me" for h in env.lab.hits) and all(h.method == "GET" for h in env.lab.hits)
    assert set(run) == {"job_id", "state", "requests", "pending", "steps", "error", "result"}
    assert run["requests"] == len(env.lab.hits) == app.status()["requests"]
    live_run, = app._RUNS.values()
    assert live_run.hunt is None and live_run.mask is None       # the session headers went with the job
    assert OWNER not in json.dumps(app.status()["run"])
    assert OWNER.encode() not in b"".join(p.read_bytes() for p in env.root.rglob("active/*.json"))


def test_a_host_paused_later_keeps_its_findings(env):
    def then_pause(session, params):
        from raven.active.model import Finding
        app.current()._paused["127.0.0.1"] = "127.0.0.1 keeps refusing"
        return ToolResult(data={"results": []}, findings=[Finding(check_id="t.echo", title="Seen", severity="high", confidence="firm",
                                                                 url=env.url, evidence="e")])
    registry.tools()["fingerprint"].run = then_pause
    app.set_mode(AUTO)
    job = env.start()
    wait(lambda: app.active.get_job(job)["state"] in TERMINAL)
    store_scope = app.current().rules.scope
    assert store_scope.allows_url(env.url) and not app.current().scope.allows_url(env.url)
    assert app.status()["paused"]
    with pytest.raises(ValueError, match="not paused"):
        app.resume_host({"host": "other.test"})
    assert app.resume_host({"host": "127.0.0.1"})["paused"] == {}


def test_results_of_paused_hosts_are_stored(env):
    """Storing asks the workspace scope, not the sending scope that leaves out a paused host."""
    app.set_mode(AUTO)
    guard = app.current()
    guard._paused["127.0.0.1"] = "paused"
    plan = app.active._common("hunt", {})
    from dataclasses import replace
    plan.context, plan.keep = replace(plan.context, scope=guard.scope), guard.rules.scope
    run_id = env.store.start("active", {"headers": {}})
    out = {"findings": [{"check_id": "t.echo", "title": "Seen", "severity": "high", "confidence": "firm", "url": env.url, "method": "GET",
                         "param": "", "point": "", "evidence": "e", "description": "", "remediation": "", "cwe": "", "references": [],
                         "detail": {}, "request": None, "response": None, "reproduce": [], "origin": "t"}]}
    app.active._store(plan, run_id, out, [], [])
    assert out["findings"][0]["saved_id"]


def test_one_pace_for_the_hunt_and_the_agents(env):
    """Two senders side by side stay under the one rate the program asked for."""
    app.set_mode({**AUTO, "rate": 10})
    guard = app.current()
    send = app.guarded_sender(guard, lambda req: {"ok": True, "status": 200, "body": ""})
    run, stop = app._Run(guard), threading.Event()
    begin = time.monotonic()
    workers = [threading.Thread(target=lambda: [run.turn("127.0.0.1", stop) for _ in range(3)]),
               threading.Thread(target=lambda: [send({"url": env.url, "method": "GET"}) for _ in range(3)])]
    [t.start() for t in workers], [t.join() for t in workers]
    assert time.monotonic() - begin >= 0.45                    # six slots, five gaps of 0.1 s


def test_status_is_bounded_and_safe_while_the_hunt_writes(env):
    app.set_mode({"mode": "manual", "rate": 20})
    env.start()
    pending()
    run, = app._RUNS.values()
    row = {"id": "s", "title": "t" * 5000, "urls": ["http://127.0.0.1/" + "a" * 8000] * 50, "state": "done", "note": "", "checks": ["c"] * 500}
    stop, errors = threading.Event(), []

    def write():
        while not stop.is_set():
            run.hunt.result.steps.append(row)
            run.guard.audit.write("step", title="x" * 5000, urls=row["urls"])
            run.guard.hold("h" * 300 + str(time.monotonic_ns()), "r", urls=row["urls"][:10])
            del run.hunt.result.steps[:-3000]
    old = sys.getswitchinterval()
    sys.setswitchinterval(1e-5)
    thread = threading.Thread(target=write, daemon=True)
    thread.start()
    try:
        for _ in range(15):
            got = json.dumps(app.status())
            assert len(got) < 8_000_000
    except RuntimeError as exc:
        errors.append(exc)
    finally:
        stop.set()
        thread.join()
        sys.setswitchinterval(old)
    got = app.status()
    assert not errors and len(got["run"]["steps"]) <= 200 and len(got["held_items"]) <= 50 and len(got["log"]) <= 40


def test_status_survives_hostile_results(env, monkeypatch):
    deep = {}
    for _ in range(400):
        deep = {"d": deep}
    monkeypatch.setattr(app.active, "get_job", lambda j: {"state": "DONE", "result": {
        "findings": [{"title": "x", "evidence": "e" * 50_000, "detail": deep}] * 500, "steps": [1], "guard": {}, "data": "y" * 9999}})
    context = server._capture_context()
    run = app._RUNS[context.workspace_key] = app._Run(app.current())
    run.job_id = "abcdef123456"
    got = app.status()["run"]["result"]
    assert len(got["findings"]) == 100 and len(json.dumps(got)) < 300_000 and set(got) == {"findings"}


def test_a_hunt_binds_to_one_workspace(env, monkeypatch):
    """The workspace changes between reading the guard and building the job: nothing starts."""
    app.set_mode(AUTO)
    real = app.active._common

    def switched(*a):
        plan = real(*a)
        env.open_workspace("two")
        return plan
    monkeypatch.setattr(app.active, "_common", switched)
    with pytest.raises(ValueError, match="workspace"):
        env.start()
    assert not env.scheduler.jobs and env.lab.hits == []
    assert server._REQUEST_CONTEXT.get() is None


def test_nothing_secret_is_written_by_the_switch(env):
    with pytest.raises(ValueError) as err:
        app.set_mode({**AUTO, "headers": {"Authorization": "Bearer " + OWNER}})
    assert OWNER not in str(err.value) and OWNER.encode() not in files_text(env.root)


def test_auto_waits_for_another_process_on_the_same_site(env, monkeypatch):
    released = []
    monkeypatch.setattr(app, "take", lambda rules: ([], "another RAVEN already uses acme.test"))
    app.set_mode(AUTO)
    with pytest.raises(ValueError, match="already uses acme.test"):
        env.start()
    assert not env.lab.hits
    app.set_mode({"mode": "manual"})
    job = env.start()                                # Manual may go on, and cannot be switched to Auto
    with pytest.raises(ValueError, match="already uses acme.test"):
        app.set_mode({"mode": "auto", "reviewed": True})
    app.decide({"action_id": pending()["id"], "answer": "stop"})
    ended(job)
    monkeypatch.setattr(app, "take", lambda rules: ([NS(release=lambda: released.append(1))], ""))
    app.set_mode(AUTO)
    ended(env.start())
    wait(lambda: released)
