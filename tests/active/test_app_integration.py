"""raven.active.app: jobs on the app's scheduler and sender, kept results, candidate findings."""
import json

import pytest

from raven.active import app
from raven.api import server
from raven.security import redaction

from .app_env import OTHER, OWNER, files_text, finished, running_app, wait


@pytest.fixture
def env(tmp_path, monkeypatch):
    with running_app(tmp_path, monkeypatch) as e:
        yield e


def scan(env, **kw):
    return app.submit_scan({"urls": [env.url], "checks": ["t.echo"], **kw})


def candidates(store):
    return store.get_findings(store.get_workspace_id(), limit=100)


# ── a scan from start to end ─────────────────────────────────────────────────

def test_scan_runs_as_a_scheduler_job_and_saves_a_candidate(env):
    started = scan(env)
    assert started["checks"] == ["t.echo"] and started["targets"] == 1
    job = finished(started["job_id"])
    assert job["state"] == "DONE" and job["error"] is None and job["kind"] == "scan"
    finding, = job["result"]["findings"]
    assert finding["confidence"] == "confirmed" and finding["param"] == "q"
    # every request was admitted by the scheduler as this job's, from the engine's worker threads too
    assert job["requests"] == len(env.lab.hits) == job["result"]["stats"]["requests_sent"] > 1
    assert server.SCHEDULER.stats()["workspace_budgets"][str(env.store.workspace.resolve())]["used"] == job["requests"]
    row, = candidates(env.store)
    assert row["id"] == finding["saved_id"] and row["title"] == "[Active] Echoed <input> in query q"
    assert row["verification_status"] == "unverified" and row["review_status"] == "new" and row["cwe_id"] == "CWE-79"
    assert row["reproduction"].startswith("curl ") and row["severity"] == "high"
    evidence, = env.store.get_evidence(row["id"], row["workspace_id"])
    assert evidence["kind"] == "active_evidence" and "zzmark" in evidence["summary"]
    assert json.loads(evidence["raw"])["confidence"] == "confirmed"
    run = env.store.runs()[0]
    assert run["mode"] == "active" and run["state"] == "complete" and server._ACTIVE_RUNS == {}


def test_finding_is_not_saved_twice_and_a_dismissed_one_stays_dismissed(env):
    found, = finished(scan(env)["job_id"])["result"]["findings"]
    first = found["saved_id"]
    assert found["ledger"] == "new"
    found, = finished(scan(env)["job_id"])["result"]["findings"]
    assert found["saved_id"] == first and found["ledger"] == "seen before" and len(candidates(env.store)) == 1
    server.STATE["canonical_svc"].submit_review(first, "dismissed")
    found, = finished(scan(env)["job_id"])["result"]["findings"]
    assert found["saved_id"] == first and found["ledger"] == "dismissed"
    row, = candidates(env.store)
    assert row["review_status"] == "dismissed"


def test_result_survives_a_restart_and_memory_is_bounded(env, monkeypatch):
    job_id = scan(env)["job_id"]
    live = finished(job_id)
    path = env.store.workspace / "active" / f"{job_id}.json"
    assert path.stat().st_mode & 0o077 == 0
    monkeypatch.setattr(app, "MAX_KEPT", 1)
    finished(scan(env)["job_id"])
    assert list(app._RESULTS) != [job_id] and len(app._RESULTS) == 1
    env.scheduler.jobs.clear()
    again = app.get_job(job_id)
    assert again["state"] == "DONE" and again["result"] == live["result"] and again["workspace"] == "one"


@pytest.mark.parametrize("job_id", ["../../scope", "0" * 12, "", None, 5, "x" * 12])
def test_unknown_job(env, job_id):
    assert app.get_job(job_id) is None


def test_jobs_of_other_kinds_are_not_shown(env):
    other = env.scheduler.submit("collect", "one", lambda c: None)
    assert app.get_job(other.id) is None


def test_job_stays_with_the_workspace_it_was_started_in(env):
    hold = [env.scheduler.submit("hold", "x", lambda c: c._job.cancel_event.wait(5)) for _ in range(2)]
    job_id = scan(env)["job_id"]
    assert app.get_job(job_id)["state"] == "QUEUED"
    second = env.open_workspace("two", include=["other.test"])
    for h in hold:
        env.scheduler.cancel(h.id)
    assert finished(job_id)["state"] == "DONE"
    assert len(candidates(env.store)) == 1 and candidates(second) == []
    assert (env.store.workspace / "active" / f"{job_id}.json").is_file()


# ── stopping ─────────────────────────────────────────────────────────────────

def test_cancel_ends_the_job_as_cancelled_and_keeps_partial_results(env):
    job_id = app.submit_scan({"urls": [env.url], "checks": ["t.slow"]})["job_id"]
    wait(lambda: len(env.lab.hits) > 5)
    assert env.scheduler.cancel(job_id)
    job = finished(job_id)
    assert job["state"] == "CANCELLED" and "cancelled" in job["error"].lower()
    assert [f["check_id"] for f in job["result"]["findings"]] == ["t.slow"]
    assert job["result"]["errors"] == []                     # the signal is not reported as a check error
    assert len(candidates(env.store)) == 1 and env.store.runs()[0]["state"] == "cancelled"


def test_cancel_interrupts_the_wait_between_requests(tmp_path, monkeypatch):
    with running_app(tmp_path, monkeypatch) as env:
        job_id = app.submit_scan({"urls": [env.url], "checks": ["t.slow"], "rate": 0.05})["job_id"]
        wait(lambda: len(env.lab.hits) == 1)
        env.scheduler.cancel(job_id)
        wait(lambda: app.get_job(job_id)["state"] == "CANCELLED", timeout=2)


def test_emergency_stop(env):
    job_id = app.submit_scan({"urls": [env.url], "checks": ["t.slow"]})["job_id"]
    wait(lambda: len(env.lab.hits) > 5)
    env.scheduler.emergency_stop()
    assert finished(job_id)["state"] == "CANCELLED"
    seen = len(env.lab.hits)
    with pytest.raises(server.SchedulerStopped):
        scan(env)
    assert len(env.lab.hits) == seen


def test_scan_budget_ends_the_scan_without_shrinking_the_workspace_budget(env):
    job = finished(app.submit_scan({"urls": [env.url], "checks": ["t.slow"], "budget": 7})["job_id"])
    assert job["state"] == "DONE" and "budget" in job["result"]["stats"]["stopped"] and len(env.lab.hits) == 7
    ledger = server.SCHEDULER.stats()["workspace_budgets"][str(env.store.workspace.resolve())]
    assert ledger == {"used": 7, "limit": 5000}


def test_workspace_budget_applies(tmp_path, monkeypatch):
    with running_app(tmp_path, monkeypatch, budget=6) as env:
        job = finished(app.submit_scan({"urls": [env.url], "checks": ["t.slow"]})["job_id"])
        assert len(env.lab.hits) == 6 and job["result"]["findings"]
        with pytest.raises(ValueError, match="used up"):
            scan(env)


def test_slow_scan_does_not_slow_the_host_for_everyone(env):
    finished(scan(env, rate=100)["job_id"])
    assert server.SCHEDULER.limiter("any", "127.0.0.1").rate == 5000


# ── tools ────────────────────────────────────────────────────────────────────

def test_tool_job_stores_in_scope_discoveries_and_sends_as_the_job(env):
    job = finished(app.submit_tool("faketool", {"params": {"url": env.lab.url("/"), "blob": "AAE="}})["job_id"])
    assert job["state"] == "DONE" and job["kind"] == "faketool", job
    assert job["result"]["data"]["statuses"] == [200] * 3 and job["result"]["data"]["blob"] == "b'\\x00\\x01'"
    assert job["requests"] == len(env.lab.hits) == 3          # plain threads without a copied context
    assert [u["url"] for u in env.store.urls()] == [env.lab.url("/found?a=1")]
    assert env.store.urls()[0]["sources"] == ["active:faketool"]
    assert [a["host"] for a in env.store.assets()] == ["127.0.0.1"]


def test_failed_tool_reports_a_masked_error(env):
    job = finished(app.submit_tool("faketool", {"params": {"url": env.lab.url("/"), "mode": "fail"},
                                                "identities": {"b": {"X-Session": OTHER}}})["job_id"])
    assert job["state"] == "FAILED" and "broke on [REDACTED]" in job["error"]
    assert env.store.runs()[0]["state"] == "failed"


@pytest.mark.parametrize("name,params,text", [
    ("nope", {}, "unknown tool"), (None, {}, "unknown tool"), ("faketool", {"params": {}}, "url is required"),
    ("faketool", {"params": {"url": "http://a/", "x": 1}}, "unknown parameter: x"),
    ("faketool", {"params": {"url": "http://a/", "blob": "%%"}}, "base64"),
    ("faketool", {"params": {"url": {"a": 1}}}, "wrong type"), ("faketool", {"params": []}, None),
    ("faketool", {"params": {"url": "http://a/"}, "scope": ["*"]}, "unknown parameter: scope")])
def test_tool_validation(env, name, params, text):
    with pytest.raises(ValueError, match=text):
        app.submit_tool(name, params)


# ── session headers stay secret ──────────────────────────────────────────────

def test_session_headers_are_sent_but_never_stored_or_returned(env):
    known = list(redaction._known)
    jobs = [scan(env, headers={"X-Session": OWNER, "Cookie": "sid=cookievalue99; a=b"}),
            app.submit_tool("faketool", {"params": {"url": env.lab.url("/t")}, "headers": {"X-Session": OWNER},
                                         "identities": {"b": {"X-Session": OTHER}}})]
    out = [finished(j["job_id"]) for j in jobs]
    assert [j["state"] for j in out] == ["DONE", "DONE"]
    sent = {h.headers.get("x-session") for h in env.lab.hits}
    assert sent == {OWNER, OTHER}
    assert "sid=cookievalue99; a=b" in {h.headers.get("cookie") for h in env.lab.hits}
    assert "[REDACTED]" in out[0]["result"]["findings"][0]["evidence"]       # the page echoed it
    everything = json.dumps([jobs, out, env.scheduler.list(), candidates(env.store)], default=str).encode() + files_text(env.root)
    for secret in (OWNER, OTHER, "cookievalue99"):
        assert secret.encode() not in everything
    assert redaction._known == known                                          # the shared list is left as it was


def test_imported_session_headers_are_masked_too(env):
    curl = f"curl '{env.url}' -H 'X-Session: {OWNER}'"
    job = finished(app.submit_scan({"import_text": curl, "checks": ["t.echo"]})["job_id"])
    assert job["result"]["findings"] and env.lab.hits[0].headers["x-session"] == OWNER
    assert OWNER not in json.dumps(job)


# ── parameters ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("params,text", [
    ([], "must be an object"), ({}, "at least one URL"), ({"urls": "http://a/"}, "list of strings"),
    ({"urls": [5]}, "list of strings"), ({"urls": ["ftp://a/"]}, "HTTP"), ({"urls": ["http://elsewhere.test/"]}, "inside the engagement scope"),
    ({"scope": ["*"]}, "unknown parameter: scope"), ({"allow_private": True}, "unknown parameter"),
    ({"checks": ["nope"]}, "unknown check id"), ({"tags": ["nope"]}, "unknown tag"), ({"checks": ["t.noisy"]}, "allow that risk class"),
    ({"checks": ["t.echo"], "skip": ["t.echo"]}, "no check matches"),
    ({"allow": ["intrusive"]}, "confirm_intrusive"), ({"allow": ["state_changing"], "confirm_state_changing": "true"}, "confirm_state_changing"),
    ({"allow": ["state_changing"], "confirm_intrusive": True}, "confirm_state_changing"), ({"allow": ["safe"]}, "allow takes"),
    ({"rate": 5001}, "rate: at most 5000"), ({"rate": True}, "rate"), ({"rate": 0}, "rate"), ({"budget": 5001}, "budget: at most"),
    ({"budget": 1.5}, "budget"), ({"headers": {"Host": "x"}}, "not allowed"), ({"headers": {"A b": "x"}}, "not allowed"),
    ({"headers": {"A": "topsecret\r\nB: 1"}}, "value of A"), ({"headers": ["a"]}, "object"), ({"identities": {"b": "x"}}, "identity b"),
    ({"identities": {"<b>": {}}}, "labels"), ({"header_points": 1}, "header_points"), ({"import_format": "exe"}, "import_format"),
    ({"import_text": "{\"log\": {\"entries\": 5}}", "import_format": "har"}, "could not be read"), ({"import_text": 5}, "import_text")])
def test_scan_validation(env, params, text):
    if isinstance(params, dict) and params and "import_text" not in params:
        params = {"urls": [env.url], **params}
    with pytest.raises(ValueError, match=text) as exc:
        app.submit_scan(params)
    assert "topsecret" not in str(exc.value)
    assert env.lab.hits == [] and env.scheduler.jobs == {}


def test_confirmed_risk_classes_run(env):
    curl = f"curl -X POST '{env.lab.url('/w')}' -d 'a=1'"
    off = finished(app.submit_scan({"import_text": curl, "checks": ["t.echo"]})["job_id"])
    assert env.lab.hits == [] and "may change data" in off["result"]["skipped"][0]
    on = finished(app.submit_scan({"import_text": curl, "checks": ["t.writes"], "allow": ["state_changing"],
                                   "confirm_state_changing": True})["job_id"])
    assert on["state"] == "DONE" and {h.method for h in env.lab.hits} == {"POST"}


def test_out_of_scope_entries_are_listed_and_not_contacted(env):
    started = scan(env, urls=[env.url, "http://elsewhere.test/x"])
    assert started["skipped"] == ["out of scope: http://elsewhere.test/x"]
    assert finished(started["job_id"])["result"]["skipped"] == started["skipped"]


def test_no_workspace_no_scan(env, monkeypatch):
    monkeypatch.setitem(server.STATE, "configuration_error", "Saved workspace could not be restored")
    with pytest.raises(ValueError, match="could not be restored"):
        scan(env)


def test_catalog_is_json_and_describes_params_and_limits(env):
    cat = json.loads(json.dumps(app.list_catalog()))
    assert [c["id"] for c in cat["checks"]] == ["t.echo", "t.noisy", "t.slow", "t.writes"]
    tool, = cat["tools"]
    assert tool["description"] == "A fake tool." and tool["params"][0]["required"] is True
    assert tool["params"][3]["default"] == ["a"]
    assert cat["limits"]["max_rate"] == 5000 and cat["scope"] == ["127.0.0.1"] and set(cat["risks"]) == {"safe", "intrusive", "state_changing"}


# ── raw sockets ──────────────────────────────────────────────────────────────

def test_raw_requests_pass_the_scheduler_and_carry_the_workspace_identity(env, monkeypatch):
    from types import SimpleNamespace

    from raven.active import registry
    from raven.active.http import Req
    from raven.active.session import ToolResult
    monkeypatch.setitem(server.STATE, "search_headers", {"X-Research": "program-required"})
    monkeypatch.setitem(server.STATE, "user_agent", "workspace-agent/1")

    def run(session, params):
        raw = session.raw_send
        req = Req(env.lab.url("/raw"), headers={"User-Agent": "other"})
        return ToolResult(data=raw.exchange(req.url, raw.build(req)).status)
    tool = SimpleNamespace(NAME="rawtool", HELP="h", PARAMS=(), run=run)
    monkeypatch.setattr(registry, "tools", lambda: {"rawtool": tool})
    job = finished(app.submit_tool("rawtool", {})["job_id"])
    hit, = env.lab.hits
    assert job["result"]["data"] == 200 and job["requests"] == 1
    assert hit.headers["x-research"] == "program-required" and hit.headers["user-agent"] == "workspace-agent/1"


# ── command line ─────────────────────────────────────────────────────────────

def test_raven_active_command(capsys, monkeypatch):
    from raven import cli
    assert cli.parser().parse_args(["active", "scan", "--scope", "a.test", "http://a.test/"]).active_command == "scan"
    monkeypatch.setattr("sys.argv", ["raven", "active", "checks"])
    cli.main()                                                # 0: returns
    for argv, code in ((["scan", "http://a.test/"], 2), (["scan", "--bogus"], 2)):
        monkeypatch.setattr("sys.argv", ["raven", "active", *argv])
        with pytest.raises(SystemExit) as exc:
            cli.main()
        assert exc.value.code == code
    assert "--scope is required" in capsys.readouterr().err
    monkeypatch.setattr("raven.active.cli.run_parsed", lambda args: 1)
    monkeypatch.setattr("sys.argv", ["raven", "active", "checks"])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 1
