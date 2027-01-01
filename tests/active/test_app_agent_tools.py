"""The agent's view of the active engine: catalogue, approval-gated safe scan, clipped result."""
import json
import threading
from types import SimpleNamespace as NS

import pytest

from raven.active import app
from raven.api import server
from raven.claude import skills
from raven.claude.agent import ClaudeAgentRun
from raven.claude.tools import APPROVAL_TOOLS, MAX_RESULT_CHARS, TOOL_DEFS, ToolBox, describe

from .app_env import finished, running_app, wait


@pytest.fixture
def env(tmp_path, monkeypatch):
    with running_app(tmp_path, monkeypatch) as e:
        e.tools = ToolBox(server._claude_ctx(), tmp_path / "run", lambda: None)
        (tmp_path / "run").mkdir()
        yield e


def ask(env, **kw):
    return {"urls": [env.url], "purpose": "look for echoes", **kw}


def test_definitions_and_approval():
    defs = {d["name"]: d for d in TOOL_DEFS}
    assert "active_scan" in APPROVAL_TOOLS and not {"active_catalog", "active_result"} & APPROVAL_TOOLS
    assert defs["active_scan"]["description"].startswith("NEEDS OPERATOR APPROVAL")
    props = set(defs["active_scan"]["input_schema"]["properties"])
    assert props == {"urls", "checks", "tags", "skip", "budget", "rate", "purpose"}       # no risk, header or scope field
    assert defs["active_scan"]["input_schema"]["properties"]["budget"]["maximum"] == app.AGENT_MAX_BUDGET


def test_catalog_is_read_only_and_filters(env):
    text, err = env.tools.run("active_catalog", {})
    assert not err and len(json.loads(text)["checks"]) == 4
    text, _ = env.tools.run("active_catalog", {"contains": "DEMO"})
    assert [c["id"] for c in json.loads(text)["checks"]] == ["t.echo"]
    assert env.lab.hits == []


def test_precheck_shows_what_will_run(env):
    blocked, notes = env.tools.precheck("active_scan", ask(env, budget=50))
    text = "\n".join(notes)
    assert blocked is None and "1 URLs, up to 50 requests" in text and "safe only" in text
    assert "t.echo" in text and "t.slow" in text and "t.noisy" not in text and "t.writes" not in text
    assert "look for echoes" in text and env.lab.hits == [] and env.scheduler.jobs == {}
    card = describe("active_scan", ask(env, tags=["demo"]))
    assert env.url in card and "demo" in card


@pytest.mark.parametrize("change,text", [
    ({"urls": ["http://127.0.0.1/", "http://elsewhere.test/"]}, "scope"), ({"urls": []}, "at least one URL"),
    ({"checks": ["t.writes"]}, "state_changing check"), ({"allow": ["state_changing"]}, "unknown parameter: allow"),
    ({"allow": ["state_changing"], "confirm_state_changing": True}, "unknown parameter"), ({"headers": {"Cookie": "a=b"}}, "unknown parameter"),
    ({"import_text": "curl http://elsewhere.test/"}, "unknown parameter"), ({"budget": 1001}, "at most 1000"), ({"urls": "x"}, "list of strings")])
def test_precheck_and_run_refuse(env, change, text):
    blocked, _ = env.tools.precheck("active_scan", ask(env, **change))
    assert blocked and text in blocked
    out, err = env.tools.run("active_scan", ask(env, **change))      # the same gate guards the call itself
    assert err and text in out and env.scheduler.jobs == {} and env.lab.hits == []


def test_one_out_of_scope_url_blocks_everything(env):
    blocked, _ = env.tools.precheck("active_scan", ask(env, urls=[env.url, "http://elsewhere.test/"]))
    assert "outside the engagement scope" in blocked


def test_context_without_the_engine_blocks_instead_of_crashing(tmp_path):
    blocked, _ = ToolBox({}, tmp_path, lambda: None).precheck("active_scan", {"urls": ["http://a/"], "purpose": "x"})
    assert "not available" in blocked


def test_agent_run_scans_only_after_approval(env, tmp_path):
    turns = [NS(type="tool_use", id="t1", name="active_scan", input=ask(env, checks=["t.echo"]))]
    replies = [NS(content=turns, stop_reason="tool_use"), NS(content=[NS(type="text", text="done")], stop_reason="end_turn")]
    for r in replies:
        r.stop_details, r.model, r.usage = None, "m", NS(input_tokens=1, output_tokens=1, cache_read_input_tokens=0, cache_creation_input_tokens=0)
    client = NS(beta=NS(messages=NS(create=lambda **kw: replies.pop(0))))
    run = ClaudeAgentRun("scan it", tmp_path / "agent", server._claude_ctx(), lambda: False, lambda: client)
    thread = threading.Thread(target=run.run, daemon=True)
    thread.start()
    wait(lambda: run.pending)
    assert run.pending["tool"] == "active_scan" and env.scheduler.jobs == {} and env.lab.hits == []
    assert run.decide(True, action_id=run.pending["id"])
    thread.join(5)
    job_id, = env.scheduler.jobs
    assert finished(job_id)["state"] == "DONE"
    assert env.scheduler.get(job_id)["meta"]["risk"] == ["safe"] and env.scheduler.get(job_id)["meta"]["scan_budget"] == app.AGENT_BUDGET


def test_result_is_compact_and_clipped(env, monkeypatch):
    text, err = env.tools.run("active_scan", ask(env, checks=["t.echo"]))
    job_id = json.loads(text)["job_id"]
    assert not err
    finished(job_id)
    text, err = env.tools.run("active_result", {"job_id": job_id})
    data = json.loads(text)
    assert not err and data["state"] == "DONE" and data["findings"][0]["confidence"] == "confirmed"
    assert data["findings"][0]["saved_id"] and data["stats"]["requests_sent"] and "request" not in data["findings"][0]
    big = {"job_id": job_id, "result": {"findings": [{"title": "x" * 500}] * 300}}
    tools = ToolBox({"active_result": lambda j: big}, env.tools.workdir, lambda: None)
    assert len(tools.run("active_result", {"job_id": job_id})[0]) < MAX_RESULT_CHARS + 100
    assert env.tools.run("active_result", {"job_id": "nope"}) == ("no such active job", True)


def test_playbook_is_indexed_and_names_real_tools():
    assert "active-testing" in {s["name"] for s in skills.index()}
    body = skills.load("active-testing")
    for name in ("active_catalog", "active_scan", "active_result", "start_collection", "http_request", "record_finding"):
        assert name in body and name in {d["name"] for d in TOOL_DEFS}
    order = [body.index(w) for w in ("**Recon.**", "**Fingerprint.**", "**Crawl.**", "**Safe scan.**", "**Access control with two accounts.**")]
    assert order == sorted(order)
    for section in ("Purpose", "Boundaries", "Workflow", "Evidence to keep", "When to stop / ask the operator", "Common mistakes"):
        assert f"\n## {section}\n" in body or body.startswith(f"## {section}")
