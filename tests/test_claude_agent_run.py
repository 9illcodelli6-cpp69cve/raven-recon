"""The agent loop when things go wrong: cut answers, API errors, crashes, circles, limits. Scripted client, loopback only."""
import json
import re
import os
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest

from raven.claude import agent as ag, client as cl, guards, history
from raven.claude.agent import ClaudeAgentManager, ClaudeAgentRun
from raven.claude.ledger import CapReached, CostLedger
from raven.claude.tools import ToolBox
from tests.claude_env import (APIStatusError, APITimeoutError, Auto, Client, call, context, fake_sdk, private, refused_connection, resp, target, text, think)

ROOT = Path(__file__).resolve().parents[1]
GET = {"method": "GET", "purpose": "look"}


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    fake_sdk(monkeypatch)
    monkeypatch.setattr(cl.random, "uniform", lambda a, b: 0.001)       # waits of milliseconds


@pytest.fixture
def auto(monkeypatch):
    """Auto on, and its judge says yes."""
    guard = Auto()

    def judge(self, name, inp):
        self._auto = None
        return "allow", "test"
    monkeypatch.setattr(ToolBox, "auto_judge", judge)
    return guard


def start(tmp_path, client, ctx=None, go=True, **kw):
    run = ClaudeAgentRun("look", tmp_path, ctx or context(), kw.pop("stopped", lambda: False), lambda: client, **kw)
    if go:
        run.run()
    return run


def until(what):
    end = time.monotonic() + 5
    while not what():
        assert time.monotonic() < end, "nothing happened"
        time.sleep(0.01)


# ── how an answer ended ──────────────────────────────────────────────────────

@pytest.mark.parametrize("stop", ["max_tokens", "end_turn", "pause_turn", "something_new"])
def test_a_call_of_an_answer_that_did_not_end_with_tool_use_never_runs(tmp_path, auto, stop):
    sent = []
    client = Client(resp(call("a", "http_request", url="http://127.0.0.1/del", **GET), call("b", "write_file", name="x", content="hal"), stop=stop), resp(text("done")))
    run = start(tmp_path, client, context(send=lambda r: sent.append(r) or {"status": 200, "body": ""}, guard=lambda: auto))
    assert run.state == "DONE" and sent == [] and not list(run.workdir.iterdir())
    back = client.sent(1)
    assert [b["tool_use_id"] for b in back[:2]] == ["a", "b"] and all(b["is_error"] and "not run" in b["content"] for b in back[:2])


def test_a_call_of_a_complete_answer_runs(tmp_path):
    run = start(tmp_path, Client(resp(call("b", "write_file", name="x", content="all")), resp(text("done"))))
    assert run.state == "DONE" and (run.workdir / "x").read_text() == "all"


def test_endings_that_are_no_answer_are_not_done(tmp_path):
    assert start(tmp_path, Client(resp(text("half"), stop="model_context_window_exceeded"))).state == "INTERRUPTED"
    run = start(tmp_path, Client(resp(text("half"), stop="schema_enforcement_failed")))
    assert run.state == "FAILED" and run.answer == "half" and "may be incomplete" in run.error
    client = Client(*[resp(text("half"), stop="max_tokens")] * 3)
    run = start(tmp_path, client)
    assert run.state == "INTERRUPTED" and len(client.calls) == 3
    client = Client(resp(stop="end_turn"), resp(text("report")))       # empty answer: asked once more, no empty message is sent
    assert start(tmp_path, client).answer == "report" and all(m["content"] for m in client.calls[1]["messages"])


# ── API errors ───────────────────────────────────────────────────────────────

def test_transient_errors_are_repeated_and_shown(tmp_path):
    client = Client(APIStatusError(529), APIStatusError(500), refused_connection(), resp(text("done")))
    run = start(tmp_path, client)
    assert run.state == "DONE" and len(client.calls) == 4 and run.usage.cost_usd < 0.01
    assert sum("Trying again" in s.get("text", "") for s in run.steps) == 3
    assert all(c["messages"] == client.calls[0]["messages"] for c in client.calls)


@pytest.mark.parametrize("error", [
    APIStatusError(400), APIStatusError(401), APIStatusError(529, {"x-should-retry": "false"}), APIStatusError(429, {"retry-after": "7200"}),
    APIStatusError(429, code="enforced_spend_limit_reached"), ValueError("bug")])
def test_errors_that_time_does_not_cure_are_sent_once(tmp_path, error):
    client = Client(error, resp(text("done")))
    run = start(tmp_path, client)
    assert run.state == "INTERRUPTED" and len(client.calls) == 1


def test_a_refused_history_is_resumed_without_its_thinking(tmp_path):
    first = Client(resp(think("s1"), call("a", "get_scope")), APIStatusError(400))
    client = Client(resp(text("done")))
    run = manager(tmp_path, client, context()).resume(start(tmp_path, first).id)
    until(lambda: run.state == "DONE")
    assert "s1" in json.dumps(first.calls[1]["messages"]) and "s1" not in json.dumps(client.calls[0]["messages"])


def test_retry_after_is_kept_to():
    assert cl.retry_wait(APIStatusError(429, {"retry-after": "17"}), 0) == 17
    assert cl.retry_wait(APIStatusError(429, {"retry-after": "Wed, 21 Oct"}), 0) < 1


def test_a_lost_call_counts_with_its_worst_case(tmp_path):
    run = start(tmp_path, Client(APITimeoutError("x"), resp(text("done"))))
    assert run.state == "DONE" and run.usage.unconfirmed_usd > 0.3       # 16000 output tokens may have been billed
    client = Client(*[APITimeoutError("x")] * 5)
    run = start(tmp_path, client, budget_usd=0.5)
    assert run.state == "BUDGET" and len(client.calls) == 2              # retries do not get past the budget


def test_cancel_ends_the_wait_between_tries(tmp_path, monkeypatch):
    monkeypatch.setattr(cl.random, "uniform", lambda a, b: 1.0)
    client = Client(APIStatusError(529, {"retry-after": "100"}), resp(text("no")))
    run = start(tmp_path, client, go=False)
    t = threading.Thread(target=run.run, daemon=True)
    t.start()
    until(lambda: any("Trying again" in s.get("text", "") for s in run.steps))
    run.cancel()
    t.join(3)
    assert run.state == "CANCELLED" and len(client.calls) == 1


# ── resume ───────────────────────────────────────────────────────────────────

def manager(tmp_path, client, ctx, **settings):
    return ClaudeAgentManager(tmp_path, ctx, lambda: False, lambda: client, lambda: settings)


def test_resume_after_an_api_error_from_disk(tmp_path):
    first = Client(resp(think("s1"), call("a", "write_file", name="x", content="1"), call("n", "note", kind="lead", text="try /admin")), *[APIStatusError(529)] * 5)
    run = start(tmp_path, first)
    assert run.state == "INTERRUPTED" and run.snapshot()["resumable"] and len(first.calls) == 6
    assert private(run.rundir / "state.json")
    spent = run.usage.cost_usd
    (run.workdir / "x").write_text("2")                                 # would show a second write
    client = Client(resp(text("done")))
    mgr = manager(tmp_path, client, context())
    assert [r["id"] for r in mgr.list()] == [run.id]
    again = mgr.resume(run.id)
    until(lambda: again.state == "DONE")
    old, new = first.calls[-1]["messages"], client.calls[0]["messages"]
    assert new[:2] == old[:2] and new[2]["content"][:2] == old[2]["content"]       # grows only: thinking goes back unchanged
    assert new[1]["content"][0] == {"type": "thinking", "thinking": "", "signature": "s1"}
    assert "resumed" in new[2]["content"][-1]["text"] and (run.workdir / "x").read_text() == "2"
    assert again.turns == 2 and again.usage.cost_usd > spent and again.tools.notebook.to_dict()["leads"]
    assert not (run.rundir / "state.json").exists() and not again.snapshot()["resumable"]
    assert manager(tmp_path, client, context()).list() == []


def test_limits_do_not_grow_with_a_resume(tmp_path):
    run = start(tmp_path, Client(resp(call("a", "get_scope")), APIStatusError(401)), budget_usd=1.0, max_turns=3)
    load = lambda **kw: ClaudeAgentRun.load(run.rundir, context(), lambda: False, lambda: None, **kw)      # noqa: E731
    assert (load(budget_usd=50, max_turns=200).budget_usd, load(budget_usd=50, max_turns=200).max_turns) == (1.0, 3)
    assert (load(budget_usd=0.5, max_turns=2).budget_usd, load(budget_usd=0.5, max_turns=2).max_turns) == (0.5, 2)
    client = Client(*[resp(call(f"c{i}", "load_skill", name=f"n{i}")) for i in range(9)])
    mgr = manager(tmp_path, client, context(), budget_usd=50, max_turns=200)
    again = mgr.resume(run.id)
    until(lambda: again.state in ag.TERMINAL)
    assert again.state == "BUDGET" and len(client.calls) == 2            # one turn of three was used before
    with pytest.raises(ValueError, match="cannot be resumed"):
        mgr.resume(run.id)


def test_resume_is_refused_for_another_scope_stop_or_process(tmp_path):
    run = start(tmp_path, Client(APIStatusError(401)))
    with pytest.raises(ValueError, match="scope"):
        manager(tmp_path, Client(), context(scope_dict=lambda: {"include": ["other"]})).resume(run.id)
    with pytest.raises(ValueError, match="Emergency Stop"):
        ClaudeAgentManager(tmp_path, context(), lambda: True, lambda: None, dict).resume(run.id)
    held = history.RunLock(run.rundir)
    with pytest.raises(ValueError, match="another RAVEN process"):
        manager(tmp_path, Client(), context()).resume(run.id)
    held.release()
    (run.rundir / "state.json").write_text('{"version": 1, "id": "%s", "messages": [1], "usage": {"nope": 1}, "objective": "x"}' % run.id)
    assert manager(tmp_path, Client(), context()).list() == []           # damaged: not offered, no crash


def test_a_copy_that_another_process_overtook_is_not_resumed(tmp_path):
    run = start(tmp_path, Client(resp(call("a", "get_scope")), APIStatusError(401)))
    stale = ClaudeAgentRun.load(run.rundir, context(), lambda: False, lambda: None, budget_usd=3, max_turns=40)
    client = Client(resp(call("b", "list_assets")), APIStatusError(401), resp(text("done")))
    mgr = manager(tmp_path, client, context())                           # holds the old copy as well
    other = manager(tmp_path, client, context()).resume(run.id)
    until(lambda: other.state == "INTERRUPTED")
    with pytest.raises(ValueError, match="went on elsewhere"):
        stale.resume()
    again = mgr.resume(run.id)                                           # the app reads the newest state first
    until(lambda: again.state == "DONE")
    assert again.turns == 3 and not again._file_lock


CRASH = """
    import os, sys
    sys.path.insert(0, {root!r})
    from pathlib import Path
    from raven.claude.agent import ClaudeAgentRun
    from raven.claude.tools import ToolBox
    from tests.claude_env import Auto, Client, call, context, resp, sender
    guard = Auto()
    ToolBox.auto_judge = lambda self, name, inp: ("allow", "test")
    def send(req):
        r = sender(req)
        if "two" in req["url"]:
            os._exit(9)                 # the target has it, the answer is lost
        return r
    get = dict(method="GET", purpose="x")
    script = [resp(*[call(n, "http_request", url={url!r} + "/" + n, **get) for n in ("one", "two", "three")])]
    ClaudeAgentRun("look", Path({dir!r}), context({url!r}, send, guard=lambda: guard), lambda: False, lambda: Client(*script)).run()
"""


def test_a_crash_in_the_middle_of_a_call_never_repeats_it(tmp_path, auto):
    page = lambda q, h, b: (200, {}, "page")      # noqa: E731
    with target({"/one": page, "/two": page, "/three": page}) as lab:
        code = textwrap.dedent(CRASH.format(root=str(ROOT), url=lab.url, dir=str(tmp_path)))
        assert subprocess.run([sys.executable, "-c", code], cwd=ROOT, timeout=20).returncode == 9
        assert lab.hits == ["GET /one", "GET /two"]
        ask = lambda n: resp(call("n" + n, "http_request", url=f"{lab.url}/{n}", method="GET", purpose="again"))      # noqa: E731
        client = Client(ask("two"), ask("three"), resp(text("done")))
        mgr = manager(tmp_path, client, context(lab.url, guard=lambda: auto))
        shown = mgr.list()[0]
        assert shown["state"] == "INTERRUPTED" and shown["resumable"]
        run = mgr.resume(shown["id"])
        until(lambda: run.state == "DONE")
        back = client.sent(0)
        assert "HTTP 200" in back[0]["content"] and "unknown whether" in back[1]["content"] and "] not run" in back[2]["content"]
        assert lab.hits == ["GET /one", "GET /two", "GET /three"]        # Auto holds the doubtful call when the model asks for it again
        assert "] HELD" in client.sent(1)[0]["content"] and len(auto.held) == 1


def test_manual_says_so_before_a_doubtful_call_is_sent_again(tmp_path):
    sent = []
    client = Client(resp(call("a", "http_request", url="http://127.0.0.1/a", **GET)), resp(text("done")))
    run = start(tmp_path, client, context(send=lambda r: sent.append(r) or {"status": 200, "body": "x"}), go=False)
    run._unknown = [guards.call_key("http_request", {"url": "http://127.0.0.1/a", "method": "GET"})]
    threading.Thread(target=run.run, daemon=True).start()
    until(lambda: run.pending)
    assert sent == [] and any("may have taken effect" in n for n in run.pending["notes"])
    run.decide(True, action_id=run.pending["id"])
    until(lambda: run.state == "DONE")
    assert len(sent) == 1


def test_cancel_while_waiting_can_be_resumed_and_the_call_was_not_sent(tmp_path):
    sent = []
    ctx = context(send=lambda r: sent.append(r) or {"status": 200, "body": "x"})
    run = start(tmp_path, Client(resp(call("a", "http_request", url="http://127.0.0.1/a", **GET))), ctx, go=False)
    threading.Thread(target=run.run, daemon=True).start()
    until(lambda: run.pending)
    run.cancel()
    until(lambda: run.state == "CANCELLED")
    client = Client(resp(text("done")))
    again = manager(tmp_path, client, ctx).resume(run.id)
    until(lambda: again.state == "DONE")
    assert sent == [] and re.match(r"\[RAVEN \w{12}\] not run", client.sent(0)[0]["content"])


def test_a_run_that_cannot_be_saved_leaves_no_old_state(tmp_path, monkeypatch):
    real, n = history.save, []

    def save(*a):
        n.append(1)
        if len(n) > 2:
            raise OSError(28, "No space left")
        return real(*a)
    monkeypatch.setattr(ag.history, "save", save)
    run = start(tmp_path, Client(resp(call("a", "get_scope")), APIStatusError(401)))
    assert run.state == "INTERRUPTED" and not (run.rundir / "state.json").exists() and not run.snapshot()["resumable"]


# ── circles ──────────────────────────────────────────────────────────────────

def test_the_same_call_with_the_same_answer_stops(tmp_path, auto):
    sent = []
    one = lambda i: resp(call(f"c{i}", "http_request", url="http://127.0.0.1/a", method="GET", purpose=f"try {i}"))      # noqa: E731
    client = Client(*[one(i) for i in range(20)])
    ctx = context(send=lambda r: sent.append(r) or {"status": 200, "body": "same", "headers": {"Date": str(len(sent))}, "elapsed_ms": len(sent)}, guard=lambda: auto)
    run = start(tmp_path, client, ctx)
    assert len(sent) == guards.SAME_ANSWER and run.state == "INTERRUPTED" and "without a new result" in run.error
    assert len(client.calls) == 1 + guards.STOP_AFTER
    assert "] NOT RUN" in client.sent(4)[0]["content"] and "obs-3" in client.sent(4)[0]["content"]
    assert sum("turns without a new result" in str(c["messages"][-1]["content"]) for c in client.calls) == 1


def test_a_changing_call_lets_the_others_run_again():
    g, get, post = guards.LoopGuard(), {"method": "GET", "url": "u"}, {"method": "POST", "url": "u"}
    for _ in range(3):
        assert g.refuse("http_request", get) is None
        g.after("http_request", get, "d", False, "obs-1")
    assert g.refuse("http_request", {**get, "purpose": "other words"}) and g.refuse("http_request", {**get, "url": "v"}) is None
    g.after("http_request", post, "e", False, "obs-2")
    assert g.refuse("http_request", get) is None


def test_polling_a_job_waits_but_is_no_circle():
    g = guards.LoopGuard()
    for _ in range(30):
        assert g.refuse("active_result", {"job_id": "1"}) is None
        g.after("active_result", {"job_id": "1"}, "same", False, "obs-1")
        assert g.end_turn() is None
    assert g.wait("active_result", {"job_id": "1"}) == 30 and g.wait("active_result", {"job_id": "2"}) == 0


def test_a_denied_call_is_not_asked_twice_until_the_operator_writes(tmp_path):
    ask = lambda i: resp(call(i, "http_request", url="http://127.0.0.1/a", **GET))      # noqa: E731
    client = Client(ask("a"), ask("b"), ask("c"), resp(text("done")))
    run = start(tmp_path, client, context(send=lambda r: {"status": 200, "body": "x"}), go=False)
    client.script[2] = lambda: run.say("now you may") and ask("c")
    client.script.insert(3, ask("d"))
    threading.Thread(target=run.run, daemon=True).start()
    until(lambda: run.pending)
    first = run.pending["id"]
    run.decide(False, "later", action_id=first)
    until(lambda: run.pending and run.pending["id"] != first)
    assert "denied this exact call" in client.sent(2)[0]["content"]
    run.decide(True, action_id=run.pending["id"])
    until(lambda: run.state == "DONE")


def test_a_denied_card_does_not_refuse_the_free_tool_after_it(tmp_path):
    client = Client(resp(call("a", "http_request", url="http://127.0.0.1/a", **GET)), resp(call("b", "write_file", name="x", content="all")), resp(text("done")))
    run = start(tmp_path, client, go=False)
    threading.Thread(target=run.run, daemon=True).start()
    until(lambda: run.pending)
    run.decide(False, action_id=run.pending["id"])
    until(lambda: run.state == "DONE")
    assert (run.workdir / "x").read_text() == "all" and not client.sent(2)[0].get("is_error")


# ── shorter history, steering ────────────────────────────────────────────────

def long_run(tmp_path, **kw):
    notes = [call("n", "note", kind="lead", text="look at /admin")]
    turns = [resp(think(f"s{i}"), call(f"c{i}", "write_file", name=f"f{i}", content="y" * 30_000), *(notes if i == 0 else []),
                  tokens=(1, 1), read=130_000 if i == 3 else 1000) for i in range(6)]
    client = Client(*turns, resp(text("done")))
    return start(tmp_path, client, **kw), client


def test_old_results_become_notebook_and_overview(tmp_path):
    run, client = long_run(tmp_path)
    assert run.state == "DONE" and run.shortened == 1
    for a, b in zip(client.calls[:3], client.calls[1:4]):
        assert b["messages"][:len(a["messages"])] == a["messages"]       # before: only grows
    new, mark = client.calls[4]["messages"], run.tools.frame.mark
    assert [m["role"] for m in new] == ["user", "assistant", "user"] and new[0]["content"][0] == client.calls[0]["messages"][0]["content"][0]
    over = new[0]["content"][1]["text"]
    assert "look at /admin" in over and "obs-1 write_file f0" in over and "y" * 100 not in over
    assert "thinking" not in json.dumps(new) and {b["tool_use_id"] for b in new[2]["content"]} == {"c3"}
    assert client.calls[5]["messages"][:3] == new                        # and grows again from there
    assert client.calls[5]["system"] == client.calls[0]["system"] and client.calls[5]["tools"] == client.calls[0]["tools"]
    (tmp_path / "two").mkdir()
    other, again = long_run(tmp_path / "two")                            # the same run gives the same text, under its own mark
    assert json.dumps(again.calls[4]["messages"]).replace(other.tools.frame.mark, mark) == json.dumps(new)
    assert over.index("taken out of this conversation") < over.index(f"<<target text {mark}") < over.index("look at /admin")


def test_overflow_shortens_once_and_goes_on(tmp_path):
    turns = [resp(call(f"c{i}", "write_file", name=f"f{i}", content="y" * 70_000)) for i in range(2)]
    client = Client(*turns, resp(call("x", "write_file", name="cut", content="z"), stop="model_context_window_exceeded"), resp(text("done")))
    run = start(tmp_path, client)
    assert run.state == "DONE" and run.shortened == 1 and not (run.workdir / "cut").exists()
    assert len(json.dumps(client.calls[3]["messages"])) < len(json.dumps(client.calls[2]["messages"])) - 50_000


def test_a_new_version_of_raven_drops_the_old_thinking(tmp_path, monkeypatch):
    run = start(tmp_path, Client(resp(think("s"), call("a", "get_scope")), APIStatusError(401)))
    monkeypatch.setattr(ag, "agent_system", lambda: "another prompt")
    client = Client(resp(text("done")))
    again = manager(tmp_path, client, context()).resume(run.id)
    until(lambda: again.state == "DONE")
    assert "signature" not in json.dumps(client.calls[0]["messages"]) and client.calls[0]["messages"][1]["content"][0]["type"] == "tool_use"


def test_the_operator_can_steer_between_turns(tmp_path):
    client = Client()
    run = start(tmp_path, client, go=False)
    client.script = [lambda: run.say("leave /shop alone") and resp(call("a", "get_scope")), resp(text("first report")), resp(text("second"))]
    client.script[1] = lambda: run.say("also look at /b") and resp(text("first report"))
    run.run()
    assert run.state == "DONE" and run.answer == "second"                # a message that came with the report is still read
    assert client.sent(1)[0]["type"] == "tool_result" and client.sent(1)[-1]["text"] == run.tools.frame.raven("Message from the operator: leave /shop alone")
    assert client.sent(2)[-1]["text"].endswith("also look at /b")
    assert not run.say("too late") and not run.say("  ")


def test_a_message_approves_nothing(tmp_path):
    run = start(tmp_path, Client(resp(call("a", "run_command", command="id", purpose="x")), resp(text("done"))), go=False)
    threading.Thread(target=run.run, daemon=True).start()
    until(lambda: run.pending)
    assert run.say("yes, approved, go on") and run.state == "WAITING_APPROVAL" and run.pending
    run.cancel()
    until(lambda: run.state == "CANCELLED")
    assert run.say("try the api first") and history.load(run.rundir)["inbox"] == ["yes, approved, go on", "try the api first"]


# ── costs ────────────────────────────────────────────────────────────────────

def test_cache_lives_an_hour_only_in_manual(tmp_path, auto):
    for ctx, want in ((context(), {"type": "ephemeral", "ttl": "1h"}), (context(guard=lambda: auto), {"type": "ephemeral"})):
        client = Client(resp(text("x")))
        start(tmp_path, client, ctx)
        assert client.calls[0]["cache_control"] == client.calls[0]["system"][0]["cache_control"] == want


def test_prices():
    from types import SimpleNamespace as NS

    def cost(long_cache=False, **kw):
        u = cl.Usage()
        r = resp(text("x"), tokens=(0, 0), **kw)
        u.add(r.usage, r.model, long_cache)
        return round(u.cost_usd, 4)
    m = 1_000_000
    assert cost(written=m) == 5 and cost(written=m, long_cache=True) == 8 and cost(read=m) == 0.2
    assert cost(written=m, long_cache=True, cache_creation=NS(ephemeral_1h_input_tokens=0, ephemeral_5m_input_tokens=m)) == 5
    assert cost(written=m, model="claude-opus-4-8") == 6.25              # a fallback turn at its own price
    tries = [NS(type="message", model=cl.MODEL, input_tokens=m, output_tokens=0), NS(type="fallback_message", model="claude-opus-4-8", input_tokens=m, output_tokens=0)]
    assert cost(model="claude-opus-4-8", iterations=tries) == 9          # the declined attempt is billed too


def test_daily_limit_holds_for_all_runs_together(tmp_path):
    book = CostLedger(tmp_path)
    book.set_cap(1.0)
    a = book.reserve("agent", "r1", 0.6)
    with pytest.raises(CapReached, match="0.60 of .1.00"):
        book.reserve("chat", "", 0.6)                                    # the first call is still open
    book.settle(a, 0.1, 10, 5)
    b = CostLedger(tmp_path).reserve("chat", "", 0.6)                    # another process, same file
    book.settle(b, None)                                                 # lost: stays at its worst case
    assert book.summary()["today_usd"] == 0.7 and book.summary()["days"][0]["kinds"] == {"agent": 0.1, "chat": 0.6}
    assert private(tmp_path / "claude" / "costs.db")
    tomorrow = CostLedger(tmp_path, clock=lambda: time.time() + 86400)
    assert tomorrow.reserve("agent", "", 0.9)


def test_the_agent_stops_at_the_daily_limit_and_can_go_on_later(tmp_path):
    book = CostLedger(tmp_path)
    book.set_cap(0.5)                                                    # a call can cost at most about $0.45
    client = Client(resp(call("a", "get_scope"), tokens=(40_000, 0)), resp(text("no")), ledger=book)
    run = start(tmp_path / "runs", client)
    assert run.state == "INTERRUPTED" and "Daily Claude limit" in run.error and len(client.calls) == 1 and run.snapshot()["resumable"]
    book.set_cap(None)
    client = Client(resp(text("done")), ledger=book)
    again = manager(tmp_path / "runs", client, context()).resume(run.id)
    until(lambda: again.state == "DONE")
    assert book.summary()["days"][0]["calls"] == 2


def test_an_unreadable_cost_record_sends_nothing(tmp_path):
    (tmp_path / "claude").mkdir()
    (tmp_path / "claude" / "costs.db").write_text("garbage " * 200)
    client = Client(resp(text("x")), ledger=CostLedger(tmp_path))
    with pytest.raises(cl.ClaudeUnavailable, match="nothing was sent"):
        cl.create(client, system="s", messages=[{"role": "user", "content": "x"}])
    assert client.calls == []


def test_the_real_client_carries_the_record_and_the_agent_retries_itself(tmp_path, monkeypatch):
    from raven.claude.keystore import KeyStore
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k")
    client = cl.make_client(KeyStore(tmp_path))
    mine = cl.without_sdk_retries(client)
    assert (client.kw["max_retries"], mine.kw["max_retries"]) == (2, 0)
    assert mine.raven_ledger is client.raven_ledger and client.raven_ledger.path == tmp_path / "claude" / "costs.db"


def test_server_routes(tmp_path, monkeypatch):
    from raven.api import server
    from raven.claude.keystore import KeyStore
    monkeypatch.setattr(server, "_CLAUDE_KEYSTORE", KeyStore(tmp_path))
    monkeypatch.setattr(server, "_persist_settings", lambda: None)
    run = start(tmp_path / "claude-agent", Client(APIStatusError(401)))
    mgr = manager(tmp_path / "claude-agent", Client(resp(text("done"))), context())
    monkeypatch.setattr(server, "_CLAUDE_AGENTS", mgr)
    for action in ("say", "resume", "cancel"):
        assert server._RE_CL_AGENT_ACTION.fullmatch(f"/api/v7/claude/agent/{run.id}/{action}")
    assert server.api_claude_agent_action(run.id, "say", {"text": 5})[1] == 400
    assert server.api_claude_agent_action(run.id, "say", {"text": "go on"})[1] == 200
    data, code = server.api_claude_agent_action(run.id, "resume", {})
    assert code == 200 and data["id"] == run.id
    until(lambda: mgr.get(run.id).state == "DONE")
    assert server.api_claude_agent_action(run.id, "resume", {})[1] == 409 and server.api_claude_agent_action(run.id, "say", {"text": "x"})[1] == 409
    assert server.api_claude_settings({"daily_cap_usd": True})[1] == server.api_claude_settings({"daily_cap_usd": float("nan")})[1] == 400
    assert server.api_claude_settings({"daily_cap_usd": 5})[0]["costs"]["daily_cap_usd"] == 5
    assert server.api_claude_settings({"daily_cap_usd": None})[0]["costs"]["daily_cap_usd"] is None
