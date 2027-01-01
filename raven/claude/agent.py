"""The Claude agent loop, hosted inside RAVEN (Messages API + tool use).

Per turn: Claude answers (thinking always on, effort ``high``); every ``tool_use`` block is
executed by RAVEN — read-only tools directly, ``http_request`` / ``start_collection`` /
``active_scan`` / ``start_hunt`` / ``run_command`` only after the operator approves that exact call (action-id
bound, one decision per action), or, with the operator's switch on Auto, after the guard of ``raven.autopilot``
lets it through. A call is executed only when the answer ended with ``tool_use``: one that was cut off is
returned to the model instead. All tool results of a turn go back in ONE user message. The full
assistant content (thinking + fallback blocks) is appended unchanged every turn
(append-only history — required by preserved thinking; ``history.shorten`` is the one new start).

Stops on: final answer, operator cancel / Emergency Stop (checked between turns and while
waiting), per-run cost cap, daily cost cap, max turns, a refusal of the whole fallback chain, going in circles
(``guards``), or an API error that stayed after the retries. ``INTERRUPTED`` and ``CANCELLED`` runs can be resumed, also
after a restart, within the same limits; what was spent stays spent. A call that was running at that moment has an unknown
end and is never run again by itself.
The snapshot shape matches the RAVEN-Sec agent so the same UI timeline renders it.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from ..security.redaction import redact
from ..security.untrusted import Frame
from . import MODEL, MODEL_LABEL
from . import client as cl
from . import history
from .guards import STOP_AFTER, WARN_AFTER, LoopGuard, call_key
from .history import result_block, text_block
from .notebook import Notebook, handover
from .observations import Observation, ObservationLog
from .prompts import agent_system
from .tools import APPROVAL_TOOLS, TOOL_DEFS, ToolBox, describe

APPROVAL_TIMEOUT = 1800
DEFAULT_BUDGET_USD = 3.0
DEFAULT_MAX_TURNS = 40
MAX_CUTS = 3                # answers in a row that were cut off or empty
MAX_SAY = 4000
TERMINAL = ("DONE", "FAILED", "CANCELLED", "REFUSED", "BUDGET", "INTERRUPTED")
RESUMABLE = ("INTERRUPTED", "CANCELLED")


class ClaudeAgentRun:
    def __init__(self, objective: str, root: Path, ctx: Dict[str, Callable], stopped: Callable[[], bool],
                 client_factory: Callable[[], Any], budget_usd: float = DEFAULT_BUDGET_USD,
                 max_turns: int = DEFAULT_MAX_TURNS, saved: Optional[dict] = None):
        """``saved``: the state of an interrupted run (``history.load``); the lower of its limits and the given ones holds."""
        saved = saved or {}
        self.id = saved.get("id") or uuid.uuid4().hex[:12]
        self.objective = objective.strip()
        self.created = float(saved.get("created") or time.time())
        self.state = "RUNNING"
        self.steps: List[dict] = []
        self.pending: Optional[dict] = None
        self.answer: Optional[str] = None
        self.error: Optional[str] = None
        self.rundir = Path(root) / self.id
        self.workdir = self.rundir / "files"
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.usage = cl.Usage(**saved.get("usage", {}))
        self.budget_usd = min(float(budget_usd), float(saved.get("budget_usd", budget_usd)))
        self.max_turns = min(int(max_turns), int(saved.get("max_turns", max_turns)))
        self.turns = int(saved.get("turns", 0))
        self._ctx, self._stopped, self._client_factory = ctx, stopped, client_factory
        self._lock, self._disk = threading.Lock(), threading.Lock()
        self._cancel = threading.Event()
        self._decision = threading.Event()
        self._approved, self._deny_reason, self._timed_out = False, "", False
        self.tools = ToolBox(ctx, self.workdir, self._halt, ObservationLog(self.rundir / "observations"), Notebook(saved.get("notebook")))
        self.tools.recorded, self.tools.unproven = list(saved.get("recorded", [])), list(saved.get("unproven", []))
        if saved.get("mark"):                # the saved conversation is framed with it
            self.tools.frame = Frame(str(saved["mark"]))
        self.guard = LoopGuard()
        self.messages: List[dict] = list(saved.get("messages", []))
        self._opening: List[dict] = list(saved.get("opening", []))
        self._scope, self._prefix = saved.get("scope"), saved.get("prefix")
        self._results: List[dict] = list(saved.get("results", []))      # of the turn that is being executed
        self._started: Optional[str] = saved.get("started")             # id of the call that is running
        self._unknown: List[str] = list(saved.get("unknown", []))       # calls whose end nobody knows
        self._inbox: List[str] = list(saved.get("inbox", []))           # written by the operator, not read by the model yet
        self._said: List[str] = list(saved.get("said", []))
        self._words: List[str] = list(saved.get("words", []))
        self._warned, self.shortened = bool(saved.get("warned")), int(saved.get("shortened", 0))
        self._context, self._cuts, self._keep_state = int(saved.get("context", 0)), 0, True
        self._long_cache = False
        self._file_lock: Any = None
        self._dormant = self._closed = False            # only read from disk so far; ended for good

    @classmethod
    def load(cls, rundir: Path, ctx, stopped, client_factory, budget_usd: float, max_turns: int) -> "ClaudeAgentRun":
        """An interrupted run from disk, not running yet. Raises ``ValueError`` when there is nothing usable."""
        saved = history.load(rundir)
        if saved is None or saved.get("id") != rundir.name:
            raise ValueError("this run has no saved state")
        try:
            run = cls(str(saved["objective"]), rundir.parent, ctx, stopped, client_factory, budget_usd, max_turns, saved)
        except (OSError, KeyError, TypeError, ValueError, AttributeError) as exc:
            raise ValueError(f"the saved state is damaged ({type(exc).__name__})") from None
        try:                                 # only what is shown: a run goes on without its timeline
            shown = dict(json.loads((rundir / "run.json").read_text(encoding="utf-8")))
            run.steps = [s for s in shown.get("steps", []) if isinstance(s, dict)]
        except (OSError, TypeError, ValueError):
            shown = {}
        known = shown.get("state") in RESUMABLE
        run.state = shown["state"] if known else "INTERRUPTED"
        run.error = shown.get("error") if known else "RAVEN ended while this run was working."
        run.answer, run._dormant = shown.get("answer"), True
        return run

    # ── public control (same contract as the RAVEN-Sec agent) ─────────────────
    def snapshot(self) -> dict:
        with self._lock:
            files = sorted(p.name for p in self.workdir.iterdir() if p.is_file() and not p.is_symlink())
            return {"id": self.id, "engine": "claude", "model": MODEL_LABEL, "objective": self.objective,
                    "state": self.state, "created": int(self.created * 1000), "steps": list(self.steps),
                    "pending": dict(self.pending) if self.pending else None, "answer": self.answer,
                    "error": self.error, "files": files,
                    "turns": self.turns, "max_turns": self.max_turns, "resumable": self._can_resume(),
                    "notebook": self.tools.notebook.to_dict(), "unproven": list(self.tools.unproven),
                    "unread": len(self._inbox), "shortened": self.shortened,
                    "usage": {**self.usage.as_dict(), "budget_usd": self.budget_usd}}

    def decide(self, approve: bool, reason: str = "", action_id: Optional[str] = None) -> bool:
        with self._lock:
            if self.state != "WAITING_APPROVAL" or not self.pending:
                return False
            if not action_id or action_id != self.pending.get("id"):
                return False
            self._approved, self._deny_reason = bool(approve), str(reason or "")[:300]
            self.state = "RUNNING"
            self._decision.set()
            return True

    def cancel(self) -> None:
        self._cancel.set()
        with self._lock:
            self._decision.set()

    def say(self, text: str) -> bool:
        """A message of the operator: read by the model before its next turn, or after a resume. It approves nothing."""
        text = str(text or "").strip()[:MAX_SAY]
        with self._lock:
            idle = self.state in TERMINAL
            if not text or self._closed or idle and not self._can_resume():
                return False
            self._inbox.append(text)
        self._step(type="note", role="operator", text=text)
        if idle:
            self._save()
        return True

    def _can_resume(self) -> bool:
        return (self.state in RESUMABLE and self._keep_state and bool(self.messages)
                and self.turns < self.max_turns and self.usage.cost_usd < self.budget_usd)

    def resume(self) -> None:
        """Make ready to ``run`` again. Raises ``ValueError`` with the reason when that is not possible."""
        if self._scope != self._scope_now():
            raise ValueError("the workspace or its scope is not the one this run worked with")
        if self._stopped():
            raise ValueError("Emergency Stop is engaged")
        with self._lock:
            if not self._can_resume():
                raise ValueError("this run cannot be resumed (finished, or its budget or turns are used up)")
            self._hold_files()
            disk = history.load(self.rundir)
            if disk is None or any(disk.get(k) != json.loads(json.dumps(v)) for k, v in (
                    ("messages", self.messages), ("results", self._results), ("started", self._started), ("turns", self.turns))):
                self._release_files()            # another process worked on it since: this copy would repeat its calls
                raise ValueError("this run went on elsewhere meanwhile; open it again")
            self._cancel.clear()
            self.guard.reset()
            self._cuts, self._dormant = 0, False
            self.state, self.error = "RUNNING", None

    def _hold_files(self) -> None:
        """One process at a time works on a run."""
        self._file_lock = history.RunLock(self.rundir)

    def _release_files(self) -> None:
        lock, self._file_lock = self._file_lock, None
        if lock is not None:
            lock.release()

    # ── internals ──────────────────────────────────────────────────────────────
    def _auto(self) -> Any:
        try:
            return self._ctx["guard"]() if "guard" in self._ctx else None
        except Exception:
            return None

    def _mode(self) -> str:
        auto = self._auto()
        return ("Auto. Steps inside the program's rules run without a question; held steps wait for the operator."
                if auto is not None else "Manual. The operator approves each step that touches the target.")

    def _halt(self) -> Optional[str]:
        if self._cancel.is_set():
            return "cancelled by the operator"
        if self._stopped():
            return "Emergency Stop is engaged"
        return None

    def _step(self, **kw) -> None:
        kw.setdefault("t", int(time.time() * 1000))
        with self._lock:
            self.steps.append(kw)
        self._persist()

    def _persist(self) -> None:
        try:
            from ..sec_ai.agent import _write_nofollow
            with self._disk:
                _write_nofollow(self.rundir, "run.json", json.dumps(self.snapshot(), indent=1))
        except OSError:
            pass

    def _save(self) -> None:
        """What a resume needs. If it cannot be written the old state goes too: it would not know of later calls."""
        if not self._keep_state:
            return
        with self._lock:
            inbox = list(self._inbox)
        try:
            with self._disk:
                history.save(self.rundir, {
                    "id": self.id, "objective": self.objective, "created": self.created, "budget_usd": self.budget_usd,
                    "max_turns": self.max_turns, "turns": self.turns, "scope": self._scope, "prefix": self._prefix,
                    "opening": self._opening, "mark": self.tools.frame.mark, "messages": self.messages, "results": self._results, "started": self._started, "unknown": self._unknown,
                    "inbox": inbox, "said": self._said, "words": self._words, "warned": self._warned, "context": self._context,
                    "shortened": self.shortened, "usage": asdict(self.usage), "notebook": self.tools.notebook.to_dict(),
                    "recorded": self.tools.recorded, "unproven": self.tools.unproven})
        except OSError as exc:
            self._drop_state()
            self._step(type="note", text=f"this run cannot be saved ({exc.strerror}) and so not be resumed")

    def _drop_state(self) -> None:
        self._keep_state = False
        for name in (history.STATE_FILE, history.STATE_FILE + ".tmp"):
            try:
                (self.rundir / name).unlink(missing_ok=True)
            except OSError:
                pass

    def _finish(self, state: str, answer: Optional[str] = None, error: Optional[str] = None, unless_told: bool = False) -> bool:
        """End the run. ``unless_told``: not when the operator wrote something the model has not read (then False)."""
        with self._lock:
            if unless_told and self._inbox:
                return False
            self._closed = state not in RESUMABLE
        if state in RESUMABLE:
            self._save()
        else:                                # the copy of the conversation is not needed any more
            self._drop_state()
            cited = {i for r in [*self.tools.recorded, json.dumps(self.tools.unproven)] for i in re.findall(r"obs-\d+", r)}
            self.tools.log.forget(cited | self.tools.notebook.cited())
        self._release_files()
        with self._lock:
            if state == "DONE":              # together, or someone who watches the state misses the answer
                self.steps.append({"type": "answer", "text": answer, "usage": self.usage.as_dict(), "t": int(time.time() * 1000)})
            self.state, self.answer, self.error, self.pending = state, answer, error, None
        self._persist()
        return True

    def _sleep(self, seconds: float) -> bool:
        """Wait, but not past a cancel, Emergency Stop or the budget. False = stop."""
        end = time.monotonic() + seconds
        while not self._halt() and self.usage.cost_usd < self.budget_usd:
            left = end - time.monotonic()
            if left <= 0:
                return True
            self._cancel.wait(min(0.5, left))
        return False

    def _await_approval(self, name: str, inp: dict, notes: List[str]) -> Optional[bool]:
        """True approved / False denied-or-timeout / None halted."""
        with self._lock:
            if self._halt():
                return None
            self._decision = decision = threading.Event()
            self.state = "WAITING_APPROVAL"
            self.pending = {"id": uuid.uuid4().hex[:10], "tool": name, **self.tools.card(name, inp, notes),
                            "since": int(time.time() * 1000)}
        self._persist()
        deadline = time.time() + APPROVAL_TIMEOUT
        decided = False
        while not decided and time.time() < deadline:
            decided = decision.wait(min(1.0, max(0.0, deadline - time.time())))
            if self._halt():
                break
        with self._lock:
            self.pending, self.state = None, "RUNNING"
        if self._halt():
            return None
        self._timed_out = not decided
        if not decided:
            self._step(type="decision", tool=name, approved=False, reason="approval timed out")
            self._deny_reason = "no decision within the time limit"
            return False
        self._step(type="decision", tool=name, approved=self._approved, reason=self._deny_reason)
        return self._approved

    def _run_tool(self, name: str, inp: dict) -> tuple:
        """Run a call after writing down that it runs, so a crash in the middle cannot make a resume repeat it."""
        self._sleep(self.guard.wait(name, inp))
        self._save()
        return self.tools.run(name, inp)

    def _gate(self, name: str, inp: dict) -> Optional[tuple]:
        """``(text, is_error)`` of a call that touches the target or runs something; None = halted while waiting."""
        unsure = call_key(name, inp) in self._unknown
        blocked, notes = self.tools.precheck(name, inp)
        auto = self._auto() if unsure and not blocked else None
        if auto is not None:
            verdict, reason = "hold", "it was running when the run was interrupted, and may have taken effect already"
            auto.hold(redact(f"Agent: {describe(name, inp)}")[:300], reason)
        else:
            verdict, reason = ("deny", blocked) if blocked else self.tools.auto_judge(name, inp)
        if verdict == "allow" and self._halt():      # cancelled during an earlier call of this turn
            return None
        if verdict == "deny":
            return f"BLOCKED: {reason}", True
        if verdict == "hold":
            self._step(type="decision", tool=name, approved=False, reason=f"Auto held it for you: {reason}")
            return (f"HELD for the operator: {reason}. It is on their list. Go on with something else; "
                    "do not send the same thing another way."), False
        if verdict == "allow":
            self._step(type="decision", tool=name, approved=True, reason=f"Auto: {reason}")
            return self._run_tool(name, inp)
        if unsure:
            notes.append("This call was running when the run was interrupted. It may have taken effect already; approving sends it again.")
        ok = self._await_approval(name, inp, notes)
        if ok is None:
            return None
        if not ok:
            if not self._timed_out:
                self.guard.denied(name, inp)
            return ("DENIED by the operator" + (f": {self._deny_reason}" if self._deny_reason else ".")
                    + " Do not retry this exact action."), False
        if unsure:
            self._unknown.remove(call_key(name, inp))
        return self._run_tool(name, inp)

    def _execute(self, block) -> Optional[dict]:
        """One tool_use block → its tool_result block (None = halted while waiting)."""
        name, inp = block.name, dict(block.input or {})
        self._started = None
        self._step(type="action", tool=name, input=describe(name, inp), auto=name not in APPROVAL_TOOLS)
        self.tools.seen = None
        why = self.guard.refuse(name, inp)
        if why:
            text, err, seen = f"NOT RUN: {why}", False, None
        else:
            self._started = block.id
            done = self._gate(name, inp) if name in APPROVAL_TOOLS else self._run_tool(name, inp)
            if done is None:
                self._started = None             # it never ran
                return None
            text, err = done
            seen = self.tools.seen
            if seen is None and name in APPROVAL_TOOLS:          # denied, held or blocked: part of the record too
                seen = self.tools.log.add(Observation(self.tools.log.new_id(), name, describe(name, inp), text, err))
            self.guard.after(name, inp, seen.digest if seen else text, err or text.startswith(("DENIED", "HELD")), seen.id if seen else None)
        self._step(type="observation", tool=name, text=self.tools.for_operator(text), is_error=err, **({"obs": seen.id} if seen else {}))
        self._started = None
        return result_block(block.id, self.tools.for_model(text), err)

    # ── loop ───────────────────────────────────────────────────────────────────
    def run(self) -> None:
        try:
            self._loop()
        except Exception as exc:                 # a fault of RAVEN: keep what was paid for
            self._finish("INTERRUPTED", error=f"internal error: {type(exc).__name__}: {exc}"[:500])
        finally:
            self._release_files()

    def _open(self, system: List[dict]) -> None:
        """Begin the conversation, or bring an interrupted one to a point where it can go on."""
        prefix = hashlib.sha256(json.dumps([MODEL, system[0]["text"], TOOL_DEFS], sort_keys=True).encode()).hexdigest()
        if not self.messages:
            self._scope, self._prefix = self._scope_now(), prefix
            self._opening = [text_block(
                f"Objective: {self.objective}\n\nCurrent RAVEN workspace scope: {json.dumps(self._scope, ensure_ascii=False)}\n"
                f"Mode at the start: {self._mode()}\n"
                f"Mark of this run: {self.tools.frame.mark}\n"
                f"Run budget: about ${self.budget_usd:.2f} of API usage and {self.max_turns} turns.")]
            self.messages = [{"role": "user", "content": list(self._opening)}]
            return
        results, unknown = history.interrupted_results(self.messages, self._results, self._started, self.tools.frame.raven)
        if unknown and unknown["name"] in APPROVAL_TOOLS:
            self._unknown.append(call_key(unknown["name"], unknown["input"]))
        self._results, self._started = [], None
        self._step(type="note", text="resumed by the operator" + (f"; {unknown['name']} was running when it stopped and is not repeated" if unknown else ""))
        self.tools.recall()
        history.append_user(self.messages, [*results, self._say(
            f"This run was interrupted and the operator resumed it. Mode now: {self._mode()} Earlier approvals do not carry over.")])
        if self._prefix != prefix:               # RAVEN was updated, or the API refused the history as it was
            self.messages = self._shortened() or history.without_thinking(self.messages)
            self._prefix = prefix

    def _say(self, text: str) -> dict:
        return text_block(self.tools.frame.raven(text))

    def _scope_now(self) -> dict:
        return json.loads(json.dumps(self._ctx["scope_dict"](), default=str))       # as it looks when read back

    def _shortened(self) -> Optional[List[dict]]:
        frame, said = self.tools.frame, "\n".join(f"- {s}" for s in self._said)
        overview = "\n\n".join([
            frame.raven("The older tool results were taken out of this conversation. Nothing is lost: read_observation gives any of them "
                        "again. What you wrote and what came from the target follows as data."),
            *([frame.raven(f"The operator wrote during the run:\n{said}")] if said else []),
            frame.target(handover(self.tools.notebook, self.tools.log, self._words, self.tools.recorded), "notebook and calls of this run", 200_000)])
        new = history.shorten(self.messages, self._opening, overview)
        if new:
            self.shortened += 1
            self._context = 0
            self._step(type="note", text="older tool results were replaced by the notebook and an overview; the full results stay in the run's folder")
        return new

    def _read_inbox(self) -> None:
        with self._lock:
            said, self._inbox = self._inbox, []
        if said:
            self._said += said
            self.guard.reset()
            history.append_user(self.messages, [self._say(f"Message from the operator: {s}") for s in said])

    def _failed_call(self, exc: BaseException, wait: Optional[float]) -> None:
        self.usage.unconfirmed_usd += getattr(exc, "raven_unconfirmed_usd", 0.0)
        if wait is not None:
            self._step(type="note", text=f"{cl.friendly_error(exc)} Trying again in {wait:.0f} s.")

    def _loop(self) -> None:
        if self._file_lock is None:
            self._hold_files()
        try:
            client = cl.without_sdk_retries(self._client_factory())
        except Exception as exc:
            self._finish("INTERRUPTED" if self.messages else "FAILED", error=cl.friendly_error(exc))
            return
        self._long_cache = self._auto() is None      # the operator is asked for each step: pauses outlive the short cache
        cache = {"type": "ephemeral", **({"ttl": "1h"} if self._long_cache else {})}
        system = [{"type": "text", "text": agent_system(), "cache_control": cache}]
        self._open(system)
        while self.turns < self.max_turns:
            last_text = self._words[-1] if self._words else None
            why = self._halt()
            if why:
                self._finish("CANCELLED", answer=last_text, error=why)
                return
            if self.usage.cost_usd >= self.budget_usd:
                self._step(type="note", text=f"run budget of ${self.budget_usd:.2f} reached — stopped")
                self._finish("BUDGET", answer=last_text, error=f"Run budget reached (${self.usage.cost_usd:.2f}).")
                return
            self._read_inbox()
            if self._context >= history.SHORTEN_AT and self.max_turns - self.turns > 3:
                self.messages = self._shortened() or self.messages
            self._save()
            try:
                resp = cl.create_retrying(client, sleep=self._sleep, failed=self._failed_call, system=system, messages=self.messages,
                                          tools=TOOL_DEFS, max_tokens=16000, effort="high", long_cache=self._long_cache,
                                          kind="agent", run_id=self.id)
            except Exception as exc:
                why = self._halt()
                if why or self.usage.cost_usd >= self.budget_usd:
                    continue                     # the checks above end the run
                if getattr(exc, "status_code", None) in (400, 413):
                    self._prefix = None          # a resume then starts from the shortened history, without old thinking
                self._finish("INTERRUPTED", answer=last_text, error=cl.friendly_error(exc))
                return
            self.turns += 1
            if self._turn(resp):
                return
        self._step(type="note", text=f"stopped after {self.max_turns} turns")
        self._finish("BUDGET", answer=self._words[-1] if self._words else None, error=f"Turn limit ({self.max_turns}) reached.")

    def _turn(self, resp) -> bool:
        """Work on one answer. True = the run has ended."""
        u, stop = getattr(resp, "usage", None), resp.stop_reason
        self.usage.add(u, getattr(resp, "model", None) or MODEL, self._long_cache)
        self._context = sum(int(getattr(u, k, 0) or 0) for k in ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens", "output_tokens"))
        last_text = self._words[-1] if self._words else None
        fb = cl.served_by(resp)
        if fb:
            self._step(type="note", text=f"safety fallback: this turn was answered by {fb}")
        refusal = cl.refusal_info(resp)
        if refusal:
            self._step(type="note", text=f"Claude declined this turn (category: {refusal['category']}). "
                                         f"{refusal['explanation'] or ''}".strip())
            return self._finish("REFUSED", answer=last_text,
                                error=f"Declined by the model's safety system (category: {refusal['category']}).")
        text = cl.text_of(resp)
        if stop == "model_context_window_exceeded":      # cut off, whatever it holds: not an answer, and no call of it is run
            shorter = self._shortened()
            if shorter is None:
                return self._finish("INTERRUPTED", answer=text or last_text, error="The conversation no longer fits into the model's context. The last answer was cut off.")
            self.messages = shorter
            return self._cut()
        if resp.content:
            self.messages.append({"role": "assistant", "content": [history.wire(b) for b in resp.content]})   # unchanged, append-only
        calls = [b for b in resp.content if getattr(b, "type", None) == "tool_use"]
        if stop == "pause_turn" and not calls:
            return False
        if stop == "max_tokens" or calls and stop != "tool_use" or not calls and not text and stop == "end_turn":
            if calls:
                self._step(type="note", text=f"a cut-off answer asked for {', '.join(b.name for b in calls)}: not run")
            history.append_user(self.messages, [
                *(result_block(b.id, self.tools.frame.raven(f"not run: your answer ended early ({stop}), so this call may be incomplete. Send it again, shorter."), True)
                  for b in calls),
                self._say("Your reply was cut off by the length limit — continue, more concisely." if stop == "max_tokens"
                           else "Your reply ended without a report. Go on, or give your final report.")])
            if text:
                self._words.append(text)
            return self._cut()
        self._cuts = 0
        if not calls:
            if stop not in ("end_turn", "stop_sequence"):
                return self._finish("FAILED", answer=text or last_text, error=f"The answer ended for a reason RAVEN does not know ({stop}); it may be incomplete.")
            if self._finish("DONE", answer=text, unless_told=True):
                return True
            self._words.append(text)             # the operator wrote meanwhile: go on with that
            self._step(type="note", text=text[:4000], role="claude")
            return False
        if text:
            self._words.append(text)
            self._step(type="note", text=text[:4000], role="claude")
        self._results = []
        for block in calls:
            res = self._execute(block)
            if res is None:
                return self._finish("CANCELLED", answer=text or last_text, error=self._halt() or "cancelled")
            self._results.append(res)
            self._save()
        extra = []
        if not self._warned and self.usage.cost_usd >= 0.8 * self.budget_usd:
            self._warned = True
            extra.append("the run budget is almost used up — wrap up now and give your final report.")
        circling = self.guard.end_turn()
        if circling == "warn":
            extra.append(f"{WARN_AFTER} turns without a new result. Change the approach, take an open lead from the notebook, or give your final report.")
        history.append_user(self.messages, [*self._results, *(self._say(e[:1].upper() + e[1:]) for e in extra)])
        self._results = []
        if circling == "stop":
            return self._finish("INTERRUPTED", answer=text or last_text, error=f"Stopped: {STOP_AFTER} turns without a new result. Write to the run what it should try, then resume it.")
        return False

    def _cut(self) -> bool:
        self._cuts += 1
        if self._cuts < MAX_CUTS:
            return False
        return self._finish("INTERRUPTED", answer=self._words[-1] if self._words else None, error=f"{MAX_CUTS} answers in a row were cut off or empty.")


class ClaudeAgentManager:
    MAX_ACTIVE = 3

    def __init__(self, root: Path, ctx: Dict[str, Callable], stopped: Callable[[], bool],
                 client_factory: Callable[[], Any], settings: Callable[[], Dict[str, Any]], keep: int = 30):
        self.root = Path(root)
        self._args = (ctx, stopped, client_factory)
        self._settings = settings
        self._runs: Dict[str, ClaudeAgentRun] = {}
        self._order: List[str] = []
        self._keep = keep
        self._lock = threading.Lock()
        self._load()

    def _limits(self) -> Dict[str, Any]:
        s = self._settings() or {}
        return {"budget_usd": float(s.get("budget_usd") or DEFAULT_BUDGET_USD), "max_turns": int(s.get("max_turns") or DEFAULT_MAX_TURNS)}

    def _load(self) -> None:
        """The interrupted runs of earlier sessions, so that they can be resumed."""
        found = sorted(self.root.glob(f"*/{history.STATE_FILE}"), key=lambda p: p.stat().st_mtime) if self.root.is_dir() else []
        for path in found[-self._keep:]:
            try:
                run = ClaudeAgentRun.load(path.parent, *self._args, **self._limits())
            except ValueError:
                continue
            self._runs[run.id] = run
            self._order.append(run.id)

    def resume(self, run_id: str) -> ClaudeAgentRun:
        with self._lock:
            self._check_free()
            run = self._runs.get(run_id)
            if run is None or run._dormant:      # as it is on disk now, not as it was when the app started
                if not re.fullmatch(r"[a-f0-9]{6,32}", run_id):
                    raise ValueError("no such run")
                run = ClaudeAgentRun.load(self.root / run_id, *self._args, **self._limits())
                self._runs[run_id] = run
                if run_id not in self._order:
                    self._order.append(run_id)
            run.resume()
        self._launch(run)
        return run

    def _check_free(self) -> None:
        active = sum(1 for r in self._runs.values() if r.state not in TERMINAL)
        if active >= self.MAX_ACTIVE:
            raise ValueError(f"{active} Claude runs are already active — finish or cancel one first")

    @staticmethod
    def _launch(run: ClaudeAgentRun) -> None:
        threading.Thread(target=run.run, name=f"claude-agent-{run.id}", daemon=True).start()

    def start(self, objective: str) -> ClaudeAgentRun:
        if not objective or not objective.strip():
            raise ValueError("objective is required")
        with self._lock:
            self._check_free()
        run = ClaudeAgentRun(objective[:8000], self.root, *self._args, **self._limits())
        with self._lock:
            self._runs[run.id] = run
            self._order.append(run.id)
            for rid in list(self._order):
                if len(self._order) <= self._keep:
                    break
                old = self._runs.get(rid)
                if old is None or old.state in TERMINAL:
                    self._order.remove(rid)
                    self._runs.pop(rid, None)
        self._launch(run)
        return run

    def get(self, run_id: str) -> Optional[ClaudeAgentRun]:
        return self._runs.get(run_id)

    def list(self) -> List[dict]:
        return [{"id": r.id, "objective": r.objective[:120], "state": r.state, "engine": "claude",
                 "created": int(r.created * 1000), "cost_usd": r.usage.cost_usd, "resumable": r._can_resume()}
                for r in (self._runs[i] for i in reversed(self._order) if i in self._runs)]

    def cancel_all(self) -> None:
        for r in list(self._runs.values()):
            r.cancel()
