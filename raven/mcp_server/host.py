"""The engagement the server works on: limits fixed at the start, one guard and one client, and one job at a time.

A job is anything that may send. While one runs, the others are told so instead of being mixed in: budgets, the
stop button and the operator's questions then always belong to one piece of work.
"""
from __future__ import annotations

import html
import json
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, Iterable, List, Optional

from ..active.app import _Mask
from ..active.cli import build_session
from ..active.engine import request_key
from ..active.http import Req, StopScan
from ..analysis import clean
from ..autopilot.alone import take
from ..autopilot.guard import AUTO, Audit, Guard, mask
from ..autopilot.hunt import Step
from ..autopilot.rules import Rules
from .approval import STOP, YES, Approver, TooLong
from .frame import frame, visible, visible_all
from .lock import Lock
from .store import Store

PAGE = 20_000                           # characters of target text in one answer
MAX_TEXT = 400_000                      # of one result, read page by page
MAX_JOBS, MAX_REQUESTS = 50, 3000
TURN_WAIT = 1800                        # a hunt that waits for the agent's next word ends after this


@dataclass(frozen=True)
class Access:
    """The operator's own sessions, read from a file. Values never leave the process except towards the named hosts."""

    headers: tuple = ()
    identities: tuple = ()              # (label, ((name, value), ...))
    hosts: tuple = ()                   # where they go; default: https of the hosts the scope names without a wildcard
    login: Optional[Path] = None


@dataclass
class Setup:
    rules: Rules
    folder: Path
    locks: Path                         # one file per scope, the same place whatever ``folder`` is
    mode: str
    access: Access = field(default_factory=Access)
    allow_private: bool = False
    oob_server: Optional[str] = None
    warnings: tuple = ()


class Job:
    def __init__(self, number: int, kind: str, most: int):
        self.id, self.kind, self.most = f"j{number}", kind, most
        self.state = "running"                  # then done, partly done, failed, declined, not asked, held, refused or cancelled
        self.stop, self.done = threading.Event(), threading.Event()
        self.sent = self._base = 0
        self.log: deque = deque(maxlen=30)
        self.asking = False                     # the operator's dialog is open
        self.turn: Optional[dict] = None        # the step that waits for the agent
        self._choice, self._chosen = "", threading.Event()
        self.facts: dict = {}                   # RAVEN's own words and numbers
        self.text = ""                          # everything a target may have influenced
        self.unasked = False                    # Manual, and this client cannot ask

    def wait_turn(self, step: dict) -> str:
        self._chosen.clear()
        self.turn = step
        end = time.monotonic() + TURN_WAIT
        while not self._chosen.wait(0.1):
            if self.stop.is_set() or time.monotonic() > end:
                self.turn = None
                return "stop"
        return self._choice

    def choose(self, choice: str) -> bool:
        if self.turn is None:
            return False
        self._choice, self.turn = choice, None
        self._chosen.set()
        return True


class Busy(ValueError):
    pass


class Host:
    def __init__(self, setup: Setup, approver: Approver):
        self.setup, self.approver = setup, approver
        self._locks: List[Lock] = []
        self.session = None
        try:
            self._open()
        except BaseException:
            self.close()
            raise

    def _open(self) -> None:
        rules, folder = self.setup.rules, self.setup.folder
        scopes = self.setup.locks                   # the second lock catches another folder for the same scope
        scopes.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._locks.append(Lock(folder / "server.lock", "this workspace"))
        self._locks.append(Lock(scopes / f"{scope_id(rules)}.lock", "this scope"))
        sites, crowded = take(rules, scopes)        # a hunt in the app or in a terminal counts as well
        self._locks += sites
        if crowded:
            raise ValueError(crowded)
        stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
        self.guard = Guard(rules, audit=Audit(folder / f"audit-{stamp}-{time.time_ns() % 10**6:06d}.jsonl"))
        if self.setup.mode == AUTO and rules.auto_blockers():
            self.guard.auto()                       # raises with the whole list
        self._auto_waits = self.setup.mode == AUTO  # its clock starts with the first job, not with the client's window
        access = self.setup.access
        self._mask = _Mask()
        for name, value in [*access.headers, *(h for _, hs in access.identities for h in hs)]:
            self._secret(name, value)
        self._current: Optional[Job] = None
        self.session = build_session(SimpleNamespace(
            allow_private=self.setup.allow_private, timeout=15.0, budget=rules.max_requests, rate=rules.rate, header=list(access.headers),
            identity=[(label, h) for label, hs in access.identities for h in hs], allow=[], resolver=None,
            oob_server=self.setup.oob_server, oob_token=None), self._log, scope=self.guard.scope, allow=rules.allow)
        client = self.session.client
        client.journal = self.guard.journal
        client.keep_home(rules.headers)
        client.always, client.total_rate = rules.headers, True
        from ..active.login import load_recipe
        self._recipe = load_recipe(access.login) if access.login else None
        self.login_open, self.login_note = self._recipe is not None, ""
        client.bind_credentials([*(h if "://" in h else f"https://{h}/" for h in
                                   access.hosts or [r for r in rules.include if not r.startswith("*.")]),
                                 *(s.url for s in ((*self._recipe.steps, self._recipe.check) if self._recipe else ()))])
        self.store = Store(folder)
        self._lane, self._jobs, self._number = threading.Lock(), {}, 0
        self.requests: Dict[str, Req] = {}          # id -> a request found by a crawl, script or hunt
        self._keys: Dict[tuple, str] = {}
        self.tested: Dict[tuple, str] = {}          # (check id, request key or origin) -> "run" or "cut"
        self.guard.audit.write("server started", mode=self.setup.mode, rules=rules.fingerprint())

    def close(self) -> None:
        """Stops all work. Safe to call twice and after a start that failed half-way."""
        if self.session is not None:
            jobs = list(self._jobs.values())
            for job in jobs:
                job.stop.set()
            for job in jobs:
                job.done.wait(5)
            self.session.oob.close()
            self.guard.manual("the server was stopped")
            self.guard.audit.write("server stopped", requests=self.guard.requests)
            self.session = None
        while self._locks:
            self._locks.pop().release()

    # ── text on its way out ──────────────────────────────────────────────────
    def _secret(self, name: str, value: str) -> None:
        for form in {value, json.dumps(value)[1:-1], html.escape(value)}:       # as a page may repeat it
            self._mask.add(name, form)

    def hide(self, value: Any) -> Any:
        """JSON-able copy without session values, other credentials and hidden characters."""
        if self.session is not None:
            for name, value_ in self.session.client.headers:       # a login renews them
                self._secret(name, value_)
        if not isinstance(value, str):
            value = json.loads(json.dumps(value, default=str))     # tuples become lists: the mask walks those only
        return visible_all(mask(self._mask.obj(value)))

    def text(self, value: Any) -> str:
        """``value`` as the text of a result: hidden first, cut afterwards, so that no half of a secret is left."""
        if isinstance(value, str) and len(value) > MAX_TEXT:
            value = self._mask.text(value)[:MAX_TEXT]
        out = self.hide(value)
        out = out if isinstance(out, str) else json.dumps(out, ensure_ascii=False, indent=1)
        return out if len(out) <= MAX_TEXT else out[:MAX_TEXT] + f"\n(cut: {len(out) - MAX_TEXT} more characters)"

    def answer(self, facts: dict, text: str = "", offset: int = 0, error: bool = False) -> dict:
        """RAVEN's own facts first, then the framed page of ``text``."""
        facts = {k: v for k, v in facts.items() if v not in (None, "", [], {})}
        if text:
            page = text[offset:offset + PAGE]
            facts["text"] = {"characters": len(text), "shown_from": offset}
            if offset + PAGE < len(text):
                facts["text"]["next_offset"] = offset + PAGE
        body = json.dumps(visible_all(facts), ensure_ascii=False)
        return {"content": [{"type": "text", "text": body + (f"\n\n{frame(page)}" if text else "")}], "isError": error}

    def _log(self, text: str) -> None:
        if self._current is not None:
            self._current.log.append(clean(self._mask.text(text), 300))

    # ── jobs ─────────────────────────────────────────────────────────────────
    def job(self, job_id: str) -> Optional[Job]:
        return self._jobs.get(job_id)

    @property
    def current(self) -> Optional[Job]:
        return self._current

    def start(self, kind: str, most: int, work: Callable[[Job], None]) -> Job:
        """Run ``work(job)`` in the lane. Raises ``Busy`` when another job has it."""
        if self.guard.audit.broken:
            raise Busy("the audit log cannot be written: nothing is sent until the server is started again")
        if not self._lane.acquire(blocking=False):
            busy = self._current
            raise Busy(f"job {busy.id if busy else '?'} is still using the target: read it with job_status or end it with job_cancel")
        self._number += 1
        job = self._jobs[f"j{self._number}"] = self._current = Job(self._number, kind, most)
        for old in list(self._jobs)[:-MAX_JOBS]:
            del self._jobs[old]
        client = self.session.client
        job._base, client.stop = client.sent, job.stop
        client.rate, client.max_requests = self.guard.rules.rate, self.guard.rules.max_requests
        if self._auto_waits:
            self._auto_waits = False
            self.guard.auto()
        elif self.setup.mode == AUTO and "time limit" in self.guard.reason:
            self.guard.manual("Auto's time is over, back in Manual")       # questions are possible again
        threading.Thread(target=self._run, args=(job, work), name=f"raven-{job.id}", daemon=True).start()
        return job

    def _run(self, job: Job, work: Callable[[Job], None]) -> None:
        try:
            if self.login_open:
                self._login(job)
            if self.login_note:
                job.facts["login"] = self.login_note
            work(job)
        except StopScan as exc:
            job.state, job.text = "failed", job.text or self.text(f"stopped: {exc}")
        except Exception as exc:
            job.state, job.text = "failed", job.text or self.text(f"{type(exc).__name__}: {exc}"[:600])
        finally:
            job.sent = self.session.client.sent - job._base if self.session else job.sent
            if job.stop.is_set() and job.state != "done":
                job.state = "cancelled"
            self._lane.release()
            job.done.set()

    def sent(self, job: Job) -> int:
        return job.sent if job.done.is_set() or self.session is None else self.session.client.sent - job._base

    def _login(self, job: Job) -> None:
        """Before the first job. Declined or failed: this and later jobs work without it, and say so."""
        from ..active.login import LoginError, LoginSession
        recipe = self._recipe
        if not self.guard.is_auto():
            step = Step("login", "Log in with the operator's recipe", "Sends the password of your own test account to these addresses.",
                        tuple(s.url for s in recipe.steps), requests=len(recipe.steps) + 3)
            if self.asker(job)(step) != YES:
                self.login_open = job.unasked           # nobody was asked: a later job asks
                self.login_note = "" if job.unasked else "not approved: working without that session"
                return
        self.login_open = False
        self.guard.audit.write("login", recipe=str(self.setup.access.login))
        client = self.session.client
        client.gate = self.guard.before
        try:
            self.session.login = LoginSession(recipe, client).attach(self.session)
        except LoginError:
            self.login_note = "failed: working without that session until the server is started again"
            raise
        finally:
            client.gate = None

    def asker(self, job: Job, card: Iterable[str] = (), hunt: bool = False) -> Callable[[Step], str]:
        """The question of Manual for the steps of ``job``. ``card``: lines that belong to what is sent."""
        def ask(step: Step) -> str:
            if not self.approver.can_ask():
                job.unasked = True
                self.guard.hold(step.title, "Manual: this client cannot show RAVEN's question", urls=list(step.urls[:10]), risk=step.risk)
                return STOP if hunt else "no"
            lines = [f"RAVEN asks before it sends ({job.kind}, {job.id}).", visible(step.title, True), visible(step.why, True),
                     f"At most {step.requests} requests, risk {step.risk}." if step.requests else "",
                     *(visible(u, True) for u in step.urls), *(["(the first 50 addresses, the title has the number)"] if len(step.urls) == 50 else []), *card,
                     "" if hunt or step.id == "login" else "The robots.txt of a host that is new to this run is read first.",
                     "Checks: " + ", ".join(step.checks) if step.checks else ""]
            job.asking = True
            try:
                answer = self.approver.ask("\n".join(filter(None, lines)), job.stop, hunt)
            except TooLong as exc:                  # nobody approves what the card cannot show
                answer, job.facts["problem"] = "no", str(exc)
            finally:
                job.asking = False
            self.guard.audit.write("question", job=job.id, title=step.title, answer=answer)
            return answer
        return ask

    # ── what was found on the way ────────────────────────────────────────────
    def keep(self, rows: Iterable[dict]) -> List[str]:
        """Store findings (``Finding.to_dict()``, with or without "proof"). Each keeps the capsule that proves it again."""
        from ..active import proof
        out = []
        for row in rows:
            try:
                capsule = proof.capsule(row)
            except ValueError:                      # made by a tool: nothing to run again
                capsule = None
            row = self.hide({k: v for k, v in row.items() if k != "origin"})
            if capsule is not None and self._mask.obj(capsule) == capsule:      # never with a session value in it
                row["capsule"] = capsule
            out.append(row)
        return self.store.add(out)

    def learn(self, reqs: Iterable[Req]) -> List[str]:
        """Ids for requests worth testing. Out-of-scope ones are left out."""
        out = []
        for req in reqs:
            if not self.guard.scope.in_rules(req.url):
                continue
            key = request_key(req)
            if key not in self._keys:
                if len(self.requests) >= MAX_REQUESTS:
                    break
                self._keys[key] = f"r{len(self.requests) + 1}"
                self.requests[self._keys[key]] = req
            out.append(self._keys[key])
        return list(dict.fromkeys(out))


def scope_id(rules: Rules) -> str:
    """One name per scope, whatever the order of its entries."""
    import hashlib
    return hashlib.sha256(json.dumps([sorted(set(rules.include)), sorted(set(rules.ports))]).encode()).hexdigest()[:16]
