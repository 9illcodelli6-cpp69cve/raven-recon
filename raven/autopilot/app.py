"""The Manual/Auto switch and the hunt inside the running app.

One ``Guard`` per workspace holds the mode. It lives in memory only: a restart, another workspace, a changed
scope, Emergency Stop or the time limit puts the switch back to Manual. The scope always comes from the
workspace; a request can only make it smaller.

The hunt runs as an ordinary active job (``raven.active.app``): same sender, scheduler, budget, pause, cancel
and candidate store. In Manual its thread waits for ``decide``. The AI agent asks ``agent_guard`` before each
tool call that touches a target, so the same switch covers it.
"""
from __future__ import annotations

import threading
import time
import uuid
from dataclasses import replace
from typing import Any, Dict, Optional

from ..active import app as active
from ..active.http import Req, Resp, StopScan
from ..active.session import Session
from .guard import AUTO, MANUAL, MODES, Audit, Guard
from .hunt import Hunt, Options, Step
from .rules import DEFAULT_MINUTES, DEFAULT_REQUESTS, MAX_MINUTES, Rules, with_policy

ASK_TIMEOUT = 1800
_MODE_KEYS = {"mode", "reviewed", "policy", "rate", "max_requests", "max_minutes", "intrusive", "deny_paths", "headers",
              "window", "respect_robots", "exclude"}
_START_KEYS = {"urls", "import_text", "import_format", "headers", "identities", "session_all_hosts", "max_pages", "rounds",
               "subdomains", "sweep", "browser"}

_LOCK = threading.RLock()
_GUARDS: Dict[str, Guard] = {}
_RUNS: Dict[str, "_Run"] = {}                       # workspace key -> its newest hunt


class _Run:
    """The live side of one hunt: what it waits for and what it did so far."""

    def __init__(self, guard: Guard):
        self.guard, self.job_id, self.pending = guard, "", None
        self._event, self._answer = threading.Event(), ""
        self._lock = threading.Lock()
        self.hunt: Optional[Hunt] = None

    def ask(self, cancelled: threading.Event):
        def ask(step: Step) -> str:
            with self._lock:
                self._event, self._answer = threading.Event(), ""
                event = self._event
                self.pending = {"id": uuid.uuid4().hex[:10], "since": int(time.time() * 1000), **{
                    k: v for k, v in step.to_dict().items() if k != "id"}, "step": step.id}
            end = time.monotonic() + ASK_TIMEOUT
            try:
                while not event.wait(0.25):
                    if cancelled.is_set():
                        return "stop"
                    if self.guard.is_auto():          # the operator switched to Auto while this step waited
                        verdict, _ = self.guard.judge(risk=step.risk, urls=step.urls, checks=step.checks, tags=step.tags)
                        return "yes" if verdict == "allow" else "no"
                    if time.monotonic() > end:
                        return "stop"
                return self._answer
            finally:
                with self._lock:
                    self.pending = None
        return ask

    def decide(self, action_id: str, answer: str) -> bool:
        with self._lock:
            if not self.pending or self.pending["id"] != action_id:
                return False
            self._answer = answer
            self._event.set()
            return True


def _server():
    import raven.api.server as server
    return server


def _valid(key: str, include: tuple, exclude: tuple, ports: tuple):
    """What ends Auto from outside the guard."""
    def check() -> str:
        srv = _server()
        if srv.SCHEDULER.stopped.is_set():
            return "Emergency Stop"
        now = srv._capture_context()
        if now.workspace_key != key:
            return "another workspace was opened"
        if (tuple(now.scope.include), tuple(now.scope.exclude), tuple(now.scope.ports)) != (include, exclude, ports):
            return "the scope changed"
        return ""
    return check


def _guard_for(context, payload: Optional[dict] = None) -> Guard:
    payload = payload or {}
    srv = _server()
    scope = context.scope
    ceiling = srv.SCHEDULER.default_rate
    limits = active._limits(context)
    exclude = payload.get("exclude") or []
    if not isinstance(exclude, list) or not all(isinstance(v, str) for v in exclude):
        raise ValueError("exclude must be a list of host names")
    rules = Rules(
        include=tuple(scope.include), exclude=(*scope.exclude, *exclude), ports=tuple(scope.ports),
        rate=min(float(payload.get("rate") or 3.0), ceiling, 20.0),
        max_requests=min(payload.get("max_requests") or DEFAULT_REQUESTS, limits["max_budget"]),
        max_minutes=payload.get("max_minutes") or DEFAULT_MINUTES,
        reviewed=payload.get("reviewed") is True,
        allow=("safe", "intrusive") if payload.get("intrusive") is True else ("safe",),
        deny_paths=tuple(active._strings(payload, "deny_paths", 500, 500)),
        headers=tuple((payload.get("headers") or {}).items()) if isinstance(payload.get("headers") or {}, dict) else (("", ""),),
        window=payload.get("window") or None, respect_robots=payload.get("respect_robots", True))
    policy = payload.get("policy") or ""
    if not isinstance(policy, str) or len(policy) > 2_000_000:
        raise ValueError("policy must be text")
    if policy.strip():
        rules = with_policy(rules, policy)
    guard = Guard(rules)
    guard.valid = _valid(context.workspace_key, tuple(scope.include), tuple(scope.exclude), tuple(scope.ports))
    return guard


def current(context=None) -> Guard:
    """The guard of the open workspace; a fresh Manual one when there is none or its scope is out of date."""
    context = context or _server()._request_context()
    with _LOCK:
        guard = _GUARDS.get(context.workspace_key)
        if guard is not None:
            why = guard.valid()
            if not why:
                return guard
            guard.manual(why)
        fresh = _GUARDS[context.workspace_key] = _guard_for(context)
        if guard is not None:
            fresh.reason = guard.reason
        return fresh


def agent_guard() -> Optional[Guard]:
    """The guard when Auto is on, else None: the agent then asks the operator as always."""
    guard = current()
    return guard if guard.is_auto() else None


def set_mode(payload: Any) -> dict:
    active._strict(payload, _MODE_KEYS | {"preview"})
    context = _server()._request_context()
    if context.configuration_error or context.store is None:
        raise ValueError(context.configuration_error or "no workspace is open")
    mode = payload.get("mode")
    if mode not in MODES:
        raise ValueError("mode must be manual or auto")
    with _LOCK:
        running = _RUNS.get(context.workspace_key)
        busy = running is not None and _live(running)
        if mode == MANUAL:
            guard = running.guard if busy else current(context)
            guard.manual()
            return status()
        if payload.get("preview") is True:
            guard = _guard_for(context, payload)
            return {"preview": True, "blockers": guard.rules.auto_blockers(), "rules": guard.rules.to_dict()}
        guard = _guard_for(context, payload)
        why = guard.valid()
        if why:
            raise ValueError(why)
        if busy:
            # A running hunt keeps its limits: it may go on alone only under rules that are the same.
            if guard.rules.fingerprint() != running.guard.rules.fingerprint():
                old = replace(running.guard.rules, reviewed=guard.rules.reviewed)
                if old.fingerprint() != guard.rules.fingerprint():
                    raise ValueError("a hunt is running with other limits: stop it first, or keep its limits")
                running.guard.rules = guard.rules
            guard = running.guard
        else:
            guard.audit = Audit(context.store.workspace / "autopilot" / f"audit-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}-{uuid.uuid4().hex[:6]}.jsonl")
        guard.auto()
        _GUARDS[context.workspace_key] = guard
    return status()


def _live(run: _Run) -> bool:
    job = _server().SCHEDULER.get(run.job_id)
    return bool(job) and job["state"] not in ("DONE", "FAILED", "CANCELLED")


def start(payload: Any) -> dict:
    """Start a hunt in the mode the switch is in."""
    active._strict(payload, _START_KEYS)
    context = _server()._request_context()
    with _LOCK:
        run = _RUNS.get(context.workspace_key)
        if run is not None and _live(run):
            raise ValueError("a hunt is already running in this workspace")
        guard = current(context)
        if not guard.is_auto():
            # One guard is one run's record: Manual starts a fresh one with the same rules.
            valid, guard = guard.valid, Guard(guard.rules, audit=Audit(
                context.store.workspace / "autopilot" / f"audit-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}-{uuid.uuid4().hex[:6]}.jsonl")
                if context.store is not None else None)
            guard.valid = valid
            _GUARDS[context.workspace_key] = guard
        rules = guard.rules
        limits = active._limits(context)
        job_args = {k: payload[k] for k in ("headers", "identities", "session_all_hosts") if k in payload}
        job_args |= {"rate": min(rules.rate, limits["max_rate"]), "budget": min(rules.max_requests, limits["max_budget"]),
                     "allow": [r for r in rules.allow if r != "safe"], "confirm_intrusive": True}
        plan = active._common("hunt", job_args)
        urls = active._strings(payload, "urls", active.MAX_URLS, 8192)
        text = active._text(payload, "import_text", active.MAX_IMPORT_CHARS)
        seeds = []
        if text.strip():
            fmt = payload.get("import_format") or "auto"
            if fmt not in active.seeds.FORMATS:
                raise ValueError("import_format must be one of " + ", ".join(active.seeds.FORMATS))
            try:
                seeds = active.seeds.parse(text, fmt)[:active.MAX_SEEDS]
            except Exception as exc:
                raise ValueError(f"the import could not be read: {type(exc).__name__}") from None
        for url in urls:
            why = guard.refuses(url if "://" in url else f"https://{url}/")
            if why:
                raise ValueError(f"{url[:200]}: {why}")
        plan.seeds = [Req(u if "://" in u else f"https://{u}/") for u in urls] + seeds
        named = {k.lower() for k in plan.headers}
        plan.headers = {**{k: v for k, v in rules.headers if k.lower() not in named}, **plan.headers}
        plan.context = replace(plan.context, scope=guard.scope)
        options = Options(max_pages=active._positive_integer(payload.get("max_pages") or 150, "max_pages"),
                          max_rounds=active._positive_integer(payload.get("rounds") or 3, "rounds"),
                          **{k: active._bool(payload, k, True) for k in ("subdomains", "sweep", "browser")})
        run = _Run(guard)

        def work(plan, session: Session):
            run.hunt = Hunt(session, guard, run.ask(session.client.stop), options)
            result = run.hunt.run(urls, seeds).to_dict()
            capsules = result.pop("capsules")
            result["guard"] = guard.snapshot()
            result["data"] = {"capsules": capsules}
            return result, (), ()
        out = active._submit(plan, work)
        run.job_id = out["job_id"]
        _RUNS[context.workspace_key] = run
    return {"job_id": run.job_id, "state": out["state"], "mode": AUTO if guard.is_auto() else MANUAL}


def decide(payload: Any) -> bool:
    active._strict(payload, {"action_id", "answer"})
    answer, action = payload.get("answer"), payload.get("action_id")
    if answer not in ("yes", "no", "stop") or not isinstance(action, str):
        raise ValueError("answer must be yes, no or stop, with the action_id you were shown")
    with _LOCK:
        run = _RUNS.get(_server()._request_context().workspace_key)
    return bool(run and run.decide(action, answer))


def resume_host(payload: Any) -> dict:
    """The operator lifts the pause of a host that kept refusing."""
    active._strict(payload, {"host"})
    guard, host = current(), payload.get("host")
    with _LOCK:
        run = _RUNS.get(_server()._request_context().workspace_key)
    guard = run.guard if run is not None and _live(run) else guard
    if not isinstance(host, str) or not guard.paused(host):
        raise ValueError("this host is not paused")
    guard.resume_host(host)
    return status()


def status() -> dict:
    """The switch, the rules behind it and the hunt, for the page to draw."""
    context = _server()._request_context()
    with _LOCK:
        run = _RUNS.get(context.workspace_key)
    guard = run.guard if run is not None and _live(run) else current(context)
    out = {**guard.snapshot(), "log": [dict(r) for r in list(guard.audit.recent)[-40:]], "held_items": guard.held[-50:],
           "max_minutes_allowed": MAX_MINUTES, "run": None}
    if run is not None and run.job_id:
        job = active.get_job(run.job_id) or {}
        steps = list(run.hunt.result.steps) if run.hunt else []
        out["run"] = {"job_id": run.job_id, "state": job.get("state"), "requests": job.get("requests", 0), "pending": run.pending,
                      "steps": steps[-200:], "error": job.get("error"), "result": job.get("result")}
    return out


# ── the AI agent's tool calls ────────────────────────────────────────────────

def agent_judge(guard: Guard, name: str, inp: dict, plan=None, send=None, offline_shell: bool = True) -> tuple:
    """``(verdict, reason)`` for a tool call of the agent while Auto is on."""
    if name == "http_request":
        url, method = str(inp.get("url") or ""), str(inp.get("method") or "GET")
        _learn(guard, [url], send)
        verdict, reason = guard.judge(method=method, urls=[url], risk="safe")
        if verdict == "allow" and inp.get("body"):
            return "hold", "a request with a body: yours to approve"
        return verdict, reason
    if name == "active_scan":
        from ..active import registry
        checks = registry.load()
        tags = {t for c in plan.checks if c in checks for t in checks[c].info.tags}
        closed = {c for c in plan.checks if {c.lower(), *(t.lower() for t in checks[c].info.tags)} & set(guard.rules.deny_checks)} if plan else set()
        plan.checks = [c for c in plan.checks if c not in closed]
        if not plan.checks:
            return "deny", "the program's rules close every check of this scan"
        _learn(guard, [r.url for r in plan.seeds], send)
        return guard.judge(urls=[r.url for r in plan.seeds], checks=plan.checks, tags=tags - set(guard.rules.deny_checks))
    if name == "run_command":
        return ("allow", "offline sandbox") if offline_shell else ("hold", "this sandbox has network access: yours to approve")
    if name == "start_hunt":
        return "allow", "the hunt keeps to the same rules"
    if name == "start_collection":
        return "hold", "use start_hunt instead: it reads robots.txt and keeps to the excluded paths"
    return "hold", "yours to approve"


def _learn(guard: Guard, urls, send) -> None:
    """Read robots.txt of each new origin before anything else is sent there."""
    from ..active.engine import origin_of
    for base in dict.fromkeys(origin_of(u) for u in urls if not guard.refuses(u)):
        if send is not None and not guard.knows_robots(base):
            resp = agent_send(guard, Req(base + "robots.txt"), send)
            guard.learn_robots(base, resp.status, resp.body, resp.ok or bool(resp.status))


def agent_send(guard: Guard, req: Req, send, stop: Optional[threading.Event] = None) -> Resp:
    """One request of the agent under the guard: counted, paced, recorded. Raises ``StopScan``."""
    from urllib.parse import urlsplit
    host = (urlsplit(req.url).hostname or "").lower()
    why = guard.refuses(req.url)
    if why:
        return Resp(blocked=True, error=why)
    for name, value in guard.rules.headers:
        if not req.header(name):
            req = req.with_header(name, value)
    guard.before(host)
    guard.pace(host, stop or threading.Event())
    if not guard.is_auto():
        raise StopScan(guard.reason)
    resp = Resp.from_result(send({"method": req.method, "url": req.url, "headers": dict(req.headers), "body": req.body}) or {})
    guard.after(req, resp)
    return resp


def guarded_sender(guard: Guard, send):
    """``send`` (request dict -> response dict) under the guard."""
    def go(req: dict) -> dict:
        box: dict = {}

        def inner(q):
            box["r"] = send(q)
            return box["r"]
        resp = agent_send(guard, Req(req["url"], req["method"], req.get("headers") or {}, req.get("body") or ""), inner)
        return box.get("r") or {"blocked": True, "error": resp.error}
    return go


def local_agent_switch(send):
    """The Manual/Auto switch for RAVEN-Sec's agent: ``(tool, input) -> (verdict, reason, sender)``."""
    def judge(name: str, inp: dict) -> tuple:
        from ..sec_ai.agent import shell_network_enabled
        try:
            guard = agent_guard()
            if guard is None:
                return "ask", "", None
            verdict, reason = agent_judge(guard, name, inp, send=send, offline_shell=not shell_network_enabled())
            if verdict == "hold":
                guard.hold(f"RAVEN-Sec: {inp.get('method', '')} {inp.get('url') or inp.get('command') or ''}"[:300], reason)
            return verdict, reason, guarded_sender(guard, send) if verdict == "allow" and name == "http_request" else None
        except Exception as exc:             # a limit was reached, or something broke: never run on a doubt
            return "hold", f"{type(exc).__name__}: {exc}"[:300], None
    return judge
