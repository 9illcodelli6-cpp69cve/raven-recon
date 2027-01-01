"""The Manual/Auto switch and the hunt inside the running app.

One ``Guard`` per workspace holds the mode. It lives in memory only: a restart, another workspace, a changed
scope, Emergency Stop or the time limit puts the switch back to Manual. The scope always comes from the
workspace; a request can only make it smaller.

Each hunt is kept in its own folder of the workspace (``autopilot/hunt-...``, see ``saved``) while it runs. What a
closed app, a stop or an unanswered question leaves there can be resumed, always in Manual.

The hunt runs as an ordinary active job (``raven.active.app``): same sender, scheduler, budget, pause, cancel
and candidate store. In Manual its thread waits for ``decide``. The AI agent asks ``agent_guard`` before each
tool call that touches a target, so the same switch covers it.
"""
from __future__ import annotations

import re
import threading
import time
import uuid
from dataclasses import asdict, replace
from typing import Any, Dict, Optional
from urllib.parse import urljoin, urlsplit

from .. import notify
from ..active import app as active
from ..active.http import _SECRET_NAME, Req, Resp, StopScan, is_credential
from ..active.session import Session
from ..scope import Scope
from ..security.redaction import redact
from ..security.show import one_line
from ..security.untrusted import Watch, asks_about, request_text
from .alone import take
from .guard import AUTO, MANUAL, MODES, Audit, Guard
from .hunt import Hunt, Options, Step
from .rules import DEFAULT_MINUTES, DEFAULT_RATE, DEFAULT_REQUESTS, GRAPHQL, MAX_MINUTES, MAX_RATE, MAX_REQUESTS, Rules, both, with_policy
from .saved import Saved, overview, tightening

ASK_TIMEOUT = 1800                                  # then the hunt is put aside, to be resumed
_MODE_KEYS = {"mode", "reviewed", "policy", "rate", "max_requests", "max_minutes", "intrusive", "graphql_read", "deny_paths", "headers",
              "window", "respect_robots", "exclude"}
_START_KEYS = {"urls", "import_text", "import_format", "headers", "identities", "session_all_hosts", "max_pages", "rounds",
               "subdomains", "sweep", "browser", "resume", "notify"}
_RESUME_KEYS = {"resume", "notify", "headers", "identities", "session_all_hosts", "import_text", "import_format"}
# What the agent may set on a request without a question. Others can write (method override), carry a credential
# it found, or poison a cache.
_AGENT_HEADERS = active._PLAIN_HEADERS | {"range", "if-none-match", "if-modified-since"}

_LOCK = threading.RLock()
_GUARDS: Dict[str, Guard] = {}
_RUNS: Dict[str, "_Run"] = {}                       # workspace key -> its newest hunt


class _Run:
    """The live side of one hunt: what it waits for and what it did so far."""

    def __init__(self, guard: Guard, bounds: tuple = (), notifier: Optional[notify.Notifier] = None):
        self.guard, self.bounds, self.job_id, self.pending = guard, bounds, "", None
        self.notifier, self.first = notifier or notify.Notifier(), guard.rules       # the rules it began with
        self.alone = False                          # Auto, not the operator, let the waiting step through
        self._event, self._answer = threading.Event(), ""
        self._lock = threading.Lock()
        self.saved: Optional[Saved] = None
        self.hunt: Optional[Hunt] = None            # only while it runs: it holds the session headers
        self.mask: Optional[active._Mask] = None
        self._steps: list = []

    def steps(self) -> list:
        hunt, mask = self.hunt, self.mask
        return mask.obj(list(hunt.result.steps)[-200:]) if hunt and mask else self._steps

    def ended(self) -> None:
        self._steps = self.steps()
        self.hunt = self.mask = None

    def turn(self, host: str, stop: Optional[threading.Event]) -> None:
        """Just before each request (``stop`` None: after another wait, no new slot): one pace for the hunt and the agents, and no request after Auto ended."""
        if stop is not None:
            self.guard.pace(host, stop)
        why = self.guard.valid()
        if why:
            raise StopScan(why)
        if (self.alone or self.guard._alone) and not self.guard.is_auto():
            raise StopScan(self.guard.reason)

    def ask(self, cancelled: threading.Event):
        def ask(step: Step) -> str:
            self.alone = False
            with self._lock:
                event = self._event = threading.Event()
                self._answer = ""
                self.pending = {"id": uuid.uuid4().hex[:10], "since": int(time.time() * 1000), **{
                    k: v for k, v in step.to_dict().items() if k != "id"}, "step": step.id}
            since = time.monotonic()
            try:
                with self.notifier.waiting():
                    while not event.wait(0.25):
                        if cancelled.is_set():
                            return "stop"
                        if self.guard.is_auto():      # the operator switched to Auto while this step waited
                            with self._lock:
                                if event.is_set():
                                    break
                                self.alone = True
                            return "yes"              # the hunt judges the step again under Auto's own limits
                        if time.monotonic() - since > ASK_TIMEOUT:
                            return "later"
                return self._answer
            finally:
                with self._lock:
                    self.pending = None
        return ask

    def decide(self, action_id: str, answer: str) -> bool:
        with self._lock:
            if not self.pending or self.pending["id"] != action_id:
                return False
            self._answer, self.pending = answer, None       # one answer per question
            self._event.set()
            return True


def _server():
    import raven.api.server as server
    return server


def _bounds(context) -> tuple:
    scope = context.scope
    return tuple(scope.include), tuple(scope.exclude), tuple(scope.ports), context.allow_private


def _bind(guard: Guard, context) -> Guard:
    """Tie a permission to this workspace, as it is open now, and to its scope: what ends Auto from outside.
    The store and the stop event are new after each opening and each Stop, so a quick there-and-back shows too."""
    key, bounds, store, stop = context.workspace_key, _bounds(context), context.store, context.stop_generation

    def check() -> str:
        srv = _server()
        if srv.SCHEDULER.stopped.is_set() or stop is not None and stop.is_set():
            return "Emergency Stop"
        now = srv._capture_context()
        if now.workspace_key != key:
            return "another workspace was opened"
        if _bounds(now) != bounds:
            return "the scope changed"
        return "" if now.store is store else "the workspace was opened again"
    guard.bounds, guard.valid = bounds, check
    return guard


def _audit(context) -> Optional[Audit]:
    if context.store is None:
        return None
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    return Audit(context.store.workspace / "autopilot" / f"audit-{stamp}-{uuid.uuid4().hex[:6]}.jsonl")


def _number(payload: dict, name: str, default, whole: bool = True):
    value = payload.get(name)
    if value is None:
        return default
    if isinstance(value, str):
        raise ValueError(f"{name} must be a number")
    return (active._positive_integer if whole else active._positive_number)(value, name)


def _guard_for(context, payload: Optional[dict] = None) -> Guard:
    payload = payload or {}
    scope = context.scope
    headers = active._headers(payload.get("headers"), "headers")
    if any(map(is_credential, headers)):
        raise ValueError("headers: only what identifies you to the program; give session headers to the hunt")
    window = payload.get("window") or None
    if window is not None and not isinstance(window, str):
        raise ValueError('window must look like "08:00-18:00" (UTC)')
    rules = Rules(
        include=tuple(scope.include), exclude=tuple(dict.fromkeys((*scope.exclude, *active._strings(payload, "exclude", 500, 300)))), ports=tuple(scope.ports),
        rate=min(_number(payload, "rate", DEFAULT_RATE, whole=False), _server().SCHEDULER.default_rate, MAX_RATE),
        max_requests=min(_number(payload, "max_requests", DEFAULT_REQUESTS), active._limits(context)["max_budget"], MAX_REQUESTS),
        max_minutes=_number(payload, "max_minutes", DEFAULT_MINUTES),
        reviewed=active._bool(payload, "reviewed"),
        allow=("safe", *(risk for risk in ("intrusive", GRAPHQL) if active._bool(payload, risk))),
        deny_paths=tuple(active._strings(payload, "deny_paths", 500, 500)),
        headers=tuple(headers.items()), window=window, respect_robots=active._bool(payload, "respect_robots", True))
    policy = active._text(payload, "policy", 2_000_000)
    if policy.strip():
        rules = with_policy(rules, policy)
    return _bind(Guard(rules), context)


def current(context=None) -> Guard:
    """The guard of the open workspace; a Manual one when there is none or its permission no longer holds."""
    context = context or _server()._request_context()
    with _LOCK:
        guard = _GUARDS.get(context.workspace_key)
        why = guard.valid() if guard is not None else ""
        if guard is not None and not why:
            return guard
        if guard is None:
            fresh = _guard_for(context)
        else:
            guard.manual(why)
            if guard.bounds == _bounds(context):        # its limits, record and paused hosts stay
                return _bind(guard, context)
            scope, mine = context.scope, [e for e in guard.rules.exclude if e not in guard.bounds[1]]
            fresh = _bind(Guard(replace(guard.rules, include=tuple(scope.include), ports=tuple(scope.ports),
                                        exclude=(*scope.exclude, *mine), reviewed=False)), context)
            fresh.reason = why
        _GUARDS[context.workspace_key] = fresh
        return fresh


def agent_guard() -> Optional[Guard]:
    """The guard when Auto is on, else None: the agent then asks the operator as always."""
    guard = current()
    return guard if guard.is_auto() else None


def set_mode(payload: Any) -> dict:
    """Manual always takes effect, also when the limits sent with it are then refused."""
    active._strict(payload, _MODE_KEYS | {"preview"})
    mode, preview = payload.get("mode"), active._bool(payload, "preview")
    if mode not in MODES:
        raise ValueError("mode must be manual or auto")
    context = _server()._request_context()
    if preview:
        rules = _guard_for(context, payload).rules
        return {"preview": True, "blockers": rules.auto_blockers(), "rules": rules.to_dict()}
    with _LOCK:
        running = _RUNS.get(context.workspace_key)
        busy = running is not None and _live(running)
        old = current(context)
        if mode == MANUAL:
            old.manual()
            if busy:
                running.guard.manual()
        elif context.configuration_error or context.store is None:
            raise ValueError(context.configuration_error or "no workspace is open")
        if mode == MANUAL and not set(payload) - {"mode", "preview"}:
            return status()
        guard = _guard_for(context, payload)
        why = guard.valid()
        if why and mode == AUTO:
            raise ValueError(why)
        if busy:
            # A running hunt keeps its limits: it may go on alone only under rules that are the same. The page may
            # still show the ones from before they were tightened; the tighter ones stay.
            word = guard.rules.reviewed
            if set(payload) - {"mode", "reviewed", "preview"} and guard.rules.fingerprint() not in {
                    replace(r, reviewed=word).fingerprint() for r in (running.first, running.guard.rules)}:
                raise ValueError("a hunt is running with other limits: stop it first, or keep its limits")
            if mode == AUTO:
                why = running.guard.valid()
                if why:
                    raise ValueError(f"{why} since this hunt began: stop it first")
                running.guard.rules = replace(running.guard.rules, reviewed=word)
            guard = running.guard
        elif mode == AUTO:
            guard.audit = _audit(context)
        if mode == AUTO:
            guard.auto()
        elif not busy:
            guard.reason = old.reason
        if old is not guard:
            old.manual("the rules were set again")     # also ends a scan that still runs under them
        _GUARDS[context.workspace_key] = guard
    return status()


def tighten(payload: Any) -> dict:
    """Stricter limits for the hunt that runs, or for the switch when none does, without ending Auto."""
    if not isinstance(payload, dict) or not payload:
        raise ValueError("give the limits to tighten")
    change = tightening(payload)
    for name in ("rate", "max_requests", "max_minutes"):
        if name in change:
            change[name] = _number(change, name, None, whole=name != "rate")
    context = _server()._request_context()
    with _LOCK:
        run = _RUNS.get(context.workspace_key)
        (run.guard if run is not None and _live(run) else current(context)).tighten(**change)
    return status()


def _live(run: _Run) -> bool:
    job = _server().SCHEDULER.get(run.job_id)
    if job and job["state"] not in ("DONE", "FAILED", "CANCELLED"):
        return True
    run.hunt = run.mask = None                  # a job cancelled in the queue never reached ended()
    if run.saved:
        run.saved.release()
    return False


def start(payload: Any) -> dict:
    """Start a hunt in the mode the switch is in."""
    active._strict(payload, _START_KEYS)
    srv = _server()
    context = srv._request_context()
    token = srv._REQUEST_CONTEXT.set(context)           # one workspace from here to the queue
    try:
        with _LOCK:
            return _start(payload, context)
    finally:
        srv._REQUEST_CONTEXT.reset(token)


def _start(payload: dict, context) -> dict:
    run = _RUNS.get(context.workspace_key)
    if run is not None and _live(run):
        raise ValueError("a hunt is already running in this workspace")
    notifier = _notifier(payload, context)
    if payload.get("resume") is not None:
        return _resume(payload, context, notifier)
    guard = current(context)
    rules, limits = guard.rules, active._limits(context)
    plan = _plan(payload, rules, limits)
    urls = [u if "://" in u else f"https://{u}/" for u in active._strings(payload, "urls", active.MAX_URLS, 8192)]
    seeds = _seeds(payload)
    for url in urls:
        why = guard.refuses(url)
        if why:
            raise ValueError(f"{url[:200]}: {why}")
    options = Options(max_pages=min(_number(payload, "max_pages", 150), 5000), max_rounds=_number(payload, "rounds", 3),
                      **{k: active._bool(payload, k, True) for k in ("subdomains", "sweep", "browser")})
    if not guard.is_auto():
        # One guard is one run's record: Manual starts a fresh one with the same rules.
        reason, guard = guard.reason, _bind(Guard(rules, audit=_audit(context)), context)
        guard.reason = reason
    why = guard.valid()
    if why:
        raise ValueError(why)

    def keep() -> Saved:
        name = f"hunt-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}-{uuid.uuid4().hex[:6]}"
        return Saved.new(context.store.workspace / "autopilot" / name, guard, options=asdict(options), targets=urls, accounts=_accounts(payload),
                         loose=["session_all_hosts"] if plan.all_hosts else [])
    return _launch(context, guard, plan, options, urls, seeds, keep(), notifier)


def _plan(payload: dict, rules: Rules, limits: dict):
    return active._common("hunt", {**{k: payload[k] for k in ("headers", "identities", "session_all_hosts") if k in payload},
                                   "rate": min(rules.rate, limits["max_rate"]), "budget": min(rules.max_requests, limits["max_budget"]),
                                   "allow": [r for r in rules.allow if r not in ("safe", GRAPHQL)], "confirm_intrusive": True})


def _seeds(payload: dict) -> list:
    text = active._text(payload, "import_text", active.MAX_IMPORT_CHARS)
    fmt = payload.get("import_format") or "auto"
    if fmt not in active.seeds.FORMATS:
        raise ValueError("import_format must be one of " + ", ".join(active.seeds.FORMATS))
    if not text.strip():
        return []
    try:
        return active.seeds.parse(text, fmt)[:active.MAX_SEEDS]
    except Exception as exc:
        raise ValueError(f"the import could not be read: {type(exc).__name__}") from None


def _accounts(payload: dict) -> dict:
    return {"headers": sorted(k.lower() for k in payload.get("headers") or {} if is_credential(k)), "login": False,
            "identities": sorted(payload.get("identities") or {})}


def _notifier(payload: dict, context) -> notify.Notifier:
    """``{"desktop": bool, "webhook": "https://...", "hosts": bool}``, all off when left out. The address is kept in memory only."""
    want = payload.get("notify")
    if want is None:
        return notify.Notifier()
    if not isinstance(want, dict) or set(want) - {"desktop", "webhook", "hosts"} or not isinstance(want.get("webhook", ""), str) \
            or want.get("webhook") and "://" not in want["webhook"]:
        raise ValueError("notify takes desktop, webhook (an https address) and hosts")
    return notify.Notifier(active._bool(want, "desktop"), want.get("webhook", ""), context.scope.include if active._bool(want, "hosts") else ()) \
        .not_into(Scope(list(context.scope.include), [], list(context.scope.ports)).allows_host)


def _resume(payload: dict, context, notifier: notify.Notifier) -> dict:
    """Go on with a hunt of this workspace, in Manual, within its old limits and the workspace's present ones."""
    active._strict(payload, _RESUME_KEYS)
    name = payload["resume"]
    if not isinstance(name, str) or not re.fullmatch(r"hunt-[\w-]{1,60}", name):
        raise ValueError("resume takes the id of a saved hunt")
    if context.configuration_error or context.store is None:
        raise ValueError(context.configuration_error or "no workspace is open")
    saved = Saved.open(context.store.workspace / "autopilot" / name)
    try:
        now = current(context)
        rules = replace(both(saved.rules(), now.rules), reviewed=False)
        limits = active._limits(context)
        plan = _plan(payload, rules, limits)
        if plan.all_hosts and "session_all_hosts" not in saved.header.get("loose", ()):
            raise ValueError("a resumed hunt keeps to its limits or stricter ones: its session went to the named hosts only")
        saved.same_accounts(_accounts(payload))
        seeds = _seeds(payload)
        audit = saved.audit()
        if now.audit.path == audit.path:                 # its log is still open here: two writers would break the chain
            now.manual("a hunt was resumed")
            audit = now.audit
        guard = _bind(Guard(rules, audit=audit), context)
        guard.reason = "a resumed hunt starts in Manual"
        why = guard.valid()
        if why:
            raise ValueError(why)
        saved.take_up(guard)
        return _launch(context, guard, plan, Options(**saved.header["options"]), list(saved.header["targets"]), seeds, saved, notifier)
    except BaseException:
        saved.release()
        raise


def _launch(context, guard: Guard, plan, options: Options, urls: list, seeds: list, saved: Saved, notifier: notify.Notifier) -> dict:
    rules = guard.rules
    saved.sites, guard.crowded = take(rules)
    if guard.crowded and guard.is_auto():
        saved.release()
        raise ValueError(f"Auto cannot start: {guard.crowded}")
    plan.seeds = [Req(u) for u in urls] + seeds
    for name, value in (h for r in seeds for h in r.headers):
        if _SECRET_NAME.search(name):
            plan.mask.add(name, value)
    marks = {k.lower() for k, _ in rules.headers}
    plan.headers = {**{k: v for k, v in plan.headers.items() if k.lower() not in marks}, **dict(rules.headers)}
    run = _Run(guard, _bounds(context), notifier)
    run.mask, run.saved = plan.mask, saved
    plan.context, plan.keep, plan.turn, plan.marks = replace(plan.context, scope=guard.scope), rules.scope, run.turn, rules.headers

    def work(plan, session: Session):
        guard.told = lambda kind: notifier.tell(kind, held=len(guard.held), requests=guard.requests)
        session.client.journal = guard.journal
        session.client.keep_home(rules.headers)
        run.hunt = Hunt(session, guard, run.ask(session.client.stop), options, saved=saved)
        try:
            result = run.hunt.run(urls, seeds).to_dict()
            saved.end(result)
        finally:
            run.ended()
            saved.release()
            guard.told = lambda kind: None
        capsules = result.pop("capsules")
        proven = sum(f["proof"]["verdict"] == "reproduced" for f in result["findings"])
        notifier.tell("unanswered" if result["paused"] else "stopped" if result["stopped"] else "ended", findings=len(result["findings"]), proven=proven,
                      held=len(result["held"]), requests=result["requests_sent"])
        notifier.close(0)
        result["guard"] = guard.snapshot()
        result["resume"] = saved.folder.name if result["stopped"] else ""
        result["data"] = {"capsules": capsules}
        return result, (), ()
    out = active._submit(plan, work)
    run.job_id = out["job_id"]
    _GUARDS[context.workspace_key], _RUNS[context.workspace_key] = guard, run
    return {"job_id": run.job_id, "state": out["state"], "mode": AUTO if guard.is_auto() else MANUAL}


def decide(payload: Any) -> bool:
    active._strict(payload, {"action_id", "answer"})
    answer, action = payload.get("answer"), payload.get("action_id")
    if answer not in ("yes", "no", "stop") or not isinstance(action, str):
        raise ValueError("answer must be yes, no or stop, with the action_id you were shown")
    context = _server()._request_context()
    with _LOCK:
        run = _RUNS.get(context.workspace_key)
    if run and answer == "yes" and run.bounds != _bounds(context):
        raise ValueError("the scope changed since this hunt began: stop it and start a new one")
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


def _small(value, items: int = 100, depth: int = 0):
    """Bounded for a page that polls. The whole result of a hunt is at /api/v7/active/jobs/<id>."""
    if isinstance(value, str):
        return value if len(value) <= 1000 else value[:1000] + "..."
    if depth > 8:
        return "..."
    if isinstance(value, dict):
        return {str(k)[:200]: _small(v, items if depth == 0 else 20, depth + 1) for k, v in list(value.items())[:100]}
    if isinstance(value, (list, tuple)):
        return [_small(v, 20, depth + 1) for v in value[:items]]
    return value


def _resumable(context, run: Optional[_Run]) -> list:
    """Hunts of this workspace that did not come to their end."""
    if context.store is None or run is not None and _live(run):
        return []
    return _small(overview(context.store.workspace / "autopilot"))


def status() -> dict:
    """The switch, the rules behind it and the hunt, for the page to draw."""
    context = _server()._request_context()
    with _LOCK:
        run = _RUNS.get(context.workspace_key)
        guard = run.guard if run is not None and _live(run) else current(context)
    with guard.audit._lock:
        log = list(guard.audit.recent)[-40:]
    out = {**guard.snapshot(), "log": _small(log), "held_items": _small(guard.held[-50:]),
           "max_minutes_allowed": MAX_MINUTES, "run": None, "resumable": _resumable(context, run)}
    out["rules"] = _small(out["rules"], 500)
    if run is not None and run.job_id:
        job, mask, pending = active.get_job(run.job_id) or {}, run.mask, run.pending
        result = job.get("result")
        if result is not None:                       # its steps are in "steps", its guard is this status
            result = _small({k: v for k, v in result.items() if k not in ("steps", "guard", "data")})
        out["run"] = {"job_id": run.job_id, "state": job.get("state"), "requests": job.get("requests", 0),
                      "pending": _small(mask.obj(pending) if mask and pending else pending),
                      "steps": _small(run.steps(), 200), "error": job.get("error"), "result": result}
    return out


# ── the AI agent's tool calls ────────────────────────────────────────────────

def agent_judge(guard: Guard, name: str, inp: dict, plan=None, send=None, offline_shell: bool = True,
                watch: Optional[Watch] = None) -> tuple:
    """``(verdict, reason)`` for a tool call of the agent while Auto is on. Only what would be allowed anyway
    reads the target's robots.txt, and is then judged again. ``watch`` is what this run has read so far: it can turn
    an ``allow`` into ``hold`` (a value of one host on its way to another) or ``ask`` (the run read orders to an
    agent), never the other way."""
    alert = watch.alert if watch else ""
    if name in ("http_request", "active_scan", "start_hunt") and guard.requests >= guard.rules.max_requests:
        return "hold", f"request budget reached ({guard.rules.max_requests})"
    if name == "http_request":
        url, method = str(inp.get("url") or ""), str(inp.get("method") or "GET")
        verdict, reason = guard.judge(method=method, urls=[url])
        if verdict != "allow":
            return verdict, reason
        if inp.get("body"):
            return "hold", "a request with a body: yours to approve"
        headers = inp.get("headers") if isinstance(inp.get("headers"), dict) else {}
        odd = sorted({str(k).strip().lower() for k in headers} - _AGENT_HEADERS)
        if odd:
            return "hold", f"it sets the header {odd[0][:80]}: yours to approve"
        carried = asks_about(watch, [url], request_text(headers, ""))
        if carried:
            return "hold", carried
        if alert:
            return "ask", alert
        _learn(guard, [url], send)
        return guard.judge(method=method, urls=[url])
    if name == "active_scan":
        from ..active import registry
        checks, denied = registry.load(), set(guard.rules.deny_checks)
        plan.checks = [c for c in plan.checks if not {c.lower(), *(t.lower() for t in checks[c].info.tags)} & denied]
        if not plan.checks:
            return "deny", "the program's rules close every check of this scan"
        urls = [r.url for r in plan.seeds]
        verdict, reason = guard.judge(urls=urls, checks=plan.checks)
        if verdict != "allow":
            return verdict, reason
        carried = asks_about(watch, urls)
        if carried or alert:
            return ("hold", carried) if carried else ("ask", alert)
        _learn(guard, urls, send)
        return guard.judge(urls=urls, checks=plan.checks)
    if name == "run_command":
        if not offline_shell:
            return "hold", "this sandbox has network access: yours to approve"
        if alert:
            return "ask", alert
        from ..sec_ai import agent as sec
        weak = sec.sandbox_ready()
        return ("hold", f"{weak}: yours to approve") if weak else ("allow", "offline sandbox")
    if name == "start_hunt":
        carried = asks_about(watch, inp.get("urls") if isinstance(inp.get("urls"), list) else ())
        verdict, reason = guard.judge()
        if verdict == "allow" and (carried or alert):
            return ("hold", carried) if carried else ("ask", alert)
        return verdict, reason
    if name == "start_collection":
        return "hold", "use start_hunt instead: it reads robots.txt and keeps to the excluded paths"
    return "hold", "yours to approve"


def _learn(guard: Guard, urls, send) -> None:
    """Read robots.txt of each new origin before anything else is sent there, also behind redirects inside the scope."""
    from ..active.engine import origin_of
    from ..active.tools.crawl import dangerous
    for base in dict.fromkeys(map(origin_of, urls)):
        if guard.knows_robots(base):
            continue
        url = base + "robots.txt"
        for _ in range(4):
            resp = agent_send(guard, Req(url), send)
            where = resp.header("location") if 300 <= resp.status < 400 else ""
            url = urljoin(url, where) if where else ""
            if not url or dangerous(url) or guard.refuses(url):
                break
        guard.learn_robots(base, resp.status, resp.body, resp.ok or bool(resp.status))


def halting(send, halt):
    """``send`` that sends nothing once the agent's run was cancelled: a slow pace can hold a request for a minute."""
    def go(req: dict) -> dict:
        why = halt() if halt is not None else None
        if why:
            raise StopScan(why)
        return send(req)
    return go


def agent_send(guard: Guard, req: Req, send, stop: Optional[threading.Event] = None) -> Resp:
    """One request of the agent under the guard: counted, paced, recorded. Raises ``StopScan``."""
    host = (urlsplit(req.url).hostname or "").lower()
    why = guard.refuses(req.url)
    if why:
        return Resp(blocked=True, error=why)
    for name, value in guard.rules.headers:          # the program's identification wins over the agent's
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
    """The Manual/Auto switch for RAVEN-Sec's agent: ``(tool, input, halt, watch) -> (verdict, reason, sender)``."""
    def judge(name: str, inp: dict, halt=None, watch: Optional[Watch] = None) -> tuple:
        from ..claude.tools import describe
        from ..sec_ai.agent import shell_network_enabled
        try:
            guard = agent_guard()
        except Exception:                    # no guard, no Auto: the operator is asked
            guard = None
        if guard is None:
            return "ask", "", None
        go = halting(send, halt)
        try:
            verdict, reason = agent_judge(guard, name, inp, send=go, offline_shell=not shell_network_enabled(), watch=watch)
        except Exception as exc:             # a limit was reached, or something broke: never run on a doubt
            verdict, reason = "hold", f"{type(exc).__name__}: {exc}"[:300]
        if verdict == "ask" and reason:
            guard.audit.write("agent asks again", reason=reason)
        if verdict == "hold":
            guard.hold(one_line(redact(f"RAVEN-Sec: {describe(name, inp)}"), 300), reason)
        return verdict, reason, guarded_sender(guard, go) if verdict == "allow" and name == "http_request" else None
    return judge
