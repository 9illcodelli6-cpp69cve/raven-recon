"""The active engine inside the running app: validated jobs, kept results, candidate findings.

The local API, the web page and the Claude agent all enter here. This module adds no way out:
its sender is ``raven.api.server.do_send``, so the workspace scope, the pinned address, the
shared per-host rate, the workspace request budget, pause, cancel and Emergency Stop apply as
they do to every other request. The raw sockets of ``raven.active.raw`` pass the same scheduler
gate. The scope always comes from the workspace, never from a caller.

Session headers and identities live only as long as the job. They are not written to disk, not
returned, and their values are masked in everything a job reports.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Optional
from urllib.parse import quote, urlsplit

from ..analysis import clean
from ..api.scheduler import Cancelled, _positive_integer, _positive_number
from ..scope import canonical_url
from ..security.redaction import MASK, forget_secret, redact, register_secret
from . import registry, seeds
from .dns import Resolver
from .engine import ScanOptions, Scanner, merge_findings
from .http import _SECRET_NAME, Client, Req, StopScan
from .ledger import quiet_places
from .model import RISKS
from .routes.sources import SourceMap
from .session import BoundRawSender, Session, ToolResult, coerce_params, named_targets

MAX_URLS, MAX_SEEDS = 500, 2000
MAX_IMPORT_CHARS = 3_500_000             # the local API reads bodies of up to 4 MiB
MAX_KEPT = 20                         # finished jobs in memory; older ones are read from disk
MAX_FINDINGS, MAX_SIGNALS, MAX_STORED, MAX_DATA_CHARS = 500, 300, 5000, 2_000_000
MAX_LINE = 2000
DEFAULT_BUDGET = 2000
AGENT_BUDGET, AGENT_MAX_BUDGET, AGENT_MAX_URLS = 300, 1000, 50

_COMMON = {"allow", "confirm_intrusive", "confirm_state_changing", "headers", "session_all_hosts", "identities", "rate", "budget"}
_SCAN_KEYS = _COMMON | {"urls", "import_text", "import_format", "base_url", "checks", "tags", "skip",
                        "header_points", "passive"}
_TOOL_KEYS = _COMMON | {"params"}
_AGENT_KEYS = {"urls", "checks", "tags", "skip", "rate", "budget", "purpose"}
_JOB_ID = re.compile(r"[a-f0-9]{6,32}")
_LABEL = re.compile(r"[\w .@-]{1,40}")
_FIXED_HEADERS = {"host", "content-length", "transfer-encoding", "connection", "proxy-authorization", "x-raven-token"}
_PLAIN_HEADERS = {"accept", "accept-language", "accept-encoding", "content-type", "user-agent", "origin",
                  "referer", "cache-control", "x-requested-with"}
_RISK_TEXT = {"safe": "Benign probes only. Always on.",
              "intrusive": "Noisy or unusual traffic, such as short time delays and odd framing.",
              "state_changing": "May create or change data on the target."}

_LOCK = threading.Lock()
_RESULTS: "OrderedDict[str, dict]" = OrderedDict()
_WAITING: dict = {}                            # job id -> (job, [plan]) until the job starts


def _server():
    import raven.api.server as server          # at call time: the server imports this module lazily too
    return server


def _checks() -> dict:
    with _LOCK:                                # registry.load() is not safe for two first callers
        return registry.load()


# ── validation ───────────────────────────────────────────────────────────────

class _Mask:
    """Replaces the values of the operator's headers wherever a job repeats them."""

    def __init__(self):
        self.values: list = []

    def add(self, name: str, value: str) -> None:
        if name.lower() in _PLAIN_HEADERS:
            return
        parts = [value, value.partition(" ")[2]]
        if name.lower() == "cookie":
            parts += [p.partition("=")[2].strip() for p in value.split(";")]
        parts += [quote(p, safe="") for p in parts]          # as it looks inside a URL
        shortest = 6 if _SECRET_NAME.search(name) else 8
        self.values = sorted({*self.values, *(p for p in parts if len(p) >= shortest)}, key=len, reverse=True)

    def text(self, value) -> str:
        out = str(value)
        for secret in self.values:
            out = out.replace(secret, MASK)
        return out

    def obj(self, value):
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            return {self.text(k): self.obj(v) for k, v in value.items()}
        return [self.obj(v) for v in value] if isinstance(value, list) else value


@dataclass
class Plan:
    """A validated job. Holds the session headers, so it is dropped when the job ends."""

    kind: str                                  # "scan" or the tool's name
    context: Any
    rate: float
    budget: int
    allow: tuple
    headers: dict
    identities: dict
    mask: _Mask
    all_hosts: bool = False                    # session headers also to hosts nobody named
    seeds: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    options: Optional[ScanOptions] = None
    sources: SourceMap = field(default_factory=SourceMap)      # source lines named by an imported OpenAPI file
    checks: list = field(default_factory=list)
    module: Any = None
    params: dict = field(default_factory=dict)
    guard: Any = None                          # raven.autopilot.guard.Guard of an agent scan in Auto
    turn: Optional[Callable] = None            # (host, stop) under a guard: waits for the slot unless stop is None, then asks Auto once more
    marks: tuple = ()                          # headers the program asks for: on every request, anonymous ones too
    keep: Any = None                           # the scope for storing, when the sending scope also leaves out paused hosts


def _strict(payload, allowed) -> dict:
    if not isinstance(payload, dict):
        raise ValueError("parameters must be an object")
    extra = sorted(str(k)[:40] for k in payload if k not in allowed)
    if extra:
        raise ValueError("unknown parameter: " + ", ".join(extra[:10]))
    return payload


def _strings(payload, name, limit, size=200) -> list:
    value = payload.get(name)
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) and len(v) <= size for v in value):
        raise ValueError(f"{name} must be a list of strings")
    if len(value) > limit:
        raise ValueError(f"{name}: at most {limit} entries")
    return [v.strip() for v in value if v.strip()]


def _bool(payload, name, default=False) -> bool:
    value = payload.get(name, default)
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be true or false")
    return value


def _text(payload, name, limit) -> str:
    value = payload.get(name) or ""
    if not isinstance(value, str) or len(value) > limit:
        raise ValueError(f"{name} must be text of at most {limit} characters")
    return value


def _headers(value, what) -> dict:
    """Error texts name the header, never its value."""
    if value is None:
        return {}
    if not isinstance(value, dict) or len(value) > 20:
        raise ValueError(f"{what} must be an object with at most 20 headers")
    for k, v in value.items():
        if not isinstance(k, str) or not _server()._HEADER_NAME_RE.fullmatch(k) or k.lower() in _FIXED_HEADERS:
            raise ValueError(f"{what}: a header name is not allowed")
        if not isinstance(v, str) or len(v) > 16_000 or any(ord(c) < 32 and c != "\t" or not ord(c) < 256 or ord(c) == 127 for c in v):
            raise ValueError(f"{what}: the value of {k} is not a valid header value")
    return dict(value)


def _limits(context) -> dict:
    """A job may ask for less than the scheduler allows, never for more."""
    srv = _server()
    ledger = srv.SCHEDULER.stats()["workspace_budgets"].get(context.workspace_key) or {}
    ceiling = ledger.get("limit", srv.DEFAULT_BUDGET)
    return {"max_rate": srv.SCHEDULER.default_rate, "max_budget": ceiling,
            "budget_left": max(0, ceiling - ledger.get("used", 0)), "default_budget": min(DEFAULT_BUDGET, ceiling)}


def _common(kind: str, payload: dict) -> Plan:
    context = _server()._request_context()
    if context.configuration_error or context.store is None:
        raise ValueError(context.configuration_error or "no workspace is open")
    allow = _strings(payload, "allow", 5)
    for risk in allow:
        if risk not in RISKS[1:]:
            raise ValueError("allow takes intrusive and state_changing")
        if payload.get("confirm_" + risk) is not True:
            raise ValueError(f"{risk} checks need explicit confirmation (confirm_{risk}: true)")
    limits = _limits(context)
    rate = _positive_number(payload["rate"], "rate") if payload.get("rate") is not None else limits["max_rate"]
    if rate > limits["max_rate"]:
        raise ValueError(f"rate: at most {limits['max_rate']:g} requests per second per host")
    budget = _positive_integer(payload["budget"], "budget") if payload.get("budget") is not None else limits["default_budget"]
    if budget > limits["max_budget"]:
        raise ValueError(f"budget: at most {limits['max_budget']} requests in this workspace")
    if not limits["budget_left"]:
        raise ValueError("the request budget of this workspace is used up; reset it on the Tasks page first")
    identities = payload.get("identities") or {}
    if not isinstance(identities, dict) or len(identities) > 4 or not all(
            isinstance(k, str) and _LABEL.fullmatch(k) for k in identities):
        raise ValueError("identities must map up to 4 short labels to header objects")
    plan = Plan(kind, context, rate, budget, ("safe", *dict.fromkeys(allow)), _headers(payload.get("headers"), "headers"),
                {k: _headers(v, f"identity {k}") for k, v in identities.items()}, _Mask(), _bool(payload, "session_all_hosts"))
    for headers in (plan.headers, *plan.identities.values()):
        for name, value in headers.items():
            plan.mask.add(name, value)
    return plan


def _select(plan: Plan, ids, tags, skip) -> None:
    known = _checks()
    for cid in ids:
        if cid in known and known[cid].info.risk not in plan.allow:
            raise ValueError(f"{cid} is a {known[cid].info.risk} check: allow that risk class to run it")
    missing = sorted(set(tags) - {t for c in known.values() for t in c.info.tags})
    if missing:
        raise ValueError("unknown tag: " + ", ".join(missing))
    plan.checks = [c.info.id for c in registry.select(ids, tags, skip, plan.allow)]
    if not plan.checks:
        raise ValueError("no check matches this selection")


def plan_scan(payload) -> Plan:
    """Validate scan parameters. Raises ``ValueError`` with a text that is safe to show."""
    _strict(payload, _SCAN_KEYS)
    plan = _common("scan", payload)
    found: list = []
    for url in _strings(payload, "urls", MAX_URLS, 8192):
        try:
            found.append(Req(canonical_url(url)))
        except (ValueError, UnicodeError) as exc:
            raise ValueError(f"{clean(url, 200)}: {exc}") from None
    text = _text(payload, "import_text", MAX_IMPORT_CHARS)
    fmt = payload.get("import_format") or "auto"
    if fmt not in seeds.FORMATS:
        raise ValueError("import_format must be one of " + ", ".join(seeds.FORMATS))
    if text.strip():
        try:
            found += seeds.parse(text, fmt, base_url=_text(payload, "base_url", 2000))
            plan.sources.learn(text, _text(payload, "base_url", 2000))
        except Exception as exc:               # parsers of hostile files raise more than ValueError
            raise ValueError(f"the import could not be read: {clean(redact(exc), 200)}") from None
    allows = plan.context.scope.allows_url
    plan.seeds = [r for r in found if allows(r.url)]
    plan.skipped = [f"out of scope: {clean(r.url, 300)}" for r in found if not allows(r.url)]
    if not found:
        raise ValueError("give at least one URL or an import")
    if not plan.seeds:
        raise ValueError("none of these URLs is inside the engagement scope")
    if len(plan.seeds) > MAX_SEEDS:
        raise ValueError(f"at most {MAX_SEEDS} requests per scan, this is {len(plan.seeds)}")
    for req in plan.seeds:
        for name, value in req.headers:
            if _SECRET_NAME.search(name):
                plan.mask.add(name, value)
    ids, tags, skip = (_strings(payload, k, 500) for k in ("checks", "tags", "skip"))
    _select(plan, ids, tags, skip)
    plan.options = ScanOptions(checks=tuple(ids), tags=tuple(tags), exclude=tuple(skip),
                               header_points=_bool(payload, "header_points"), passive=_bool(payload, "passive", True))
    return plan


def plan_tool(name, payload) -> Plan:
    module = registry.tools().get(name) if isinstance(name, str) else None
    if module is None:
        raise ValueError("unknown tool")
    _strict(payload, _TOOL_KEYS)
    plan = _common(module.NAME, payload)
    raw = payload.get("params") or {}
    if not isinstance(raw, dict):
        raise ValueError("params must be an object")
    raw = dict(raw)
    for p in module.PARAMS:
        value = raw.get(p.name)
        if p.binary and value:
            try:
                raw[p.name] = base64.b64decode(value, validate=True)
            except (binascii.Error, TypeError, ValueError):
                raise ValueError(f"{p.name} must be base64") from None
        elif p.local and value:
            raise ValueError(f"{p.name} names a path on this machine: use the command line (python -m raven.active {module.NAME})")
        elif isinstance(value, (dict, bytes)) or isinstance(value, list) and p.kind != "list":
            raise ValueError(f"{p.name} has the wrong type")
    plan.module, plan.params = module, coerce_params(module, raw)
    return plan


def plan_agent_scan(payload) -> Plan:
    """What the AI agent may ask for: in-scope URLs, safe checks, a small budget, no session headers."""
    _strict(payload, _AGENT_KEYS)
    args = {k: v for k, v in payload.items() if k != "purpose"}
    args.setdefault("budget", AGENT_BUDGET)
    if len(_strings(args, "urls", MAX_URLS, 8192)) > AGENT_MAX_URLS:
        raise ValueError(f"at most {AGENT_MAX_URLS} URLs per agent scan")
    if _positive_integer(args["budget"], "budget") > AGENT_MAX_BUDGET:
        raise ValueError(f"budget: at most {AGENT_MAX_BUDGET} requests for an agent scan")
    plan = plan_scan(args)
    if plan.skipped:
        raise ValueError("outside the engagement scope, nothing was sent: " + "; ".join(plan.skipped[:5]))
    return plan


# ── running ──────────────────────────────────────────────────────────────────

class _JobClient:
    """The client as the raw sender sees it: each raw request also passes the scheduler."""

    def __init__(self, client: Client, admit: Callable[[str], None]):
        self._client, self._gate = client, admit

    def __getattr__(self, name):
        return getattr(self._client, name)

    def admit(self, host: str) -> None:
        self._client.admit(host)
        self._gate(host)


class _JobRawSender(BoundRawSender):
    """Raw requests carry the workspace's research headers and User-Agent, as ``do_send`` does."""

    forced: tuple = ()

    def head_lines(self, req: Req, *, identity: bool = True) -> list:
        for name, value in self.forced:
            req = req.with_header(name, value)
        return super().head_lines(req, identity=identity)


def _session(plan: Plan, control, stopped: list) -> Session:
    srv = _server()

    def cancelled(exc) -> StopScan:            # operator cancel, Emergency Stop or workspace budget
        stopped.append(str(exc) or "cancelled")
        return StopScan(stopped[-1])

    def admit(host):
        if plan.turn is not None:
            plan.turn(host, control.job.cancel_event)
        try:
            control.rate(host)
        except Cancelled as exc:
            raise cancelled(exc) from None
        if plan.turn is not None:
            plan.turn(host, None)

    if plan.turn is not None:
        control.admitted = lambda host: plan.turn(host, None)      # asked again after the scheduler's own wait

    def send(req):
        if plan.turn is not None:
            plan.turn((urlsplit(req["url"]).hostname or "").lower(), control.job.cancel_event)
        if plan.marks:
            names = {k.lower() for k, _ in plan.marks}
            req = {**req, "headers": {**{k: v for k, v in req["headers"].items() if k.lower() not in names}, **dict(plan.marks)}}
        # Bound per call, so a tool that starts plain threads still sends as this job.
        context, job = srv._REQUEST_CONTEXT.set(plan.context), srv._REQUEST_CONTROL.set(control)
        try:
            return srv.do_send(req)
        except Cancelled as exc:
            raise cancelled(exc) from None
        finally:
            srv._REQUEST_CONTROL.reset(job)
            srv._REQUEST_CONTEXT.reset(context)

    scope = plan.context.scope
    client = Client(send, allows_url=scope.allows_url, max_requests=plan.budget, rate=plan.rate,
                    headers=plan.headers, stop=control.job.cancel_event)   # a cancel also ends every wait
    if plan.guard is not None:
        client.gate = plan.guard.before
        client.observers.append(plan.guard.after)
        client.record, client.ended = plan.guard.after, plan.guard.ended
    if not plan.all_hosts:
        urls, hosts = named_targets(plan.module, plan.params) if plan.module else ([r.url for r in plan.seeds], [])
        client.bind_credentials(urls, [*hosts, *(r for r in scope.include if not r.startswith("*."))])
    raw = _JobRawSender(scope, plan.context.allow_private, plan.context.timeout, _JobClient(client, admit))
    raw.forced = (*plan.marks, *plan.context.search_headers, ("User-Agent", plan.context.user_agent))
    return Session(client, scope, allow_risk=plan.allow, identities=plan.identities, dns=Resolver(),
                   raw_send=raw, allow_private=plan.context.allow_private,
                   log=lambda text: control.log(clean(redact(plan.mask.text(text)), 400)))


def _run_scan(plan: Plan, session: Session):
    report = Scanner(session, plan.options).run(plan.seeds)
    plan.sources.mark(report.findings)
    out = report.to_dict()
    out["skipped"] = (plan.skipped + out["skipped"])[:200]
    out["signals"] = out["signals"][:MAX_SIGNALS]
    out["quiet"] = quiet_places(report)
    return out, (), ()


def _run_tool(plan: Plan, session: Session):
    try:
        result = plan.module.run(session, plan.params)
        stopped = ""
    except StopScan as exc:
        result, stopped = session.stopped_result(exc), str(exc) or "stopped"
    result.findings = merge_findings(result.findings)
    SourceMap.of(plan.params).mark(result.findings)
    result.lines = [*session.client.notes(), *result.lines]
    out = result.to_dict()
    out["lines"] = [str(line)[:MAX_LINE] for line in out["lines"][:5000]]
    out["urls"], out["hosts"] = out["urls"][:MAX_STORED], out["hosts"][:MAX_STORED]
    out["stats"] = {"requests_sent": session.client.sent, "stopped": stopped}
    return out, out["urls"], out["hosts"]


def _jsonable(out: dict, mask: _Mask) -> dict:
    """Plain JSON types, bounded, with the operator's header values masked."""
    data = out.pop("data", None)
    try:
        text = json.dumps(data, default=str, ensure_ascii=False)
        if len(text) > MAX_DATA_CHARS:
            raise ValueError("too large to keep")
        data = mask.obj(json.loads(text))
    except (TypeError, ValueError, RecursionError) as exc:
        data = {"note": f"the full data was not kept: {clean(exc, 200)}"}
    for finding in out["findings"]:            # free-form, so a hostile answer can make it too deep
        try:
            finding["detail"] = mask.obj(json.loads(json.dumps(finding.get("detail"), default=str)))
        except (TypeError, ValueError, RecursionError):
            finding["detail"] = {"note": "the detail was not kept"}
    return {**mask.obj(json.loads(json.dumps(out, default=str))), "data": data}


def _store(plan: Plan, run_id, out: dict, urls, hosts, quiet=()) -> None:
    store, scope, source = plan.context.store, plan.keep or plan.context.scope, f"active:{plan.kind}"
    for url in urls:
        try:
            url = canonical_url(str(url))
        except (ValueError, UnicodeError):
            continue
        if scope.allows_url(url) and plan.mask.text(url) == url:
            store.url(url, source, run_id)
    for host in hosts:
        if scope.allows_host(str(host)):
            store.host(str(host).strip().rstrip(".").lower(), source, run_id)
    store.commit()
    service = plan.context.canonical_svc
    for finding in out["findings"]:
        entry = service.record_active_finding(finding) if service is not None and scope.allows_url(finding["url"]) else {}
        finding["saved_id"], finding["ledger"], finding["last_seen"] = (entry.get(k) for k in ("id", "ledger", "last_seen"))
        proof = finding.get("proof")
        if entry.get("id") and isinstance(proof, dict) and proof.get("verdict") != "not_run":      # a hunt proves what it found
            service.record_verdict({**finding, **proof})
    verdicts = out["data"].get("verdicts") if plan.kind == "verify" and isinstance(out.get("data"), dict) else None
    for verdict in verdicts if service is not None and isinstance(verdicts, list) else ():
        service.record_verdict(verdict)
    if service is not None and quiet:
        out["gone"] = service.record_quiet(quiet)


def _keep(plan: Plan, record: dict) -> None:
    with _LOCK:
        _RESULTS[record["job_id"]] = record
        while len(_RESULTS) > MAX_KEPT:
            _RESULTS.popitem(last=False)
    folder = plan.context.store.workspace / "active"
    path = folder / f"{record['job_id']}.json"
    try:
        folder.mkdir(mode=0o700, exist_ok=True)
        _server()._atomic_json(path, record)
        path.chmod(0o600)
    except OSError as exc:
        record["warning"] = f"the result could not be written to the workspace folder ({type(exc).__name__})"


def _job(control, plan: Plan, work: Callable):
    srv, store = _server(), plan.context.store
    key, jid = plan.context.workspace_key, control.job.id
    control.check()
    with srv._LOCK:
        run_id = store.start("active", {"headers": {}, "active": plan.kind})
        srv._ACTIVE_RUNS.setdefault(key, set()).add(run_id)
    for secret in plan.mask.values[:16]:       # the process-wide list is short and shared
        register_secret(secret)
    stopped: list = []
    record = {"job_id": jid, "kind": plan.kind, "workspace": plan.context.name, "state": "DONE", "error": None, "result": None}
    try:
        session = _session(plan, control, stopped)
        control.log(f"{plan.kind}: budget {plan.budget} requests, {plan.rate:g}/s per host, risk {', '.join(plan.allow)}")
        try:
            out, urls, hosts = work(plan, session)
        finally:
            session.oob.close()
        out["findings"] = out["findings"][:MAX_FINDINGS]
        quiet = out.pop("quiet", ())
        out = record["result"] = _jsonable(out, plan.mask)
        _store(plan, run_id, out, urls, hosts, quiet)
        note = f"{plan.kind}: {len(out['findings'])} findings, {session.client.sent} requests"
        if stopped:
            raise Cancelled(stopped[0])
        control.finalize(lambda: store.finish(run_id, "complete", note))
        control.log(note)
        return {"findings": len(out["findings"]), "requests": session.client.sent}
    except Cancelled as exc:
        record["state"], record["error"] = "CANCELLED", str(exc) or "cancelled; partial results kept"
        store.finish(run_id, "cancelled", f"{plan.kind}: cancelled, partial results kept")
        raise
    except Exception as exc:
        record["state"] = "FAILED"
        record["error"] = redact(plan.mask.text(f"{type(exc).__name__}: {clean(exc, 500)}"))
        store.finish(run_id, "failed", f"{plan.kind} failed; partial results kept")
        raise RuntimeError(record["error"]) from None
    finally:
        _keep(plan, {**record, "finished": _now()})
        for secret in plan.mask.values[:16]:
            forget_secret(secret)
        with srv._LOCK:
            srv._ACTIVE_RUNS.get(key, set()).discard(run_id)
            if not srv._ACTIVE_RUNS.get(key):
                srv._ACTIVE_RUNS.pop(key, None)


def _now() -> str:
    from ..store import now
    return now()


def _forget_cancelled() -> None:
    """A job cancelled in the queue never runs, so nothing else would drop its session headers."""
    with _LOCK:
        for jid, (job, box) in list(_WAITING.items()):
            if not box or job.state == "CANCELLED":
                box.clear()
                del _WAITING[jid]


def _submit(plan: Plan, work: Callable) -> dict:
    _forget_cancelled()
    srv, box = _server(), [plan]               # popped by the job: the scheduler keeps the function for long
    limits = _limits(plan.context)
    # The scheduler remembers the lowest rate per host and budget per workspace for good, so this
    # job's own, smaller limits stay in its client and the shared ones are passed on unchanged.
    job = srv.SCHEDULER.submit("active", plan.context.name, lambda control: _job(control, box.pop(), work), {
        "workspace_key": plan.context.workspace_key, "rate": limits["max_rate"], "budget": limits["max_budget"],
        "active": plan.kind, "scan_rate": plan.rate, "scan_budget": plan.budget, "risk": list(plan.allow)})
    with _LOCK:
        _WAITING[job.id] = (job, box)
    return {"job_id": job.id, "state": job.state, "kind": plan.kind, "budget": plan.budget, "rate": plan.rate,
            "checks": plan.checks, "targets": len(plan.seeds), "skipped": plan.skipped[:50]}


def submit_scan(params) -> dict:
    return _submit(plan_scan(params), _run_scan)


def submit_tool(name, params) -> dict:
    return _submit(plan_tool(name, params), _run_tool)


def submit_agent_scan(params, guard=None, checks=()) -> dict:
    """``guard``: Auto is on, so its scope and limits apply to every request. ``checks``: what it left of the plan."""
    plan = plan_agent_scan(params)
    if guard is not None:
        plan.headers, plan.marks = dict(guard.rules.headers), guard.rules.headers
        plan.guard, plan.context = guard, replace(plan.context, scope=guard.scope)
        plan.rate = min(plan.rate, guard.rate())
        plan.checks = [c for c in plan.checks if c in checks]
        if not plan.checks or not guard.is_auto():           # no check named would mean every check
            raise ValueError(guard.reason or "no check is left of this scan")
        plan.keep = guard.rules.scope

        def turn(host, stop):
            if stop is not None:
                guard.pace(host, stop)
            if not guard.is_auto():
                raise StopScan(guard.reason)
        plan.turn = turn
        plan.options = replace(plan.options, checks=tuple(plan.checks), tags=())
    return _submit(plan, _run_scan)


# ── reading ──────────────────────────────────────────────────────────────────

def _from_disk(jid: str) -> Optional[dict]:
    store = _server()._request_context().store
    path = store.workspace / "active" / f"{jid}.json" if store is not None else None
    if path is None or path.is_symlink() or not path.is_file():
        return None
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return record if isinstance(record, dict) and record.get("job_id") == jid else None


def get_job(job_id) -> Optional[dict]:
    """State, progress and, once finished, the result. None when there is no such active job."""
    if not isinstance(job_id, str) or not _JOB_ID.fullmatch(job_id):
        return None
    _forget_cancelled()
    job = _server().SCHEDULER.get(job_id)      # before the record: a finished job already has one
    if job and job["kind"] != "active":
        return None
    with _LOCK:
        record = _RESULTS.get(job_id)
    record = record or _from_disk(job_id)
    if not job and not record:
        return None
    job, done = job or {}, record or {}
    meta = job.get("meta", {})
    return {"job_id": job_id, "kind": done.get("kind") or meta.get("active"),
            "workspace": job.get("workspace") or done.get("workspace"), "state": job.get("state") or done.get("state"),
            "progress": job.get("progress", []), "requests": job.get("requests", 0), "budget": meta.get("scan_budget"),
            "finished": job.get("finished") or done.get("finished"), "error": done.get("error") or job.get("error"),
            "warning": done.get("warning"), "result": done.get("result")}


def list_catalog() -> dict:
    """Checks, tools with their parameters, and the current limits: enough to draw the forms."""
    checks = [{k: getattr(c.info, k) for k in ("id", "title", "scope", "severity", "risk", "cwe", "model", "needs_oob")}
              | {"tags": list(c.info.tags)} for c in _checks().values()]
    tools = []
    for name, mod in sorted(registry.tools().items()):
        if any(p.required and p.local for p in mod.PARAMS):    # only the command line can run it
            continue
        tools.append({"name": name, "help": mod.HELP, "needs_target": getattr(mod, "NEEDS_TARGET", True),
                      "description": " ".join((mod.__doc__ or mod.HELP).split("\n\n")[0].split()),
                      "params": [{"name": p.name, "help": p.help, "kind": p.kind, "required": p.required,
                                  "default": list(p.default) if isinstance(p.default, (tuple, set)) else p.default,
                                  "choices": list(p.choices), "file": p.file, "binary": p.binary} for p in mod.PARAMS if not p.local]})
    context = _server()._request_context()
    return {"checks": sorted(checks, key=lambda c: c["id"]), "tools": tools, "formats": list(seeds.FORMATS),
            "risks": dict(_RISK_TEXT), "scope": list(context.scope.include), "errors": registry.errors(),
            "limits": {**_limits(context), "max_urls": MAX_URLS, "max_import_chars": MAX_IMPORT_CHARS}}
