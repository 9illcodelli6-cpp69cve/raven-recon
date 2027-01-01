"""An isolated running app for the active engine: own data folder, own scheduler, loopback lab.

Fake checks and a fake tool keep these tests independent of the real modules.
"""
import contextlib
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

from raven.active import app, registry
from raven.active.http import Req
from raven.active.model import Check, CheckInfo
from raven.active.session import Param, ToolResult
from raven.api import server
from raven.api.scheduler import Scheduler

from .lab import Lab

OWNER, OTHER = "owner-session-value-123456", "other-session-value-654321"
TERMINAL = ("DONE", "CANCELLED", "FAILED")


class Echo(Check):
    info = CheckInfo(id="t.echo", title="Echoed <input>", tags=("demo",), severity="high", cwe="CWE-79", remediation="Encode it.")

    def run_point(self, ctx, point, baseline):
        req = point.build("zzmark")
        resp = ctx.send(req)
        if "zzmark" in resp.body:
            yield self.finding(url=point.request.url, evidence="seen: " + resp.body, confidence="confirmed",
                               point=point, request=req, response=resp)


class Slow(Check):
    """Reports first, then keeps sending, so a cancel finds partial results."""
    info = CheckInfo(id="t.slow", title="Slow", scope="request", tags=("slow",))

    def run_request(self, ctx, req, baseline):
        yield self.finding(url=req.url, evidence="first", confidence="firm", request=req)
        for i in range(10_000):
            ctx.send(Req(f"{req.url}?n={i}"))


class Noisy(Check):
    info = CheckInfo(id="t.noisy", title="Noisy", scope="host", risk="intrusive", tags=("noisy",))


class Writes(Check):
    info = CheckInfo(id="t.writes", title="Writes", scope="request", risk="state_changing", tags=("writes",))

    def run_request(self, ctx, req, baseline):
        ctx.send(req)
        return ()


def _tool(session, params):
    """Sends from plain threads (no copied context) and from the second identity."""
    if params["mode"] == "fail":
        raise RuntimeError("broke on " + session.identities["b"]["X-Session"])
    with ThreadPoolExecutor(3) as pool:
        got = list(pool.map(lambda i: session.send(Req(f"{params['url']}?i={i}")).status, range(3)))
    for headers in session.identities.values():
        session.send(Req(params["url"], headers=headers), identity=False)
    return ToolResult(data={"statuses": got, "blob": params["blob"], "echo": str(session.identities)}, lines=["<b>done</b>"],
                      urls=[params["url"] + "found?a=1", "http://elsewhere.test/x"], hosts=["127.0.0.1", "elsewhere.test"])


TOOL = SimpleNamespace(__doc__="A fake tool.\n\nMore.", NAME="faketool", HELP="does little", run=_tool, PARAMS=(
    Param("url", "where", required=True), Param("mode", kind="choice", default="ok", choices=("ok", "fail")),
    Param("blob", kind="text", file=True, binary=True), Param("items", kind="list", default=("a",))))


def page(r):
    return f"<p>{r.query.get('q', '')}</p><i>{r.headers.get('x-session', '')}</i>"


@contextlib.contextmanager
def running_app(tmp_path, monkeypatch, *, rate=5000, budget=5000, workers=2):
    lab = Lab({"/*": page})
    checks = {c.info.id: c for c in (Echo(), Slow(), Noisy(), Writes())}
    monkeypatch.setattr(registry, "_CHECKS", checks)
    monkeypatch.setattr(registry, "_LOADED", True)
    monkeypatch.setattr(registry, "_ERRORS", {})
    monkeypatch.setattr(registry, "tools", lambda: {"faketool": TOOL})
    monkeypatch.setattr(app, "_RESULTS", type(app._RESULTS)())
    monkeypatch.setattr(server, "DATA_ROOT", tmp_path)
    monkeypatch.setattr(server, "DEFAULT_BUDGET", budget)
    scheduler = Scheduler(workers=workers, default_rate=rate, default_budget=budget)
    monkeypatch.setattr(server, "SCHEDULER", scheduler)
    monkeypatch.setattr(server, "_ACTIVE_RUNS", {})
    saved, stores = dict(server.STATE), []

    def open_workspace(name, include=("127.0.0.1",)):
        server.set_scope({"name": name, "include": list(include), "exclude": [], "ports": [lab.port], "allow_private": True})
        stores.append(server.STATE["store"])
        return server.STATE["store"]

    env = SimpleNamespace(lab=lab, scheduler=scheduler, open_workspace=open_workspace, store=open_workspace("one"),
                          url=lab.url("/p?q=1"), root=tmp_path)
    try:
        yield env
    finally:
        scheduler.emergency_stop()
        scheduler.shutdown()
        lab.close()
        for store in stores:
            store.close()
        server.STATE.clear()
        server.STATE.update(saved)


def wait(predicate, timeout=8):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return
        threading.Event().wait(0.01)
    raise AssertionError("timed out")


def finished(job_id):
    wait(lambda: app.get_job(job_id)["state"] in TERMINAL)
    return app.get_job(job_id)


def files_text(root):
    """Everything the app wrote, as one blob: nothing secret may be in it."""
    return b"".join(p.read_bytes() for p in root.rglob("*") if p.is_file())
