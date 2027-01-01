"""The hunt: recon, skills, checks, replay, chains, until nothing new turns up or a limit is reached.

    rules  ->  robots.txt  ->  recon (subdomains, fingerprint, crawl)
           ->  [ facts select skills  ->  their tools  ->  their checks on the requests they fit ]  x rounds
           ->  the other allowed checks, with what is left of the budget
           ->  every finding is proved again from scratch  ->  chain suggestions  ->  what is left for the operator

Each line is made of *steps*. A step is offered to the guard: Auto lets it through, holds it or refuses it;
Manual asks the operator through ``ask(step) -> "yes" | "no" | "stop"``. No step sends anything before that.
Results are candidates. Nothing is ever submitted or published from here.

``dry_run`` walks the same way without sending: it shows the limits and the first steps.
"""
from __future__ import annotations

import re
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from typing import Callable, Dict, Iterable, List, Optional
from urllib.parse import urlsplit

from ..active import registry
from ..active.engine import ScanOptions, Scanner, merge_findings, origin_of, request_key
from ..active.http import Req, StopScan
from ..active.session import Session, coerce_params
from ..analysis import clean, priority
from ..scope import canonical_url, origin
from .guard import Guard
from .surface import Surface

RESERVE = 0.10                  # share of the budget kept for proving findings again
MAX_ORIGINS, MAX_ROUNDS = 40, 4
RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
# Tools a skill may name that change data or need something only the operator has.
OPERATOR_TOOLS = {"race": "state_changing", "h2race": "state_changing", "upload": "state_changing", "stored": "state_changing",
                  "llm": "state_changing", "oob-listen": "safe", "contract": "safe", "mobile": "safe", "routes": "safe"}

WATCHED = frozenset({"browser", "fingerprint"})     # tools whose requests are ordinary visits, not guesses


@dataclass(frozen=True)
class Step:
    id: str
    title: str
    why: str = ""
    urls: tuple = ()                    # where it goes (first ones, for the eye)
    risk: str = "safe"
    requests: int = 0                   # at most
    checks: tuple = ()
    tags: tuple = ()
    skills: tuple = ()

    def to_dict(self) -> dict:
        return {k: list(v) if isinstance(v, tuple) else v for k, v in asdict(self).items()}


@dataclass
class Options:
    max_pages: int = 150
    max_rounds: int = 3
    subdomains: bool = True             # only for wildcard rules
    sweep: bool = True                  # at the end, every allowed check on everything
    browser: bool = True                # when Chrome, Chromium or Edge is installed
    nuclei_dir: str = ""                # local copy of nuclei templates
    min_verify: str = "low"
    workers: int = 4
    oob_wait: float = 10.0
    dry_run: bool = False


@dataclass
class HuntResult:
    findings: list = field(default_factory=list)            # Finding.to_dict() + "proof"
    signals: list = field(default_factory=list)
    chains: list = field(default_factory=list)
    skills: list = field(default_factory=list)              # name, mode, because, ran
    held: list = field(default_factory=list)
    steps: list = field(default_factory=list)
    capsules: list = field(default_factory=list)
    facts: list = field(default_factory=list)
    origins: list = field(default_factory=list)
    not_tested: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    stopped: str = ""
    mode: str = "manual"
    requests_sent: int = 0
    elapsed_s: float = 0.0

    def to_dict(self) -> dict:
        return asdict(self)


class Hunt:
    def __init__(self, session: Session, guard: Guard, ask: Callable[[Step], str], options: Optional[Options] = None,
                 clock=time.monotonic):
        self.session, self.guard, self.ask, self.opt = session, guard, ask, options or Options()
        self.client, self.surface, self.result = session.client, Surface(), HuntResult(mode=guard.snapshot()["mode"])
        self._clock = clock
        self._findings: list = []
        self._signals: dict = {}
        self._tested: set = set()                   # (check id, request key)
        self._tools_done: set = set()
        self._ran: Dict[str, set] = {}              # skill -> what ran for it
        self._tool_data: dict = {}
        self._number = 0
        self._limit = self.client.max_requests

    # ── running ──────────────────────────────────────────────────────────────
    def run(self, targets: Iterable[str] = (), seeds: Iterable[Req] = ()) -> HuntResult:
        started = self._clock()
        self.client.gate, before = self.guard.before, self.client.gate
        self.client.observers.append(self.guard.after)
        self.client.rate = min(self.client.rate, self.guard.rules.rate)
        keep = int(self._limit * RESERVE)
        self.surface.identity(self.client, self.session.identities)
        if any(r.startswith("*.") for r in self.session.scope.include):
            self.surface.given.add("has:wildcard-scope")
        try:
            self.client.max_requests = self._limit - keep
            self._hunt(list(targets), list(seeds))
        except StopScan as exc:
            self.result.stopped = str(exc) or "stopped"
        except KeyboardInterrupt:
            self.client.stop.set()
            self.result.stopped = "interrupted"
        try:
            self.client.max_requests = self._limit
            if not self.opt.dry_run and not self._over():
                self._prove()
        except StopScan as exc:
            self.result.stopped = self.result.stopped or str(exc) or "stopped"
        except KeyboardInterrupt:
            self.client.stop.set()
            self.result.stopped = "interrupted"
        finally:
            self.client.observers.remove(self.guard.after)
            self.client.gate = before
        self._finish()
        self.result.elapsed_s = round(self._clock() - started, 1)
        return self.result

    def _hunt(self, targets: list, seeds: list) -> None:
        start = self._start(targets, seeds)
        if not start:
            raise StopScan("no target: name a URL, or a host without a wildcard")
        self._robots(start)
        self._recon(start)
        for number in range(1, min(self.opt.max_rounds, MAX_ROUNDS) + 1):
            if not self._round(number):
                break
        if self.opt.sweep:
            self._sweep()

    def _start(self, targets: list, seeds: list) -> list:
        """Origins to begin with: the operator's URLs, else the hosts named without a wildcard."""
        out = []
        for req in [*seeds, *(Req(canonical_url(t if "://" in t else f"https://{t}/")) for t in targets)]:
            why = self.guard.refuses(req.url)
            if why:
                self.result.not_tested.append(f"{req.url}: {why}"[:400])
                continue
            self.surface.add(req)
            out.append(origin_of(req.url))
        if not out:
            for rule in self.session.scope.include:
                host = rule.removeprefix("*.")
                for port in self.session.scope.ports:
                    url = origin(host, "https" if port % 1000 == 443 else "http", port)
                    if not self.guard.refuses(url):
                        out.append(url)
        out = list(dict.fromkeys(out))[:MAX_ORIGINS]
        for base in out:
            self.surface.add(Req(base))
        return out

    # ── steps ────────────────────────────────────────────────────────────────
    def _over(self) -> bool:
        return self.client.stop.is_set() or self.client.sent >= self._limit or bool(self.guard.check_time()) \
            or self.guard.requests >= self.guard.rules.max_requests

    def _step(self, title: str, work: Callable[[], object], *, why="", urls=(), risk="safe", requests=0, checks=(), tags=(), skills=()):
        """Offer a step; run ``work`` when it is let through. Returns its result, None when it did not run."""
        self._number += 1
        step = Step(f"s{self._number}", clean(title, 200), clean(why, 400), tuple(urls)[:50], risk, int(requests), tuple(checks),
                    tuple(tags), tuple(skills))
        verdict, reason = self.guard.judge(risk=risk, urls=urls, checks=checks, tags=tags)
        alone = verdict == "allow"
        if self.opt.dry_run:
            self._log(step, "planned", f"{verdict}: {reason}")
            return None
        if verdict == "ask":
            answer = self.ask(step)
            self.guard.audit.write("answer", step=step.id, title=step.title, answer=answer)
            if answer == "stop":
                self._log(step, "declined", "the operator stopped the run")
                raise StopScan("the operator stopped the run")
            if answer != "yes":
                self._log(step, "declined", "the operator said no")
                return None
        elif verdict != "allow":
            if verdict == "hold":
                self.guard.hold(step.title, reason, urls=list(step.urls[:10]), risk=risk, skills=list(skills))
            self._log(step, {"hold": "held", "deny": "refused"}[verdict], reason)
            return None
        self.guard.started(alone)
        self.guard.audit.write("step", step=step.id, title=step.title, auto=alone, urls=list(step.urls[:10]), checks=list(checks))
        self.session.log(f"{step.id} {step.title}")
        sent, stop_at = self.client.sent, self.client.max_requests
        if requests:
            self.client.max_requests = min(stop_at, sent + int(requests))
        state, note, out = "done", "", None
        try:
            out = work()
        except StopScan as exc:
            out, note, state = self.session.stopped_result(exc), str(exc), "partly done"
        except Exception as exc:                     # one broken tool must not end the hunt
            note, state = f"{type(exc).__name__}: {exc}"[:300], "failed"
            self.result.errors.append(f"{step.title}: {note}")
        finally:
            self.client.max_requests = stop_at
            self.guard.started(False)
            self.session.partial = None
        self._log(step, state, note, self.client.sent - sent)
        if self.client.stop.is_set() or self.client.sent >= stop_at or self.guard.check_time() \
                or self.guard.requests >= self.guard.rules.max_requests:
            raise StopScan(note or ("stopped" if self.client.stop.is_set() else "request budget reached"))
        return out

    def _log(self, step: Step, state: str, note: str = "", sent: int = 0) -> None:
        self.result.steps.append({**step.to_dict(), "state": state, "note": note, "sent": sent})
        if state not in ("done", "planned"):
            self.session.log(f"{step.id} {state}: {note}")

    @contextmanager
    def _watching(self):
        """Recon answers become facts; answers to probes do not."""
        self.client.observers.append(self.surface.observe)
        try:
            yield
        finally:
            self.client.observers.remove(self.surface.observe)

    def _tool(self, name: str, title: str, quota: int, urls=(), skills=(), risk="safe", **params):
        """One run of an engine tool, once per parameter set."""
        key = (name, repr(sorted((k, v) for k, v in params.items() if k != "max_requests")))
        if key in self._tools_done:
            return None
        self._tools_done.add(key)
        module = registry.tools().get(name)
        if module is None:
            return None

        def work():
            if name not in WATCHED:
                return module.run(self.session, coerce_params(module, params))
            with self._watching():
                return module.run(self.session, coerce_params(module, params))
        out = self._step(title, work, urls=urls, requests=self._share(quota), skills=skills, risk=risk, tags=(name,),
                         why=module.HELP)
        if out is not None:
            self._findings += out.findings
            for url in out.urls[:3000]:
                try:
                    url = canonical_url(str(url))
                except (ValueError, UnicodeError):
                    continue
                if not self.guard.refuses(url):
                    self.surface.add(Req(url))
            for skill in skills:
                self._ran.setdefault(skill, set()).add(name)
        return out

    def _share(self, part: float) -> int:
        """``part`` < 1: a share of the whole budget; else a number. Never more than is left."""
        want = int(self._limit * part) if part < 1 else int(part)
        return max(1, min(want, self.client.remaining))

    # ── recon ────────────────────────────────────────────────────────────────
    def _robots(self, origins: list) -> None:
        todo = [o for o in origins if not self.guard.knows_robots(o)]
        if not todo:
            return

        def work():
            for base in todo:
                resp = self.client.send(Req(base + "robots.txt"), identity=False)
                self.guard.learn_robots(base, resp.status, resp.body, resp.ok or bool(resp.status))
            self.client.rate = min(self.client.rate, self.guard.rate())
        before = len(self.result.steps)
        self._step(f"Read robots.txt of {len(todo)} host(s)", work, urls=todo, requests=len(todo),
                   why="Paths it disallows are left alone in this run.")
        if self.result.steps[before]["state"] in ("declined", "refused", "held"):
            raise StopScan("the rules of the target were not read")

    def _recon(self, start: list) -> None:
        if self.opt.subdomains:
            for rule in [r for r in self.session.scope.include if r.startswith("*.")][:10]:
                out = self._tool("subs", f"Find live subdomains of {rule[2:]}", 0.05, domain=rule[2:], probe=True,
                                 max_names=1500)
                if out is not None:
                    self.surface.given.add("has:subdomains")
                    live = [origin_of(u) for u in out.urls if not self.guard.refuses(u)]
                    fresh = [o for o in dict.fromkeys(live) if o not in start][:MAX_ORIGINS - len(start)]
                    self._robots(fresh)
                    start += fresh
        start = [o for o in start if not self.guard.refuses(o)]
        if not start:
            raise StopScan("robots.txt or the rules leave nothing to test")
        rows = self._fingerprint(start)
        live = [r for r in rows if r.get("ok") and not r.get("blocked")]
        for r in rows:
            if r.get("blocked"):
                self.result.not_tested.append(f"{r['url']}: {r['blocked']['reason']}")
        self._crawl(list(dict.fromkeys(origin_of(r["final_url"]) for r in live)))

    def _fingerprint(self, origins: list) -> list:
        module = registry.tools()["fingerprint"]

        def work():
            with self._watching():
                return module.run(self.session, {"urls": list(origins)})
        out = self._step(f"Fingerprint {len(origins)} host(s)", work, urls=origins, requests=self._share(12 * len(origins)),
                         why="Technology, protection in front, error pages.")
        rows = list(((out.data if out is not None else None) or {}).get("results", []))
        self.surface.technologies(rows)
        self._tool_data["fingerprint"] = {"results": rows}
        return rows or [{"ok": True, "final_url": o, "url": o} for o in origins]

    def _crawl(self, origins: list) -> None:
        from ..active.tools.crawl import crawl
        origins = [o for o in origins if ("crawl", o) not in self._tools_done and not self.guard.refuses(o)]
        if not origins:
            return
        self._tools_done.update(("crawl", o) for o in origins)
        begin = [*origins, *(r.url for r in self.surface.requests.values() if r.method == "GET" and origin_of(r.url) in origins)][:200]

        def work():
            with self._watching():
                return crawl(self.session, begin, max_pages=self.opt.max_pages)
        res = self._step(f"Crawl {len(origins)} host(s)", work, urls=origins, requests=self._share(0.25),
                         why="Pages, scripts, forms and parameters. Log-out and delete links are not followed.")
        if res is None:
            return
        for req in res.requests:
            if not self.guard.refuses(req.url):
                self.surface.add(req)
        for url, fact in [(f.get("url") or f.get("action"), "has:form") for f in res.forms if isinstance(f, dict)]:
            if url:
                self.surface.origin_fact(url, fact)
        if res.sourcemaps:
            self.surface.given.add("has:sourcemap")
        self._tool_data["crawl"] = {"skipped_dangerous": res.skipped_dangerous[:200], "external_hosts": res.external_hosts[:200]}
        for url in res.skipped_dangerous[:20]:
            self.result.not_tested.append(f"{url}: looks like a log-out or a deletion, not requested"[:400])

    # ── skills ───────────────────────────────────────────────────────────────
    def _round(self, number: int) -> bool:
        """One pass of the skills that fit now. True when it did something new."""
        before = (len(self._tested), len(self._tools_done), len(self.surface.requests))
        rows = self.surface.select()
        for row in rows:
            self._ran.setdefault(row["name"], set())
        wanted: Dict[str, list] = {}
        for row in rows:
            if row["mode"] == "auto":
                for tool in _csv(row["tools"]):
                    wanted.setdefault(tool, []).append(row["name"])
        for tool, names in wanted.items():
            self._run_tool(tool, names)
        rows = self.surface.select()                # the tools may have found more
        plan: Dict[tuple, set] = {}
        who: Dict[str, set] = {}
        known = registry.load()
        for row in rows:
            self._ran.setdefault(row["name"], set())
            if row["mode"] != "auto":
                continue
            for cid in _csv(row["checks"]):
                check = known.get(cid)
                if check is None or not self._may(check.info):
                    continue
                who.setdefault(cid, set()).add(row["name"])
                for key in row["keys"]:
                    if (cid, key) not in self._tested:
                        plan.setdefault(key, set()).add(cid)
        self._scan(plan, who, f"Round {number}")
        return before != (len(self._tested), len(self._tools_done), len(self.surface.requests))

    def _may(self, info) -> bool:
        """Checks this run may use; the others are held once, by name."""
        closed = set(self.guard.rules.deny_checks)
        if closed & ({info.id.lower()} | {t.lower() for t in info.tags}):
            return False
        if info.risk in self.session.allow_risk and not (info.risk == "state_changing" and self.guard.is_auto()):
            return not (info.needs_oob and not self.session.oob.enabled)
        self.guard.hold(f"Check {info.id}: {info.title}", f"risk class {info.risk} is yours to start", risk=info.risk)
        return False

    def _run_tool(self, name: str, skills: list) -> None:
        surface, go = self.surface, lambda *a, **k: self._tool(*a, skills=tuple(skills), **k)   # noqa: E731
        origins = [o for o in surface.origins() if not self.guard.refuses(o)][:10]
        if name in ("crawl", "fingerprint"):
            for s in skills:
                self._ran.setdefault(s, set()).add(name)
        elif name == "jsrecon":
            for base in origins[:5]:
                go(name, f"Read the JavaScript of {_host(base)}", 0.05, urls=[base], url=base)
        elif name == "discover":
            for base in origins[:4]:
                quota = self._share(0.08)
                go(name, f"Look for unlinked files and routes on {_host(base)}", quota, urls=[base], url=base, max_requests=quota)
        elif name == "params":
            reqs = sorted((r for r in surface.requests_with("has:params") if r.method == "GET"), key=lambda r: -_value(r.url))[:5]
            for req in reqs:
                quota = self._share(0.03)
                go(name, f"Look for hidden parameters of {_path(req.url)}", quota, urls=[req.url], url=req.url, max_requests=quota)
        elif name == "history":
            for host in dict.fromkeys(r.removeprefix("*.") for r in self.session.scope.include[:5]):
                if re.fullmatch(r"[\d.]+|.*:.*|[^.]+", host):
                    continue                         # an address or a local name has no archive
                if go(name, f"Read archived addresses of {host}", 1, domain=host, limit=5000) is not None:
                    surface.given.add("has:archive-urls")
        elif name == "subs":
            return                                   # done in recon for every wildcard rule
        elif name == "tls":
            hosts = [o.split("/")[2] for o in origins if o.startswith("https:")]
            if hosts:
                go(name, f"Read the TLS configuration of {len(hosts)} host(s)", 25 * len(hosts), urls=origins, hosts=hosts)
        elif name in ("graphql", "mcp", "grpc"):
            hits = surface.requests_with(f"has:{name}")
            for url in list(dict.fromkeys([*(r.url.split("?")[0] for r in hits), *surface.origins_with(f"has:{name}")]))[:2]:
                go(name, f"Review the {name} endpoint {_path(url)}", 0.06, urls=[url], url=url)
        elif name == "apitest":
            for req in surface.requests_with("has:openapi")[:5]:
                self._openapi(req, skills)
        elif name == "browser":
            from ..active.cdp import find_browser
            if not self.opt.browser or not _quiet(find_browser):
                self.guard.hold("Browser tests", "no Chrome, Chromium or Edge was found, or it was switched off", skills=list(skills))
                return
            go(name, f"Open {len(origins[:5])} host(s) in the browser", 0.08, urls=origins[:5], url=origins[:5], mode="crawl")
            pages = [r.url for r in surface.requests_with("has:html") if r.method == "GET"][:10] or origins[:5]
            go(name, f"Prove DOM XSS in the browser on {len(pages)} page(s)", 0.10, urls=pages, url=pages, mode="domxss")
        elif name == "templates":
            if self.opt.nuclei_dir:
                go(name, f"Run local nuclei templates on {len(origins)} host(s)", 0.15, urls=origins, url=origins,
                   dir=self.opt.nuclei_dir, severity="medium,high,critical", max_templates=300)
        elif name == "ports":
            if "intrusive" in self.session.allow_risk:
                go(name, f"Check service ports of {len(origins)} host(s)", 0.05, risk="intrusive", urls=origins,
                   hosts=[urlsplit(o).hostname for o in origins])
            else:
                self.guard.hold("Service port check", "risk class intrusive is yours to start", skills=list(skills))
        elif name == "authz":
            self._authz(skills)
        elif name in OPERATOR_TOOLS:
            self.guard.hold(f"Tool {name}", "needs your data or a write: yours to start", skills=list(skills))

    def _openapi(self, req: Req, skills: list) -> None:
        if ("spec", req.url) in self._tools_done or req.method != "GET":
            return
        self._tools_done.add(("spec", req.url))
        resp = self._step(f"Read the API description {_path(req.url)}", lambda: self.client.send(req), urls=[req.url], requests=1,
                          skills=skills)
        if resp is None or not getattr(resp, "ok", False) or not ("openapi" in resp.body[:2000] or "swagger" in resp.body[:2000]):
            return
        from ..active.seeds import parse
        try:
            for seed in parse(resp.body, "openapi", base_url=origin_of(req.url)):
                if not self.guard.refuses(seed.url):
                    self.surface.add(seed)
        except Exception as exc:                     # a hostile document
            self.result.errors.append(f"API description {req.url}: {type(exc).__name__}"[:300])
            return
        self._tool("apitest", f"Test the API described at {_path(req.url)}", 0.12, urls=[req.url], skills=tuple(skills),
                   spec=resp.body, base_url=origin_of(req.url), max_requests=self._share(0.12))

    def _authz(self, skills: list) -> None:
        """Reads of account A, replayed as the operator's second account and anonymously."""
        if not self.session.identities or "has:session" not in self.surface.given:
            return
        urls = [r.url for r in self.surface.requests.values() if r.method == "GET"]
        urls = [u for u in sorted(urls, key=lambda u: -_value(u)) if not self.guard.refuses(u)][:150]
        if urls:
            self._tool("authz", f"Replay {len(urls)} reads as your second account", 0.12, urls=urls[:50], skills=tuple(skills),
                       requests="\n".join(urls), max_requests=self._share(0.12))

    # ── checks ───────────────────────────────────────────────────────────────
    def _scan(self, plan: Dict[tuple, set], who: Dict[str, set], label: str) -> None:
        """One step per group of requests that get the same checks; host checks once per origin."""
        from ..active.tools.crawl import dangerous
        known = registry.load()
        by_host: Dict[tuple, list] = {}
        groups: Dict[tuple, list] = {}
        for key, ids in plan.items():
            req = self.surface.requests.get(key)
            if req is None or self.guard.refuses(req.url):
                continue
            if req.state_changing and not ("state_changing" in self.session.allow_risk and not self.guard.is_auto()):
                self.guard.hold(f"{req.method} {_path(req.url)}", "a request that may write data: yours to start", urls=[req.url],
                                risk="state_changing")
                self._tested.update((cid, key) for cid in ids)
                continue
            if dangerous(req.url):
                self.guard.hold(f"Checks on {_path(req.url)}", "the address looks like a log-out or a deletion", urls=[req.url])
                self._tested.update((cid, key) for cid in ids)
                continue
            host_ids = {c for c in ids if known[c].info.scope == "host"}
            for cid in host_ids:
                if (cid, origin_of(req.url)) not in self._tested:
                    self._tested.add((cid, origin_of(req.url)))
                    by_host.setdefault(origin_of(req.url), []).append(cid)
                self._tested.add((cid, key))
            rest = frozenset(ids - host_ids)
            if rest:
                groups.setdefault(tuple(sorted(rest)), []).append((key, req))
        merged: Dict[tuple, list] = {}
        for base, ids in by_host.items():
            merged.setdefault(tuple(sorted(ids)), []).append((None, Req(base)))
        jobs = [(ids, rows) for ids, rows in [*merged.items(), *groups.items()]]
        jobs.sort(key=lambda j: -max(_value(r.url) for _, r in j[1]))
        for ids, rows in jobs:
            rows.sort(key=lambda kr: -_value(kr[1].url))
            names = tuple(sorted({n for cid in ids for n in who.get(cid, ())}))
            risks = {known[c].info.risk for c in ids}
            risk = next((r for r in ("state_changing", "intrusive") if r in risks), "safe")
            reqs = [r for _, r in rows]
            tags = {t for c in ids for t in known[c].info.tags}

            def work(ids=ids, reqs=reqs):
                return Scanner(self.session, ScanOptions(checks=ids, workers=self.opt.workers, oob_wait=self.opt.oob_wait)).run(reqs)
            shown = ", ".join(ids[:6]) + (f" and {len(ids) - 6} more" if len(ids) > 6 else "")
            report = self._step(f"{label}: {shown} on {len(reqs)} request(s)", work, urls=[r.url for r in reqs], risk=risk,
                                checks=ids, tags=tags, skills=names, requests=self.client.remaining)
            self._tested.update((cid, key) for cid in ids for key, _ in rows if key)
            if report is None or not hasattr(report, "signals"):
                continue
            self._findings += report.findings
            for signal in report.signals:
                self._signals.setdefault((signal.get("kind"), urlsplit(signal.get("url", "")).netloc, signal.get("location")), signal)
            self.result.errors += report.errors[:50]
            self.result.not_tested += report.skipped[:50]
            for name in names:
                self._ran.setdefault(name, set()).update(set(_csv(next(r["checks"] for r in self._index() if r["name"] == name))) & set(ids))

    @staticmethod
    def _index() -> list:
        from ..claude import skills
        return skills.index()

    def _sweep(self) -> None:
        """Whatever the run may use, on every request it has not been used on."""
        ids = [c.info.id for c in registry.select(allow_risk=self.session.allow_risk) if self._may(c.info)]
        plan = {key: left for key in self.surface.requests
                if (left := {cid for cid in ids if (cid, key) not in self._tested})}
        self._scan(plan, {}, "Sweep")

    # ── proof ────────────────────────────────────────────────────────────────
    def _prove(self) -> None:
        """Each finding is run again from a fresh baseline, by its check alone, before it is called proven."""
        from ..active import proof
        worst = RANK.get(self.opt.min_verify, 3)
        for finding in merge_findings(self._findings):
            if RANK[finding.severity] > worst:
                continue
            try:
                cap = proof.capsule(finding)
            except ValueError:
                continue
            self.result.capsules.append(cap)
            info = registry.load()[finding.check_id].info
            verdict = self._step(f"Prove again: {finding.title}", lambda: proof.verify(self.session, cap), urls=[finding.url],
                                 risk=info.risk, checks=(finding.check_id,), tags=info.tags, requests=self.client.remaining)
            if isinstance(verdict, proof.Verdict):
                finding.detail["proof"] = {"verdict": verdict.verdict, "reason": verdict.reason, "rounds": len(verdict.rounds)}

    def _finish(self) -> None:
        from ..active.tools.chains import suggest
        res, merged = self.result, merge_findings(self._findings)
        order = {"reproduced": 0, None: 1, "cannot_confirm": 1, "not_reproduced": 2}
        merged.sort(key=lambda f: (order.get((f.detail.get("proof") or {}).get("verdict"), 1), f.rank))
        for f in merged:
            row = f.to_dict()
            row["proof"] = f.detail.get("proof") or {"verdict": "not_run", "reason": "found by a tool or not reached: confirm by hand"}
            res.findings.append(row)
        res.signals = list(self._signals.values())[:500]
        try:
            kept = [f for f in merged if (f.detail.get("proof") or {}).get("verdict") != "not_reproduced"]
            res.chains = [c.to_dict() for c in suggest(kept, res.signals, list(self._tool_data.values()), scope=self.session.scope)][:30]
        except Exception as exc:
            res.errors.append(f"chain suggestions: {type(exc).__name__}: {exc}"[:300])
        facts = self.surface.facts()
        res.facts = sorted(f for f in facts if f.startswith(("has:", "tech:")))
        res.origins = self.surface.origins()
        for row in self.surface.select():
            ran = sorted(self._ran.get(row["name"], ()))
            res.skills.append({"name": row["name"], "mode": row["mode"], "because": row["because"][:4], "ran": ran,
                               "description": row["description"]})
        res.skills.sort(key=lambda s: (s["mode"] != "auto", not s["ran"], s["because"] == ["always"], s["name"]))
        res.held = list(self.guard.held)
        res.not_tested = list(dict.fromkeys(res.not_tested))[:300]
        res.requests_sent = self.client.sent
        self.guard.audit.write("end", findings=len(res.findings), requests=res.requests_sent, stopped=res.stopped)


def _csv(value: str) -> List[str]:
    return [v.strip() for v in str(value or "").split(",") if v.strip()]


def _host(url: str) -> str:
    return urlsplit(url).netloc


def _path(url: str) -> str:
    u = urlsplit(url)
    return clean(f"{u.netloc}{u.path}", 120)


def _value(url: str) -> float:
    got = priority(url)
    return float(got[0] if isinstance(got, tuple) else got)


def _quiet(fn):
    try:
        return fn()
    except Exception:
        return ""
