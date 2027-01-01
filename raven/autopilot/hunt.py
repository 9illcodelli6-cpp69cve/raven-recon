"""The hunt: recon, skills, checks, replay, chains, until nothing new turns up or a limit is reached.

    rules  ->  robots.txt  ->  recon (subdomains, fingerprint, crawl)
           ->  [ facts select skills  ->  their checks on the requests they fit  ->  their tools  ->  checks on what is new ]  x rounds
           ->  the other allowed checks, the severe ones first, with what is left of the budget
           ->  every finding is proved again from scratch  ->  chain suggestions  ->  what is left for the operator

Each line is made of *steps*. A step is offered to the guard: Auto lets it through, holds it or refuses it;
Manual asks the operator through ``ask(step) -> "yes" | "no" | "stop"``. No step sends anything before that.
Results are candidates. Nothing is ever submitted or published from here.

An origin that turns up during the run gets no request before its robots.txt was read. A tenth of the budget, and
in Auto of the time, is kept for proving. When Auto's time is over the run ends; it does not wait for answers.

``dry_run`` walks the same way without sending: it shows the limits and the first steps.
"""
from __future__ import annotations

import re
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from typing import Callable, Dict, Iterable, List, Optional
from urllib.parse import urljoin, urlsplit

from ..active import registry
from ..active.engine import ScanOptions, Scanner, merge_findings, origin_of, request_key
from ..active.http import Req, StopScan
from ..active.session import Session, coerce_params
from ..analysis import clean, priority
from ..scope import canonical_url, origin
from .guard import AUTO, Guard
from .surface import Surface

RESERVE = 0.10                  # share of the budget and of Auto's time kept for proving findings again
ROBOTS_HOPS = 5                 # redirects followed to a robots.txt (RFC 9309)
MAX_LATER = 2000                # addresses remembered per origin whose robots.txt is not read yet
MAX_ORIGINS, MAX_ROUNDS = 40, 4
RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
# Tools a skill may name that change data or need something only the operator has.
OPERATOR_TOOLS = {"race": "state_changing", "h2race": "state_changing", "upload": "state_changing", "stored": "state_changing",
                  "llm": "state_changing", "oob-listen": "safe", "contract": "safe", "mobile": "safe", "routes": "safe"}

WATCHED = frozenset({"browser", "fingerprint"})     # tools whose requests are ordinary visits, not guesses
# What feeds the others first, then what finds most per request, then the guesses.
_OWN_PAGE = re.compile(r"/(?:me|self|whoami|profile|my-?profile|account|my-?account|user-?info|current-?user|session|settings)/?$", re.I)
_MARK = re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,4}|\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b|(?<![\w.])\d{6,19}(?![\w.])", re.I)
TOOL_ORDER = ("history", "jsrecon", "authz", "apitest", "graphql", "mcp", "grpc", "browser", "params", "discover")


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
        self._proof: Dict[tuple, dict] = {}         # finding key -> verdict (a check's own detail may hold a "proof" too)
        self._tested: set = set()                   # (check id, request key)
        self._tools_done: set = set()
        self._ran: Dict[str, set] = {}              # skill -> what ran for it
        self._tool_data: dict = {}
        self._number = 0
        self._limit = min(self.client.max_requests, self.client.sent + max(0, guard.rules.max_requests - guard.requests))
        self._floor = 0                             # requests the tools of a round leave for the checks
        self._keep_time = 0.0
        self._ended = False                         # the operator said stop, or the time is over: ask nothing more
        self._seen: Dict[str, set] = {}             # tool -> what it was given
        self._later: Dict[str, list] = {}           # origin whose robots.txt is not read yet -> addresses wanted there
        self._met: set = set()
        self._reading: set = set()                  # origins whose robots.txt is being read: it may redirect
        self._eager = False                         # read such a robots.txt at once (subdomain probes)
        logins = [session.login, *(getattr(i, "login", None) for i in session.identities.values())]
        self._login = {origin_of(s.url) for login in logins if (r := getattr(login, "recipe", None)) for s in (*r.steps, r.check) if s}

    # ── running ──────────────────────────────────────────────────────────────
    def run(self, targets: Iterable[str] = (), seeds: Iterable[Req] = ()) -> HuntResult:
        started = self._clock()
        self.client.gate, before = self._gate, self.client.gate
        self._in_scope, self.client._allows = self.client._allows, self._allowed
        self.client.observers.append(self.guard.after)
        self.client.record, self.client.ended = self.guard.after, self.guard.ended
        self.client.rate = min(self.client.rate, self.guard.rules.rate)
        self.client.total_rate = True
        keep = int((self._limit - self.client.sent) * RESERVE)
        self.surface.identity(self.client, self.session.identities)
        if any(r.startswith("*.") for r in self.session.scope.include):
            self.surface.given.add("has:wildcard-scope")
        try:
            self.client.max_requests = self._limit - keep
            self._keep_time = self.guard.rules.max_minutes * 60 * RESERVE
            self._hunt(list(targets), list(seeds))
        except StopScan as exc:
            self.result.stopped = str(exc) or "stopped"
        except KeyboardInterrupt:
            self.client.stop.set()
            self.result.stopped = "interrupted"
        except Exception as exc:                     # what was found until here must survive
            self.result.stopped = f"internal error: {type(exc).__name__}: {exc}"[:300]
            self.result.errors.append(self.result.stopped)
        try:
            self.client.max_requests, self._keep_time = self._limit, 0.0
            if not self.opt.dry_run and not self._over():
                self._prove()
        except StopScan as exc:
            self.result.stopped = self.result.stopped or str(exc) or "stopped"
        except KeyboardInterrupt:
            self.client.stop.set()
            self.result.stopped = "interrupted"
        finally:
            self.client.observers.remove(self.guard.after)
            self.client.record, self.client.ended = None, lambda: ""
            self.client.gate, self.client._allows = before, self._in_scope
        self._finish()
        self.result.elapsed_s = round(self._clock() - started, 1)
        return self.result

    def _gate(self, host: str) -> None:
        """Asked just before each request."""
        if self._late():
            raise StopScan("time limit reached: the rest is for proving the findings")
        self.guard.before(host)

    def _late(self) -> bool:
        return bool(self._keep_time) and self.guard.mode == AUTO and self.guard.seconds_left <= self._keep_time

    def _allowed(self, url: str) -> bool:
        """The client's scope rule while the hunt runs: nothing but robots.txt goes to an origin whose robots.txt is not read."""
        if not self._in_scope(url):
            return False
        url = canonical_url(url)
        base = origin_of(url)
        if self.guard.knows_robots(url) or base in self._reading or url == base + "robots.txt" or base in self._login:
            return True
        if self._eager:
            self._read_robots(base)
            return self._in_scope(url)
        kept = self._later.setdefault(base, []) if base in self._later or len(self._later) < 1000 else []
        if len(kept) < MAX_LATER:
            kept.append(url)
        return False

    def _hunt(self, targets: list, seeds: list) -> None:
        start = self._start(targets, seeds)
        if not start and not (self.opt.subdomains and any(r.startswith("*.") for r in self.session.scope.include)):
            raise StopScan("no target: name a URL, or a host without a wildcard")
        self._recon(start)
        for number in range(1, min(self.opt.max_rounds, MAX_ROUNDS) + 1):
            if not self._round(number):
                break
        if self.opt.sweep:
            self._sweep()

    def _start(self, targets: list, seeds: list) -> list:
        """Origins to begin with: the operator's URLs, else the hosts named without a wildcard."""
        out = []
        for req in [*seeds, *(Req(t if "://" in t else f"https://{t}/") for t in targets)]:
            why = self.guard.refuses(req.url)
            if why:
                self.result.not_tested.append(f"{req.url}: {why}"[:400])
                continue
            req = req.with_(url=canonical_url(req.url))
            self.surface.add(req)
            out.append(origin_of(req.url))
        if not out and (targets or seeds):           # never test something else instead
            raise StopScan("none of the addresses you gave may be tested under the scope and the rules")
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
        return self._ended or self.client.stop.is_set() or self.client.sent >= self._limit or bool(self.guard.check_time()) \
            or self.guard.requests >= self.guard.rules.max_requests

    def _step(self, title: str, work: Callable[[], object], *, why="", urls=(), risk="safe", requests=0, checks=(), tags=(), skills=(),
              take: Optional[Callable] = None):
        """Offer a step; run ``work`` when it is let through. Returns its result, None when it did not run.
        ``take`` gets the result before a limit that was reached ends the run."""
        if self._late():
            raise StopScan("time limit reached: the rest is for proving the findings")
        self._number += 1
        step = Step(f"s{self._number}", clean(title, 200), clean(why, 400), tuple(urls)[:50], risk, int(requests), tuple(checks),
                    tuple(tags), tuple(skills))
        verdict, reason = self.guard.judge(risk=risk, urls=urls, checks=checks, tags=tags)
        alone = verdict == "allow"
        if self.opt.dry_run:
            self._log(step, "planned", f"{verdict}: {reason}")
            return None
        if verdict == "ask" and "time limit" in reason:
            self._ended = True
            raise StopScan(reason)
        if verdict == "ask":
            answer = self.ask(step)
            self.guard.audit.write("answer", step=step.id, title=step.title, answer=answer)
            if answer == "stop":
                self._ended = True
                self._log(step, "declined", "the operator stopped the run")
                raise StopScan("the operator stopped the run")
            if answer != "yes":
                self._log(step, "declined", "the operator said no")
                return None
            if self.guard.is_auto():                 # the answer was "auto from here": Auto's own limits decide
                verdict, reason = self.guard.judge(risk=risk, urls=urls, checks=checks, tags=tags)
                alone = verdict == "allow"
        if verdict in ("hold", "deny"):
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
        risks = self.session.allow_risk
        if alone:                                    # tools look here before they write
            self.session.allow_risk = tuple(r for r in risks if r != "state_changing")
        try:
            out = work()
            if getattr(out, "stopped", ""):          # the scanner and the crawler end quietly
                note, state = str(out.stopped), "partly done"
        except StopScan as exc:
            out, note, state = self.session.stopped_result(exc), str(exc), "partly done"
        except Exception as exc:                     # one broken tool must not end the hunt
            note, state = f"{type(exc).__name__}: {exc}"[:300], "failed"
            self.result.errors.append(f"{step.title}: {note}")
        finally:
            self.client.max_requests, self.session.allow_risk = stop_at, risks
            self.guard.started(False)
            self.session.partial = None
        self._log(step, state, note, self.client.sent - sent, getattr(out, "lines", ()))
        if take is not None and out is not None:
            take(out)
        if self.client.stop.is_set() or self.client.sent >= stop_at or self.guard.check_time() or self._late() \
                or self.guard.requests >= self.guard.rules.max_requests:
            raise StopScan(note or ("stopped" if self.client.stop.is_set() else "request budget reached"))
        return out

    def _log(self, step: Step, state: str, note: str = "", sent: int = 0, lines=()) -> None:
        said = [clean(line, 300) for line in lines[:15]]
        self.result.steps.append({**step.to_dict(), "state": state, "note": note, "sent": sent, **({"output": said} if said else {})})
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
        quota = min(self._share(quota), self.client.remaining - self._floor)
        if quota < 1:
            self.result.not_tested.append(f"{title}: left out, the rest of the budget is for the checks")
            return None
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
        def take(out):
            self._findings += out.findings
            for url in out.urls[:3000]:
                try:
                    url = canonical_url(str(url))
                except (ValueError, UnicodeError):
                    continue
                if not self.guard.refuses(url):
                    self.surface.add(Req(url))
            for req in out.requests[:1000]:          # a write waits for its permission like any other
                if not self.guard.refuses(req.url):
                    self.surface.add(req)
            for skill in skills:
                self._ran.setdefault(skill, set()).add(name)
        return self._step(title, work, urls=urls, requests=quota, skills=skills, risk=risk, tags=(name,), why=module.HELP, take=take)

    def _new(self, name: str, items: Iterable, limit: int) -> list:
        """The first ``limit`` of ``items`` that this tool was not given before."""
        seen = self._seen.setdefault(name, set())
        out = [i for i in dict.fromkeys(items) if i not in seen][:limit]
        seen.update(out)
        return out

    def _share(self, part: float) -> int:
        """``part`` < 1: a share of the whole budget; else a number. Never more than is left."""
        want = int(self._limit * part) if part < 1 else int(part)
        return max(1, min(want, self.client.remaining))

    # ── recon ────────────────────────────────────────────────────────────────
    def _read_robots(self, base: str) -> None:
        from ..active.tools.crawl import dangerous
        url, asked = base + "robots.txt", set()
        self._reading.add(base)
        try:
            while True:
                asked.add(url)
                resp = self.client.send(Req(url), identity=False)
                where = resp.header("location") if 300 <= resp.status < 400 else ""
                try:
                    url = canonical_url(urljoin(url, where)) if where else ""
                except (ValueError, UnicodeError):
                    break
                if not url or url in asked or len(asked) > ROBOTS_HOPS or dangerous(url) or not self._allowed(url):
                    break
        finally:
            self._reading.discard(base)
        self.guard.learn_robots(base, resp.status, resp.body, resp.ok or bool(resp.status))
        self.client.rate = min(self.client.rate, self.guard.rate())

    def _robots(self, origins: list) -> bool:
        """False when the operator or the rules kept it from being read."""
        todo = [o for o in origins if not self.guard.knows_robots(o)]
        if not todo:
            return True

        def work():
            for base in todo:
                self._read_robots(base)
        before = len(self.result.steps)
        self._step(f"Read robots.txt of {len(todo)} host(s)", work, urls=todo, requests=(ROBOTS_HOPS + 1) * len(todo),
                   why="Paths it disallows are left alone in this run.")
        return self.result.steps[before]["state"] not in ("declined", "refused", "held")

    def _recon(self, start: list) -> None:
        if not self._robots(start):
            raise StopScan("the rules of the target were not read")
        self._met.update(start)
        if self.opt.subdomains:
            for rule in [r for r in self.session.scope.include if r.startswith("*.")][:10]:
                self._eager = True
                try:
                    out = self._tool("subs", f"Find live subdomains of {rule[2:]}", 0.05, domain=rule[2:], probe=True,
                                     max_names=1500)
                finally:
                    self._eager = False
                if out is not None:
                    self.surface.given.add("has:subdomains")
                    live = [origin_of(u) for u in out.urls if not self.guard.refuses(u)]
                    fresh = [o for o in dict.fromkeys(live) if o not in start][:MAX_ORIGINS - len(start)]
                    if self._robots(fresh):
                        self._met.update(fresh)
                        start += fresh
        if not self._visit(start) and not self.opt.dry_run:
            raise StopScan("no host is left to test: robots.txt, the rules or no usable answer")
        self._meet()

    def _visit(self, origins: list) -> bool:
        """Fingerprint and crawl origins whose robots.txt was read. False when none of them can be tested."""
        for gone in [o for o in origins if self.guard.refuses(o)]:
            self.result.not_tested.append(f"{gone}: {self.guard.refuses(gone)}"[:400])
        origins = [o for o in origins if not self.guard.refuses(o)]
        if not origins:
            return False
        live = []
        for row in self._fingerprint(origins):
            if row.get("ok") and not row.get("blocked"):
                live.append(origin_of(row["final_url"]))
                continue
            self.surface.forget(row["url"])
            why = row["blocked"].get("reason", "blocked") if row.get("ok") else f"no answer ({row.get('error') or 'unknown error'})"
            self.result.not_tested.append(f"{row['url']}: {why}"[:400])
        live = list(dict.fromkeys(live))
        if self._robots(live):                       # a redirect may have led to another origin
            self._met.update(live)
            self._crawl(live)
        return bool(live)

    def _meet(self) -> None:
        """Origins that turned up meanwhile: robots.txt, then the same recon."""
        while not self.opt.dry_run:
            fresh = [o for o in dict.fromkeys([*self.surface.origins(), *list(self._later)])
                     if o not in self._met and self._in_scope(o) and not self.guard.knows_robots(o)][:MAX_ORIGINS - len(self._met)]
            if not fresh:
                return
            self._met.update(fresh)
            if not self._robots(fresh):
                return
            for base in fresh:
                for url in [base, *self._later.pop(base, ())]:
                    if not self.guard.refuses(url):
                        self.surface.add(Req(url))
            self._visit(fresh)

    def _fingerprint(self, origins: list) -> list:
        module = registry.tools()["fingerprint"]

        def work():
            with self._watching():
                return module.run(self.session, {"urls": list(origins)})
        out = self._step(f"Fingerprint {len(origins)} host(s)", work, urls=origins, requests=self._share(12 * len(origins)),
                         why="Technology, protection in front, error pages.")
        rows = list(((out.data if out is not None else None) or {}).get("results", []))
        self.surface.technologies(rows)
        self._tool_data.setdefault("fingerprint", {"results": []})["results"] += rows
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
        self._step(f"Crawl {len(origins)} host(s)", work, urls=origins, requests=self._share(0.10 if "crawl" in self._tool_data else 0.25),
                   why="Pages, scripts, forms and parameters. Log-out and delete links are not followed.", take=self._crawled)

    def _crawled(self, res) -> None:
        if not hasattr(res, "requests"):             # stopped before it began
            return
        for req in res.requests:
            if not self.guard.refuses(req.url):
                self.surface.add(req)
        for url, fact in [(f.get("url") or f.get("action"), "has:form") for f in res.forms if isinstance(f, dict)]:
            if url:
                self.surface.origin_fact(url, fact)
        if res.sourcemaps:
            self.surface.given.add("has:sourcemap")
        data = self._tool_data.setdefault("crawl", {"skipped_dangerous": [], "external_hosts": []})
        data["skipped_dangerous"] += res.skipped_dangerous[:200]
        data["external_hosts"] += res.external_hosts[:200]
        self.result.not_tested += [clean(note, 400) for note in res.not_read[:20]]
        for url in res.skipped_dangerous[:20]:
            self.result.not_tested.append(f"{url}: looks like a log-out or a deletion, not requested"[:400])

    # ── skills ───────────────────────────────────────────────────────────────
    def _round(self, number: int) -> bool:
        """One pass of the skills that fit now. True when it did something new."""
        before = (len(self._tested), len(self._tools_done), len(self.surface.requests))
        self._checks(number)                         # what is known already, before tools spend on finding more
        wanted: Dict[str, list] = {}
        for row in self._selected():
            for tool in _csv(row["tools"]):
                wanted.setdefault(tool, []).append(row["name"])
        self._floor = self.client.remaining // 2
        try:
            for tool in sorted(wanted, key=lambda t: TOOL_ORDER.index(t) if t in TOOL_ORDER else len(TOOL_ORDER)):
                self._run_tool(tool, wanted[tool])
        finally:
            self._floor = 0
        self._checks(number)
        return before != (len(self._tested), len(self._tools_done), len(self.surface.requests))

    def _selected(self) -> list:
        """The skills that apply and that the hunt may follow by itself."""
        rows = self.surface.select()
        for row in rows:
            self._ran.setdefault(row["name"], set())
        return [r for r in rows if r["mode"] == "auto"]

    def _checks(self, number: int) -> None:
        self._meet()
        plan: Dict[tuple, set] = {}
        who: Dict[str, set] = {}
        known = registry.load()
        for row in self._selected():
            for cid in _csv(row["checks"]):
                check = known.get(cid)
                if check is None or not self._may(check.info):
                    continue
                who.setdefault(cid, set()).add(row["name"])
                for key in row["keys"]:
                    if (cid, key) not in self._tested:
                        plan.setdefault(key, set()).add(cid)
        self._scan(plan, who, f"Round {number}")

    def _may(self, info) -> bool:
        """Checks this run may use; the others are held once, by name."""
        closed = set(self.guard.rules.deny_checks)
        if closed & ({info.id.lower()} | {t.lower() for t in info.tags}):
            return False
        if info.risk in self.session.allow_risk and not (info.risk == "state_changing" and self.guard.is_auto()):
            if info.needs_oob and not self.session.oob.enabled:
                self.result.not_tested.append(f"{info.id}: needs an out-of-band server")
                return False
            return True
        self.guard.hold(f"Check {info.id}: {info.title}", f"risk class {info.risk} is yours to start", risk=info.risk)
        return False

    def _run_tool(self, name: str, skills: list) -> None:
        surface, go = self.surface, lambda *a, **k: self._tool(*a, skills=tuple(skills), **k)   # noqa: E731
        origins = [o for o in surface.origins() if not self._closed(o)][:10]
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
            for url in self._new(name, self._reads(surface.requests_with("has:params")), 5):
                quota = self._share(0.03)
                go(name, f"Look for hidden parameters of {_path(url)}", quota, urls=[url], url=url, max_requests=quota)
        elif name == "history":
            for host in dict.fromkeys(r.removeprefix("*.") for r in self.session.scope.include[:5]):
                if re.fullmatch(r"[\d.]+|.*:.*|[^.]+", host):
                    continue                         # an address or a local name has no archive
                if go(name, f"Read archived addresses of {host}", 1, domain=host, limit=5000) is not None:
                    surface.given.add("has:archive-urls")
        elif name == "ports":
            return                                   # goes beyond the scope's port list: the operator's to run
        elif name == "subs":
            return                                   # done in recon for every wildcard rule
        elif name == "tls":
            hosts = self._new(name, (o.split("/")[2] for o in origins if o.startswith("https:")), 10)
            if hosts:
                go(name, f"Read the TLS configuration of {len(hosts)} host(s)", 25 * len(hosts), urls=[f"https://{h}/" for h in hosts], hosts=hosts)
        elif name in ("graphql", "mcp", "grpc"):
            hits = surface.requests_with(f"has:{name}")
            for url in list(dict.fromkeys([*(r.url.split("?")[0] for r in hits), *surface.origins_with(f"has:{name}")]))[:2]:
                # These speak POST even to read, and Auto sends GET and HEAD only.
                go(name, f"Review the {name} endpoint {_path(url)} (sends POST)", 0.06, risk="state_changing", urls=[url], url=url)
        elif name == "apitest":
            for req in surface.requests_with("has:openapi")[:5]:
                self._openapi(req, skills)
        elif name == "browser":
            from ..active.cdp import find_browser
            if not self.opt.browser or not _quiet(find_browser):
                self.guard.hold("Browser tests", "no Chrome, Chromium or Edge was found, or it was switched off", skills=list(skills))
                return
            fresh = self._new(name, origins, 5)
            if fresh:
                go(name, f"Open {len(fresh)} host(s) in the browser", 0.08, urls=fresh, url=fresh, mode="crawl")
            pages = self._new("domxss", self._reads(surface.requests_with("has:html")) or origins[:5], 10)
            if pages:
                go(name, f"Prove DOM XSS in the browser on {len(pages)} page(s)", 0.10, urls=pages, url=pages, mode="domxss")
        elif name == "templates":
            if self.opt.nuclei_dir:
                fresh = self._new(name, origins, 10)
                if fresh:
                    go(name, f"Run local nuclei templates on {len(fresh)} host(s)", 0.15, urls=fresh, url=fresh,
                       dir=self.opt.nuclei_dir, severity="medium,high,critical", max_templates=300)
        elif name == "ports":
            if "intrusive" in self.session.allow_risk:
                hosts = self._new(name, (urlsplit(o).hostname for o in origins), 10)
                if hosts:
                    go(name, f"Check service ports of {len(hosts)} host(s)", 0.05, risk="intrusive",
                       urls=[o for o in origins if urlsplit(o).hostname in hosts], hosts=hosts)
            else:
                self.guard.hold("Service port check", "risk class intrusive is yours to start", skills=list(skills))
        elif name == "authz":
            self._authz(skills)
        elif name in OPERATOR_TOOLS:
            self.guard.hold(f"Tool {name}", "needs your data or a write: yours to start", skills=list(skills))

    def _closed(self, url: str) -> bool:
        """Nothing may be sent there, or its robots.txt is not read (in a dry run nothing is)."""
        return bool(self.guard.refuses(url)) or not (self.opt.dry_run or self.client.allows(url))

    def _reads(self, reqs: Iterable[Req]) -> list:
        """Addresses a tool may be pointed at: plain reads, no log-out or delete link, the promising ones first."""
        from ..active.tools.crawl import dangerous
        urls = [r.url for r in reqs if r.method == "GET" and not dangerous(r.url) and not self._closed(r.url)]
        return sorted(dict.fromkeys(urls), key=lambda u: -_value(u))

    def _openapi(self, req: Req, skills: list) -> None:
        if ("spec", req.url) in self._tools_done or not self._reads([req]):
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
        urls = self._new("authz", self._reads(list(self.surface.requests.values())), 150)
        if urls:
            marks: list = []
            own = [u for u in urls if _OWN_PAGE.search(urlsplit(u).path)][:3]
            if own:
                self._step(f"Learn what is yours from {len(own)} page(s) about your account", lambda: marks.extend(self._marks(own)),
                           why="Reads them as both accounts: what only the first one sees marks its data.",
                           requests=2 * len(own), urls=own, skills=tuple(skills))
            self._tool("authz", f"Replay {len(urls)} reads as your second account", 0.25, urls=urls[:50], skills=tuple(skills),
                       requests="\n".join(urls), owner_ids=marks, max_requests=self._share(0.25))

    def _marks(self, urls: list) -> list:
        """E-mail addresses, uuids and long ids that account A's own pages show and account B's do not."""
        other = next(iter(self.session.identities.values()))
        mine, theirs = set(), set()
        for url in urls:
            mine |= set(_MARK.findall(self.client.send(Req(url)).body[:200_000]))
            theirs |= set(_MARK.findall(self.client.send(Req(url, headers=dict(other)), identity=False).body[:200_000]))
        return sorted(mine - theirs)[:20]

    # ── checks ───────────────────────────────────────────────────────────────
    def _scan(self, plan: Dict[tuple, set], who: Dict[str, set], label: str) -> None:
        """One step per group of requests that get the same checks; host checks once per origin."""
        from ..active.tools.crawl import dangerous
        known = registry.load()
        uses = {r["name"]: set(_csv(r["checks"])) for r in self._index()} if who else {}
        by_host: Dict[tuple, dict] = {}              # (origin, risk) -> check id -> what it settles
        groups: Dict[tuple, list] = {}
        for key, ids in plan.items():
            req = self.surface.requests.get(key)
            if req is None or self._closed(req.url):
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
            base = origin_of(req.url)
            host_ids = {c for c in ids if known[c].info.scope == "host"}
            for cid in host_ids:
                if (cid, base) not in self._tested:
                    by_host.setdefault((base, known[cid].info.risk), {}).setdefault(cid, {(cid, base)}).add((cid, key))
                else:
                    self._tested.add((cid, key))
            # By risk, and writes apart: a no, or a switch to Auto, must stop those and only those.
            for risk in ("safe", "intrusive", "state_changing"):
                part = tuple(sorted(c for c in ids - host_ids if known[c].info.risk == risk))
                if part:
                    groups.setdefault((part, req.state_changing), []).append((key, req))
        merged: Dict[tuple, list] = {}
        for (base, _), settled in by_host.items():
            merged.setdefault(tuple(sorted(settled)), []).append((set().union(*settled.values()), Req(base)))
        jobs = [(ids, False, rows) for ids, rows in merged.items()]
        jobs += [(ids, writes, [({(c, key) for c in ids}, req) for key, req in rows]) for (ids, writes), rows in groups.items()]
        worst = {cid: RANK[c.info.severity] for cid, c in known.items()}
        jobs.sort(key=lambda j: (known[j[0][0]].info.risk != "safe", -max(_value(r.url) for _, r in j[2]), min(worst[c] for c in j[0])))
        for at, (ids, writes, rows) in enumerate(jobs):
            rows = [r for r in rows if not self._closed(r[1].url)]       # one host paused meanwhile must not close the others
            if not rows:
                continue
            rows.sort(key=lambda kr: -_value(kr[1].url))
            names = tuple(sorted({n for cid in ids for n in who.get(cid, ())}))
            risk = "state_changing" if writes else known[ids[0]].info.risk
            reqs = [r for _, r in rows]
            tags = {t for c in ids for t in known[c].info.tags}
            marks = set().union(*(m for m, _ in rows))
            self._tested |= marks

            def work(ids=ids, reqs=reqs):
                return Scanner(self.session, ScanOptions(checks=ids, workers=self.opt.workers, oob_wait=self.opt.oob_wait)).run(reqs)

            def take(report, ids=ids, names=names, marks=marks):
                if not hasattr(report, "signals"):
                    return
                self._findings += report.findings
                for signal in report.signals:
                    self._signals.setdefault((signal.get("kind"), urlsplit(signal.get("url", "")).netloc, signal.get("location")), signal)
                self.result.errors += report.errors[:50]
                self.result.not_tested += report.skipped[:50]
                for name in names:
                    self._ran.setdefault(name, set()).update(uses.get(name, set()) & set(ids))
                if report.stopped:                   # cut short: not tested, so it is offered again or reported
                    self._tested.difference_update(marks)
            shown = ", ".join(ids[:6]) + (f" and {len(ids) - 6} more" if len(ids) > 6 else "")
            title = f"{label}: {shown} on {len(reqs)} request(s)"
            try:
                self._step(title, work, urls=[r.url for r in reqs], risk=risk, checks=ids, tags=tags, skills=names,
                           requests=self.client.remaining, take=take)
            except StopScan as exc:
                self.result.not_tested.append(f"{title}: not finished, {exc}"[:400])
                if jobs[at + 1:]:
                    self.result.not_tested.append(f"{label}: {len(jobs) - at - 1} more step(s) were not reached")
                raise

    @staticmethod
    def _index() -> list:
        from ..claude import skills
        return skills.index()

    def _sweep(self) -> None:
        """Whatever the run may use, on every request it has not been used on."""
        self._meet()
        infos = [c.info for c in registry.load().values() if self._may(c.info)]
        for label, severe in (("Sweep", True), ("Sweep, lesser checks", False)):      # the budget may end in between
            ids = [i.id for i in infos if (RANK[i.severity] <= 1 or i.id == "exposure.files") is severe]
            self._scan({key: left for key in list(self.surface.requests)
                        if (left := {cid for cid in ids if (cid, key) not in self._tested})}, {}, label)

    # ── proof ────────────────────────────────────────────────────────────────
    def _prove(self) -> None:
        """Each finding is run again from a fresh baseline, by its check alone, before it is called proven."""
        from ..active import proof
        worst = RANK.get(self.opt.min_verify, 3)
        known, todo = registry.load(), []
        for finding in merge_findings(self._findings):
            if RANK[finding.severity] > worst:
                continue
            try:
                cap = proof.capsule(finding)
            except ValueError:
                continue
            self.result.capsules.append(cap)
            if finding.check_id in known:
                todo.append((finding, cap, known[finding.check_id].info))
        todo.sort(key=lambda t: t[2].scope == "host")        # a host check costs ten times as much: it must not starve the rest
        for finding, cap, info in todo:
            def take(verdict, finding=finding):
                if isinstance(verdict, proof.Verdict):
                    self._proof[finding.key()] = {"verdict": verdict.verdict, "reason": verdict.reason, "rounds": len(verdict.rounds)}
            self._step(f"Prove again: {finding.title}", lambda cap=cap: proof.verify(self.session, cap), urls=[finding.url],
                       risk=info.risk, checks=(finding.check_id,), tags=info.tags, requests=self.client.remaining, take=take)

    def _finish(self) -> None:
        from ..active.tools.chains import suggest
        res, merged = self.result, merge_findings(self._findings)
        order = {"reproduced": 0, None: 1, "cannot_confirm": 1, "not_reproduced": 2}
        merged.sort(key=lambda f: (order.get(self._proof.get(f.key(), {}).get("verdict"), 1), f.rank))
        for f in merged:
            row = f.to_dict()
            row["proof"] = self._proof.get(f.key()) or {"verdict": "not_run", "reason": "found by a tool or not reached: confirm by hand"}
            res.findings.append(row)
        res.signals = list(self._signals.values())[:500]
        try:
            kept = [f for f in merged if self._proof.get(f.key(), {}).get("verdict") != "not_reproduced"]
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
