"""The hunt: recon, skills, checks, replay, chains, until nothing new turns up or a limit is reached.

    rules  ->  robots.txt  ->  recon (subdomains, fingerprint, crawl)
           ->  [ facts select skills  ->  their checks on the requests they fit  ->  their tools  ->  checks on what is new ]  x rounds
           ->  the two-account replay judged again where evidence came later  ->  hosts named on the way, when in scope
           ->  one scan with the other allowed checks over all requests, breadth first  ->  the long list of parameter names  ->  the rest
           ->  every finding is proved again from scratch  ->  chain suggestions  ->  what is left for the operator

Each line is made of *steps*. A step is offered to the guard: Auto lets it through, holds it or refuses it;
Manual asks the operator through ``ask(step) -> "yes" | "no" | "stop"``. No step sends anything before that.
Results are candidates. Nothing is ever submitted or published from here.

An origin that turns up during the run gets no request before its robots.txt was read. A tenth of the budget, and
in Auto of the time, is kept for proving. When Auto's time is over the run ends; it does not wait for answers.

A request goes from one stage to the next whole: method, headers and body, not only its address. An endpoint counts as
tested by a check only when the check had an answer to work on; the rest is listed in ``coverage`` with the reason.

``dry_run`` walks the same way without sending: it shows the limits and the first steps.

With a ``Saved`` folder everything done so far is written down before each step, and findings and finished tests as they
come. A resumed run walks the same way again from the start: what is done is known and skipped, only each robots.txt is
read anew. That works because work counts as done in the saved state only when all of it ended (``_claim``, ``_entire``).
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
from collections import Counter
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, replace
from itertools import islice
from typing import TYPE_CHECKING, Callable, Dict, Iterable, List, Optional
from urllib.parse import urljoin, urlsplit

from ..active import registry
from ..active.coverage import HOST, REQUEST, TESTED, place
from ..active.gqlread import graphql_path, not_a_read
from ..active.engine import RARE, PassiveObserver, ScanOptions, Scanner, group_signal, merge_findings, origin_of, request_key
from ..active.http import Req, StopScan, is_credential
from ..active.model import Finding, insertion_points
from ..active.session import Session, coerce_params, signed_out
from ..analysis import clean, family, priority
from ..scope import canonical_url, origin
from . import follow, nextsteps
from .guard import AUTO, Guard, mask
from .report import serious
from .rules import GRAPHQL
from .surface import Surface, is_description, own_headers

if TYPE_CHECKING:
    from .saved import Saved

RESERVE = 0.10                  # share of the budget and of Auto's time kept for proving findings again
ROBOTS_HOPS = 5                 # redirects followed to a robots.txt (RFC 9309)
MAX_LATER = 2000                # addresses remembered per origin whose robots.txt is not read yet
MAX_ORIGINS, MAX_ROUNDS = 40, 4
RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
# Tools a skill may name that change data or need something only the operator has.
OPERATOR_TOOLS = {"race": "state_changing", "h2race": "state_changing", "upload": "state_changing", "stored": "state_changing",
                  "llm": "state_changing", "oob-listen": "safe", "contract": "safe", "mobile": "safe", "routes": "safe"}

WATCHED = frozenset({"browser", "fingerprint"})     # tools whose requests are ordinary visits, not guesses
NOTICED = frozenset({"jsrecon", "discover", "params"})     # their answers only tell of API descriptions and hosts
MAX_NAMED = 30                  # hosts taken over from certificates, scripts and headers
MAX_SPECS = 10                  # API descriptions tested in one run
LEAST_PARAMS = 20               # the search for hidden parameters takes no smaller budget
MAX_ENDPOINTS = 300             # listed per kind: never probed, tried as one account only
MAX_FOLLOWED = 30               # further reads in one go (``follow``), three goes a round
MAX_BETTER = 3                  # requests that may take the place of a refused one, per endpoint
VISITOR_PAGES = 20              # pages looked at without the session, for what only a visitor is shown
MAX_WHOSE = 10                  # reads on which names such as user_id are tried, per round
# Somebody else got account A's answer, and what shows whose it is may have turned up later.
UNDECIDED = frozenset({"same-content", "reduced-view"})
NO_USE = {401: "the session is not accepted there", 403: "access is refused", 404: "nothing is there", 405: "another method is needed",
          400: "the request is not complete", 422: "the request is not complete"}
# What feeds the others first, then what finds most per request, then the guesses.
_OWN_PAGE = re.compile(r"/(?:me|self|whoami|profile|my-?profile|account|my-?account|user-?info|current-?user|session|settings)/?$", re.I)
_ORDINARY_API = re.compile(r"GraphQL|Swagger|ReDoc|OpenAPI|documentation|WordPress REST", re.I)      # no debug routes
_MARK = re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,4}|\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b|(?<![\w.])\d{6,19}(?![\w.])", re.I)
# The replay comes after the API description: lists and objects in one batch are judged together.
TOOL_ORDER = ("history", "jsrecon", "apitest", "authz", "graphql", "mcp", "grpc", "browser", "params", "discover")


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
    next_steps: list = field(default_factory=list)          # what was held, as commands for the operator (``nextsteps``)
    steps: list = field(default_factory=list)
    capsules: list = field(default_factory=list)
    facts: list = field(default_factory=list)
    origins: list = field(default_factory=list)
    named_hosts: list = field(default_factory=list)         # origin, source: taken over from an answer, in scope
    coverage: dict = field(default_factory=dict)            # requests, checks, pairs, tested, gaps
    endpoints: dict = field(default_factory=dict)           # found, accounts, never_probed, one_account (each with its total)
    not_tested: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    stopped: str = ""
    paused: bool = False                                    # a question got no answer: the run waits to be resumed
    mode: str = "manual"
    requests_sent: int = 0
    elapsed_s: float = 0.0

    def to_dict(self) -> dict:
        return asdict(self)


class Unanswered(StopScan):
    """Nobody answered a question: the run ends where it is, and can go on later."""


class Hunt:
    """``saved``: the folder that keeps the run; when it holds an earlier part, the run goes on from there.
    ``known``: coverage of earlier runs, whose clean tests are not sent again."""

    def __init__(self, session: Session, guard: Guard, ask: Callable[[Step], str], options: Optional[Options] = None,
                 clock=time.monotonic, *, saved: "Optional[Saved]" = None, known=None):
        self.session, self.guard, self.ask, self.opt = session, guard, ask, options or Options()
        self.client, self.surface, self.result = session.client, Surface(), HuntResult(mode=guard.snapshot()["mode"])
        self._clock = clock
        self._findings: list = []
        self._signals: dict = {}
        self._proof: Dict[tuple, dict] = {}         # finding key -> verdict (a check's own detail may hold a "proof" too)
        self._tested: set = set()                   # (check id, request key)
        self._why: Dict[tuple, str] = {}            # (check id, request key) offered but not tested -> why
        self._tries: Dict[tuple, int] = {}          # the same, without an answer: how often
        self._engine_coverage = None                # raven.active.coverage.Coverage of all scans, merged
        self._status: Dict[tuple, int] = {}         # request key -> first answer to the unchanged request
        self._worked: set = set()                   # requests that were answered at some time (kept with ``known`` only)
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
        self._ledger = _ledger()
        self._marks: set = set()                    # what only account A's own pages show
        self._replays: Dict[tuple, dict] = {}       # request key -> how the two-account replay judged it, and with what
        self._spec_of: Dict[tuple, str] = {}        # finding key -> the API description it came from
        self._asked: Dict[str, list] = {}           # address read as account A -> [status, answered without any data]
        self._by_script: Dict[str, list] = {}       # address without query -> header names that scripts send there
        self._id_words: set = set()                 # field names of scripts that say whose data is wanted
        self._better: Counter = Counter()           # request key -> how often a refused request was replaced
        self._form_at: Dict[str, str] = {}          # address of a form -> the page it stands on
        self._hide: Callable = lambda value: value  # takes session values out of what is written down
        self.saved, self._earlier = None if self.opt.dry_run else saved, known
        self._half = None                           # what the earlier part of a resumed run had finished: coverage
        self._claims: list = []                     # (set, items added for work that is not finished yet)
        self._refused: set = set()                  # origins whose robots.txt the operator did not want read
        self._round_at, self._before, self._started = 1, 0.0, clock()
        self._others = guard.requests - self.client.sent      # requests of the same guard that are not this run's
        self._sent_before = 0                       # requests of its earlier parts
        self.signed_out = ""                        # why the session looks ended, when that was asked
        self._top = float("inf")                    # the request limit of a run whose rules were tightened meanwhile
        self._rules, self._reserve = guard.rules, 0.0
        logins = [session.login, *(getattr(i, "login", None) for i in session.identities.values())]
        self._login = {origin_of(s.url) for login in logins if (r := getattr(login, "recipe", None)) for s in (*r.steps, r.check) if s}

    # ── running ──────────────────────────────────────────────────────────────
    def run(self, targets: Iterable[str] = (), seeds: Iterable[Req] = ()) -> HuntResult:
        targets, seeds = list(targets), list(seeds)
        self._started = self._clock()
        if self.saved:
            from . import saved
            self.saved.hide = saved.secrets_of(self.session, seeds)
            saved.load(self, self.saved, seeds)
        self.client.gate, before = self._gate, self.client.gate
        self._in_scope, self.client._allows = self.client._allows, self._allowed
        self.client.observers += [self.guard.after, self._first_answer]
        self.client.record, self.client.ended, self.client.vet = self.guard.after, self.guard.ended, self.guard.vet
        self.client.rate = min(self.client.rate, self.guard.rules.rate)
        self.client.total_rate = True
        begun, self._reserve = self.client.sent, RESERVE
        from . import saved as keep
        self._hide = keep.secrets_of(self.session, seeds)
        self.surface.identity(self.client, self.session.identities)
        if any(r.startswith("*.") for r in self.session.scope.include):
            self.surface.given.add("has:wildcard-scope")
        try:
            self.client.max_requests = self._limit - int((self._limit - begun) * RESERVE)
            self._keep_time = self.guard.rules.max_minutes * 60 * RESERVE
            if self._limit <= begun:                 # a resumed run that had used it up: no question is worth asking
                raise StopScan(f"request budget reached ({self.guard.rules.max_requests})")
            self._hunt(targets, seeds)
        except StopScan as exc:
            self.result.stopped, self.result.paused = str(exc) or "stopped", isinstance(exc, Unanswered)
        except KeyboardInterrupt:
            self.client.stop.set()
            self.result.stopped = "interrupted"
        except Exception as exc:                     # what was found until here must survive
            self.result.stopped = f"internal error: {type(exc).__name__}: {exc}"[:300]
            self.result.errors.append(self.result.stopped)
        try:
            self._reserve, self._keep_time, self._top = 0.0, 0.0, self._limit if self._top < float("inf") else self._top
            self.client.max_requests = self._limit
            if not self.opt.dry_run and not self._over():
                self._judge_again()                  # when the run ended before it got there
                self._still_signed_in()
                self._prove()
        except StopScan as exc:
            self.result.stopped, self.result.paused = self.result.stopped or str(exc) or "stopped", self.result.paused or isinstance(exc, Unanswered)
        except KeyboardInterrupt:
            self.client.stop.set()
            self.result.stopped = "interrupted"
        finally:
            self.client.observers.remove(self.guard.after)
            self.client.observers.remove(self._first_answer)
            self.client.record, self.client.ended, self.client.vet = None, lambda: "", None
            self.client.gate, self.client._allows = before, self._in_scope
        self._save()
        self._finish()
        self.result.elapsed_s = round(self._elapsed(), 1)
        if self.saved:
            self.result.errors += [self.saved.problem] if self.saved.problem else []
        return self.result

    @property
    def coverage(self):
        """The scanner's table of everything it tested in this run (``raven.active.coverage``), None without a scan."""
        return self._engine_coverage

    def _elapsed(self) -> float:
        return self._before + self._clock() - self._started

    # ── what is kept ─────────────────────────────────────────────────────────
    def _claim(self, marks: set, items: Iterable) -> list:
        """Add ``items`` to ``marks`` (done, seen, met) so that nothing starts them twice. The saved state leaves them out
        until the ``_entire`` block around the claim has ended: a run that is killed or stopped in it does them again."""
        new = [i for i in dict.fromkeys(items) if i not in marks]
        marks.update(new)
        self._claims.append((marks, frozenset(new)))
        return new

    @contextmanager
    def _entire(self):
        at = len(self._claims)
        yield
        del self._claims[at:]                        # not after an exception: then the work is not finished

    def _kept(self, marks: set) -> set:
        open_ = [items for where, items in self._claims if where is marks]
        return marks.difference(*open_) if open_ else marks

    def _save(self) -> None:
        if self.saved:
            from . import saved
            self.saved.state(saved.dump(self))

    def _found(self, findings: Iterable[Finding]) -> None:
        for f in findings:
            self._findings.append(f)
            if self.saved:
                self.saved.finding(f)

    # ── limits that change while it runs ─────────────────────────────────────
    def _listen(self) -> None:
        """Take over stricter limits: from the folder (another terminal), or set in the guard (the app)."""
        for change, error in self.saved.orders(self._clock()) if self.saved else ():
            try:
                if error:
                    raise ValueError(error)
                self.guard.tighten(**change)
                self.session.log("limits tightened: " + clean(json.dumps(change), 300))
            except ValueError as exc:
                self.session.log(f"limits not changed: {clean(exc, 300)}")
        rules = self.guard.rules
        if rules is self._rules:
            return
        self._rules = rules
        self.client.rate = min(self.client.rate, rules.rate)
        self._keep_time = min(self._keep_time, rules.max_minutes * 60 * RESERVE)
        left = max(0, rules.max_requests - self.guard.requests)
        if self.client.sent + left < self._limit:
            self._limit = self.client.sent + left
            self._top = self._limit - int(left * self._reserve)
            self.client.max_requests = min(self.client.max_requests, self._top)

    def _gate(self, host: str) -> None:
        """Asked just before each request."""
        self._listen()
        if self._late():
            raise StopScan("time limit reached: the rest is for proving the findings")
        self.guard.before(host)
        if self.saved:
            self.saved.spent(self.guard)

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
        if not start and not self._met and not (self.opt.subdomains and any(r.startswith("*.") for r in self.session.scope.include)):
            raise StopScan("no target: name a URL, or a host without a wildcard")
        self._recon(start)
        for number in range(self._round_at, min(self.opt.max_rounds, MAX_ROUNDS) + 1):
            self._round_at = number
            if not self._round(number):
                break
        self._judge_again()
        if self.opt.sweep:
            self._sweep(only_serious=True)
        self._long_lists()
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
            self._add(req)
            out.append(origin_of(req.url))
        if not out and (targets or seeds):           # never test something else instead
            if self._met:                            # a resumed run whose start pages are closed now has others
                return []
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
        self._save()
        self._listen()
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
            if answer == "later":
                self._ended = True
                self._log(step, "waiting", "nobody answered")
                raise Unanswered("paused: nobody answered" + (", it can be resumed" if self.saved else ""))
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
            self.client.max_requests, self.session.allow_risk = min(stop_at, self._top), risks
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
    def _watching(self, observer=None):
        """Recon answers become facts; answers to probes do not."""
        observer = observer or self._saw
        self.client.observers.append(observer)
        try:
            yield
        finally:
            self.client.observers.remove(observer)

    def _saw(self, req: Req, resp) -> None:
        """An answer of recon, given to account A (to a visitor when there is no session)."""
        self.surface.observe(req, resp)
        if not resp.ok or req.method != "GET":
            return
        if len(self._asked) < 5000:
            self._asked[req.url] = [resp.status, bool(200 <= resp.status < 300 and follow.empty(resp.body))]
        if self._ledger is not None and "has:session" in self.surface.given and not is_description(resp.body):       # its examples are nobody's
            self._ledger.learn(follow.MINE, req, resp)

    def _first_answer(self, req: Req, resp) -> None:
        """What the endpoint said to the request itself, before any check changed it."""
        if not resp.ok or req.state_changing:
            return
        key = request_key(req)
        known, good = self.surface.requests.get(key), 200 <= resp.status < 300
        if good and self._earlier is not None and len(self._worked) < 5000:
            self._worked.add(key)
        if known is None or known.url != req.url or not own_headers(req) >= own_headers(known) or key in self._status and not good:
            return
        if good and not 200 <= self._status.get(key, 0) < 300:
            self._debug_route(req, resp)
        self._status[key] = resp.status

    def _debug_route(self, req: Req, resp) -> None:
        """A debug or management address that answers with data. The page of a single page app answers everywhere and says nothing."""
        from ..analyzers.debug_endpoints import analyze_debug_endpoints
        for x in analyze_debug_endpoints({"url": req.url, "status": resp.status, "headers": dict(resp.headers), "body": resp.body[:20_000]}):
            if x.severity in ("medium", "high") and not _ORDINARY_API.search(x.title) and not (resp.is_html and x.kind.endswith("debug-path")):
                self._signal({**x.to_dict(), "url": req.url, "count": 1})

    def _signal(self, row: dict) -> None:
        group_signal(self._signals, row)

    def _add(self, req: Req, better: bool = False) -> bool:
        """Into the surface. A request that says more than the one tested before is tested again, and so is one for another
        object of an endpoint whose object was refused or is gone. ``better``: known to be answered."""
        key = request_key(req)
        old = self.surface.requests.get(key)
        if old is not None and not req.state_changing and old.url != req.url and self._better[key] < MAX_BETTER:
            status = self._status.get(key) or self._asked.get(old.url, [0])[0]
            better = status in NO_USE if not better else not 200 <= status < 300 or self._asked.get(old.url, [0, False])[1]
            self._better[key] += better
        else:                                        # a write from a script, then the same one with a real id from a description
            better = old is not None and req.state_changing and req != old and follow.sampled(old) and not follow.sampled(req)
        new = self.surface.add(req, better)
        if new and self.surface.richer:
            keys, self.surface.richer = self.surface.richer, set()
            self._tested.difference_update([pair for pair in self._tested if pair[1] in keys])
            for key in keys:
                self._status.pop(key, None)
            if self._half is not None:
                wheres = {place(key, "", "")[:3] for key in keys}
                for where in [w for w in self._half.places if w[:3] in wheres]:
                    del self._half.places[where]
        return new

    def _tool(self, name: str, title: str, quota: int, urls=(), skills=(), risk="safe", **params):
        """One run of an engine tool, once per parameter set."""
        quota = min(self._share(quota), self.client.remaining - self._floor)
        if quota < 1:
            self.result.not_tested.append(f"{title}: left out, the rest of the budget is for the checks")
            return None
        key = (name, hashlib.sha256(repr(sorted((k, v) for k, v in params.items() if k != "max_requests")).encode("utf-8", "replace")).hexdigest())
        if key in self._tools_done:
            return None
        module = registry.tools().get(name)
        if module is None:
            return None

        def work():
            if name not in WATCHED | NOTICED:
                return module.run(self.session, coerce_params(module, params))
            with self._watching(self.surface.notice if name in NOTICED else None):
                return module.run(self.session, coerce_params(module, params))

        def take(out):
            self._found(out.findings)
            if out.findings and name == "apitest":
                self._spec_of.update((f.key(), params["spec"]) for f in out.findings)
            self._named(out.hosts, f"the {name} tool")
            for req in self._whole(out):
                if not self.guard.refuses(req.url):
                    self._add(req)
            self._gaps(name, out.data if isinstance(out.data, dict) else {})
            if name == "jsrecon":
                self._from_scripts(out.data.get("endpoints") or ())
            other_method = self._other_method(out)
            for url in out.urls[:3000]:
                try:
                    url = canonical_url(str(url))
                except (ValueError, UnicodeError):
                    continue
                if not self.guard.refuses(url) and url not in other_method:
                    self._add(Req(url))
            for skill in skills:
                self._ran.setdefault(skill, set()).add(name)
        with self._entire():
            self._claim(self._tools_done, [key])
            return self._step(title, work, urls=urls, requests=quota, skills=skills, risk=risk, tags=(name,), why=module.HELP, take=take)

    def _from_scripts(self, endpoints: Iterable[dict]) -> None:
        """Names that scripts send: headers of reads, and fields such as ``account_id`` of any call."""
        for e in endpoints:
            if set(e.get("methods") or ()) <= {"GET", "HEAD"} and len(self._by_script) < 500 and e.get("headers"):
                self._by_script[str(e["url"]).partition("?")[0]] = [h for h in e["headers"][:20] if not is_credential(h)]
            bodies = [b.get("value") for b in (e.get("body") or {}).values() if isinstance(b, dict)]
            self._id_words.update(list(dict.fromkeys([*(e.get("params") or ()), *(k for b in bodies if isinstance(b, dict) for k in b)]))[:100]
                                  if len(self._id_words) < 1000 else ())

    @staticmethod
    def _whole(out) -> list:
        """Complete requests a tool hands on: a field of its own, or the valid ones of an API test."""
        reqs = [r for r in getattr(out, "requests", None) or () if isinstance(r, Req)]
        for row in (out.data.get("seeds") if isinstance(out.data, dict) else None) or ():
            if isinstance(row, dict) and isinstance(row.get("url"), str):
                headers = {k: v for k, v in (row.get("headers") or {}).items() if not is_credential(k)}
                reqs.append(Req(row["url"], row.get("method") or "GET", headers, row.get("body") or ""))
        return reqs[:3000]

    def _other_method(self, out) -> set:
        """Routes ``discover`` knows from their ``Allow`` header only: a GET says nothing about them."""
        found = out.data.get("found") if isinstance(out.data, dict) else None
        rows = [h for h in found or () if isinstance(h, dict) and h.get("method") == "OPTIONS" and "GET" not in str(h.get("allow")).upper()]
        for h in rows[:50]:
            self.guard.hold(f"{clean(h.get('allow') or 'POST', 60)} {_path(h['url'])}", "a route that does not answer GET: its body is for you to fill in",
                            urls=[h["url"]], risk="state_changing")
        return {h["url"] for h in rows}

    def _gaps(self, name: str, data: dict) -> None:
        """What a tool itself says it did not test."""
        notes = [f"two-account replay: {w}" for w in data.get("warnings") or ()] if name == "authz" else []
        if name == "apitest":
            left: Dict[str, list] = {}
            for row in data.get("operations") or ():
                if row.get("reason") or row.get("status") != "tested":
                    left.setdefault(row.get("reason") or row.get("status"), []).append(row["operation"])
            notes = [f"API description, {len(ops)} operation(s), e.g. {ops[0]}: {why}" for why, ops in left.items()]
        self.result.not_tested += [clean(n, 400) for n in notes[:30]]

    def _named(self, hosts: Iterable[str], source: str) -> None:
        """Hosts that an answer named. Only those the scope already allows are visited, like any origin that turns up:
        robots.txt first, no session unless the operator named the host."""
        ports = self.session.scope.ports
        for host in list(hosts)[:500]:
            bare = "://" not in host
            urls = [host] if not bare else ["https://%s/"] if 443 in ports else [f"http://%s:{p}/" for p in ports[:3]]
            for url in urls:
                try:
                    base = origin_of(canonical_url(url % host if bare else url))
                except (ValueError, UnicodeError):
                    continue
                name = urlsplit(base).hostname
                if not self._in_scope(base) or base in self._met or base in self._later \
                        or bare and any(urlsplit(o).hostname == name for o in (*self._met, *self._later)):
                    continue
                if len(self.result.named_hosts) >= MAX_NAMED:
                    self.result.not_tested.append(f"{base}: named by {source}, but {MAX_NAMED} such hosts were taken already"[:400])
                    return
                self.result.named_hosts.append({"origin": base, "source": clean(source, 200)})
                self._later.setdefault(base, [])

    def _new(self, name: str, items: Iterable, limit: int) -> list:
        """The first ``limit`` of ``items`` that this tool was not given before."""
        seen = self._seen.setdefault(name, set())
        mark = lambda i: _digest(i) if isinstance(i, Req) else i  # noqa: E731
        out = [i for i in dict.fromkeys(items) if mark(i) not in seen][:limit]
        self._claim(seen, map(mark, out))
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
        read = self.result.steps[before]["state"] not in ("declined", "refused", "held")
        if not read:
            self._refused.update(todo)
        return read

    def _recon(self, start: list) -> None:
        start += [o for o in sorted(self._met - self._refused) if o not in start]      # a resumed run reads them all again
        if not self._robots(start):
            raise StopScan("the rules of the target were not read")
        with self._entire():
            self._claim(self._met, start)
            self._look_around(start)
        self._meet()

    def _look_around(self, start: list) -> None:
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
                        self._claim(self._met, fresh)
                        start += fresh
        if not self._visit(start) and not self.opt.dry_run:
            raise StopScan("no host is left to test: robots.txt, the rules or no usable answer")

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
            self._claim(self._met, live)
            self._crawl(live)
            self._as_visitor(live)
        return bool(live)

    def _meet(self) -> None:
        """Origins that turned up meanwhile: robots.txt, then the same recon."""
        for name, where in list(self.surface.names.items()):
            self._named([name], where)
        while not self.opt.dry_run:
            fresh = [o for o in dict.fromkeys([*self.surface.origins(), *list(self._later)])
                     if o not in self._met and self._in_scope(o) and not self.guard.knows_robots(o)][:MAX_ORIGINS - len(self._met)]
            if not fresh:
                return
            with self._entire():
                self._claim(self._met, fresh)
                if not self._robots(fresh):
                    return
                for base in fresh:
                    for url in [base, *self._later.pop(base, ())]:
                        if not self.guard.refuses(url):
                            self._add(Req(url))
                self._visit(fresh)

    def _fingerprint(self, origins: list) -> list:
        module = registry.tools()["fingerprint"]
        have = {row["url"]: row for row in self._tool_data.get("fingerprint", {}).get("results", ()) if row.get("ok")}
        known, origins = [have[o] for o in origins if o in have], [o for o in origins if o not in have]
        if not origins:
            return known

        def work():
            with self._watching():
                return module.run(self.session, {"urls": list(origins)})
        out = self._step(f"Fingerprint {len(origins)} host(s)", work, urls=origins, requests=self._share(12 * len(origins)),
                         why="Technology, protection in front, error pages.")
        rows = list(((out.data if out is not None else None) or {}).get("results", []))
        self.surface.technologies(rows)
        self._tool_data.setdefault("fingerprint", {"results": []})["results"] += rows
        return known + (rows or [{"ok": True, "final_url": o, "url": o} for o in origins])

    def _crawl(self, origins: list) -> None:
        from ..active.tools.crawl import crawl
        origins = [o for o in origins if ("crawl", o) not in self._tools_done and not self.guard.refuses(o)]
        if not origins:
            return
        self._claim(self._tools_done, [("crawl", o) for o in origins])
        begin = [*origins, *(r.url for r in self.surface.requests.values() if r.method == "GET" and origin_of(r.url) in origins)][:200]

        def work():
            with self._watching():
                return crawl(self.session, begin, max_pages=self.opt.max_pages)
        self._step(f"Crawl {len(origins)} host(s)", work, urls=origins, requests=self._share(0.10 if "crawl" in self._tool_data else 0.25),
                   why="Pages, scripts, forms and parameters. Log-out and delete links are not followed.", take=self._crawled)

    def _as_visitor(self, origins: list) -> None:
        """Signed in, a site no longer shows its sign-up, forgotten-password and landing pages: a short look without the session."""
        from ..active.tools.crawl import crawl
        origins = [o for o in origins if not self._closed(o)]
        if "has:session" not in self.surface.given or not origins or not self._claim(self._tools_done, [("visitor", o) for o in origins]):
            return

        def work():
            with self._watching(self.surface.notice):
                return crawl(replace(self.session, client=_Visitor(self.client), partial=None), origins, max_pages=VISITOR_PAGES, js=False, known_files=False)
        self._step(f"Look at {len(origins)} host(s) as a visitor", work, urls=origins, requests=self._share(2 * VISITOR_PAGES),
                   why="Without your session: pages that are only shown before the sign-in.", take=self._crawled)

    def _crawled(self, res) -> None:
        if not hasattr(res, "requests"):             # stopped before it began
            return
        for req in res.requests:
            if not self.guard.refuses(req.url):
                self._add(req)
        for url, fact in [(f.get("url") or f.get("action"), "has:form") for f in res.forms if isinstance(f, dict)]:
            if url:
                self.surface.origin_fact(url, fact)
        for f in res.forms if len(self._form_at) < 2000 else ():
            self._form_at.setdefault(str(f.get("action")).partition("?")[0], str(f.get("page") or ""))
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
        followed = False
        try:
            for tool in sorted(wanted, key=_turn):
                if not followed and _turn(tool) >= _turn("authz"):       # with what the scripts and descriptions named
                    followed = True
                    self._follow()
                with self._entire():
                    self._run_tool(tool, wanted[tool])
            if not followed:
                self._follow()
        finally:
            self._floor = 0
        self._checks(number)
        return before != (len(self._tested), len(self._tools_done), len(self.surface.requests))

    def _follow(self) -> None:
        """Ask for what the answers so far point at (``follow``): first a list, then an object of it, then what is below."""
        for _ in range(3):
            with self.surface._lock:
                known = list(self.surface.requests.items())
            status = {**{u: s for u, (s, _) in self._asked.items()}, **{r.url: self._status[k] for k, r in known if k in self._status}}
            thin = [u for u, (_, nothing) in self._asked.items() if nothing]
            found = follow.further([r for _, r in known], status, thin, self._by_script, self._ledger) if self._ledger is not None else ()
            have = {k for k, _ in known}                          # an answer that recon saw and did not keep is asked for once more
            fresh = [r for r in dict.fromkeys(found) if self._reads([Req(r.url)]) and (
                r.url not in status or own_headers(r) or status[r.url] < 300 and request_key(r) not in have)]
            with self._entire():
                todo = self._new("follow", fresh, min(MAX_FOLLOWED, max(1, self.client.remaining - self._floor)))
                if not todo:
                    return

                def work(todo=todo):
                    with self._watching():
                        return [(r, self.client.send(r)) for r in todo]
                self._step(f"Ask for {len(todo)} list(s) and object(s) of your account", work, urls=[r.url for r in todo], requests=len(todo),
                           why="Addresses from scripts and descriptions, completed with ids that the answers gave you.", take=self._followed)

    def _followed(self, got) -> None:
        for req, resp in got if isinstance(got, list) else ():
            if not resp.ok or not 200 <= resp.status < 300 or follow.empty(resp.body):
                continue
            if resp.is_json or resp.is_html and self._ledger is not None and any(
                    k.source.startswith(f"GET {urlsplit(req.url).path} ") for k in self._ledger.owned_only(follow.MINE)):
                self._add(req, better=True)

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
            for root in self._new("api roots", [r for r in surface.api_roots() if self._reads([Req(r)])], 3):
                quota = self._share(0.05)
                go(name, f"Look for undocumented API routes below {_path(root)}", quota, urls=[root], url=root, api=True, max_requests=quota)
        elif name == "params":
            # Lists of the account first: what nobody documents (user_id, debug) is most telling there.
            mine = [r.url for r in self._of_the_account()]
            urls = self._one_per_path(sorted(dict.fromkeys([*self._reads(surface.requests_with("has:params")), *mine]), key=lambda u: u not in mine))
            for path in self._new(name, urls, 5):
                url = urls[path]
                quota = max(LEAST_PARAMS, self._share(0.03))
                if self.client.remaining - self._floor < LEAST_PARAMS:
                    self.result.not_tested.append(f"Hidden parameters of {_path(url)}: left out, the rest of the budget is for the checks")
                    continue
                go(name, f"Look for hidden parameters of {_path(url)}", quota, urls=[url], url=url, names="likely", max_requests=quota,
                   whose=request_key(Req(url)) not in self._replays)       # the replay has shown whose data it is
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
            found = list(dict.fromkeys([*(r.url.split("?")[0] for r in hits), *surface.origins_with(f"has:{name}")]))
            if name == "graphql" and GRAPHQL in self.guard.rules.allow:
                named = [u for u in found if graphql_path(u)]
                for url in (named or [o for o in found if o in origins])[:3]:
                    quota = self._share(0.15)
                    go(name, f"Review the GraphQL endpoint {_path(url)} with single queries by POST", quota, risk=GRAPHQL, urls=[url], url=url,
                       queries_only=True, max_requests=quota)
                return
            for url in found[:2]:
                # These speak POST even to read, and Auto sends GET and HEAD only.
                go(name, f"Review the {name} endpoint {_path(url)} (sends POST)", 0.06, risk="state_changing", urls=[url], url=url)
        elif name == "apitest":
            self._specs(skills)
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

    @staticmethod
    def _one_per_path(urls: Iterable[str]) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for url in urls:
            out.setdefault(url.partition("?")[0], url)
        return out

    def _long_lists(self) -> None:
        """The rest of the parameter names, for endpoints that had the short look: most of them find nothing, so the strong
        checks come first."""
        from ..active.session import ToolResult
        module = registry.tools().get("params")
        urls = self._one_per_path(self._reads(self.surface.requests.values()))
        no = {u.partition("?")[0] for s in self.result.steps if s["state"] in ("declined", "refused") and s["title"].startswith("Look for hidden") for u in s["urls"]}
        todo = [p for p in self._seen.get("params", ()) if p in urls and p not in no]
        while module is not None and todo and self.client.remaining >= LEAST_PARAMS:
            with self._entire():
                paths = self._new("params, the rest", sorted(todo), 5)
                if not paths:
                    return
                some = [urls[p] for p in paths]

                def work(some=some):
                    out = ToolResult(data={})
                    for url in some:
                        try:
                            got = module.run(self.session, coerce_params(module, {"url": url, "names": "rest", "whose": False, "max_requests": 100}))
                        except StopScan as exc:
                            got, self.session.partial = self.session.stopped_result(exc), lambda: out
                            _join(out, got, url)
                            raise
                        except ValueError as exc:    # no usable answer there
                            out.lines.append(f"{_path(url)}: {exc}")
                            continue
                        _join(out, got, url)
                    return out

                def take(got):
                    self._found(got.findings)
                    for url in got.urls:
                        if not self.guard.refuses(url):
                            self._add(Req(url))
                self._step(f"Look for less usual hidden parameters of {len(some)} endpoint(s)", work, urls=some, requests=self._share(40 * len(some)),
                           tags=("params",), why="The long list of names, after the short one.", take=take)

    def _closed(self, url: str) -> bool:
        """Nothing may be sent there, or its robots.txt is not read (in a dry run nothing is)."""
        return bool(self.guard.refuses(url)) or not (self.opt.dry_run or self.client.allows(url))

    def _reads(self, reqs: Iterable[Req]) -> list:
        """Addresses a tool may be pointed at: plain reads, no log-out or delete link, the promising ones first."""
        from ..active.tools.crawl import dangerous
        urls = [r.url for r in reqs if r.method == "GET" and not dangerous(r.url) and not self._closed(r.url)]
        return sorted(dict.fromkeys(urls), key=lambda u: -_value(u))

    def _specs(self, skills: list) -> None:
        """Every API description known by now. A documentation page is read only when nothing named its description."""
        read = self._seen.setdefault("spec", set())
        for _ in range(4):                           # page -> settings file -> document
            surface = self.surface
            known = list(surface.descriptions) or list(surface.docs)
            guessed = [r.url for r in surface.requests_with("has:openapi") if re.search(r"swagger|openapi|api-docs", urlsplit(r.url).path, re.I)]
            todo = [u for u in dict.fromkeys([*known, *guessed]) if u not in read and self._reads([Req(u)])]
            todo = todo[:max(0, MAX_SPECS - len(read))]
            if not todo:
                return
            for url in todo:
                with self._entire():
                    self._claim(read, [url])
                    self._openapi(url, skills)

    def _openapi(self, url: str, skills: list) -> None:
        from ..active.seeds import parse
        from ..active.tools.apitest import located
        text = self.surface.descriptions.get(url, "")
        if not text:
            resp = self._step(f"Read the API description {_path(url)}", lambda: self.client.send(Req(url)), urls=[url], requests=1, skills=skills)
            if resp is None or not getattr(resp, "ok", False):
                return
            text = resp.body
            if is_description(text) and url in self.surface.descriptions:
                self.surface.descriptions[url] = text        # a resumed run need not ask again
            if not is_description(text):             # a page that shows one, or the page's settings
                before = len(self.surface.descriptions)
                self.surface.notice(Req(url), resp)
                self.surface.settings(url, text)
                if len(self.surface.descriptions) == before and resp.is_html and url in self.surface.docs:
                    self._page_scripts(url, text, skills)
                return
        try:
            doc, note = located(text, url, lambda u: not self.guard.refuses(u))
            text = json.dumps(doc, default=str)
            seeds = parse(text, "openapi")
        except Exception as exc:                     # a hostile document
            self.result.errors.append(f"API description {url}: {type(exc).__name__}"[:300])
            return
        digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
        if not self._claim(self._seen.setdefault("spec text", set()), [digest]):
            return                                   # the same document at another address
        if note:
            self.result.not_tested.append(clean(f"API description {url}: {note}", 400))
        for base in dict.fromkeys(origin_of(r.url) for r in seeds):
            if base not in self._met and self._in_scope(base):       # the API has a host of its own: its robots.txt comes first
                self._named([base], "an API description")
        self._meet()
        for seed in seeds:
            if not self.guard.refuses(seed.url):
                self._add(seed)
        self._tool("apitest", f"Test the API described at {_path(url)}", 0.12, urls=[url], skills=tuple(skills),
                   spec=text, max_requests=self._share(0.12))

    def _page_scripts(self, url: str, html: str, skills: list) -> None:
        """The small script that sets a documentation page up, when the page does not do it itself."""
        names = re.findall(r"<script[^<>]{0,300}?\ssrc\s{0,3}=\s{0,3}[\"']?([^\"'\s<>]{1,500})", html[:400_000], re.I)
        wanted = [n for n in names if re.search(r"init|config|setup|swagger(?!-ui-(?:bundle|standalone))", n, re.I)][:2]
        for script in self._reads([Req(urljoin(url, n)) for n in wanted]):
            resp = self._step(f"Read the settings of the API page {_path(url)}", lambda u=script: self.client.send(Req(u)), urls=[script],
                              requests=1, skills=skills)
            if resp is not None and getattr(resp, "ok", False):
                self.surface.notice(Req(script), resp)

    # ── two accounts ─────────────────────────────────────────────────────────
    def _authz(self, skills: list) -> None:
        """Reads of account A, replayed as the operator's second account and anonymously, as they were captured."""
        if not self.session.identities or "has:session" not in self.surface.given:
            return
        from ..active.tools.authz import is_read
        every = list(self.surface.requests.values())
        with self._entire():
            reqs = self._new("authz", self._whole_reads(every), 150)
            own = self._own_pages(reqs)
            if own:
                self._step(f"Learn what is yours from {len(own)} page(s) about your account", lambda: self._learn_marks(own),
                           why="Reads them as both accounts: what only the first one sees marks its data.",
                           requests=2 * len(own), urls=[r.url for r in own], skills=tuple(skills))
            if reqs:
                self._replay(f"Replay {len(reqs)} reads as your second account", reqs, 0.25, skills=skills)
        posts = self._new("authz posts", [r for r in every if r.method != "GET" and is_read(r) and not self._closed(r.url)], 50)
        plain = [r for r in posts if GRAPHQL in self.guard.rules.allow and not not_a_read(r)]
        for some, risk in ((plain, GRAPHQL), ([r for r in posts if r not in plain], "state_changing")):
            if some:                                 # GraphQL queries: reads that need POST
                self._replay(f"Replay {len(some)} GraphQL queries as your second account (sends POST)", some, 0.15, skills=skills, risk=risk)
        self._whose(skills)

    def _of_the_account(self) -> list:
        """Reads without an id that answer each account with its own data."""
        return [req for key, row in self._replays.items() if row.get("own") and not row["ids"] and not row["finding"]
                and (req := self.surface.requests.get(key)) is not None and req.method == "GET" and not self._closed(req.url)]

    def _whose(self, skills: list) -> None:
        """Does a name such as ``user_id`` make account A's own list show account B's? Few requests each, and no search for other names."""
        from ..active.session import ToolResult
        from ..active.tools.params import override
        with self._entire():
            todo = self._new("whose", self._of_the_account(), MAX_WHOSE)
            if not todo:
                return
            out = ToolResult(data={})

            def work():
                self.session.partial = lambda: out
                for at, req in enumerate(todo):
                    for where in ("query", "header")[:2 if at < 4 else 1]:
                        got = override(self.session, req, where, sorted(self._id_words), (), 30)
                        out.findings += got["findings"]
                        out.lines += [f"{_path(req.url)}: {n}" for n in (*(r["reasons"][0]["detail"] for r in got["rows"]), *got["notes"])]
                return out
            self._step(f"Try names such as user_id on {len(todo)} read(s) that answer for your account", work, urls=[r.url for r in todo],
                       requests=self._share(40 * len(todo)), skills=tuple(skills), tags=("params",), take=lambda got: self._found(got.findings),
                       why="Asks as account A for what only account B was given, with a random id as control.")

    def _whole_reads(self, reqs: Iterable[Req]) -> list:
        by = {r.url: r for r in reversed(list(reqs)) if r.method == "GET"}
        return [by[u] for u in self._reads(by.values())]

    def _own_pages(self, reqs: Iterable[Req]) -> list:
        return [r for r in reqs if _OWN_PAGE.search(urlsplit(r.url).path)][:3]

    def _replay(self, title: str, reqs: list, share: float, *, take=None, others=(), mine=(), skills=(), risk="safe", why=""):
        """One run of the two-account replay over whole requests."""
        module = registry.tools().get("authz")
        if module is None:
            return None
        quota = min(self._share(share), self.client.remaining - self._floor // 2)          # worth more than most checks: it may take some of theirs
        if quota < 1:
            self.result.not_tested.append(f"{title}: left out, the rest of the budget is for the checks")
            return None
        params = coerce_params(module, {"requests": _as_har(reqs), "owner_ids": [*mine, *sorted(self._marks)[:20]], "other_ids": list(others),
                                        "max_requests": quota})

        def work():
            with self._watching(self._learn_ids):
                return module.run(self.session, params)

        def keep(out):
            data = out.data if isinstance(out.data, dict) else {}
            if take is not None:
                return take(out, data)
            self._found(out.findings)
            self._gaps("authz", data)
            here = {r.url for r in reqs}
            for row in data.get("matrix") or ():
                try:
                    key = request_key(Req(row["url"], row["method"]))
                except (KeyError, TypeError, ValueError):
                    continue
                cells = row.get("cells") or {}
                self._replays[key] = {"url": row["url"], "ids": bool(row.get("ids")), "finding": bool(row.get("finding")), "with": here,
                                      "owner": (cells.get("owner") or {}).get("verdict"), "marks": len(self._marks),
                                      "own": any(c.get("verdict") == "own-data" for w, c in cells.items() if w not in ("owner", "swap", "anonymous")),
                                      "who": sorted({"session" if w in ("owner", "swap") else w for w, c in cells.items() if c.get("status")}),
                                      "open": any(c.get("verdict") in UNDECIDED for who, c in cells.items() if who not in ("owner", "anonymous"))}
                if row.get("id_from") and (cells.get("owner") or {}).get("verdict") == "content" and row["method"] == "GET" and not self._closed(row["url"]):
                    self._add(Req(row["url"]), better=True)      # an object that only a list named
            for skill in skills:
                self._ran.setdefault(skill, set()).add("authz")
        return self._step(title, work, urls=[r.url for r in reqs[:50]], requests=quota, skills=tuple(skills), risk=risk, tags=("authz",),
                          why=why or module.HELP, take=keep)

    def _learn_ids(self, req: Req, resp) -> None:
        """Which ids the two accounts were given, from the answers the replay gets anyway."""
        if self._ledger is None or not resp.ok or is_description(resp.body):
            return
        other = next(iter(self.session.identities.values()), {})
        sent = {(k.lower(), v) for k, v in req.headers}
        who = "other" if other and all((k.lower(), v) in sent for k, v in dict(other).items()) else \
            "owner" if any(is_credential(k) for k, _ in req.headers) else "anonymous"
        self._ledger.learn(who, req, resp)

    def _evidence_for(self, reqs: list) -> list:
        """What can show whose objects ``reqs`` are: the account's own pages and the lists the objects stand in."""
        by = {r.url.partition("?")[0].rstrip("/"): r for r in self._whole_reads(self.surface.requests.values())}
        out = self._own_pages(by.values())
        for req in reqs:
            u = urlsplit(req.url)
            parts = u.path.rstrip("/").split("/")
            out += [by[at] for n in range(len(parts) - 1, 1, -1)
                    if (at := f"{u.scheme}://{u.netloc}{'/'.join(parts[:n])}") in by and by[at] not in reqs]
        return list(dict.fromkeys(out))[:18]

    def _judge_again(self) -> None:
        """The replay judges an answer with what it knows at that moment. Where account B got A's answer and nothing showed
        whose it is, it is judged again when lists or account pages turned up later. Account A also asks for objects that
        only account B was given."""
        if self.opt.dry_run or not self._replays or ("judge",) in self._tools_done:
            return
        with self._entire():
            self._claim(self._tools_done, [("judge",)])
            self._judge()

    def _judge(self) -> None:
        known, doubtful, swap = self.surface.requests, [], []
        for key, row in self._replays.items():
            req = known.get(key)
            if req is None or row["finding"] or row["owner"] != "content" or self._closed(req.url):
                continue
            new = [r for r in self._evidence_for([req]) if r.url not in row["with"]]
            if row["open"] and (new or len(self._marks) > row["marks"]):
                doubtful.append(req)
            elif row["ids"]:
                swap.append(req)
        doubtful, others = doubtful[:40], []
        if self._ledger is not None:
            from ..active.idledger import noun
            from ..active.tools.authz import object_ids
            theirs: Dict[str, list] = {}
            for k in self._ledger.owned_only("other"):
                theirs.setdefault(k.noun, []).append(k.value)
            kinds = {r: {noun(s.name) for s in object_ids(r)} & theirs.keys() for r in (*doubtful, *swap)}
            swap = [r for r in swap if kinds[r]][:10]
            for kind in dict.fromkeys(k for r in (*doubtful, *swap) for k in sorted(kinds[r])):
                others += theirs[kind][:2]
        else:
            swap = []
        reqs = [*doubtful, *swap]
        if not reqs:
            return
        share = max(1, min(int(self._limit * 0.08), self.client.remaining // 3))         # the proofs need the rest
        title = f"Judge {len(doubtful)} replayed reads again with what was learned since" if doubtful else ""
        if swap:
            title += (", and ask" if title else "Ask") + f" for {len(others[:10])} object(s) of your second account on {len(swap)} endpoint(s)"
        self._replay(title, [*self._evidence_for(reqs), *reqs], share, others=dict.fromkeys(others[:10]),
                     why="Ownership is decided at the end, when every list and account page is known.")

    def _learn_marks(self, reqs: list) -> None:
        """E-mail addresses, uuids and long ids that account A's own pages show and account B's do not."""
        from ..active.tools.authz import strip_credentials
        other = next(iter(self.session.identities.values()))
        mine, theirs = set(), set()
        for req in map(strip_credentials, reqs):
            as_b = req
            for name, value in dict(other).items():
                as_b = as_b.with_header(name, value)
            mine |= set(_MARK.findall(self.client.send(req).body[:200_000]))
            theirs |= set(_MARK.findall(self.client.send(as_b, identity=False).body[:200_000]))
        self._marks |= mine - theirs

    # ── checks ───────────────────────────────────────────────────────────────
    def _scan(self, plan: Dict[tuple, set], who: Dict[str, set], label: str, together: bool = False) -> None:
        """One step per group of requests that get the same checks; host checks once per origin. ``together``: one step, and
        so one scan, for all groups of a risk class, each request with its own checks. Its breadth-first order then holds over
        all of them, so that no request waits for the long tests of another. What is refused or gone keeps its step at the end."""
        from ..active.tools.crawl import dangerous
        known = registry.load()
        uses = {r["name"]: set(_csv(r["checks"])) for r in self._index()} if who else {}
        by_host: Dict[tuple, dict] = {}              # (origin, risk) -> check id -> what it settles
        groups: Dict[tuple, list] = {}
        worth = self._worth(plan)
        for key, ids in plan.items():
            req = self.surface.requests.get(key)
            if req is None or self._closed(req.url):
                continue
            if req.state_changing and not ("state_changing" in self.session.allow_risk and not self.guard.is_auto()):
                self.guard.hold(f"{req.method} {_path(req.url)}", "a request that may write data: yours to start", urls=[req.url],
                                risk="state_changing")
                self._left(ids, key, "it may write data: held for you")
                continue
            if dangerous(req.url):
                self.guard.hold(f"Checks on {_path(req.url)}", "the address looks like a log-out or a deletion", urls=[req.url])
                self._left(ids, key, "the address looks like a log-out or a deletion: held for you")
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
                    groups.setdefault((part, req.state_changing, worth[key] < 0), []).append((key, req))
        jobs: list = []                              # (check ids, writes, [(what it settles, request)], the checks per request)
        if together:
            parts: Dict[tuple, dict] = {}
            for (base, risk), settled in by_host.items():
                parts.setdefault((risk, False, False), {})[("GET", base, ())] = (set().union(*settled.values()), Req(base), tuple(settled))
            for (ids, writes, refused), rows in groups.items():
                part = parts.setdefault((known[ids[0]].info.risk, writes, refused), {})
                for key, req in rows:
                    had = part.get(key, (set(), req, ()))
                    part[key] = (had[0] | {(c, key) for c in ids}, req, (*had[2], *ids))
            for (_, writes, _), part in parts.items():
                each = {key: frozenset(ids) for key, (_, _, ids) in part.items()}
                jobs.append((tuple(sorted(set().union(*each.values()))), writes, [(marks, req) for marks, req, _ in part.values()], each))
        else:
            merged: Dict[tuple, list] = {}
            for (base, _), settled in by_host.items():
                merged.setdefault(tuple(sorted(settled)), []).append((set().union(*settled.values()), Req(base)))
            jobs += [(ids, False, rows, None) for ids, rows in merged.items()]
            jobs += [(ids, writes, [({(c, key) for c in ids}, req) for key, req in rows], None) for (ids, writes, _), rows in groups.items()]
        worst = {cid: RANK[c.info.severity] for cid, c in known.items()}
        value = lambda row: max((worth[k] for c, k in row[0] if k in worth), default=0.0) if row[1].url not in self._met else _value(row[1].url)  # noqa: E731
        jobs.sort(key=lambda j: (max(map(value, j[2])) < 0, known[j[0][0]].info.risk != "safe", together and j[1], -max(map(value, j[2])), min(worst[c] for c in j[0])))
        for at, (ids, writes, rows, each) in enumerate(jobs):
            rows = [r for r in rows if not self._closed(r[1].url)]       # one host paused meanwhile must not close the others
            if not rows:
                continue
            rows.sort(key=lambda row: -value(row))
            names = tuple(sorted({n for cid in ids for n in who.get(cid, ())}))
            risk = "state_changing" if writes else known[ids[0]].info.risk
            reqs = [r for _, r in rows]
            tags = {t for c in ids for t in known[c].info.tags}
            marks = set().union(*(m for m, _ in rows))

            def work(ids=ids, reqs=reqs, each=each):
                return _Telling(self, ScanOptions(checks=ids, workers=self.opt.workers, oob_wait=self.opt.oob_wait, known=self._known(), wanted=each)).run(reqs)

            def take(report, ids=ids, names=names, marks=marks, rows=rows):
                if not hasattr(report, "signals"):
                    return
                self._found(report.findings)
                for signal in report.signals:
                    self._signal(signal)
                self.result.errors += report.errors[:50]
                self.result.not_tested += report.skipped[:50]
                for name in names:
                    self._ran.setdefault(name, set()).update(uses.get(name, set()) & set(ids))
                self._settle(report, rows)
            shown = ", ".join(ids[:6]) + (f" and {len(ids) - 6} more" if len(ids) > 6 else "")
            title, why = f"{label}: {shown} on {len(reqs)} request(s)", ""
            if each is not None:
                title = f"{label}: {len(ids)} check(s) on {len(reqs)} request(s)" + (", which were refused or gone" if value(rows[0]) < 0 else "")
                why = f"{'These requests may write. ' if writes else 'Reads only. ' if risk == 'safe' else f'Risk class {risk}. '}What no earlier step ran: {_classes(ids)}. " \
                      "Every request gets the quick checks before any gets the long ones."
            try:
                with self._entire():
                    self._claim(self._tested, marks)
                    for pair in marks:
                        self._why.setdefault(pair, "the step was declined, held or did not finish")
                    self._step(title, work, why=why, urls=[r.url for r in reqs], risk=risk, checks=ids, tags=tags, skills=names,
                               requests=self.client.remaining, take=take)
            except StopScan as exc:
                self.result.not_tested.append(f"{title}: not finished, {exc}"[:400])
                if jobs[at + 1:]:
                    self.result.not_tested.append(f"{label}: {len(jobs) - at - 1} more step(s) were not reached")
                raise

    def _worth(self, keys: Iterable) -> Dict[tuple, float]:
        """What each request is worth spending on: one with a signal, an error or data of the account first, one that is refused
        or gone last (below zero), because the budget may end in between."""
        told = {str(s.get("url", "")).partition("?")[0] for s in self._signals.values() if serious(s)}
        out = {}
        for key in keys:
            req = self.surface.requests.get(key)
            if req is None:
                continue
            status, row = self._status.get(key) or self._asked.get(req.url, [0])[0], self._replays.get(key) or {}
            out[key] = _value(req.url) + 40 * (req.url.partition("?")[0] in told) + 20 * (status >= 500) + 15 * bool(row.get("own") or row.get("finding")) \
                + 5 * bool("?" in req.url or req.body) - 200 * (status in NO_USE and status not in (401, 403))
        return out

    def _known(self) -> "Optional[_Before]":
        return _Before(self._half, self._earlier) if self._half is not None or self._earlier is not None else None

    def _recognise(self) -> None:
        """Count what a cut step had finished as tested: the checks with a result for every input of a request."""
        infos = [c.info for c in registry.load().values() if self._half.has(c.info.id)]
        done = lambda cid, where: any((m := self._half.get(cid, where._replace(identity=who))) and m.outcome in TESTED  # noqa: E731
                                      for who in ("session", "anonymous"))
        for key, req in self.surface.requests.items():
            base, here = origin_of(req.url), place(key, "", "")
            points = {"host": [place(("GET", base, ()), HOST, "")], "request": [here._replace(point=REQUEST)],
                      "point": [here._replace(point=p.label()[:200]) for p in insertion_points(req, limit=ScanOptions.max_points)]}
            for info in infos:
                if (info.id, key) not in self._tested and points[info.scope] and all(done(info.id, at) for at in points[info.scope]):
                    self._tested.update([(info.id, key)] + ([(info.id, base)] if info.scope == "host" else []))
                    self._why.pop((info.id, key), None)

    def _left(self, ids: Iterable[str], key, why: str) -> None:
        """Not tested, and not to be offered again."""
        for cid in ids:
            self._tested.add((cid, key))
            self._why[(cid, key)] = why

    def _settle(self, report, rows: list) -> None:
        """Count as tested only what really ran. An endpoint without an answer is offered once more, then reported; what a
        limit cut off is offered again."""
        silent = [line.partition(": ")[2] for line in report.skipped if line.startswith("no response: ")]
        broken = Counter(line.partition(": ")[0] for line in report.errors)
        cov = getattr(report, "coverage", None)
        ran = _outcomes(cov)
        if ran is not None:
            self._engine_coverage = cov if self._engine_coverage is None else self._engine_coverage.merge(cov) or self._engine_coverage
        elif report.stopped:                         # nobody knows how far it got
            return self._tested.difference_update(pair for marks, _ in rows for pair in marks)
        for marks, req in rows:
            shown = f"{req.method} {req.url}"
            mute = any(line and shown.startswith(line) for line in silent)
            for pair in marks:
                if ran is not None:
                    why = ran(pair[0], req, bool(report.stopped))
                else:
                    why = "no answer" if mute else "the check broke on it" if broken[pair[0]] >= len(rows) else ""
                if not why:
                    self._why.pop(pair, None)
                    continue
                self._why[pair] = why
                self._tries[pair] = self._tries.get(pair, 0) + 1
                if report.stopped or self._tries[pair] < 2 and why.startswith("no answer"):
                    self._tested.discard(pair)

    @staticmethod
    def _index() -> list:
        from ..claude import skills
        return skills.index()

    def _sweep(self, only_serious: bool = False) -> None:
        """Whatever the run may use, on every request it has not been used on. Two questions in Manual: first what matters, then
        what is of low severity or looks for something rare. The scanner puts the checks of each in order."""
        self._meet()
        infos = [c.info for c in registry.load().values() if self._may(c.info)]
        lesser = lambda i: RANK[i.severity] > 2 or i.id.startswith(RARE)  # noqa: E731
        for label, wanted in (("Sweep", lambda i: not lesser(i)), ("Sweep, lesser checks", lambda i: True))[:1 if only_serious else 2]:
            ids = [i.id for i in infos if wanted(i)]
            self._scan({key: left for key in list(self.surface.requests)
                        if (left := {cid for cid in ids if (cid, key) not in self._tested})}, {}, label, together=True)

    # ── proof ────────────────────────────────────────────────────────────────
    def _prove(self) -> None:
        """Each finding is run again from a fresh baseline, by its check alone, before it is called proven."""
        from ..active import proof
        from ..active.evidence import writes
        worst = RANK.get(self.opt.min_verify, 3)
        known, todo = registry.load(), []
        self.result.capsules = []
        self._prove_leaks()
        merged = merge_findings(self._findings)
        self._prove_access([f for f in merged if f.check_id.startswith("authz.") and RANK[f.severity] <= worst and f.key() not in self._proof])
        for f in merged:
            if f.key() in self._spec_of and RANK[f.severity] <= worst and f.key() not in self._proof:
                self._prove_api(f)
        for finding in merged:
            if RANK[finding.severity] > worst:
                continue
            try:
                cap = proof.capsule(finding)
            except ValueError:
                continue
            self.result.capsules.append(cap)
            if finding.check_id in known and finding.key() not in self._proof:
                todo.append((finding, cap, known[finding.check_id].info))
        todo.sort(key=lambda t: t[2].scope == "host")        # a host check costs ten times as much: it must not starve the rest
        for finding, cap, info in todo:
            def take(verdict, finding=finding):
                if isinstance(verdict, proof.Verdict):
                    self._proof[finding.key()] = {"verdict": verdict.verdict, "reason": verdict.reason, "rounds": len(verdict.rounds)}
            sends = proof.requests(cap)
            writing = any(map(writes, sends))
            self._step(f"Prove again: {finding.title}", lambda cap=cap: proof.verify(self.session, cap), urls=list(dict.fromkeys(r.url for r in sends)),
                       why=self._hide(_sends(info.id, sends, writing)), risk="state_changing" if writing else info.risk, checks=(finding.check_id,), tags=info.tags, requests=self.client.remaining, take=take)

    def _verdict(self, finding, verdict: str, reason: str) -> None:
        self._proof[finding.key()] = {"verdict": verdict, "reason": clean(reason, 300), "rounds": 1}

    def _prove_access(self, findings: list) -> None:
        """Findings of the two-account replay: a fresh replay of just these requests, with its own control and repeat."""
        known = self.surface.requests
        reqs, todo = [], []
        for f in findings:
            req = known.get(request_key(Req(f.url, f.method, body=f.request.body if f.request else ""))) or \
                (f.request and f.method == "GET" and Req(f.url)) or None
            if (query := self._as_query(f)) is not None:
                self._prove_query(f, query)
                continue
            if req is None or req.state_changing:
                self._verdict(f, "cannot_confirm", "a request that is not a plain read is not repeated: confirm it by hand")
                continue
            todo.append(f)
            reqs.append(req)
        if not todo:
            return
        others = []                                  # the finding may be about an object of account B
        if any(f.detail.get("victim") != "owner" for f in todo):
            from ..active.tools.authz import object_ids
            others = [s.value for f in todo if f.detail.get("victim") != "owner" for s in object_ids(Req(f.url))]

        def take(out, data):
            seen = {(f.check_id, family(f.url)) for f in out.findings}
            rows = {(r.get("method"), family(r["url"])): r.get("cells") or {} for r in data.get("matrix") or () if r.get("url")}
            for f in todo:
                who = str(f.detail.get("attacker", ""))
                cell = rows.get((f.method, family(f.url)), {}).get("swap" if who == "owner" else who) or {}
                verdict = cell.get("verdict", "")
                if (f.check_id, family(f.url)) in seen:
                    self._verdict(f, "reproduced", "a fresh replay with its own control and repeat showed it again")
                elif verdict in ("denied", "soft-denied", "login"):
                    self._verdict(f, "not_reproduced", f"now refused (HTTP {cell.get('status')})")
                else:
                    self._verdict(f, "cannot_confirm", f"the fresh replay judged it: {verdict or 'not reached'}")
        self._replay(f"Prove again: {len(todo)} access finding(s)", list(dict.fromkeys([*self._evidence_for(reqs), *reqs])), 1.0 * self.client.remaining,
                     take=take, others=list(dict.fromkeys(others))[:10], why="Replays them from scratch before they are called proven.")

    def _as_query(self, f) -> Optional[Req]:
        """The GraphQL query of a finding, without anybody's session, where this run may send it."""
        if GRAPHQL not in self.guard.rules.allow or f.request is None or f.method != "POST":
            return None
        req = Req(f.url, "POST", tuple((k, v) for k, v in f.request.headers if not is_credential(k) and not re.fullmatch(r"<.*>", v)), f.request.body)
        return None if not_a_read(req) else req

    def _prove_query(self, f, req: Req) -> None:
        from ..active.tools.authz import object_ids
        ids, of_a = list(dict.fromkeys(s.value for s in object_ids(req))), f.detail.get("victim") == "owner"

        def take(out, data):
            cells = next((row.get("cells") or {} for row in data.get("matrix") or ()), {})
            cell = cells.get("swap" if f.detail.get("attacker") == "owner" else str(f.detail.get("attacker"))) or {}
            if any(x.check_id == f.check_id for x in out.findings):
                self._verdict(f, "reproduced", "a fresh replay with its own control and repeat showed it again")
            elif cell.get("verdict") in ("denied", "soft-denied", "login"):
                self._verdict(f, "not_reproduced", f"now refused (HTTP {cell.get('status')})")
            else:
                self._verdict(f, "cannot_confirm", f"the fresh replay judged it: {cell.get('verdict') or 'not reached'}")
        self._replay(f"Prove again: {f.title}", [req], 30, take=take, mine=ids if of_a else (), others=() if of_a else ids, risk=GRAPHQL,
                     why="Replays this one query from scratch before it is called proven.")

    def _prove_api(self, f) -> None:
        from ..active.tools.apitest import again
        if f.request is None or f.request.state_changing:
            return self._verdict(f, "cannot_confirm", "a write is not repeated: confirm it by hand")
        self._step(f"Prove again: {f.title}", lambda: again(self.session, self._spec_of[f.key()], f), urls=[f.url], tags=("apitest",),
                   requests=min(30, self.client.remaining), take=lambda got: isinstance(got, tuple) and self._verdict(f, *got))

    def _prove_leaks(self) -> None:
        """A passive signal for a private key or a password in an answer: asked for again without a session, next to an address that
        does not exist. Seen again, it is a finding; the value itself is never kept."""
        from ..analyzers.secrets import scan_secrets
        rows: Dict[tuple, dict] = {}
        for s in self._signals.values():
            if str(s.get("kind")).startswith("secrets.") and not s.get("again") and s.get("severity") == "high" and s.get("method", "GET") == "GET" \
                    and not self._closed(s["url"]) and self._reads([Req(s["url"])]):
                rows.setdefault((s["kind"], (s.get("detail") or {}).get("fingerprint")), s)
        prints = lambda resp: {(x.kind, x.detail.get("fingerprint")) for x in scan_secrets(resp.body)} if resp.ok else set()  # noqa: E731
        for key, s in list(rows.items())[:10]:
            url = s["url"]
            u = urlsplit(url)
            nowhere = Req(f"{u.scheme}://{u.netloc}{u.path.rstrip('/').rpartition('/')[0]}/rv{secrets.token_hex(6)}")

            def work(url=url, nowhere=nowhere):
                return self.client.send(Req(url), identity=False), self.client.send(nowhere, identity=False), self.client.send(Req(url))

            def take(got, s=s, key=key, url=url):
                if not isinstance(got, tuple):
                    return
                anonymous, missing, mine = got
                open_ = key in prints(anonymous)
                s["again"] = "readable without a session" if open_ else f"HTTP {anonymous.status} without a session" \
                    if key in prints(mine) else "not seen again"
                if not open_ and key not in prints(mine):
                    return
                every = key in prints(missing)
                f = Finding("exposure.secret", s["title"].removesuffix(" observed") + " in an answer", "high" if open_ else "medium",
                            "confirmed" if not every else "firm", url,
                            f"{s.get('evidence', '')} (masked). Asked again without a session: HTTP {anonymous.status}"
                            + (", the same secret" if open_ else ", not shown; with your session it is") + ". An address that does not exist: "
                            + ("the same secret, so every page shows it" if every else "not shown") + ".",
                            request=Req(url), response=anonymous if open_ else mine, cwe="CWE-200",
                            remediation="Replace the secret now, then take the route or the value out of the answer.",
                            detail={"rule": s["kind"], "fingerprint": key[1], "not_tested": ["whether the secret still works: it was not used"]})
                s["finding"] = True
                self._found([f])
                self._verdict(f, "reproduced", s["again"])
            self._step(f"Ask again for the secret seen at {_path(url)}", work, urls=[url], requests=3, take=take)

    def _finish(self) -> None:
        from ..active.tools.chains import suggest
        res, merged = self.result, merge_findings(self._findings)
        order = {"reproduced": 0, None: 1, "cannot_confirm": 1, "not_reproduced": 2}
        merged.sort(key=lambda f: (order.get(self._proof.get(f.key(), {}).get("verdict"), 1), f.rank))
        open_ = {family(f.url): f for f in merged if f.check_id == "authz.unauthenticated"}
        twice = [f for f in merged if f.check_id == "api.auth_not_enforced" and family(f.url) in open_ and f.method == open_[family(f.url)].method]
        for f in twice:                              # one hole, seen by two tools
            merged.remove(f)
            open_[family(f.url)].detail["also"] = f"{f.check_id}: {f.evidence}"
        for f in merged:
            row = f.to_dict()
            row["proof"] = self._proof.get(f.key()) or {"verdict": "not_run", "reason": "found by a tool or not reached: confirm by hand"}
            res.findings.append(row)
        try:
            self._review_writes()
        except Exception as exc:                     # a request of the target, in whatever shape
            res.errors.append(f"leads: {type(exc).__name__}: {exc}"[:300])
        rank = {"high": 0, "medium": 1, "low": 2}
        res.signals = sorted(self._signals.values(), key=lambda s: (not serious(s), rank.get(s.get("severity"), 3)))[:500]
        try:
            res.coverage = self._coverage()
        except Exception as exc:                     # the findings must not be lost over a table
            res.errors.append(f"coverage: {type(exc).__name__}: {exc}"[:300])
        try:
            res.endpoints = self._endpoints()
        except Exception as exc:
            res.errors.append(f"endpoints: {type(exc).__name__}: {exc}"[:300])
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
        try:
            res.next_steps = self._next_steps()
        except Exception as exc:
            res.errors.append(f"next steps: {type(exc).__name__}: {exc}"[:300])
        res.not_tested = list(dict.fromkeys(res.not_tested))[:300]
        res.requests_sent = min(self._sent_before + self.client.sent, self.guard.requests - self._others)      # the client counts a refused one, too
        self.guard.audit.write("end", findings=len(res.findings), requests=res.requests_sent, stopped=res.stopped)

    def _writes(self) -> list:
        """Requests that were not sent because they may write."""
        sent = {key for cid, key in self._tested if isinstance(key, tuple) and (cid, key) not in self._why}
        return [r for key, r in self.surface.requests.items() if r.state_changing and key not in sent and not self.guard.refuses(r.url)]

    def _review_writes(self) -> None:
        """What the requests that were held back say by themselves: a price, an amount, a short code (``logic.*`` signals). The
        scanner sees only those it is given."""
        observer = PassiveObserver()
        for req in self._writes():
            observer.review(req, None, "has:session" in self.surface.given)
        for row in observer.signals():
            self._signal(row)

    def _next_steps(self) -> list:
        """What was not sent because it may write, and what else was held, with the commands that test it."""
        worth = self._worth(self.surface.requests)
        reads = [r.url for key, r in sorted(self.surface.requests.items(), key=lambda kr: -worth.get(kr[0], 0))
                 if r.method == "GET" and worth.get(key, 0) >= 0 and self._reads([r])]
        checks = registry.load()
        return nextsteps.build(self.result.held, self._writes(), [u for u in reads if "?" in u] or reads, self.session, self.guard.rules, self._ledger, self._form_at,
                               self._hide, lambda cid: checks[cid].info.title if cid in checks else cid,
                               [s for s in self._signals.values() if str(s.get("kind")).startswith("logic.")])

    def _endpoints(self) -> dict:
        """Requests that were found but on which no check of their own came to a result, and those that were tried as one
        account only although there are two. A test of the whole host does not count as one of the endpoint."""
        known, requests = registry.load(), self.surface.requests
        tested = {key for cid, key in self._tested if isinstance(key, tuple) and (cid, key) not in self._why
                  and cid in known and known[cid].info.scope != "host"} | set(self._replays)
        who: Dict[tuple, set] = {}
        for _, where, mark in self._engine_coverage.rows() if self._engine_coverage is not None else ():
            if mark.outcome in TESTED and where.point != HOST:
                who.setdefault(where[:3], set()).add(where.identity)
        why: Dict[tuple, Counter] = {}
        for (_, key), reason in self._why.items():
            why.setdefault(key, Counter())[reason] += 1
        accounts = (["session"] if "has:session" in self.surface.given else []) + list(self.session.identities)
        never, one = [], []
        for key, req in sorted(requests.items(), key=lambda kr: -_value(kr[1].url)):
            row = {"method": req.method, "url": req.url[:1000]}
            if key not in tested:
                reason = self.guard.refuses(req.url) or (why[key].most_common(1)[0][0] if key in why else f"not reached: {self.result.stopped}"
                                                         if self.result.stopped else "no check had a use for it")
                never.append({**row, "why": clean(reason, 300)})
            elif accounts and len(names := who.get(place(key, "", "")[:3], set()) | set(self._replays.get(key, {}).get("who", ()))) < 2:
                one.append({**row, "as": next(iter(names), "session")})
        return {"found": len(requests), "not_kept": self.surface.over, "accounts": accounts, "never_probed": never[:MAX_ENDPOINTS],
                "never_probed_total": len(never), "one_account": one[:MAX_ENDPOINTS], "one_account_total": len(one)}

    def _still_signed_in(self) -> None:
        """Before its clean results are believed by the next run: a session that ended on the way spoils them."""
        if self._earlier is None or "has:session" not in self.surface.given:
            return
        good = [r for r in self._whole_reads(self.surface.requests.values()) if request_key(r) in self._worked]
        ended = [r for r in good if not 200 <= self._status.get(request_key(r), 200) < 300][:2]
        reqs = list(dict.fromkeys([*ended, *self._own_pages(good), *good]))[:4]
        if reqs:
            self._step("Check that your session has not ended", lambda: signed_out(self.session, reqs), urls=[r.url for r in reqs],
                       requests=2 * len(reqs), why="Decides whether the coverage file may be updated.",
                       take=lambda said: isinstance(said, str) and setattr(self, "signed_out", said))

    def _coverage(self) -> dict:
        """How much of (request x check) really ran, and why the rest did not. ``engine``: the scanner's own table, when it has one."""
        known, requests = registry.load(), list(self.surface.requests.items())
        closed = {x.lower() for x in self.guard.rules.deny_checks}
        ids = [c.info for c in known.values() if c.info.risk in self.session.allow_risk and not (c.info.needs_oob and not self.session.oob.enabled)
               and not closed & ({c.info.id.lower()} | {t.lower() for t in c.info.tags})]
        gaps: Dict[str, list] = {}
        tested = 0
        rest = f"not reached: {self.result.stopped}" if self.result.stopped else "no skill asked for it" if not self.opt.sweep else "not reached"
        for key, req in requests:
            missing: Dict[str, int] = {}
            status = self._status.get(key, 0)
            useless = status in NO_USE or status >= 500
            refused = self.guard.refuses(req.url)
            for info in ids:
                pair = (info.id, key)
                if pair in self._tested and pair not in self._why and not (useless and info.scope != "host"):
                    tested += 1
                    continue
                why = refused or self._why.get(pair) or (pair in self._tested and
                                                         f"it answered HTTP {status} ({NO_USE.get(status, 'an error')}): the checks had little to work on")
                missing[why or rest] = missing.get(why or rest, 0) + 1
            for why, n in missing.items():
                row = gaps.setdefault(why, [0, 0, []])
                row[0], row[1] = row[0] + 1, max(row[1], n)
                row[2] += [f"{req.method} {req.url}"[:200]] if len(row[2]) < 5 else []
        out = {"requests": len(requests), "checks": len(ids), "pairs": len(ids) * len(requests), "tested": tested,
               "gaps": [{"why": why, "requests": n, "checks": most, "examples": shown} for why, (n, most, shown) in
                        sorted(gaps.items(), key=lambda g: -g[1][0] * g[1][1])][:40]}
        if self._engine_coverage is not None:
            out["engine"] = self._engine_coverage.summary(0)
            self.result.not_tested += self._engine_coverage.gaps()
        return out


class _Telling(Scanner):
    """The scanner, whose findings and finished tests are written down at once."""

    def __init__(self, hunt: Hunt, options: ScanOptions):
        self._saved, self._passive, self._told = hunt.saved, None, 0
        if self._saved:
            options, self._passive = replace(options, passive=False), PassiveObserver()       # its own, to look into
        super().__init__(hunt.session, options)
        if self._saved:
            self._findings = _Noted(self._saved.finding)

    def _guard(self, check, where, normal, fn, *args) -> None:
        super()._guard(check, where, normal, fn, *args)
        if self._saved and not check.info.needs_oob and (mark := self._coverage.get(check.info.id, where)):    # a blind one waits for its callback
            self._saved.cell(check.info.id, where, mark)
            self._tell_signals()

    def _tell_signals(self) -> None:
        with self._passive._lock:
            new = [dict(row) for row in islice(self._passive._signals.values(), self._told, None)]      # in the order they came
            self._told += len(new)
        for row in new:
            self._saved.signal(row)

    def run(self, seeds) -> object:
        if not self._saved:
            return super().run(seeds)
        watching = self.session.client.observers
        watching.append(self._passive)
        try:
            report = super().run(seeds)
        finally:
            watching.remove(self._passive)
        report.signals = self._passive.signals()
        blind = {c.info.id for c in self._checks if c.info.needs_oob}
        for check, where, mark in self._coverage.rows():
            if check in blind or mark.outcome in ("no_answer", "held", "refused"):
                self._saved.cell(check, where, mark)
        return report


class _Visitor:
    """The client without the operator's session: same limits, scope and log."""

    def __init__(self, client):
        self._client = client

    def __getattr__(self, name):
        return getattr(self._client, name)

    def send(self, req: Req, **kw):
        return self._client.send(req, identity=False)


class _Noted(list):
    def __init__(self, tell: Callable):
        super().__init__()
        self._tell = tell

    def append(self, item) -> None:
        super().append(item)
        self._tell(item)


class _Before:
    """What need not be sent again, as the scanner asks for it: the finished tests of this run's earlier part, and the
    clean ones of earlier runs. A finding of an earlier run is tested again, one of this run is not."""

    def __init__(self, mine, others):
        self._mine, self._others = mine, others

    def settled(self, check: str, where, answer: Optional[str] = None):
        mark = self._mine.get(check, where) if self._mine is not None else None
        if mark and mark.outcome in TESTED and answer in (None, mark.answer):
            return mark
        return self._others.settled(check, where, answer) if self._others is not None else None


def _digest(req: Req) -> str:
    """One name per request, whatever session it carries."""
    return hashlib.sha256(json.dumps([req.method, req.url, sorted(h for h in req.headers if not is_credential(h[0])), req.body]).encode()).hexdigest()


def _ledger():
    """The id ledger of the access tests, where this version has one."""
    try:
        from ..active.idledger import IdLedger
    except ImportError:
        return None
    return IdLedger()


def _outcomes(coverage) -> Optional[Callable]:
    """``(check, request, stopped) -> why it did not run`` ("" = it did on at least one input; in a scan that was stopped,
    on all of them), from the scanner's own table; None for a scanner that keeps none."""
    if coverage is None:
        return None
    from ..active.coverage import ANY
    good, bad, cut = set(), {}, {}
    for check, where, mark in coverage.rows():
        at = (check, where.method, where.endpoint, where.shape)
        if mark.outcome == "cut" and mark.reason and not mark.reason.startswith("over the limit"):
            cut[at] = f"cut: {mark.reason}"
        if mark.outcome in TESTED:
            good.add(at)
        else:
            bad.setdefault(at, mark.outcome.replace("_", " ") + (f": {mark.reason}" if mark.reason else ""))

    def why(check: str, req: Req, stopped: bool = False) -> str:
        where = place(request_key(req), "", "")
        at = (check, where.method, where.endpoint, where.shape)
        return cut[at] if stopped and at in cut else "" if at in good else bad.get(at) or bad.get((check, ANY, ANY, "")) or "not run"
    return why


def _as_har(reqs: Iterable[Req]) -> str:
    """Whole requests as the access test reads them."""
    return json.dumps({"log": {"version": "1.2", "creator": {"name": "raven", "version": "1"}, "entries": [
        {"request": {"method": r.method, "url": r.url, "httpVersion": "HTTP/1.1", "headers": [{"name": k, "value": v} for k, v in r.headers],
                     **({"postData": {"mimeType": r.header("content-type"), "text": r.body}} if r.body else {})}} for r in reqs]}})


def _turn(tool: str) -> int:
    return TOOL_ORDER.index(tool) if tool in TOOL_ORDER else len(TOOL_ORDER)


def _csv(value: str) -> List[str]:
    return [v.strip() for v in str(value or "").split(",") if v.strip()]


def _sends(check: str, reqs: list, writing: bool) -> str:
    """What a second proof starts from, for the one who has to say yes: method, size and beginning of the body."""
    def one(req: Req) -> str:
        size = f", {len(req.body.encode('utf-8', 'replace'))} bytes of {req.content_type or 'unknown type'}" if req.body else ""
        shown = mask(req.body[:2000])
        return f"{req.method} {_path(req.url)}{size}" + (f": {shown[:120]}{' (cut)' if len(shown) > 120 else ''}" if size else "")
    told = "; ".join(map(one, reqs[:2])) + (f"; and {len(reqs) - 2} more" if len(reqs) > 2 else "")
    return ("THIS MAY WRITE. " if writing else "") + f"{check} from a fresh start, with variants of {told}"


def _join(out, got, url: str) -> None:
    out.findings += got.findings
    out.urls += got.urls
    out.lines += [f"{_path(url)}: {line}" for line in got.lines[:1]]


def _classes(ids: Iterable[str]) -> str:
    """``sqli (2), xss (4), host``: what a long list of checks looks for."""
    kinds = Counter(i.partition(".")[0] for i in ids)
    return ", ".join(f"{k} ({n})" if n > 1 else k for k, n in kinds.items())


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
