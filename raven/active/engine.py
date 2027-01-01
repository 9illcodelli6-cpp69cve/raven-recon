"""The active scanner: seeds in, verified candidate findings out.

Order of work: breadth first. Every distinct request gets its normal answer and the cheap checks
with the strongest signal (``STAGES``) before any request gets the expensive ones, hosts and inputs
take turns, and checks that measure time run at the very end, one at a time. So a budget that runs
out leaves much tested a little, not little tested much; what it left out is in ``ScanReport.coverage``.

Requests that could change data (POST, PUT, PATCH, DELETE) are left alone unless ``state_changing``
was allowed. Every live exchange is also handed to RAVEN's passive analyzers, so one scan yields
both verified findings and review signals.
"""
from __future__ import annotations

import contextvars
import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from itertools import islice, zip_longest
from typing import Iterable, Iterator, Mapping, Optional
from urllib.parse import urlsplit

from ..analysis import family
from . import registry
from .coverage import ANY, CELL, CRASH, HOST, PROVEN, REQUEST, SILENT, Cell, Coverage, Normal, Place, place
from .http import Req, Resp, StopScan, is_credential
from .model import RISKS, SEVERITIES, Check, Finding, body_shape, insertion_points
from .session import Session

MAX_PASSIVE_EXCHANGES = 400
MAX_PASSIVE_BODY = 400_000
MAX_SIGNAL_URLS = 50            # pages named per signal
BATCH = 50                      # requests whose responses are held at the same time
MAX_QUEUED = 2000               # checks waiting for a worker
MAX_INPUTS = 1000               # inputs of one request that are at least named when they are not tested
MAX_LISTED = 200                # lines of ``skipped`` and ``errors`` in the result

# Measured on the benchmark lab, requests per harmless input: the first stage costs 3 with the strongest
# evidence per request, the second about 9, the files every host is asked for 84 once, all the others about 35.
STAGES = (("xss.reflected", "sqli.error", "xss.dom_params"),
          ("redirect.open", "ssti.eval", "csti.reflected", "lfi.read", "ssrf.inband", "crlf.", "access.", "xxe.",
           "xss.path_echo", "lfi.normalisation"),
          ("sqli.",), ("exposure.files",))
RARE = ("ldapi.", "xpathi.", "esi.")        # few targets have what these look for
LAST = len(STAGES) + 5                      # the lists of ``stages``: one look at each, critical, high, lesser, unsafe or rare, exclusive


@dataclass
class ScanOptions:
    checks: tuple = ()
    tags: tuple = ()
    exclude: tuple = ()
    header_points: bool = False
    passive: bool = True
    workers: int = 4
    max_points: int = 40                # per request
    oob_wait: float = 10.0
    known: Optional[Coverage] = None    # an earlier run: what was clean there is not sent again
    wanted: Optional[Mapping] = None    # request key -> ids of the checks it gets, a host: ("GET", origin, ()); None: all of them


@dataclass
class ScanReport:
    findings: list = field(default_factory=list)
    signals: list = field(default_factory=list)     # passive review signals (dicts)
    requests_sent: int = 0
    targets: int = 0
    points: int = 0
    checks: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    stopped: str = ""
    elapsed_s: float = 0.0
    coverage: Optional[Coverage] = None             # every check on every input, with its outcome

    def to_dict(self) -> dict:
        return {
            "findings": [f.to_dict() for f in self.findings], "signals": self.signals,
            "stats": {"requests_sent": self.requests_sent, "targets": self.targets, "points": self.points,
                      "checks": self.checks, "elapsed_s": round(self.elapsed_s, 1), "stopped": self.stopped},
            "errors": _listed(self.errors), "skipped": _listed(self.skipped),
            "coverage": self.coverage.summary() if self.coverage else None,
        }


def _listed(rows: list) -> list:
    return rows if len(rows) <= MAX_LISTED else [*rows[:MAX_LISTED], f"... and {len(rows) - MAX_LISTED} more"]


def origin_of(url: str) -> str:
    u = urlsplit(url)
    return f"{u.scheme}://{u.netloc}/"


def request_key(req: Req) -> tuple:
    """Requests that exercise the same code path share a key (ids and values ignored)."""
    names = (len(req.body),) if len(req.body) > 20_000 else body_shape(req)
    return (req.method, family(req.url), names)


def _closed_is_normal() -> tuple:
    """Checks to which a healthy endpoint answers 401 or 403."""
    from .proof import _REFUSAL_IS_NORMAL
    return (*_REFUSAL_IS_NORMAL, "exposure.")


def _kind(check_id: str) -> str:
    """``sqli`` of ``sqli.time``: checks that look for the same flaw with other means."""
    return check_id.partition(".")[0]


def group_signal(rows: dict, row: dict) -> None:
    """One row per host for a signal that many pages give (a header, a cookie, a caching rule): ``urls`` lists the
    pages, ``pages`` counts them. ``rows`` is keyed by kind, host and place in the answer."""
    url = str(row.get("url") or "")
    page = url.split("?")[0]
    place = str(row.get("location") or "")
    if page and page[:120] in place:                 # the signal is about the page itself
        place = re.sub(r"https?://\S+", "(page)", place)
    row = {**row, "location": place, "count": row.get("count", 1), "urls": list(row.get("urls") or [url]), "pages": row.get("pages", 1)}
    have = rows.setdefault((row.get("kind"), urlsplit(url).netloc, place), row)
    if have is not row:
        fresh = [u for u in row["urls"] if u not in have["urls"]]
        have["count"] += row["count"]
        have["pages"] += max(len(fresh), row["pages"] - len(row["urls"]) + len(fresh))
        have["urls"] += fresh[:max(0, MAX_SIGNAL_URLS - len(have["urls"]))]


MAX_WRITES = 500                # requests of the seeds that are kept to look for leads in


class PassiveObserver:
    """Feeds live exchanges to the passive analyzers, once per endpoint family and status. ``review`` takes the requests
    themselves, sent or held back, and names what is worth a try by hand (``analyzers.logic_leads``)."""

    def __init__(self):
        self._seen: set = set()
        self._signals: dict = {}
        self._writes: dict = {}         # request key -> (what logic_leads reads of it, its endpoint)
        self._answers: dict = {}        # endpoint -> [answers, whether one spoke of a limit]
        self._lock = threading.Lock()

    def review(self, req: Req, resp: Optional[Resp] = None, signed_in: bool = False) -> None:
        from ..analyzers.logic_leads import Seen, leads
        points = insertion_points(req, limit=MAX_INPUTS)
        seen = Seen(req.method, req.url, tuple((p.kind, p.name, p.value[:100]) for p in points), _operation(req), resp.status if resp else 0,
                    body=resp.body[:MAX_PASSIVE_BODY] if resp else "", signed_in=signed_in)
        with self._lock:
            if req.state_changing:
                if len(self._writes) < MAX_WRITES:
                    self._writes.setdefault(request_key(req), (replace(seen, body=""), _endpoint(req)))
                return
        for s in leads(seen):
            with self._lock:
                group_signal(self._signals, {**s.to_dict(), "url": req.url, "method": req.method})

    def _leads(self) -> dict:
        """Leads in the writes, with what the whole scan saw of their answers."""
        from ..analyzers.logic_leads import leads
        rows: dict = {}
        for seen, endpoint in self._writes.values():
            count, limited = self._answers.get(endpoint, (0, False))
            for s in leads(replace(seen, answers=count, status=429 if limited else seen.status)):
                group_signal(rows, {**s.to_dict(), "url": seen.url, "method": seen.method})
        return rows

    def _count(self, req: Req, resp: Resp) -> None:
        from ..analyzers.logic_leads import limited
        endpoint, told = _endpoint(req), limited(resp.headers, resp.body, resp.status)
        with self._lock:
            if endpoint in self._answers or len(self._answers) < MAX_WRITES:
                row = self._answers.setdefault(endpoint, [0, False])
                row[0], row[1] = row[0] + 1, row[1] or told

    def __call__(self, req: Req, resp: Resp) -> None:
        if not resp.ok:
            return
        if req.state_changing:
            self._count(req, resp)
        key = (family(req.url.split("?")[0]), resp.status, resp.content_type)
        with self._lock:
            if key in self._seen or len(self._seen) >= MAX_PASSIVE_EXCHANGES:
                return
            self._seen.add(key)
        from ..analyzers.pipeline import Exchange, analyze_exchange
        result = analyze_exchange(Exchange(
            url=req.url, method=req.method, status=resp.status, request_headers=dict(req.headers),
            response_headers=resp.headers, body=resp.body[:MAX_PASSIVE_BODY]))
        with self._lock:
            for s in result.signals:
                group_signal(self._signals, {**s.to_dict(), "url": req.url})

    def signals(self) -> list:
        rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
        with self._lock:
            return sorted([*self._signals.values(), *self._leads().values()], key=lambda s: (rank.get(s["severity"], 9), -s["confidence"], s["kind"]))


def _endpoint(req: Req) -> tuple:
    return req.method, family(req.url.split("?")[0]), _operation(req)


def _operation(req: Req) -> str:
    """The text of a GraphQL operation: all of them share one address."""
    if "graphql" not in req.content_type and '"query"' not in req.body[:100_000]:
        return ""
    try:
        doc = json.loads(req.body)
        return str(doc.get("query") or "")[:4000] if isinstance(doc, dict) else ""
    except (ValueError, RecursionError):
        return ""


def merge_findings(findings: Iterable[Finding]) -> list:
    """One finding per key: the most severe, then the best proven."""
    best: dict = {}
    for f in findings:
        k = f.key()
        if k not in best or f.rank < best[k].rank:
            best[k] = f
    return sorted(best.values(), key=lambda f: f.rank)


def stages(checks: Iterable[Check]) -> list:
    """``checks`` in the order they are run: lists that each go over all targets before the next one starts. What is sent once
    per request comes early, and of the long tail the severe ones first: one class on every input tells more than all on a few."""
    def stage(check):
        i = check.info
        if i.exclusive:
            return LAST
        if i.risk != "safe" or i.id.startswith(RARE):
            return LAST - 1
        named = next((n for n, ids in enumerate(STAGES) if i.id.startswith(ids)), None)
        if named is not None:
            return named + (named > 0)
        if i.scope == "request" and i.severity in ("medium", "high", "critical"):
            return 1
        return len(STAGES) + {"critical": 1, "high": 2}.get(i.severity, 3)

    out = [[] for _ in range(LAST + 1)]
    for check in sorted(checks, key=lambda c: (-SEVERITIES.index(c.info.severity), c.info.id)):
        out[stage(check)].append(check)
    return out


def _taking_turns(targets: list) -> list:
    """One request of each host, then the next one of each: no host waits for another one's end."""
    hosts: dict = {}
    for t in targets:
        hosts.setdefault(t.origin, []).append(t)
    return [t for row in zip_longest(*hosts.values()) for t in row if t is not None]


@dataclass(eq=False)
class _Target:
    """One distinct request, or one host (``req`` is then its start page and only host checks run)."""

    req: Req
    key: tuple
    identity: str
    host: bool = False
    first: Optional[list] = None        # numbers of its inputs; None until somebody looked
    again: list = field(default_factory=list)       # cookies and headers that an earlier request of this host has too
    normal: Optional[Normal] = None     # what is remembered of the normal answer
    dead: bool = False                  # no normal answer: nothing can be compared
    base: Optional[Resp] = None         # held only while its batch runs
    points: list = field(default_factory=list)      # likewise
    _place: Optional[Place] = None

    @property
    def origin(self) -> str:
        return origin_of(self.req.url)

    def place(self, point: str) -> Place:
        self._place = self._place or place(self.key, "", self.identity)
        return self._place._replace(point=point[:200])


class Scanner:
    def __init__(self, session: Session, options: ScanOptions = None):
        self.session, self.options = session, options or ScanOptions()
        self._findings: list = []
        self._errors: dict = {}                 # text -> how often
        self._lock = threading.Lock()
        self._stopped = ""
        self._coverage = Coverage()
        self._proven: dict = {}                 # (kind of check, place) -> the check that confirmed it there
        self._tokens: dict = {}                 # out-of-band token -> (check id, place) that sent it
        self._seen: set = set()                 # (origin, kind, name) of cookies and headers met so far
        self._silent: list = []
        self._later: list = []                  # units that an earlier run settled, per phase
        self._checks: list = []
        self._log = session.log
        self._observer: Optional[PassiveObserver] = None

    # ── one check ────────────────────────────────────────────────────────────
    def _error(self, text: str) -> None:
        with self._lock:
            if text in self._errors or len(self._errors) < 10 * MAX_LISTED:
                self._errors[text] = self._errors.get(text, 0) + 1

    def _guard(self, check: Check, where: Place, normal: Normal, fn, *args) -> None:
        if self._stopped:
            return                              # its cell is filled in at the end
        info, cell, found = check.info, Cell(normal, (check.info.id, where)), False
        CELL.set(cell)                          # the job has a context of its own
        try:
            for finding in fn(self.session, *args) or ():
                found = True
                with self._lock:
                    self._findings.append(finding)
                if finding.confidence == "confirmed":
                    self._proven.setdefault((_kind(info.id), where), info.id)
                self._log(f"[{finding.severity}/{finding.confidence}] {finding.title} {finding.url}")
            outcome, reason = ("found", "") if found else cell.judge(info.scope, info.id.startswith(_closed_is_normal()))
        except StopScan as exc:
            self._stopped = str(exc) or "stopped"
            outcome, reason = "found" if found else "cut", self._stopped
        except Exception as exc:
            self._error(f"{info.id}: {type(exc).__name__}: {exc}"[:300])
            outcome, reason = "found" if found else "error", CRASH + type(exc).__name__
        finally:
            CELL.set(None)
        self._coverage.set(info.id, where, outcome, reason, normal.answer)

    def _prepare(self, t: _Target) -> None:
        """Learns the normal answer of ``t``."""
        if self._stopped or t.dead or t.base is not None:
            return
        try:
            base = self.session.baseline(t.req)
        except StopScan as exc:
            self._stopped = str(exc) or "stopped"
            return
        except Exception as exc:                # one odd request must not end the scan
            t.dead = True
            self._error(f"baseline {t.req.method} {t.req.url[:150]}: {type(exc).__name__}: {exc}"[:300])
            self._all_of(t, "error", CRASH + type(exc).__name__)
            return
        if base is None:
            t.dead = True
            with self._lock:
                self._silent.append(f"no response: {t.req.method} {t.req.url}"[:300])
            self._all_of(t, "no_answer", SILENT)
            return
        t.base = base.samples[0]
        if t.normal is None and self._observer:
            self._observer.review(t.req, t.base, t.identity == "session")
        t.normal = Normal(t.base, t.req.url)    # again each time: a session can end during the scan

    def _all_of(self, t: _Target, outcome: str, reason: str) -> None:
        self._coverage.fill(self._ids(t, "request", "point"), [t.place(ANY)], outcome, reason)

    def _ids(self, t: _Target, *scopes: str) -> list:
        return [c.info.id for c in self._for(t, self._checks) if c.info.scope in scopes]

    def _for(self, t: _Target, checks: list) -> list:
        """Those of ``checks`` that the caller wants on ``t``."""
        wanted = self.options.wanted
        return checks if wanted is None or not checks else [c for c in checks if c.info.id in wanted.get(t.key, ())]

    # ── what to run, in which order ──────────────────────────────────────────
    def _points(self, t: _Target) -> list:
        """The inputs of ``t``. At the first look they are sorted into new ones and repeated ones, and those
        over the limit are written down as not tested."""
        if t.host:
            t.first = t.first or []
            return []
        if t.points:
            return t.points
        most = self.options.max_points
        found = insertion_points(t.req, headers=self.options.header_points, limit=max(most, MAX_INPUTS))
        t.points = list(found[:most])
        if t.first is None:
            t.first = []
            for i, p in enumerate(t.points):
                name = (t.origin, p.kind, p.name)
                (t.again if p.kind in ("cookie", "header") and name in self._seen else t.first).append(i)
                self._seen.add(name)
            over = [p.label() for p in (*found[most:], *found.cut)]
            if found.unlisted:
                over.append("(more inputs than were listed)")
            self._coverage.fill(self._ids(t, "point"), map(t.place, over), "cut", f"over the limit of {most} inputs per request")
        return t.points

    def _units(self, targets: list, hosts: list, order: list) -> Iterator[tuple]:
        """``(target, input number or None, checks)``, lazily: a big import has millions of them. Within a
        stage all first inputs come before any second one. A cookie or header that was already tested on this
        host comes after all other inputs."""
        for repeated in (False, True):
            for checks in order:
                by = {s: [c for c in checks if c.info.scope == s] for s in ("host", "request", "point")}
                if by["host"] and not repeated:
                    yield from ((h, None, mine) for h in hosts if (mine := self._for(h, by["host"])))
                alive, turn = targets, 0
                while alive:
                    more = []
                    for t in alive:
                        if turn == 0 and not repeated and (mine := self._for(t, by["request"])):
                            yield t, None, mine
                        if t.first is None:
                            self._points(t)
                        mine = self._for(t, by["point"])
                        numbers = (t.again if repeated else t.first) if mine else []
                        if turn < len(numbers):
                            yield t, numbers[turn], mine
                            more.append(t)
                    alive, turn = more, turn + 1
        # The passive analyzers want every page, also one that no check had a use for.
        yield from ((t, None, []) for t in targets if not t.normal and not t.dead and (self.options.wanted is None or self._for(t, self._checks)))

    def _where(self, unit: tuple) -> tuple:
        t, number, _ = unit
        point = self._points(t)[number] if number is not None else None
        return point, t.place(HOST if t.host else REQUEST if point is None else point.label())

    def _todo(self, unit: tuple) -> list:
        """The checks of ``unit`` that an earlier run has not settled."""
        t, _, checks = unit
        if not self.options.known:
            return checks
        _, where = self._where(unit)
        old = {c: self.options.known.settled(c.info.id, where, t.normal.answer if t.normal else None) for c in checks}
        if t.normal:
            self._reuse(where, old)
        return [c for c, mark in old.items() if not mark]

    def _reuse(self, where: Place, old: dict) -> None:
        for check, mark in old.items():
            if mark:
                self._coverage.put(check.info.id, where, mark)
                self._coverage.reused += 1

    def _work(self, units: Iterator[tuple], submit, drain, alone: bool, later: Optional[list] = None) -> None:
        """Runs ``units`` in batches, which get smaller towards the end of the budget: requests for a normal
        answer are wasted when nothing is left to compare with it. ``later`` takes the units that an earlier run
        settled completely: new ground comes first, then a look whether their answer changed."""
        client = self.session.client
        while not self._stopped:
            batch = list(islice(units, max(1, min(BATCH, max(self.options.workers, client.remaining // 20)))))
            if not batch:
                return
            if later is not None and self.options.known:
                fresh = [bool(u[0].normal or not u[2] or self._todo(u)) for u in batch]
                later += [u for u, new in zip(batch, fresh) if not new]
                batch = [u for u, new in zip(batch, fresh) if new]
            for t in {u[0]: None for u in batch if not u[0].normal}:
                submit(self._prepare, t)
            drain()
            todo = [(u, checks) for u in batch if u[0].normal and (checks := self._todo(u))]
            for t in {u[0]: None for u, _ in todo if not u[0].host}:
                submit(self._prepare, t)        # an answer that was let go after an earlier batch
            drain()
            for unit, checks in todo:
                t = unit[0]
                if not t.host and t.base is None:
                    continue                    # stopped meanwhile, or the target fell silent
                point, where = self._where(unit)
                for check in checks:
                    if alone and (by := self._proven.get((_kind(check.info.id), where))):
                        # A measurement takes half a minute of waiting here and would only say the same again.
                        self._coverage.set(check.info.id, where, "not_run", PROVEN + by)
                        continue
                    call = (check.run_host, t.req.url) if t.host else (check.run_request, t.req, t.base) if point is None \
                        else (check.run_point, point, t.base)
                    submit(self._guard, check, where, t.normal, *call)
                    if alone:
                        drain()
            drain()
            for t in {u[0]: None for u in batch}:
                t.base, t.points = None, []

    # ── the scan ─────────────────────────────────────────────────────────────
    def _targets(self, seeds: Iterable, skipped: list) -> list:
        ses, out, seen, outside = self.session, [], set(), 0
        for seed in seeds:
            req = seed if isinstance(seed, Req) else Req(str(seed))
            if not ses.client.allows(req.url):
                outside += 1
                if outside <= MAX_LISTED:
                    skipped.append(f"out of scope: {req.url}"[:300])
                continue
            key = request_key(req)
            if key not in seen:
                seen.add(key)
                own = [k for k, v in req.headers if v] + [k for k, _ in ses.client.headers if ses.client.sends_credentials(req.url)]
                signed = any(map(is_credential, own)) or ses.client.keeper is not None and ses.client.sends_credentials(req.url)
                out.append(_Target(req, key, "session" if signed else "anonymous"))
        if outside > MAX_LISTED:
            skipped.append(f"out of scope: {outside - MAX_LISTED} more")
        return out

    def _select(self, skipped: list) -> list:
        """The checks to run. Those that the risk classes or a missing callback server leave out are told."""
        opt, ses = self.options, self.session
        wanted = registry.select(opt.checks, opt.tags, opt.exclude, RISKS)
        everywhere = Place(ANY, ANY, "", ANY, ANY)
        out, closed = [], {}
        for check in wanted:
            cid, risk = check.info.id, check.info.risk
            if risk not in ses.allow_risk:
                closed.setdefault(risk, []).append(cid)
                self._coverage.set(cid, everywhere, "not_run", f"needs --allow {risk.replace('_', '-')}")
            elif check.info.needs_oob and not ses.oob.enabled:
                skipped.append(f"{cid}: needs an out-of-band server")
                self._coverage.set(cid, everywhere, "not_run", "needs an out-of-band server")
            else:
                out.append(check)
        skipped += [f"{len(ids)} checks not run, risk class {risk} is not allowed: {', '.join(ids)}" for risk, ids in closed.items()]
        return out

    def _watch(self):
        """Counts every exchange and every remark of a check into its cell. Returns the undo."""
        ses, client, log, record, new = self.session, self.session.client, self.session.log, self.session.client.record, self.session.oob.new

        def count(req, resp):
            if cell := CELL.get():
                cell.saw(req, resp)

        def raw(req, resp):                     # sent past the observers: smuggling, WebSocket handshakes
            count(req, resp)
            if record:
                record(req, resp)

        def remark(text):
            if cell := CELL.get():
                cell.notes.append(str(text)[:200])
            log(text)

        def token(*args, **kw):
            handle = new(*args, **kw)
            if handle and (cell := CELL.get()):
                self._tokens[handle.token] = cell.at
            return handle

        client.observers.append(count)
        client.record, ses.log, ses.oob.new = raw, remark, token

        def undo():
            client.observers.remove(count)
            client.record, ses.log = record, log
            del ses.oob.new
        return undo

    def run(self, seeds: Iterable) -> ScanReport:
        """``seeds``: URLs or :class:`Req`. Out-of-scope seeds are skipped and listed."""
        started = time.monotonic()
        opt, ses, report = self.options, self.session, ScanReport(coverage=self._coverage)
        checks = self._checks = self._select(report.skipped)
        report.checks = [c.info.id for c in checks]
        report.errors += [f"module {k}: {v}" for k, v in registry.errors().items()]
        targets = self._targets(seeds, report.skipped)
        report.targets = len(targets)
        origins = {(t.origin, t.identity): None for t in targets}
        hosts = [_Target(Req(base), ("GET", base, ()), who, host=True, normal=Normal()) for base, who in origins]

        ready, held = [], 0
        for t in targets:
            if t.req.state_changing and not ses.allows_risk("state_changing"):
                held += 1
                if held <= MAX_LISTED:
                    report.skipped.append(f"may change data (allow state_changing to test): {t.req.method} {t.req.url}"[:300])
                self._all_of(t, "held", "may change data")
            else:
                ready.append(t)
        if held > MAX_LISTED:
            report.skipped.append(f"may change data (allow state_changing to test): {held - MAX_LISTED} more requests")
        ready = _taking_turns(ready)

        observer = PassiveObserver() if opt.passive else None
        if observer:
            ses.client.observers.append(observer)
        self._observer = next((o for o in ses.client.observers if isinstance(o, PassiveObserver)), None)      # or the caller's own
        if self._observer:
            for t in targets:
                if t.req.state_changing:        # held back or not: the request itself is the lead
                    self._observer.review(t.req, None, t.identity == "session")
        undo = self._watch()
        jobs = []
        pool = ThreadPoolExecutor(max_workers=max(1, min(opt.workers, 16)), thread_name_prefix="raven-active")

        def submit(fn, *args):
            if len(jobs) >= MAX_QUEUED:
                drain()
            jobs.append(pool.submit(contextvars.copy_context().run, fn, *args))

        def drain():
            while jobs:
                jobs.pop().result()

        try:
            *parallel, exclusive = stages(checks)
            for order, alone in ((parallel, False), ([exclusive], True)):
                if exclusive and alone:
                    self._collect_oob(0)        # what a callback has proved by now needs no measurement
                later: list = []
                self._later.append(later)
                self._work(self._units(ready, hosts, order), submit, drain, alone, later)
                self._work(iter(later), submit, drain, alone)
            self._collect_oob(opt.oob_wait)
        except KeyboardInterrupt:
            ses.client.stop.set()
            self._stopped = "interrupted"
        finally:
            pool.shutdown(wait=True, cancel_futures=True)
            undo()
            if observer:
                ses.client.observers.remove(observer)
        if self._stopped:
            self._fill(ready, hosts, self._stopped)
        report.points = sum(len(t.first or ()) + len(t.again) for t in ready if t.normal)
        report.findings = merge_findings(self._findings)
        report.signals = observer.signals() if observer else []
        report.errors += [text + (f" ({n} times)" if n > 1 else "") for text, n in self._errors.items()]
        again = f"{self._coverage.reused} tests not repeated: clean in an earlier run" if self._coverage.reused else ""
        told, ses.notes = ses.notes, []
        report.skipped = [*ses.client.notes(), *self._coverage.gaps(told), *filter(None, [again]),
                          *told, *report.skipped, *self._silent]
        report.requests_sent, report.stopped = ses.client.sent, self._stopped
        report.elapsed_s = time.monotonic() - started
        return report

    def _fill(self, targets: list, hosts: list, reason: str) -> None:
        """A cell for everything that the end of the scan left undone."""
        cov = self._coverage
        for t, number, checks in (u for part in self._later for u in part):     # not looked at again: still what it was
            _, where = self._where((t, number, checks))
            self._reuse(where, {c: self.options.known.settled(c.info.id, where) for c in checks if not cov.get(c.info.id, where)})
            t.points = []
        for h in hosts:
            cov.fill(self._ids(h, "host"), [h.place(HOST)], "cut", reason)
        for t in targets:
            if t.normal is None:
                if not t.dead:
                    self._all_of(t, "cut", reason)
                continue
            cov.fill(self._ids(t, "request"), [t.place(REQUEST)], "cut", reason)
            cov.fill(self._ids(t, "point"), [t.place(p.label()) for p in self._points(t)], "cut", reason)
            t.points = []
        blind = {c.info.id for c in self._checks if c.info.needs_oob}       # nobody waited for their callbacks
        for check, where in [(c, w) for c, w, m in cov.rows() if c in blind and m.outcome == "clean"] if blind else ():
            cov.set(check, where, "cut", "the scan ended before its callbacks could arrive")

    def _collect_oob(self, wait: float) -> None:
        oob = self.session.oob
        if not oob.enabled or not oob.handles:
            return
        deadline = time.monotonic() + wait
        while True:
            for hit in oob.poll():
                handle = oob.handles.get(hit.token)
                if handle is None or handle.finding is None:
                    continue
                f = handle.finding
                f.confidence = "confirmed"
                f.detail.setdefault("interactions", []).append(
                    {"protocol": hit.protocol, "remote": hit.remote, "at": hit.at})
                with self._lock:
                    if f not in self._findings:
                        self._findings.append(f)
                if at := self._tokens.get(handle.token):
                    self._coverage.set(*at, "found")
                    self._proven.setdefault((_kind(at[0]), at[1]), at[0])
            left = deadline - time.monotonic()
            if left <= 0 or self.session.client.stop.wait(min(left, 2.0)):
                return
