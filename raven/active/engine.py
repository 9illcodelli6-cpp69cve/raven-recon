"""The active scanner: seeds in, verified candidate findings out.

Order of work: host checks (once per origin), then for every distinct request the request
checks and the point checks on each insertion point. Requests that could change data
(POST, PUT, PATCH, DELETE) are left alone unless ``state_changing`` was allowed. Every live
exchange is also handed to RAVEN's passive analyzers, so one scan yields both verified
findings and review signals.
"""
from __future__ import annotations

import contextvars
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Iterable
from urllib.parse import parse_qsl, urlsplit

from ..analysis import family
from . import registry
from .http import Req, Resp, StopScan
from .model import Check, Finding, insertion_points
from .session import Session

MAX_PASSIVE_EXCHANGES = 400
MAX_PASSIVE_BODY = 400_000
MAX_SIGNAL_URLS = 50            # pages named per signal
BATCH = 50                      # requests whose responses are held at the same time
MAX_QUEUED = 2000               # checks waiting for a worker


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

    def to_dict(self) -> dict:
        return {
            "findings": [f.to_dict() for f in self.findings], "signals": self.signals,
            "stats": {"requests_sent": self.requests_sent, "targets": self.targets, "points": self.points,
                      "checks": self.checks, "elapsed_s": round(self.elapsed_s, 1), "stopped": self.stopped},
            "errors": self.errors[:200], "skipped": self.skipped[:200],
        }


def origin_of(url: str) -> str:
    u = urlsplit(url)
    return f"{u.scheme}://{u.netloc}/"


def request_key(req: Req) -> tuple:
    """Requests that exercise the same code path share a key (ids and values ignored)."""
    names = ()
    if req.body:
        if req.body.lstrip()[:1] in ("{", "["):
            names = (len(req.body),) if len(req.body) > 20_000 else tuple(sorted(
                p.name for p in insertion_points(req, limit=500) if p.kind == "json"))
        else:
            names = tuple(sorted(k for k, _ in parse_qsl(req.body, keep_blank_values=True)))
    return (req.method, family(req.url), names)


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


class PassiveObserver:
    """Feeds live exchanges to the passive analyzers, once per endpoint family and status."""

    def __init__(self):
        self._seen: set = set()
        self._signals: dict = {}
        self._lock = threading.Lock()

    def __call__(self, req: Req, resp: Resp) -> None:
        if not resp.ok:
            return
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
            return sorted(self._signals.values(), key=lambda s: (rank.get(s["severity"], 9), -s["confidence"], s["kind"]))


def merge_findings(findings: Iterable[Finding]) -> list:
    """One finding per key: the most severe, then the best proven."""
    best: dict = {}
    for f in findings:
        k = f.key()
        if k not in best or f.rank < best[k].rank:
            best[k] = f
    return sorted(best.values(), key=lambda f: f.rank)


class Scanner:
    def __init__(self, session: Session, options: ScanOptions = None):
        self.session, self.options = session, options or ScanOptions()
        self._findings: list = []
        self._errors: list = []
        self._lock = threading.Lock()
        self._stopped = ""

    def _guard(self, check: Check, fn, *args) -> None:
        if self._stopped:
            return
        try:
            for finding in fn(self.session, *args) or ():
                with self._lock:
                    self._findings.append(finding)
                self.session.log(f"[{finding.severity}/{finding.confidence}] {finding.title} {finding.url}")
        except StopScan as exc:
            self._stopped = str(exc) or "stopped"
        except Exception as exc:
            with self._lock:
                self._errors.append(f"{check.info.id}: {type(exc).__name__}: {exc}"[:300])

    def run(self, seeds: Iterable) -> ScanReport:
        """``seeds``: URLs or :class:`Req`. Out-of-scope seeds are skipped and listed."""
        started = time.monotonic()
        opt, ses, report = self.options, self.session, ScanReport()
        checks = registry.select(opt.checks, opt.tags, opt.exclude, ses.allow_risk)
        if not ses.oob.enabled:
            dropped = [c.info.id for c in checks if c.info.needs_oob]
            report.skipped += [f"{cid}: needs an out-of-band server" for cid in dropped]
            checks = [c for c in checks if not c.info.needs_oob]
        report.checks = [c.info.id for c in checks]
        report.errors += [f"module {k}: {v}" for k, v in registry.errors().items()]

        targets, seen = [], set()
        for seed in seeds:
            req = seed if isinstance(seed, Req) else Req(str(seed))
            if not ses.client.allows(req.url):
                report.skipped.append(f"out of scope: {req.url}"[:300])
                continue
            key = request_key(req)
            if key not in seen:
                seen.add(key)
                targets.append(req)
        report.targets = len(targets)

        observer = PassiveObserver() if opt.passive else None
        if observer:
            ses.client.observers.append(observer)
        by = {s: [c for c in checks if c.info.scope == s] for s in ("host", "request", "point")}
        jobs = []
        pool = ThreadPoolExecutor(max_workers=max(1, min(opt.workers, 16)), thread_name_prefix="raven-active")

        def submit(fn, *args):
            if len(jobs) >= MAX_QUEUED:          # a big import times all checks is millions of entries
                drain()
            jobs.append(pool.submit(contextvars.copy_context().run, fn, *args))

        def drain():
            while jobs:
                jobs.pop().result()

        try:
            origins = list(dict.fromkeys(origin_of(t.url) for t in targets))
            for base in origins:
                for check in by["host"]:
                    submit(self._guard, check, check.run_host, base)
            drain()
            live: list = []

            def prepare(req):
                if self._stopped:
                    return
                try:
                    base = ses.baseline(req)
                except StopScan as exc:
                    self._stopped = str(exc) or "stopped"
                    return
                except Exception as exc:         # one odd request must not end the scan
                    with self._lock:
                        self._errors.append(f"baseline {req.method} {req.url[:150]}: {type(exc).__name__}: {exc}"[:300])
                    return
                with self._lock:
                    if base is None:
                        report.skipped.append(f"no response: {req.method} {req.url}"[:300])
                    else:
                        live.append((req, base.samples[0]))

            ready = []
            for req in targets:
                if req.state_changing and not ses.allows_risk("state_changing"):
                    report.skipped.append(f"may change data (allow state_changing to test): {req.method} {req.url}"[:300])
                    continue
                ready.append(req)
            order = {id(t): i for i, t in enumerate(ready)}
            for start in range(0, len(ready), BATCH):
                if self._stopped:
                    break
                live.clear()
                for req in ready[start:start + BATCH]:
                    submit(prepare, req)
                drain()
                live.sort(key=lambda t: order[id(t[0])])
                for req, resp in live:
                    for check in by["request"]:
                        submit(self._guard, check, check.run_request, req, resp)
                    points = insertion_points(req, headers=opt.header_points, limit=opt.max_points)
                    report.points += len(points)
                    for point in points:
                        for check in by["point"]:
                            submit(self._guard, check, check.run_point, point, resp)
                drain()
            self._collect_oob()
        except KeyboardInterrupt:
            ses.client.stop.set()
            self._stopped = "interrupted"
        finally:
            pool.shutdown(wait=True, cancel_futures=True)
            if observer:
                ses.client.observers.remove(observer)
        report.findings = merge_findings(self._findings)
        report.signals = observer.signals() if observer else []
        report.errors += self._errors
        report.skipped = [n for n in [ses.client.withheld_note()] if n] + report.skipped
        report.requests_sent, report.stopped = ses.client.sent, self._stopped
        report.elapsed_s = time.monotonic() - started
        return report

    def _collect_oob(self) -> None:
        oob = self.session.oob
        if not oob.enabled or not oob.handles:
            return
        deadline = time.monotonic() + self.options.oob_wait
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
            left = deadline - time.monotonic()
            if left <= 0 or self.session.client.stop.wait(min(left, 2.0)):
                return
