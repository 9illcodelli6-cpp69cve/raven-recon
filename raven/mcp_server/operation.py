"""One tool call as a step of a hunt, so that it passes the same gates: judge, question, robots.txt, budget, pace, audit.

``Operation`` is a hunt that consists of one step. ``SteppedHunt`` is the whole hunt, whose findings are kept after
each step and which can wait for the agent before each one. Neither decides anything by itself: that is the guard's.
"""
from __future__ import annotations

from typing import Callable, Iterable, Optional

from ..active.engine import origin_of
from ..active.http import StopScan
from ..active.session import Session
from ..analysis import clean
from ..autopilot.guard import Guard
from ..autopilot.hunt import ROBOTS_HOPS, Hunt, Options, Step


class _Guarded(Hunt):
    def _gate(self, host: str) -> None:
        if self.guard.audit.broken:             # in Manual as well: what is not recorded is not sent
            raise StopScan("the audit log cannot be written")
        super()._gate(host)


class Operation(_Guarded):
    def __init__(self, session: Session, guard: Guard, ask: Callable[[Step], str], *, title: str, work: Callable[[list], object],
                 urls: Iterable[str], requests: int, why: str = "", risk: str = "safe", checks: Iterable[str] = (), tags: Iterable[str] = ()):
        super().__init__(session, guard, ask, Options())
        self._urls, self._work = list(dict.fromkeys(urls)), work
        self._offer = {"title": title, "why": why, "risk": risk, "checks": tuple(checks), "tags": tuple(tags)}
        self._most = requests
        self.output: Optional[object] = None
        self._closed_off = False                        # its robots.txt, read just now, leaves nothing open

    @property
    def state(self) -> str:
        """done, partly done, failed, declined, held or refused."""
        return "refused" if self._closed_off else self.result.steps[-1]["state"] if self.result.steps else "failed"

    @property
    def note(self) -> str:
        return (self.result.steps[-1]["note"] if self.result.steps else "") or self.result.stopped

    def _gate(self, host: str) -> None:
        self.guard.pace(host, self.client.stop)         # shared by all calls: also a Crawl-delay learned in an earlier one
        super()._gate(host)

    def _hunt(self, targets: list, seeds: list) -> None:
        self._keep_time, self.client.max_requests = 0.0, self._limit        # nothing is kept back for a proof
        fresh = {origin_of(u) for u in self._urls if not self.guard.refuses(u) and not self.guard.knows_robots(u)}
        self._step(self._offer.pop("title"), self._go, urls=self._urls, requests=self._most + (ROBOTS_HOPS + 1) * len(fresh),
                   take=lambda out: setattr(self, "output", out), **self._offer)

    def _go(self) -> object:
        for base in dict.fromkeys(map(origin_of, self._urls)):
            if not self.guard.knows_robots(base):
                self._read_robots(base)
        self.client.rate = self.guard.rules.rate            # the pace above knows each host's own delay
        why = {u: self.guard.refuses(u) for u in self._urls}
        self.result.not_tested += [f"{u}: {reason}"[:400] for u, reason in why.items() if reason]
        open_ = [u for u in self._urls if not why[u]]
        if not open_:
            self._closed_off = True
            raise ValueError("nothing was sent: " + next(iter(why.values()), "no address"))
        return self._work(open_)

    def _prove(self) -> None:
        pass

    def _finish(self) -> None:
        for base in self._later:                            # a redirect or a link led there: its robots.txt is not read
            self.result.not_tested.append(f"{base}: another origin, give it as an address of its own to include it"[:400])
        self.guard.audit.write("end", state=self.state, requests=self.client.sent)


class SteppedHunt(_Guarded):
    """``turn(step dict) -> "run" | "skip" | "stop"`` is the agent's choice before each step. "run" approves nothing:
    the step then goes to the guard and, in Manual, to the operator. ``keep`` gets the findings after each step."""

    def __init__(self, session: Session, guard: Guard, ask: Callable[[Step], str], options: Options,
                 keep: Callable[[list], None], turn: Optional[Callable[[dict], str]] = None):
        super().__init__(session, guard, ask, options)
        self._keep, self._turn = keep, turn

    def _step(self, title: str, work: Callable[[], object], **kw):
        if self._turn is not None:
            told = {"title": clean(title, 200), "why": clean(kw.get("why", ""), 400), "urls": list(kw.get("urls", ()))[:10],
                    "risk": kw.get("risk", "safe"), "at_most_requests": kw.get("requests", 0), "checks": list(kw.get("checks", ()))[:30]}
            choice = self._turn(told)
            if choice == "stop":
                self._ended = True
                raise StopScan("the agent ended the hunt")
            if choice != "run":
                self._number += 1
                self._log(Step(f"s{self._number}", told["title"], told["why"], tuple(told["urls"]), told["risk"]), "declined", "skipped by the agent")
                return None
        try:
            return super()._step(title, work, **kw)
        finally:
            self._keep(list(self._findings))
