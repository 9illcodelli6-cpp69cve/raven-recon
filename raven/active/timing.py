"""One way to decide whether a response is late *because* the payload asked for it.

Used by every check that proves an injection by a delay. The facts it rests on:

* **A server that waits cannot answer early.** Network, load and garbage collection only ever add time. One answer that
  arrives before the time asked for is over settles the matter, so a safe input costs one request per payload.
* **Noise does not know what was asked.** After a late answer, blocks of four requests follow: twice no delay, once the
  short and once the long one, in an order drawn anew for each block. If the delay were not executed, each of the
  12 orders would fit the measured times equally well. ``chance`` is the share of orders that fit at least
  as well as the real one (an exact permutation test, no assumption about how the noise looks). The late
  answer that raised the suspicion was selected for being late and does not count as evidence.
* **Every block has its own controls**, so a target that gets slower or faster meanwhile is compared with itself.
* **The delay must follow the number**: the gap between short and long has to be that of the numbers, times 1 to 4 (a
  page may run a statement more than once). A filter that holds suspicious requests for a fixed time fails here.

The caller makes every payload textually new (``send`` gets the seconds only): otherwise a cache, or a delay that depends
on the text, would repeat itself and look like proof.

When the noise hides the delays the answer is ``undecided`` and is written to the session's notes with the smallest delay that
could have been seen. Silence would read as "tested". Nothing here sends by itself; requests and asked seconds are capped.
"""
from __future__ import annotations

import contextlib
import itertools
import random
import threading
import weakref
from collections import Counter
from dataclasses import dataclass, field
from statistics import median
from typing import Any, Callable, Iterable, Optional

from .http import Resp, StopScan

ALPHA = 0.002               # share of orders that may fit as well as the real one, at each of at most three looks
BLOCKS = (3, 5)             # look after 3 blocks, and after 4 and 5 when that did not decide
MAX_RUNS = 4                # times one request may execute the delay
MAX_REQUESTS = 45           # per insertion point
MAX_ASKED = 60.0            # seconds of delay asked for per insertion point
MAX_NOISY = 2               # inputs of one address that may end undecided in its noise before the others are left out
LONGEST = 11.0              # a single answer should not take longer than this: clients give up
EARLY = 0.95                # timers and rounding: an answer after 95 % of the time is not early

_ORDERS = tuple(itertools.permutations(range(4), 2))        # (place of the short one, place of the long one)
_rng = random.SystemRandom()
_locks: Any = weakref.WeakKeyDictionary()
_noisy: Any = weakref.WeakKeyDictionary()                   # client -> {address: undecided measurements}
_guard = threading.Lock()


def _client(ctx):
    client = getattr(ctx, "client", ctx)
    return getattr(client, "_client", client)               # a proof run wraps the session's client


@contextlib.contextmanager
def alone(ctx):
    """One time measurement at a time per session. Many servers answer the requests of one login one after the other, so
    the delay of a neighbour's payload would show up in ours."""
    client = _client(ctx)
    with _guard:
        lock = _locks.setdefault(client, threading.Lock())
    stop = getattr(client, "stop", None)
    while not lock.acquire(timeout=0.2):
        if stop is not None and stop.is_set():
            raise StopScan("stopped")
    try:
        yield
    finally:
        lock.release()


def spellings() -> Callable[[float], float]:
    """Seconds with a few thousandths added that differ each time, so that no two payloads read the same."""
    thousandths = iter(_rng.sample(range(1, 100), 99))
    return lambda seconds: round(seconds + next(thousandths) / 1000, 3)


@dataclass
class Block:
    """Four answers in the order they were sent."""

    short: float            # seconds
    long: float
    ms: list
    at: tuple               # places of the short and the long request

    def split(self, at=None) -> tuple:
        """(control, other control, short, long) in ms; the first control is the quicker one."""
        s, l = at or self.at
        quick, slow = sorted(self.ms[i] for i in range(4) if i not in (s, l))
        return quick, slow, self.ms[s], self.ms[l]

    def misfit(self, runs: int, at=None) -> int:
        """Distance (10 ms steps) between the times and ``runs`` executions of the delay asked. Capped per
        request, so that one stalled answer cannot outweigh the others."""
        base, other, short, long = self.split(at)
        cap = 750 * self.short
        return round(sum(min(abs(x), cap) for x in (
            other - base, short - base - 1000 * runs * self.short, long - base - 1000 * runs * self.long)) / 10)


@dataclass
class Measurement:
    verdict: str                                    # yes | no | undecided
    reason: str = ""
    blocks: list = field(default_factory=list)
    runs: int = 0                                   # executions of the delay per request
    chance: float = 1.0
    floor_ms: int = 0                               # a shorter delay could hide in the noise
    first: Optional[Resp] = None

    @property
    def normal_ms(self) -> float:
        return median(b.split()[i] for b in self.blocks for i in (0, 1)) if self.blocks else 0.0

    def rows(self) -> list:
        """(seconds asked, ms taken) in the order sent."""
        return [({b.at[0]: b.short, b.at[1]: b.long}.get(i, 0), ms) for b in self.blocks for i, ms in enumerate(b.ms)]

    def evidence(self) -> str:
        return (f"{len(self.blocks)} blocks in random order, asked -> ms: " + ", ".join(f"{s:g} s -> {ms:.0f}" for s, ms in self.rows())
                + f" (normal: {self.normal_ms:.0f} ms). {self.chance:.2%} of the possible orders would fit as well by chance"
                + (f"; the delay ran {self.runs} times per request." if self.runs > 1 else "."))

    def detail(self) -> dict:
        return {"normal_ms": self.normal_ms, "runs": self.runs, "chance": round(self.chance, 5), "floor_ms": self.floor_ms,
                "measurements": [{"seconds": s, "ms": ms} for s, ms in self.rows()]}


def chance(blocks: list) -> float:
    """Upper bound of the probability that a random order fits as well as the real one, if the delay has no effect."""
    real = min(sum(b.misfit(runs) for b in blocks) for runs in range(1, MAX_RUNS + 1))
    fitting = 0
    for runs in range(1, MAX_RUNS + 1):                     # how many orders give which sum, block by block
        sums = Counter({0: 1})
        for b in blocks:
            steps, grown = Counter(b.misfit(runs, at) for at in _ORDERS), Counter()
            for (have, n), (more, m) in itertools.product(sums.items(), steps.items()):
                if have + more <= real:
                    grown[have + more] += n * m
            sums = grown
        fitting += sums.total()
    return min(fitting / len(_ORDERS) ** len(blocks), 1.0)


def _gap(blocks) -> float:
    """Median extra time of the long over the short request, per second more asked."""
    return median((b.split()[3] - b.split()[2]) / (b.long - b.short) for b in blocks) / 1000


def judge(blocks: list) -> Measurement:
    """What the blocks say; ``no`` only when the noise could not have hidden a delay."""
    floor = round(2 * max(b.split()[1] - b.split()[0] for b in blocks))
    gap, p = _gap(blocks), chance(blocks)
    runs = round(gap)
    out = Measurement("undecided", blocks=blocks, runs=runs, chance=p, floor_ms=floor)
    late = median((b.split()[2] - b.split()[0]) / b.short for b in blocks) / 1000
    if 1 <= runs <= MAX_RUNS and p <= ALPHA and abs(gap - runs) <= 0.35 and abs(late - runs) <= 0.45 * runs:
        out.verdict = "yes"
    elif gap < 0.5 and floor <= 1000 * (blocks[0].long - blocks[0].short):
        out.verdict, out.reason = "no", "the time does not follow the number asked"
    return out


def address(req) -> str:
    """Method and path: what the noise of an answer time belongs to."""
    return f"{req.method} {req.url.partition('?')[0]}"


class _Cut(Exception):
    """This insertion point has had its share of requests or seconds."""


class Oracle:
    """Measures the payloads of one insertion point, within one allowance."""

    def __init__(self, ctx, asks: tuple):
        self.ctx, (self.short, self.long) = ctx, asks
        self.requests, self.asked = 0, 0.0

    def _ask(self, send, seconds) -> Resp:
        if self.requests >= MAX_REQUESTS or self.asked + seconds > MAX_ASKED:
            raise _Cut
        self.requests, self.asked = self.requests + 1, self.asked + seconds
        return send(seconds)

    def measure(self, send: Callable[[float], Resp], screen: float) -> Measurement:
        """``send(seconds)`` sends one payload, new in its text each time."""
        first = self._ask(send, screen)
        if not first.ok:
            return Measurement("undecided", f"no answer to a delay of {screen:g} s ({first.error or 'timeout'})", first=first)
        if first.elapsed_ms < screen * 1000 * EARLY:
            return Measurement("no", "early", first=first)
        # Several executions of the long delay must still fit into the client's timeout.
        long = self.long if first.elapsed_ms / 1000 * self.long / screen <= LONGEST else self.short * 1.5
        blocks: list = []
        while len(blocks) < BLOCKS[1]:
            order, ms = _rng.choice(_ORDERS), []
            for i in range(4):
                seconds = {order[0]: self.short, order[1]: long}.get(i, 0)
                resp = self._ask(send, seconds)
                if not resp.ok:
                    return Measurement("undecided", f"no answer to a delay of {seconds:g} s ({resp.error or 'timeout'})", blocks, first=first)
                if resp.elapsed_ms < seconds * 1000 * EARLY:
                    return Measurement("no", "early", blocks, first=first)
                ms.append(resp.elapsed_ms)
            blocks.append(Block(self.short, long, ms, order))
            if len(blocks) >= BLOCKS[0]:
                out = judge(blocks)
                if out.verdict != "undecided":
                    break
        out.first = first
        if out.verdict == "undecided":
            out.reason = (f"the same request without a delay varies by up to {out.floor_ms // 2} ms, so a delay below {out.floor_ms} ms "
                          "would not show" if out.floor_ms > 1000 * self.short else "the measured times contradict each other")
        return out


def find(ctx, name: str, candidates: Iterable, asks: tuple, where: str = "") -> Optional[tuple]:
    """The first ``(key, send)`` whose delay is executed, as ``(key, Measurement)``. What could not be decided goes to the
    session's notes under ``name``. Holds the session's measuring lock. ``where`` (``address``) is what the candidates are sent to: its
    noise does not depend on the input, so after ``MAX_NOISY`` inputs that drowned in it the others cost no more minutes."""
    oracle, screen, reason = Oracle(ctx, asks), asks[0], ""
    with alone(ctx):
        noisy = _noisy.setdefault(_client(ctx), Counter())
        if where and noisy[where] >= MAX_NOISY:
            candidates, reason = (), f"not measured: {MAX_NOISY} other inputs of this address drowned in its slow or changing answers"
        try:
            for key, send in candidates:
                got = oracle.measure(send, screen)
                if got.verdict == "yes":
                    return key, got
                if got.verdict == "undecided" or got.reason != "early":
                    # No answer, noise, or a server that is always this slow: more delays would prove nothing and only add load.
                    if got.blocks and (got.verdict == "no" or got.floor_ms > 1000 * asks[0]):
                        noisy[where] += 1
                    reason = got.reason if got.verdict == "undecided" else \
                        f"requests that ask for no delay already take {got.normal_ms:.0f} ms, so the other payloads were not measured"
                    break
                if got.first.elapsed_ms >= 1000 * EARLY * screen:
                    screen = asks[1]                        # late without our doing: ask for more from now on
        except _Cut:
            reason = f"stopped after {oracle.requests} requests and {oracle.asked:g} s of delay, the limit for one input"
    if reason:
        note = getattr(ctx, "note", None) or getattr(ctx, "log", None)
        if note:
            note(f"{name}: time-based test undecided: {reason}")
    return None
