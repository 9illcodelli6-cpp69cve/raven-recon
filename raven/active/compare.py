"""Response comparison: what counts as "a different page".

Boolean, parameter-discovery and authorization checks all rest on one question: did this
response change because of the input, or does the page always change? A ``Baseline``
answers it by learning which lines are stable over a few identical requests, then
comparing only those (the approach used by sqlmap, x8 and Burp's scanner).
"""
from __future__ import annotations

import copy
import re
from collections import Counter
from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import Iterable, Optional

from .http import Resp

MAX_COMPARE = 200_000
MAX_PAIRS = 20_000              # equal pairs up to which SequenceMatcher stays fast
_VOLATILE = re.compile(
    r"\b[0-9a-f]{16,}\b|\b[0-9a-f]{8}-[0-9a-f-]{27}\b|\b\d{10,13}\b|"
    r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d)?(?:\.\d+)?Z?|\b\d\d:\d\d:\d\d\b", re.I)


def normalise(text: str, remove: Iterable[str] = ()) -> str:
    """Body with timestamps, long hex ids and the given (reflected) strings blanked."""
    text = text[:MAX_COMPARE]
    for needle in sorted({r for r in remove if r}, key=len, reverse=True):
        text = text.replace(needle, "")
    return _VOLATILE.sub("#", text)


def lines(text: str) -> list:
    # Minified pages are one line: split on tag and object borders too.
    return [ln for ln in (p.strip() for p in re.split(r"[\r\n]+|(?<=>)(?=<)|(?<=[,{}])(?=[\"{])", text)) if ln]


def similarity(a: str, b: str) -> float:
    """0.0 – 1.0. Cheap exits first; bounded work on large bodies."""
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    la, lb = lines(a[:MAX_COMPARE]), lines(b[:MAX_COMPARE])
    if len(la) + len(lb) > 8:
        return _ratio(la, lb) if len(la) * len(lb) < 400_000 \
            else len(set(la) & set(lb)) / max(len(set(la) | set(lb)), 1)
    if len(a) + len(b) <= 800:
        return _ratio(a, b)
    return _ratio(*(re.findall(r"\w{1,8}|[^\w\s]", t[:8000]) for t in (a, b)))


def _ratio(x, y) -> float:
    """``SequenceMatcher.ratio``. Its time grows with the cube of repeated items (minutes, with the
    GIL held, for two pages of plain words), so heavily repeated input is compared by the share
    of three-item sequences both sides have."""
    cx, cy = Counter(x), Counter(y)
    if sum(n * cy[k] for k, n in cx.items()) <= MAX_PAIRS:
        return SequenceMatcher(None, x, y, autojunk=False).ratio()
    cx, cy = (Counter(zip(t, t[1:], t[2:])) for t in (x, y))
    return 2 * (cx & cy).total() / max(cx.total() + cy.total(), 1)


@dataclass(frozen=True)
class Diff:
    """Why a response differs from the baseline."""

    reason: str        # status | location | content_type | body
    detail: str
    ratio: float = 1.0


class Baseline:
    """Learned from two or more responses to the *same* request."""

    def __init__(self, samples: Iterable[Resp], reflected: Iterable[str] = ()):
        self.samples = [s for s in samples if s.ok]
        if not self.samples:
            raise ValueError("no usable baseline response")
        self.reflected = tuple(reflected)
        first = self.samples[0]
        self.status, self.location = first.status, first.header("location")
        self.content_type = first.content_type
        bodies = [lines(normalise(s.body, self.reflected)) for s in self.samples]
        common = set(bodies[0])
        for b in bodies[1:]:
            common &= set(b)
        self.stable = common
        self.order = [ln for ln in bodies[0] if ln in common]
        self.noisy = any(set(b) - common for b in bodies)
        self.stable_status = all(s.status == self.status for s in self.samples)

    def without(self, a: Resp, b: Resp) -> "Baseline":
        """Copy that no longer looks at the lines in which two answers to one and the same request differ."""
        x, y = (set(lines(normalise(r.body, self.reflected))) for r in (a, b))
        if x == y:
            return self
        out = copy.copy(self)
        out.stable = self.stable - (x ^ y)
        out.order, out.noisy = [ln for ln in self.order if ln in out.stable], True
        return out

    def ratio(self, resp: Resp, reflected: Iterable[str] = ()) -> float:
        """Share of stable lines still present, penalised by new lines when the page is not noisy."""
        got = lines(normalise(resp.body, (*self.reflected, *reflected)))
        have = set(got)
        if not self.stable:
            return 1.0 if not have or self.noisy else 0.0
        kept = len(self.stable & have) / len(self.stable)
        if self.noisy:
            return kept
        return kept * (1 - min(len(have - self.stable) / max(len(have), 1), 1.0) * 0.5)

    def differs(self, resp: Resp, reflected: Iterable[str] = (), *, threshold: float = 0.97) -> Optional[Diff]:
        """None when the response is the same page as the baseline."""
        if not resp.ok:
            return None
        if self.stable_status and resp.status != self.status:
            return Diff("status", f"{self.status} -> {resp.status}")
        where = resp.header("location")
        if normalise(where, reflected) != normalise(self.location, self.reflected):
            return Diff("location", f"{self.location!r} -> {where!r}"[:200])
        if resp.content_type != self.content_type:
            return Diff("content_type", f"{self.content_type} -> {resp.content_type}")
        ratio = self.ratio(resp, reflected)
        if ratio < threshold:
            return Diff("body", f"stable content ratio {ratio:.2f}", ratio)
        return None

    def same(self, resp: Resp, reflected: Iterable[str] = (), *, threshold: float = 0.97) -> bool:
        return resp.ok and self.differs(resp, reflected, threshold=threshold) is None
