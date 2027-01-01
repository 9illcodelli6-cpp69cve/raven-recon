"""Response comparison: what counts as "a different page".

Boolean, parameter-discovery and authorization checks all rest on one question: did this
response change because of the input, or does the page always change? A ``Baseline``
answers it by learning which lines are stable over a few identical requests, then
comparing only those (the approach used by sqlmap, x8 and Burp's scanner).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import Iterable, Optional

from .http import Resp

MAX_COMPARE = 200_000
_VOLATILE = re.compile(
    r"\b[0-9a-f]{16,}\b|\b[0-9a-f]{8}-[0-9a-f-]{27}\b|\b\d{10,13}\b|"
    r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d)?(?:\.\d+)?Z?|\b\d\d:\d\d:\d\d\b", re.I)


def normalise(text: str, remove: Iterable[str] = ()) -> str:
    """Body with timestamps, long hex ids and the given (reflected) strings blanked."""
    text = text[:MAX_COMPARE]
    for needle in sorted({r for r in remove if r}, key=len, reverse=True):
        text = text.replace(needle, "")
    return _VOLATILE.sub("#", text)


def _lines(text: str) -> list:
    # Minified pages are one line: split on tag and object borders too.
    return [ln for ln in (p.strip() for p in re.split(r"[\r\n]+|(?<=>)(?=<)|(?<=[,{}])(?=[\"{])", text)) if ln]


def similarity(a: str, b: str) -> float:
    """0.0 – 1.0. Cheap exits first; bounded work on large bodies."""
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    la, lb = _lines(a), _lines(b)
    if len(la) + len(lb) > 8:
        return SequenceMatcher(None, la[:3000], lb[:3000], autojunk=False).ratio() if len(la) * len(lb) < 400_000 \
            else len(set(la) & set(lb)) / max(len(set(la) | set(lb)), 1)
    return SequenceMatcher(None, a[:4000], b[:4000], autojunk=False).ratio()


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
        bodies = [_lines(normalise(s.body, self.reflected)) for s in self.samples]
        common = set(bodies[0])
        for b in bodies[1:]:
            common &= set(b)
        self.stable = common
        self.order = [ln for ln in bodies[0] if ln in common]
        self.noisy = any(set(b) - common for b in bodies)
        self.stable_status = all(s.status == self.status for s in self.samples)

    def ratio(self, resp: Resp, reflected: Iterable[str] = ()) -> float:
        """Share of stable lines still present, penalised by new lines when the page is not noisy."""
        lines = _lines(normalise(resp.body, (*self.reflected, *reflected)))
        have = set(lines)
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
