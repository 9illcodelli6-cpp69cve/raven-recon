"""What a scan really tested, measured while it runs.

One cell is one check on one input (or request, or host) as one identity. The engine writes it after
the check ran, from the answers the check got, so "clean" is never a claim: it means the check ran,
every probe was answered and none of the answers was a refusal. Everything else has its own outcome
and a reason. What was not reached is a cell too, because a missing line reads like a tested one.

Cells are kept as numbers into a table of distinct results: a big import has millions of them.
"""
from __future__ import annotations

import contextvars
import hashlib
import json
import os
import re
import tempfile
import threading
import time
from array import array
from collections import Counter
from itertools import islice
from typing import Iterable, Iterator, NamedTuple, Optional
from urllib.parse import urlsplit, urlunsplit

from ..security.redaction import redact
from .http import Resp

OUTCOMES = ("found", "clean", "refused", "no_answer", "error", "cut", "not_run", "held")
TESTED = ("found", "clean")
# Two results for one cell in the same scan (an input name that occurs twice): the later one in this order stays.
_TOLD = (("found", "with a finding"), ("clean", "clean"), ("refused", "refused by the target"), ("no_answer", "without an answer"),
         ("error", "without a verdict"), ("cut", "cut off"), ("held", "held back"), ("not_run", "not run"))
_WEIGHT = {o: i for i, o in enumerate(("not_run", "held", "clean", "cut", "error", "no_answer", "refused", "found"))}

ANY = "*"                               # every endpoint, or every input of a request
HOST, REQUEST = "(host)", "(request)"   # where a check that has no single input belongs
NOTHING = "the check found nothing to send here"
SILENT = "the request itself got no answer"
UNDECIDED = "no verdict: "
PROVEN = "already confirmed on this input by "     # no gap: a second proof by other means was left out
CRASH = "failed in RAVEN itself: "      # the scan lists these with their text among its errors
MAX_PLACES = 100_000
MAX_MARKS = 5_000                       # distinct results; a target that invents reasons gets a common one
MAX_FILE = 300 * 1024 * 1024
VERSION = 1

_BUSY = (429, 503)
_CLOSED = (401, 403, 406, 407, 451)
_BLOCK_TEXT = re.compile(
    r"(?:request|access|you|connection)[^<.]{0,40}\b(?:blocked|denied)\b|attention required|"
    r"verify (?:that )?you are (?:a )?human|looks like an? [^<.]{0,40}(?:attack|injection)", re.I)
MAX_BLOCK_PAGE = 20_000                 # block pages are short; a long page that says "blocked" is an article


class Mark(NamedTuple):
    """One distinct result. ``answer``: status and type of the normal answer it was measured against."""

    outcome: str
    reason: str = ""
    at: str = ""
    raven: str = ""
    answer: str = ""


class Place(NamedTuple):
    method: str
    endpoint: str          # family form: no ids, no values
    shape: str             # hash of the names in the body, "" without one
    point: str             # "query:q", HOST, REQUEST or ANY
    identity: str


def place(key: tuple, point: str, identity: str) -> Place:
    """``key``: ``engine.request_key``."""
    method, endpoint, names = key
    u = urlsplit(endpoint)
    shape = hashlib.sha256(json.dumps(names).encode()).hexdigest()[:12] if names else ""
    return Place(method, redact(urlunsplit((u.scheme, u.netloc.rpartition("@")[2], *u[2:])))[:2000], shape, point[:200], identity)


# ── one check on one place ───────────────────────────────────────────────────

CELL: contextvars.ContextVar = contextvars.ContextVar("raven_coverage_cell", default=None)


def refusal(resp: Resp, url: str = "", *, wording: bool = True) -> str:
    """Why this answer is a filter, a limit or a closed door and not the endpoint at work; "" when it is not."""
    from .proof import _LOGIN_URL
    signing_in = bool(_LOGIN_URL.search(urlsplit(url).path))       # there 401 and "back to the login" are ordinary answers
    if resp.status in _BUSY or resp.status in _CLOSED and not (signing_in and resp.status == 401):
        return str(resp.status)
    if 300 <= resp.status < 400:
        return "a redirect to the login" if not signing_in and _LOGIN_URL.search(resp.header("location")[:2000]) else ""
    if len(resp.body) > MAX_BLOCK_PAGE or resp.status >= 500:
        return ""
    from ..analyzers.waf_detect import classify_block
    if wording and _BLOCK_TEXT.search(resp.body) or classify_block(resp.status, resp.headers, resp.body).is_blocking:
        return "a block page"
    return ""


class Normal:
    """The normal answer, as the probes are compared with it."""

    def __init__(self, resp: Optional[Resp] = None, url: str = ""):
        self.answer = f"{resp.status} {resp.content_type[:60]}".strip() if resp else ""
        self.refusal = refusal(resp, url, wording=False) if resp else ""
        self.wording = bool(resp) and bool(_BLOCK_TEXT.search(resp.body[:MAX_BLOCK_PAGE]))


class Cell:
    """What happened while one check ran. Every exchange of its thread is counted here."""

    def __init__(self, normal: Normal, at: tuple = ()):
        self.normal, self.at = normal, at       # at: (check id, place)
        self.sent, self.lost, self.refused, self.notes = 0, 0, Counter(), []

    def saw(self, req, resp: Resp) -> None:
        self.sent += 1
        if not resp.ok:
            self.lost += 1
            return
        why = refusal(resp, req.url, wording=not self.normal.wording)
        if why and why != self.normal.refusal:
            self.refused[why] += 1

    def judge(self, scope: str, closed_is_normal: bool) -> tuple:
        """``(outcome, reason)`` of a check that ended without a finding. ``closed_is_normal``: 401 and 403 are
        what a healthy endpoint answers to this check."""
        def share(n):
            return "every probe" if n >= self.sent else "some probes"
        if not self.sent:
            return "not_run", self.notes[0] if self.notes else NOTHING
        if self.lost:
            return "no_answer", share(self.lost) + " got no answer"
        refused = Counter(self.refused)
        if closed_is_normal or scope == "host" and sum(refused.values()) < self.sent:
            refused = Counter({k: n for k, n in refused.items() if k in map(str, _BUSY) or k == "a block page"})
        if refused:
            kinds = ", ".join(sorted(refused))
            return "refused", f"{share(sum(refused.values()))} met {kinds}" + (f" (normal: {self.normal.answer})" if self.normal.answer else "")
        if self.normal.refusal and not (closed_is_normal and self.normal.refusal not in map(str, _BUSY)):
            return "refused", f"the request without a payload already gets {self.normal.refusal}"
        if self.notes:
            return "error", UNDECIDED + self.notes[0]
        return "clean", ""


# ── the matrix ───────────────────────────────────────────────────────────────

class Coverage:
    """check x place -> result. Thread-safe for writing."""

    def __init__(self):
        from .. import __version__
        self.raven, self.today = __version__, time.strftime("%Y-%m-%d", time.gmtime())
        self.places: dict = {}                  # Place -> array of numbers of marks, one per check, 0 = no cell
        self.dropped = 0                        # cells beyond MAX_PLACES
        self.reused = 0                         # cells taken from an earlier run instead of sent again
        self._checks: dict = {}                 # check id -> column
        self._marks: list = [None]
        self._numbers: dict = {}
        self._lock = threading.Lock()

    # writing
    def _number(self, mark: Mark) -> int:
        if mark not in self._numbers:
            if len(self._marks) >= MAX_MARKS:
                mark = Mark(mark.outcome, "(more different reasons than are kept)")
            if mark not in self._numbers:
                self._numbers[mark] = len(self._marks)
                self._marks.append(mark)
        return self._numbers[mark]

    def put(self, check: str, where: Place, mark: Mark, *, over: bool = False) -> None:
        """``over``: replace whatever is there; else the weightier of the two results stays."""
        with self._lock:
            row = self._row(where, [check])
            if row is not None:
                column = self._checks[check]
                old = self._marks[row[column]]
                if over or old is None or _WEIGHT[mark.outcome] >= _WEIGHT[old.outcome]:
                    row[column] = self._number(mark)

    def _row(self, where: Place, checks: list) -> Optional[array]:
        row = self.places.get(where)
        if row is None:
            if len(self.places) >= MAX_PLACES:
                self.dropped += len(checks)
                return None
            row = self.places[where] = array("H")
        for check in checks:
            self._checks.setdefault(check, len(self._checks))
        row.extend([0] * (len(self._checks) - len(row)))
        return row

    def _mark(self, outcome: str, reason: str, answer: str = "") -> Mark:
        if outcome not in _WEIGHT:
            raise ValueError(f"unknown outcome {outcome!r}")
        return Mark(outcome, redact(" ".join(str(reason)[:1000].split()))[:200] if reason else "", self.today, self.raven, answer)

    def set(self, check: str, where: Place, outcome: str, reason: str = "", answer: str = "") -> None:
        self.put(check, where, self._mark(outcome, reason, answer))

    def fill(self, checks: list, wheres: Iterable[Place], outcome: str, reason: str) -> None:
        """The same result for every cell of these that has none yet."""
        mark = self._mark(outcome, reason)
        with self._lock:
            number = self._number(mark)
            for where in wheres if checks else ():
                if (row := self._row(where, checks)) is not None:
                    for column in map(self._checks.__getitem__, checks):
                        row[column] = row[column] or number

    # reading
    def has(self, check: str) -> bool:
        return check in self._checks

    def get(self, check: str, where: Place) -> Optional[Mark]:
        row, column = self.places.get(where), self._checks.get(check)
        return None if row is None or column is None or column >= len(row) else self._marks[row[column]]

    def settled(self, check: str, where: Place, answer: Optional[str] = None) -> Optional[Mark]:
        """An earlier clean result that still counts: same version of RAVEN, same kind of normal answer (None: not known)."""
        mark = self.get(check, where)
        return mark if mark and mark.outcome == "clean" and mark.raven == self.raven and answer in (None, mark.answer) else None

    def rows(self) -> Iterator[tuple]:
        """``(check id, Place, Mark)`` of every cell."""
        names = list(self._checks)
        for where, row in self.places.items():
            for column, number in enumerate(row):
                if number:
                    yield names[column], where, self._marks[number]

    def merge(self, newer: "Coverage") -> "Coverage":
        """Take in a later run. Its result wins, unless it says less: a test that was cut or refused today does
        not undo the one that was done last week. Returns ``self``."""
        def requests(cov):
            return {p._replace(point="") for p in cov.places if p.point not in (ANY, HOST)}
        known, now = requests(self), requests(newer)
        for where in [p for p in self.places if p.point == ANY and p._replace(point="") in now]:
            del self.places[where]              # "nothing was tested here" is no longer true
        for check, where, mark in newer.rows():
            if where.point == ANY and where.endpoint != ANY and where._replace(point="") in known:
                continue
            old = self.get(check, where)
            if old is None or mark.outcome in TESTED or old.outcome not in TESTED:
                self.put(check, where, mark, over=True)
        self.dropped += newer.dropped
        return self

    # summaries
    def _patterns(self) -> Iterator[tuple]:
        """``([(check id, mark), ...], [place, ...])``: places with the same results once. There are few of those."""
        names, same = list(self._checks), {}
        for where, row in self.places.items():
            same.setdefault(row.tobytes(), []).append(where)
        for cells, places in same.items():
            row = array("H")
            row.frombytes(cells)
            yield [(names[c], self._marks[n]) for c, n in enumerate(row) if n], places

    def _endpoints(self) -> tuple:
        """``(number of endpoints, the tested ones, {untested one: (outcome, reason)})``."""
        seen, tested = {}, set()
        for cells, places in self._patterns():
            done = any(m.outcome in TESTED for _, m in cells)
            why = Counter((m.outcome, m.reason) for _, m in cells if m.outcome not in TESTED and m.reason != NOTHING)
            for where in places:
                if where.endpoint != ANY and where.point != HOST:
                    at = where._replace(point="", identity="")
                    seen.setdefault(at, Counter()).update(why)
                    if done:
                        tested.add(at)
        return len(seen), tested, {p: c.most_common(1)[0][0] for p, c in seen.items() if c and p not in tested}

    def summary(self, endpoints: int = 200) -> dict:
        """Numbers, and the endpoints on which no check came to a result (at most ``endpoints`` of them)."""
        outcomes, by_check = Counter(), {}
        for cells, places in self._patterns():
            for check, mark in cells:
                outcomes[mark.outcome] += len(places)
                by_check.setdefault(check, Counter())[mark.outcome] += len(places)
        seen, tested, untested = self._endpoints()
        return {"cells": outcomes.total(), "outcomes": {o: outcomes[o] for o in OUTCOMES if outcomes[o]},
                "endpoints": seen, "endpoints_tested": len(tested), "endpoints_untested": len(untested),
                "untested": [{"method": p.method, "endpoint": p.endpoint, "outcome": o, "reason": r}
                             for p, (o, r) in islice(untested.items(), endpoints)],
                "reused": self.reused, "not_recorded": self.dropped, "by_check": {c: dict(n) for c, n in sorted(by_check.items())}}

    def line(self) -> str:
        """The matrix in one sentence."""
        s = self.summary(0)
        idle = s["endpoints"] - s["endpoints_tested"] - s["endpoints_untested"]
        told = ", ".join(f"{s['outcomes'][o]} {text}" for o, text in _TOLD if o in s["outcomes"])
        return f"{s['endpoints_tested']} of {s['endpoints']} endpoints have at least one finished test" \
            + (f", {idle} gave the checks nothing to test" if idle else "") + f". Tests: {told or 'none'}."

    def gaps(self, told: Iterable[str] = (), limit: int = 8) -> list:
        """Lines for people: what ran without a result, or was meant to run and did not. Requests that were
        held, silent or failed, and what the operator's choices left out, already have their own line in a scan,
        and so do the remarks of checks in ``told``."""
        told = {self._mark("error", UNDECIDED + t[:200]).reason for t in told}
        groups: dict = {}                       # (outcome, reason) -> [tests, checks, endpoints]
        for cells, places in self._patterns():
            places = [p for p in places if p.endpoint != ANY]
            for check, mark in cells if places else ():
                if mark.outcome in (*TESTED, "held") or mark.reason in (NOTHING, SILENT) or mark.reason in told \
                        or mark.reason.startswith((CRASH, PROVEN)):
                    continue
                group = groups.setdefault((mark.outcome, mark.reason), [0, {}, {}])
                group[0] += len(places)
                group[1][check] = None
                group[2].update(dict.fromkeys(f"{p.method} {p.endpoint}" for p in places))
        out = []
        seen, _, untested = self._endpoints()
        names = [f"{p.method} {p.endpoint}" for p, (o, r) in untested.items() if o != "held" and r != SILENT and not r.startswith(CRASH)]
        if names:
            out.append(f"no check came to a result on {len(names)} of {seen} endpoints: {_few(names, 5)}")
        ranked = sorted(groups.items(), key=lambda g: -g[1][0])
        for (outcome, reason), (count, checks, places) in ranked[:limit]:
            out.append(f"{outcome.replace('_', ' ')}: {reason}: {count} tests on {_few(list(places), 3)}; checks: {_few(sorted(checks), 4)}")
        if len(ranked) > limit:
            out.append(f"{len(ranked) - limit} more reasons are in the coverage data")
        if self.dropped:
            out.append(f"about {self.dropped} tests are not in the coverage data, which keeps {MAX_PLACES} inputs")
        return out

    # files
    def to_dict(self) -> dict:
        """``marks`` are the distinct results; a place names, per mark, the checks that ended with it."""
        places = []
        for where, row in self.places.items():
            cells: dict = {}
            for column, number in enumerate(row):
                if number:
                    cells.setdefault(str(number - 1), []).append(column)
            places.append({**where._asdict(), "cells": cells})
        return {"raven_coverage": VERSION, "checks": list(self._checks), "marks": [m._asdict() for m in self._marks[1:]],
                "places": places, "not_recorded": self.dropped}

    @classmethod
    def from_dict(cls, data: dict) -> "Coverage":
        """Raises ``ValueError`` when ``data`` is not a matrix."""
        def text(value, size):
            if not isinstance(value, str) or len(value) > size:
                raise ValueError("a text is missing or too long")
            return value
        out = cls()
        try:
            if data["raven_coverage"] != VERSION:
                raise ValueError("unknown version")
            checks = [text(c, 100) for c in data["checks"]]
            marks = [Mark(**{f: text(m[f], 300) for f in Mark._fields}) for m in data["marks"]]
            if len(checks) > 2000 or len(set(checks)) != len(checks) or any(m.outcome not in OUTCOMES for m in marks):
                raise ValueError("bad checks or outcomes")
            for row in data["places"]:
                where = Place(*(text(row[f], 2000) for f in Place._fields))
                for number, columns in row["cells"].items():
                    for column in columns:
                        if not (0 <= int(number) < len(marks) and 0 <= column < len(checks)):
                            raise ValueError("a cell points outside the table")
                        out.put(checks[column], where, marks[int(number)])
            out.dropped += int(data.get("not_recorded") or 0)
        except (KeyError, TypeError, AttributeError) as exc:
            raise ValueError(f"not a coverage file ({type(exc).__name__})") from None
        return out


def _few(names: list, most: int) -> str:
    return ", ".join(names[:most]) + (f" and {len(names) - most} more" if len(names) > most else "")


def load(path) -> Coverage:
    """The matrix in ``path``; an empty one when there is no such file yet."""
    try:
        if path.stat().st_size > MAX_FILE:
            raise ValueError("the coverage file is too large")
        return Coverage.from_dict(json.loads(path.read_text(encoding="utf-8")))
    except FileNotFoundError:
        return Coverage()
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"{path}: {exc}"[:400]) from None


def save(path, coverage: Coverage) -> None:
    """Written beside the old file and moved over it, readable by the owner only: it lists the target's addresses."""
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")       # mode 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(coverage.to_dict(), out, ensure_ascii=True, separators=(",", ":"))
        os.replace(temp, path)
    except BaseException:
        os.unlink(temp)
        raise
