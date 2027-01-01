"""Stops an agent that goes in circles: the same call again and again, or turn after turn without anything new.

Decided by code on the exact call and the hash of its answer. What the operator writes to the run starts all
counts again. Tools whose answer changes by itself (a job's state) are never refused, only slowed down.
"""
from __future__ import annotations

import json
from collections import Counter
from typing import Any, Dict, List, Optional

POLLS = frozenset({"collection_status", "active_result", "hunt_status"})
QUIET = frozenset({"note", "read_observation"})         # fine to use, but no progress by themselves
SAME_ANSWER = 3         # so often the same answer to the same call, then it is not run again
SAME_CALL = 10          # so often the same call, whatever it answers
WARN_AFTER, STOP_AFTER = 5, 8           # turns without anything new
_READS = ("GET", "HEAD", "OPTIONS")


def call_key(name: str, inp: Dict[str, Any]) -> str:
    """What the call does: without the reason given for it, and a request as it is sent, however it was written down."""
    what = {k: v for k, v in inp.items() if k != "purpose"}
    if name == "http_request":
        from .tools import _request
        what = _request(inp)
        what["headers"] = sorted((k.strip().lower(), v.strip()) for k, v in what["headers"].items())
    return json.dumps([name, what], sort_keys=True, default=str)


def changes_something(name: str, inp: Dict[str, Any]) -> bool:
    return (name in ("write_file", "start_collection", "active_scan", "start_hunt")
            or name == "http_request" and str(inp.get("method") or "").upper() not in _READS)


class LoopGuard:
    def __init__(self):
        self.reset()

    def reset(self) -> None:
        self._calls: Counter = Counter()
        self._last: Dict[str, List[Any]] = {}        # call -> [hash of the answer, times in a row, its id]
        self._seen: set = set()
        self._denied: set = set()
        self._new = self._polled = False
        self.barren = 0

    def refuse(self, name: str, inp: Dict[str, Any]) -> Optional[str]:
        """Why this call is not run again, or None."""
        key = call_key(name, inp)
        if key in self._denied:
            return "the operator denied this exact call. It is not asked again; do something else."
        if name in POLLS:
            return None
        _, times, oid = self._last.get(key, (None, 0, None))
        if times >= SAME_ANSWER:
            return f"this exact call gave the same answer {times} times ({oid}). Use that answer, or change the call."
        if self._calls[key] >= SAME_CALL:
            return f"this exact call ran {SAME_CALL} times. Change it, or go on with something else."
        return None

    def wait(self, name: str, inp: Dict[str, Any]) -> float:
        """Seconds to wait before a job is asked for its state again without news."""
        return min(30.0, 5.0 * self._last.get(call_key(name, inp), (None, 0, None))[1]) if name in POLLS else 0.0

    def denied(self, name: str, inp: Dict[str, Any]) -> None:
        self._denied.add(call_key(name, inp))

    def after(self, name: str, inp: Dict[str, Any], digest: str, error: bool, oid: Optional[str]) -> None:
        key = call_key(name, inp)
        if changes_something(name, inp) and not error:       # what others answered before may be different now
            self._last = {k: v for k, v in self._last.items() if k == key}
        last = self._last.get(key)
        self._last[key] = [digest, last[1] + 1 if last and last[0] == digest else 1, oid]
        self._calls[key] += 1
        if name in POLLS:
            self._polled = True
        elif name not in QUIET and not error and digest not in self._seen:
            self._new = True
        self._seen.add(digest)

    def end_turn(self) -> Optional[str]:
        """``warn`` or ``stop`` when turns go by without a new answer. A turn that only waited for a job does not count."""
        new, polled, self._new, self._polled = self._new, self._polled, False, False
        if new:
            self.barren = 0
        elif not polled:
            self.barren += 1
            if self.barren >= STOP_AFTER:
                return "stop"
            if self.barren == WARN_AFTER:
                return "warn"
        return None
