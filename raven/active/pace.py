"""How fast a host may be asked: the configured rate, or slower for as long as the host shows that it is too much.

The factor of a host starts at 1 (the configured rate) and can only lengthen the gap between requests:

* 429, 503 with ``Retry-After`` and two connection resets in a row double it, up to ``MAX_FACTOR``. Block pages (a WAF's page, not
  the application's "forbidden") on ``BLOCK_PATHS`` paths double it up to ``MAX_BLOCK_FACTOR``: a filter that refuses payloads is no overload,
* answers to requests that were sent before the last slow-down do not count twice,
* ``RECOVER`` good answers in a row halve it again, never below 1.

``Retry-After`` is waited for in full up to ``MAX_WAIT`` seconds. A longer one closes the path it was sent for until that time, and the
whole host when a second path says the same; requests there are refused here, not sent early and not sent another way.
"""
from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field
from datetime import timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

MAX_WAIT = 30.0                 # seconds a worker waits for one Retry-After
MAX_HOLD = 86_400.0             # longest time a host can ask for
MAX_FACTOR, MAX_BLOCK_FACTOR = 32.0, 4.0
RECOVER = 20
BLOCK_PATHS = 2
RESET = re.compile(r"ConnectionReset|RemoteDisconnected|BrokenPipe|ConnectionAborted|SSLEOF|EOF occurred|connection closed|Connection reset", re.I)


def retry_after(resp, now: float = 0.0) -> float:
    """Seconds asked for by ``Retry-After`` (number or date), 0.0 when there is none that can be read."""
    raw = resp.header("retry-after").strip()
    try:
        wait = float(raw)
        return min(max(wait, 0.0), MAX_HOLD) if wait == wait else 0.0
    except ValueError:
        pass
    try:
        at = parsedate_to_datetime(raw)
        base = resp.header("date")
        start = parsedate_to_datetime(base).timestamp() if base else now or time.time()
        return min(max(at.replace(tzinfo=at.tzinfo or timezone.utc).timestamp() - start, 0.0), MAX_HOLD)
    except (ValueError, TypeError, IndexError, OverflowError):
        return 0.0


def block_page(resp) -> bool:
    """A 403/406/503 that is a block page or challenge, not the application's own "forbidden"."""
    if resp.status not in (403, 406, 429, 503):
        return False
    from ..analyzers.waf_detect import classify_block
    try:
        return bool(classify_block(resp.status, resp.headers, resp.body[:100_000]).is_blocking)
    except Exception:
        return False


@dataclass
class _Host:
    factor: float = 1.0
    slowest: float = 1.0
    good: int = 0
    resets: int = 0
    changed: float = float("-inf")
    blocked: set = field(default_factory=set)   # paths that showed a block page
    closed: dict = field(default_factory=dict)  # path -> until; "" = the whole host
    why: str = ""


class Pace:
    """One per client; the client holds no lock while it calls. Thread-safe."""

    def __init__(self, clock=time.monotonic):
        self._clock, self._lock, self._hosts = clock, threading.Lock(), {}

    def factor(self, host: str) -> float:
        row = self._hosts.get(host)
        return row.factor if row else 1.0

    def closed(self, url: str) -> str:
        """Why ``url`` is to be left alone for now, or ""."""
        u = urlsplit(url)
        row = self._hosts.get((u.hostname or "").lower())
        if row is None or not row.closed:
            return ""
        with self._lock:
            now = self._clock()
            left = max(row.closed.get("", now), row.closed.get(u.path or "/", now)) - now
        return f"{u.hostname} asked to be left alone for another {int(left) + 1} s (Retry-After)" if left > 0 else ""

    def after(self, host: str, resp, url: str = "", sent: float = None) -> float:
        """Learn from an answer; returns the seconds to keep away from ``host`` from now on."""
        now = self._clock()
        asked = retry_after(resp) if resp.status in (429, 503) else 0.0
        slow = resp.status == 429 or resp.status == 503 and bool(resp.header("retry-after"))
        path = (urlsplit(url).path or "/") if url else "?"
        blocked = not slow and bool(url) and block_page(resp)
        reset = not resp.ok and not resp.blocked and bool(RESET.search(resp.error))
        if host not in self._hosts and not (slow or blocked or reset):
            return 0.0
        with self._lock:
            row = self._hosts.setdefault(host, _Host())
            row.resets = row.resets + 1 if reset else 0 if resp.ok else row.resets
            if blocked and len(row.blocked) < 100:
                row.blocked.add(path)
            limit = MAX_FACTOR if slow or reset and row.resets >= 2 else MAX_BLOCK_FACTOR if blocked and len(row.blocked) >= BLOCK_PATHS else 0.0
            if limit or slow or blocked or reset:
                row.good = 0
                if limit > row.factor and (sent is None or sent >= row.changed):
                    row.factor, row.changed = min(row.factor * 2, limit), now
                    row.slowest = max(row.slowest, row.factor)
                    row.why = f"status {resp.status}" if slow else "a block page" if blocked else "connection resets"
            elif resp.ok and row.factor > 1:
                row.good += 1
                if row.good >= RECOVER:
                    row.factor, row.good = max(1.0, row.factor / 2), 0
            if not slow:
                return 0.0
            if asked > MAX_WAIT:
                row.closed[path] = max(row.closed.get(path, 0.0), now + asked)
                open_ = [t for p, t in row.closed.items() if p and t > now]
                if len(open_) >= 2:
                    row.closed[""] = max([now + asked, *open_])
            # Without a number the host still wants a pause.
            return min(max(asked or (1.0 if resp.header("retry-after").strip() == "0" else 5.0), 1.0), MAX_WAIT)

    def notes(self, rate: float) -> list:
        with self._lock:
            now, out = self._clock(), []
            for host, row in self._hosts.items():
                if row.slowest > 1:
                    out.append(f"{host} was asked more slowly, down to {rate / row.slowest:.2g} requests per second, because of {row.why}")
                shut = [p for p, t in row.closed.items() if t > now]
                if shut:
                    out.append(f"{host} asked to be left alone (Retry-After): " + ("no further request was sent" if "" in shut else
                               "no further request to " + ", ".join(sorted(shut)[:5])))
        return out
