"""Enforces the rules of a run in code: on every request, every step and every tool call of the AI agent.

The model never decides what is allowed. ``GuardedScope`` replaces the plain scope at the lowest level (the
pinned sender and the raw sockets ask it as well), ``before`` is called by the client for each request, and
``judge`` decides a step or an agent's tool call:

``allow``   go ahead without asking (Auto only)
``ask``     the operator decides (always, in Manual)
``hold``    Auto does not do this; it is listed for the operator and the run goes on
``deny``    outside the rules in any mode

What Auto never does: write (POST, PUT, PATCH, DELETE), state-changing checks, leave the scope, work past its
time, request or path limits, follow a link that looks destructive, or push on after a host starts to refuse.
Auto ends by itself when its time is over, the rules change, or the operator switches back to Manual.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from collections import deque
from pathlib import Path
from typing import Callable, Dict, List, Optional
from urllib.parse import unquote, urlsplit

from ..active.http import READ_METHODS, StopScan
from ..scope import canonical_url, matches
from ..security.redaction import redact
from .rules import Rules

MANUAL, AUTO = "manual", "auto"
MODES = (MANUAL, AUTO)
WINDOW = 12                     # answers looked at per host
REFUSALS = 9                    # so many refusals among them pause the host
MAX_ROBOTS = 500_000
MAX_DELAY = 60.0
REFUSED = frozenset({429, 503})
AGENT = "raven"


class Audit:
    """Append-only JSON lines; each holds the hash of the one before, so a later edit or gap shows.
    It proves order and completeness to the operator; it is no signature."""

    def __init__(self, path: Optional[Path] = None, clock=time.time):
        self.path, self._clock, self._lock = Path(path) if path else None, clock, threading.Lock()
        self._last, self.count, self.failed = "0" * 64, 0, ""
        self.recent: deque = deque(maxlen=200)
        if self.path:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)

    def write(self, event: str, **data) -> None:
        with self._lock:
            row = {"n": self.count, "t": round(self._clock(), 3), "event": event,
                   **{k: redact(v)[:2000] if isinstance(v, str) else v for k, v in data.items()}, "prev": self._last}
            line = json.dumps(row, sort_keys=True, ensure_ascii=False, default=str)
            self._last = hashlib.sha256(line.encode("utf-8", "replace")).hexdigest()
            self.count += 1
            if event != "request":
                self.recent.append(row)
            if self.path:
                try:
                    with open(self.path, "a", encoding="utf-8", errors="replace") as fh:
                        fh.write(line + "\n")
                except OSError as exc:
                    self.failed = f"{type(exc).__name__}: {exc}"


def verify_audit(text: str) -> str:
    """``""`` when the chain is whole, else what is wrong."""
    last = "0" * 64
    for i, line in enumerate(text.splitlines()):
        try:
            row = json.loads(line)
            good = row["n"] == i and row["prev"] == last
        except (ValueError, KeyError, TypeError):
            good = False
        if not good:
            return f"line {i + 1} does not follow the line before it"
        last = hashlib.sha256(line.encode("utf-8", "replace")).hexdigest()
    return ""


# ── paths ────────────────────────────────────────────────────────────────────

def _forms(path: str) -> set:
    """How a server may read ``path``: as sent, decoded, and with dot segments and ``;x`` removed."""
    out, text = set(), path or "/"
    for _ in range(4):
        out.add(text)
        plain = re.sub(r";[^/]*", "", text.replace("\\", "/"))
        parts: list = []
        for part in plain.split("/"):
            if part == "..":
                parts[-1:] = []
            elif part not in ("", "."):
                parts.append(part)
        out.add("/" + "/".join(parts) + ("/" if plain.endswith("/") and parts else ""))
        out.add(re.sub(r"/{2,}", "/", plain))
        again = unquote(text)
        if again == text:
            break
        text = again
    return out


def _glob(pattern: str, path: str, whole: bool = False) -> bool:
    """``path`` starts with ``pattern`` (``whole``: is it), where ``*`` is any text. Linear: no regex on hostile text."""
    first, *rest = re.sub(r"\*+", "*", pattern).split("*")
    if not path.startswith(first):
        return False
    if not rest:
        return not whole or path == first
    at = len(first)
    for i, part in enumerate(rest):
        if whole and i == len(rest) - 1:
            return len(path) - at >= len(part) and path.endswith(part)
        at = path.find(part, at)
        if at < 0:
            return False
        at += len(part)
    return True


def _denied(pattern: str, host: str, paths: set) -> bool:
    where, _, path = pattern.partition("/")
    if where and not matches(host, where):
        return False
    path = "/" + path.lower()
    for p in map(str.lower, paths):
        if "*" in path:
            if _glob(path, p):
                return True
        elif p == path or p.startswith(path if path.endswith("/") else path + "/") or path.endswith("/") and p + "/" == path:
            return True
    return False


class Robots:
    """The group of a robots.txt that applies to RAVEN (its own name, else ``*``), RFC 9309 matching."""

    def __init__(self, text: str = "", closed: bool = False):
        self.closed, self.delay = closed, 0.0
        groups: Dict[str, list] = {}
        delays: Dict[str, float] = {}
        agents, fresh = [], True
        for line in text[:MAX_ROBOTS].splitlines()[:20_000]:
            key, sep, value = line.partition("#")[0].partition(":")
            key, value = key.strip().lower(), value.strip()
            if not sep:
                continue
            if key == "user-agent":
                agents = [value.lower()] if fresh is False else [*agents, value.lower()]
                fresh = True
                groups.setdefault(value.lower(), [])
            elif key in ("allow", "disallow"):
                fresh = False
                if value and len(value) <= 2000:
                    for a in agents:
                        groups[a].append((key == "allow", value))
            elif key == "crawl-delay":
                fresh = False
                try:
                    wait = min(max(float(value), 0.0), MAX_DELAY)
                except ValueError:
                    continue
                for a in agents:
                    delays[a] = wait if wait == wait else 0.0
        own = next((g for g in groups if g and g != "*" and g.startswith(AGENT)), "*")
        self.rules = groups.get(own, [])[:5000]
        self.delay = delays.get(own, 0.0)

    def allows(self, path: str) -> bool:
        if self.closed:
            return False
        best, verdict = -1, True
        for allow, value in self.rules:
            if _glob(value.removesuffix("$"), path, whole=value.endswith("$")) and (len(value) > best or len(value) == best and allow):
                best, verdict = len(value), allow
        return verdict


class GuardedScope:
    """The engagement scope minus forbidden paths, robots rules and paused hosts. Same interface as ``Scope``."""

    def __init__(self, guard: "Guard"):
        self._guard, plain = guard, guard.rules.scope
        self.include, self.exclude, self.ports = tuple(plain.include), tuple(plain.exclude), tuple(plain.ports)
        self._plain = plain

    def allows_host(self, value: str) -> bool:
        return self._plain.allows_host(value) and not self._guard.paused(str(value).strip().rstrip(".").lower())

    def in_rules(self, value: str) -> bool:
        return self._plain.allows_url(value)

    def allows_url(self, value: str) -> bool:
        return not self._guard.refuses(value)


class Guard:
    """One run's rules, mode and record. Thread-safe."""

    def __init__(self, rules: Rules, *, audit: Optional[Audit] = None, clock=time.monotonic, now=time.time):
        self.rules, self.audit = rules, audit or Audit()
        self._clock, self._now, self._lock = clock, now, threading.RLock()
        self.scope = GuardedScope(self)
        self.mode, self.reason = MANUAL, "Manual is the default"
        self._until = 0.0
        self._granted: Optional[Rules] = None
        self.valid: Callable[[], str] = lambda: ""      # why the permission no longer holds (workspace, scope, stop)
        self._alone = False                     # the running step was started by Auto, not by a yes
        self._robots: Dict[str, Robots] = {}
        self._answers: Dict[str, deque] = {}
        self._paused: Dict[str, str] = {}
        self._next: Dict[str, float] = {}
        self.requests = 0
        self.held: List[dict] = []
        self._held_keys: set = set()

    # ── mode ─────────────────────────────────────────────────────────────────
    def auto(self) -> None:
        """Switch Auto on. Raises ``ValueError`` with everything that stands in the way."""
        blockers = self.rules.auto_blockers()
        if blockers:
            self.audit.write("auto refused", reasons=blockers)
            raise ValueError("Auto stays off: " + "; ".join(blockers))
        with self._lock:
            self.mode, self.reason = AUTO, ""
            self._until = self._clock() + self.rules.max_minutes * 60
            self._granted = self.rules
        self.audit.write("auto on", rules=self.rules.fingerprint(), minutes=self.rules.max_minutes)

    def manual(self, reason: str = "the operator switched to Manual") -> None:
        with self._lock:
            was, self.mode, self.reason = self.mode, MANUAL, reason
        if was == AUTO:
            self.audit.write("auto off", reason=reason)

    def is_auto(self) -> bool:
        with self._lock:
            if self.mode != AUTO:
                return False
            if self._clock() >= self._until:
                why = "the time limit of Auto is over"
            elif self._granted is not self.rules:
                why = "the rules changed"
            else:
                why = ""
        why = why or self.valid()
        if not why:
            return True
        self.manual(why)
        return False

    @property
    def seconds_left(self) -> int:
        return max(0, int(self._until - self._clock())) if self.mode == AUTO else 0

    # ── requests ─────────────────────────────────────────────────────────────
    def paused(self, host: str) -> str:
        return self._paused.get(host, "")

    def resume_host(self, host: str) -> None:
        """Only the operator lifts a pause."""
        with self._lock:
            self._paused.pop(host, None)
            self._answers.pop(host, None)
        self.audit.write("host resumed", host=host)

    def refuses(self, url: str) -> str:
        """Why no request may go to ``url`` (``""`` = it may). Used by every sender."""
        try:
            clean = canonical_url(str(url))
            u = urlsplit(clean)
        except (ValueError, UnicodeError):
            return "not a valid URL"
        host = (u.hostname or "").lower()
        if not self.scope.in_rules(clean):
            return "outside the scope"
        if self.paused(host):
            return self.paused(host)
        raw = urlsplit(str(url).strip()).path or "/"
        paths = _forms(u.path) | _forms(raw)
        for pattern in self.rules.deny_paths:
            if _denied(pattern, host, paths):
                return f"the rules exclude {pattern}"
        robots = self._robots.get(f"{u.scheme}://{u.netloc}")
        if robots and u.path != "/robots.txt":
            whole = u.path + (f"?{u.query}" if u.query else "")
            tails = {p for p in (*_forms(u.path), u.path)}
            if not robots.allows(whole) or not all(map(robots.allows, tails)):
                return "robots.txt disallows this path"
        return ""

    def knows_robots(self, url: str) -> bool:
        u = urlsplit(canonical_url(url))
        return not self.rules.respect_robots or f"{u.scheme}://{u.netloc}" in self._robots

    def learn_robots(self, url: str, status: int, text: str, ok: bool = True) -> Robots:
        """Take over the robots.txt of ``url``'s origin. Missing = no limits; server error = closed (RFC 9309)."""
        u = urlsplit(canonical_url(url))
        if status == 200 and "<html" not in text[:500].lower():
            robots = Robots(text)
        else:
            robots = Robots(closed=not ok or status >= 500)
        if self.rules.respect_robots:
            with self._lock:
                self._robots[f"{u.scheme}://{u.netloc}"] = robots
            self.audit.write("robots", origin=f"{u.scheme}://{u.netloc}", status=status, rules=len(robots.rules),
                             closed=robots.closed, delay=robots.delay)
        return robots

    def rate(self, host: str = "") -> float:
        """Requests per second for a host: the rules, or its slower robots.txt."""
        delays = [r.delay for o, r in self._robots.items() if not host or urlsplit(o).hostname == host]
        slowest = max(delays, default=0.0)
        return min(self.rules.rate, 1.0 / slowest) if slowest else self.rules.rate

    def check_time(self) -> str:
        window = self.rules.window
        if window:
            t = time.gmtime(self._now())
            minute, (start, end) = t.tm_hour * 60 + t.tm_min, window
            if not (start <= minute < end if start < end else minute >= start or minute < end):
                return "outside the program's testing window"
        return ""

    def before(self, host: str) -> None:
        """Called for each request before it is sent: limits that end the run raise ``StopScan``."""
        late = self.check_time()
        if late:
            raise StopScan(late)
        if self._alone and not self.is_auto():
            raise StopScan(self.reason)
        with self._lock:
            if self.requests >= self.rules.max_requests:
                raise StopScan(f"request budget reached ({self.rules.max_requests})")
            self.requests += 1

    def started(self, alone: bool) -> None:
        """A step begins: ``alone`` when Auto let it through. Switching Auto off ends such a step at once."""
        self._alone = alone

    def pace(self, host: str, stop: threading.Event) -> None:
        """Wait for the host's next slot (for callers that do not use the engine's client)."""
        with self._lock:
            now = self._clock()
            slot = max(now, self._next.get(host, 0.0))
            self._next[host] = slot + 1.0 / self.rate(host)
        if slot > now and stop.wait(slot - now):
            raise StopScan("stopped")

    def after(self, req, resp) -> None:
        """Observer of every answer: records it, and pauses a host that keeps refusing."""
        host = (urlsplit(req.url).hostname or "").lower()
        bad = not resp.ok or resp.status in REFUSED or resp.status == 403 and _blocked(resp)
        self.audit.write("request", method=req.method, url=redact(req.url), status=resp.status, ms=resp.elapsed_ms)
        with self._lock:
            seen = self._answers.setdefault(host, deque(maxlen=WINDOW))
            seen.append(bad)
            if sum(seen) < REFUSALS or host in self._paused:
                return
            self._paused[host] = f"{host} keeps refusing or not answering: paused, not pushed"
        self.audit.write("host paused", host=host, status=resp.status, error=resp.error[:200])

    # ── decisions ────────────────────────────────────────────────────────────
    def judge(self, *, risk: str = "safe", urls=(), method: str = "GET", checks=(), tags=()) -> tuple:
        """``(verdict, reason)`` for one step or tool call."""
        for url in urls:
            why = self.refuses(url)
            if why:
                return "deny", f"{url}: {why}"
        closed = set(self.rules.deny_checks) & ({str(c).lower() for c in checks} | {str(t).lower() for t in tags})
        if closed:
            return "deny", "the program's rules close " + ", ".join(sorted(closed))
        late = self.check_time()
        if late:
            return "deny", late
        if not self.is_auto():
            return "ask", self.reason or "Manual"
        if method.upper() not in READ_METHODS or risk == "state_changing":
            return "hold", "it can change data on the target: yours to start"
        if risk not in self.rules.allow:
            return "hold", f"risk class {risk} was not allowed for Auto"
        from ..active.tools.crawl import dangerous
        for url in urls:
            if dangerous(url):
                return "hold", f"{url}: the address looks like a log-out or a deletion"
        return "allow", "inside the scope and the rules"

    def hold(self, title: str, reason: str, **detail) -> None:
        key = (title, json.dumps(detail, sort_keys=True, default=str))
        with self._lock:
            if key in self._held_keys or len(self.held) >= 500:
                return
            self._held_keys.add(key)
            self.held.append({"title": title, "reason": reason, **detail})
        self.audit.write("held", title=title, reason=reason)

    def snapshot(self) -> dict:
        auto = self.is_auto()
        return {"mode": AUTO if auto else MANUAL, "reason": self.reason, "seconds_left": self.seconds_left if auto else 0,
                "requests": self.requests, "max_requests": self.rules.max_requests, "paused": dict(self._paused),
                "held": len(self.held), "rules": self.rules.to_dict(), "blockers": self.rules.auto_blockers(),
                "audit_error": self.audit.failed}


def _blocked(resp) -> bool:
    """A 403 that is a block page or challenge, not the application's own "forbidden"."""
    from ..analyzers.waf_detect import classify_block
    try:
        return bool(classify_block(resp.status, resp.headers, resp.body[:100_000]).is_blocking)
    except Exception:
        return False
