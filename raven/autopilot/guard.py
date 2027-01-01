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
``judge`` decides by what a step says it will do. ``vet`` looks at each whole request that a step of Auto really sends:
GET, HEAD and OPTIONS pass. One GraphQL query by POST passes too when the operator allowed it (``graphql_read``).
Auto ends by itself when its time is over, the rules change, or the operator switches back to Manual.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
import unicodedata
from collections import deque
from dataclasses import replace
from functools import lru_cache
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional
from urllib.parse import unquote, urljoin, urlsplit

from ..active.gqlread import asked_for, not_a_read, overrides, writes_by_get
from ..active.http import READ_METHODS, StopScan, is_credential
from ..active.pace import RESET, block_page, retry_after
from ..scope import canonical_url, hostname, matches
from ..security.redaction import redact
from .rules import GRAPHQL, Rules, looser

MANUAL, AUTO = "manual", "auto"
MODES = (MANUAL, AUTO)
WINDOW = 12                     # answers looked at per host
REFUSALS = 9                    # so many refusals among them pause the host
TURNED = 3                      # pages that had answered and now show a block page: paused at once
RESETS = 5                      # connections cut in a row, on at least TURNED paths
LONG_WAIT = 120.0               # a Retry-After from here on, seen on two paths, is a request to go away
MAX_ROBOTS = 500_000
MAX_ROBOTS_LINES, MAX_ROBOTS_RULES = 20_000, 5000
MAX_DELAY = 60.0
MAX_DECODES = 5                 # a path that is still encoded after this is refused
REFUSED = frozenset({429, 503})
ALONE = frozenset({"GET", "HEAD", "OPTIONS"})    # all that Auto sends by itself
REROUTES = frozenset({"x-original-url", "x-rewrite-url", "x-original-uri", "x-forwarded-uri", "x-forwarded-path"})
POSTING = frozenset({"smuggling.timing"})       # checks that send a POST although their risk class is not state_changing
AGENTS = frozenset({"raven", "raven-recon", "ravenrecon", "raven-sec", "raven-sec-cli"})      # names in our User-Agent

_SHOWS = re.compile(r"(?<=[?&])[\w-]{0,20}deleted=", re.I)        # ?include_deleted=1 shows more and deletes nothing
_PROBE = re.compile(r"=(?=[a-z]{0,9}\d)[a-z0-9]{10}(?=&|$)")           # random values of the parameter search: "x4ban7q2k9" bans nobody
_PAIR = re.compile(r"([?&;#])([^=&;#\s\"'<>]{1,100})=([^&;#\s\"'<>]+)")
_SECRET_PARAM = re.compile(r"token|key|secret|sess|sid$|auth|pass|pwd|code|sig|jwt|otp|csrf|xsrf|credential|ticket|nonce|assertion|saml", re.I)
_USERINFO = re.compile(r"(//)[^/@\s?#]{1,500}@")
_PATH_TOKEN = re.compile(r"(/(?:\w{1,20}-){0,2}(?:reset|recover|verify|confirm|invite|invitation|magic|activate|unsub|unsubscribe|token|shared?)[\w-]{0,40}/"
                         r"|/\((?:[A-Z]\([\w-]{1,80}\))*[A-Z]\()[^/?#\s\"')]{12,}", re.I)
# A name and its value inside another value: ?next=%2Fcb%3Ftoken%3D..., ?data=%7B%22password%22%3A%22...
_INSIDE = re.compile(r"((?:token|secret|passw(?:or)?d|pwd|session|api_?key|jwt|otp|code|signature)\w{0,20}(?:%22|%27)?(?:%20)?(?:%3D|%3A)(?:%20|%22|%27){0,3})[^&#%\s\"']{4,}", re.I)


def mask(value, _depth: int = 0):
    """``value`` as it may be recorded: credentials, and tokens in URLs, replaced. Any JSON type."""
    if isinstance(value, str):
        text = _PAIR.sub(lambda m: f"{m[1]}{m[2]}=[REDACTED]" if _SECRET_PARAM.search(unquote(m[2])) else m[0], value)
        return redact(_INSIDE.sub(r"\1[REDACTED]", _PATH_TOKEN.sub(r"\1[REDACTED]", _USERINFO.sub(r"\1[REDACTED]@", text))))
    if _depth > 6:
        return "..."
    if isinstance(value, dict):
        return {str(k): "[REDACTED]" if is_credential(str(k)) and isinstance(v, (str, list, tuple)) else mask(v, _depth + 1)
                for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [mask(v, _depth + 1) for v in value]
    return value


def _host(value: str) -> str:
    """One spelling per host: ``App.Example.com.`` and ``app.example.com`` share their pause and their pace."""
    try:
        return hostname(str(value))
    except (ValueError, UnicodeError):
        return str(value).strip().lower()


class Audit:
    """Append-only JSON lines; each holds the hash of the one before, so a later edit or gap shows. Lines cut
    off the end show only against ``head`` (the run's result records it). It is no signature."""

    def __init__(self, path: Optional[Path] = None, clock=time.time):
        self.path, self._clock, self._lock = Path(path) if path else None, clock, threading.Lock()
        self._last, self.count, self.failed = "0" * 64, 0, ""
        self.broken = False                     # the newest line could not be written
        self.recent: deque = deque(maxlen=200)
        self.cut = 0                            # bytes of a half-written last line that ``resume`` took away
        if self.path:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)

    @classmethod
    def resume(cls, path: Path, head: str = "", clock=time.time) -> "Audit":
        """Go on in the log of a run that was interrupted. Raises ``ValueError`` when its chain is broken, or when
        ``head``, a hash that was noted elsewhere, is not in it. A process that is killed can leave half a line at the
        end: that is taken away, and the next line says so (the caller writes it)."""
        path = Path(path)
        if path.is_symlink() or not path.is_file():
            raise ValueError("the audit log of this hunt is missing")
        raw = path.read_bytes()
        whole = raw[:raw.rfind(b"\n") + 1]
        text = whole.decode("utf-8", "replace")
        bad = verify_audit(text)
        hashes = [hashlib.sha256(line.encode("utf-8", "replace")).hexdigest() for line in text.split("\n")[:-1]]
        if bad or head and head not in (*hashes, "0" * 64):
            raise ValueError("the audit log of this hunt was changed: " + (bad or "lines are missing"))
        out = cls(None, clock)
        out.path, out.count, out.cut = path, len(hashes), len(raw) - len(whole)
        out._last = hashes[-1] if hashes else out._last
        if out.cut:
            os.truncate(path, len(whole))
        return out

    @property
    def head(self) -> str:
        """Hash of the newest line: what ``verify_audit`` needs to notice a missing end."""
        return self._last

    def write(self, event: str, **data) -> None:
        with self._lock:
            row = {"n": self.count, "t": round(self._clock(), 3), "event": event,
                   **{k: v[:2000] if isinstance(v, str) else v for k, v in mask(data).items()}, "prev": self._last}
            line = json.dumps(row, sort_keys=True, ensure_ascii=False, default=str)
            self._last = hashlib.sha256(line.encode("utf-8", "replace")).hexdigest()
            self.count += 1
            if event != "request":
                self.recent.append(row)
            if self.path:
                try:
                    with open(self.path, "a", encoding="utf-8", errors="replace") as fh:
                        fh.write(line + "\n")
                    self.broken = False
                except OSError as exc:
                    self.failed, self.broken = f"{type(exc).__name__}: {exc}", True


def verify_audit(text: str, head: str = "") -> str:
    """``""`` when the chain is whole (and ends at ``head``, when given), else what is wrong."""
    last = "0" * 64
    for i, line in enumerate(text.removesuffix("\n").split("\n") if text else ()):     # not splitlines: U+2028 in a URL is no new line
        try:
            row = json.loads(line)
            good = row["n"] == i and row["prev"] == last
        except (ValueError, KeyError, TypeError):
            good = False
        if not good:
            return f"line {i + 1} does not follow the line before it"
        last = hashlib.sha256(line.encode("utf-8", "replace")).hexdigest()
    return "lines are missing at the end" if head and head != last else ""


_PERCENT_U = re.compile(r"%u([0-9a-f]{4})", re.I)             # as IIS reads it
_DROPPED = re.compile("[\x00-\x20\x7f-\xa0\xad\u200b-\u200f\u2060-\u2064\ufe00-\ufe0f\ufeff]")

# ── paths ────────────────────────────────────────────────────────────────────

def _forms(path: str) -> set:
    """How a server may read ``path``: as sent, decoded, cut at an encoded ``?``, ``#`` or NUL, and with ``;x`` and
    dot segments removed (before and after double slashes are merged), and with characters that some servers drop or read as another
    one (control and zero-width characters, full-width letters). Empty when it stays encoded: nobody can tell."""
    first = _spellings(path)
    plain = _DROPPED.sub("", unicodedata.normalize("NFKC", unquote(unquote(_PERCENT_U.sub(lambda m: chr(int(m[1], 16)), path or "/")))))
    return first if not first or plain in first else first | _spellings(plain)


def _spellings(path: str) -> set:
    out, text = set(), path or "/"
    for _ in range(MAX_DECODES):
        out.add(text)
        plain = re.sub(r";[^/]*", "", re.split(r"[?#\x00]", text, maxsplit=1)[0].replace("\\", "/")).rstrip(" \t\r\n")
        out.add(re.sub(r"/{2,}", "/", plain))
        for merge in (True, False):
            parts: list = []
            for part in plain.removeprefix("/").split("/"):
                if part == "..":
                    parts[-1:] = []
                elif part != "." and (part or not merge):
                    parts.append(part)
            tail = "/" if plain.endswith(("/", "/.", "/..")) and parts and parts[-1] else ""
            out.add(re.sub(r"/{2,}", "/", "/" + "/".join(parts) + tail))
        again = unquote(text)
        if again == text:
            return out
        text = again
    return set()


@lru_cache(maxsize=20_000)
def _pieces(pattern: str) -> tuple:
    first, *rest = re.sub(r"\*+", "*", pattern).split("*")
    return first, rest


def _glob(pattern: str, path: str, whole: bool = False) -> bool:
    """``path`` starts with ``pattern`` (``whole``: is it), where ``*`` is any text. Linear: no regex on hostile text."""
    first, rest = _pieces(pattern)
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
    """``pattern`` covers itself, what is below it and the same resource with a suffix (``/admin.json``); any case."""
    where, _, path = pattern.partition("/")
    if where and not matches(host, where):
        return False
    path = "/" + path.lower()
    for path in {path, unquote(path)}:
        base = path.rstrip("/")
        for p in map(str.lower, paths):
            if "*" in path:
                if _glob(path, p) or _glob(path, p + "/"):
                    return True
            elif p == base or p.startswith((base + "/", base + ".", base + ":")):
                return True
    return False


def _robots_form(text: str) -> str:
    """Percent-encoding does not hide a path from its rule (RFC 9309, 2.2.2); ``*`` and ``$`` of a path stay literal."""
    return unquote(text).replace("*", "%2A").replace("$", "%24")


class Robots:
    """The group of a robots.txt that applies to RAVEN (its own name, else ``*``), RFC 9309 matching.
    Where the text leaves a doubt (too long to read, a rule before any group, a misspelt key) the stricter reading wins."""

    def __init__(self, text: str = "", closed: bool = False):
        groups: Dict[str, list] = {"*": []}
        delays: Dict[str, float] = {}
        agents, fresh = ["*"], False
        lines = text[:MAX_ROBOTS].removeprefix("\ufeff").removeprefix("\u00ef\u00bb\u00bf").splitlines()
        for line in lines[:MAX_ROBOTS_LINES]:
            key, sep, value = line.partition("#")[0].partition(":")
            key, value = re.sub(r"[\s_-]", "", key[:100]).lower(), value.strip().strip("\"'")
            if not sep:
                continue
            if key == "useragent":
                m = re.match(r"\*|[a-z_-]+", value.lower())
                name = m[0] if m else value.lower()
                agents = [*agents, name] if fresh else [name]
                fresh = True
                groups.setdefault(name, [])
            elif key == "allow":
                fresh = False
                if value and len(value) <= 2000:
                    for a in agents:
                        groups[a].append((True, value))
            elif re.fullmatch(r"dis+al+ow", key):
                fresh = False
                value = re.sub(r"^https?://[^/]*", "", value, flags=re.I) or value and "/"       # written as a whole address
                if value:
                    for a in agents:
                        groups[a].append((False, (value if value[0] in "/*" else "/" + value)[:2000]))
            elif key == "crawldelay":
                fresh = False
                try:
                    wait = min(max(float(value), 0.0), MAX_DELAY)
                except ValueError:
                    continue
                for a in agents:
                    delays[a] = max(delays.get(a, 0.0), wait if wait == wait else 0.0)
        own = [g for g in groups if g in AGENTS] or ["*"]
        rules = [r for g in own for r in groups[g]]
        self.closed = closed or len(text) > MAX_ROBOTS or len(lines) > MAX_ROBOTS_LINES or len(rules) > MAX_ROBOTS_RULES
        self.rules = [] if self.closed else rules
        self._match = [(allow, len(value), "*".join(map(_robots_form, value.removesuffix("$").split("*"))), value.endswith("$"))
                       for allow, value in self.rules]
        # Case counts in RFC 9309, but not on every server: /PRIVATE is /private there.
        self._folded = [(allow, size, value.lower(), whole) for allow, size, value, whole in self._match]
        self.delay = max(delays.get(g, 0.0) for g in own)

    def allows(self, path: str) -> bool:
        if self.closed:
            return False
        path = _robots_form(path)
        return self._verdict(path, self._match) and self._verdict(path.lower(), self._folded)

    @staticmethod
    def _verdict(path: str, rules: list) -> bool:
        best, verdict = -1, True
        for allow, size, value, whole in rules:
            if (size > best or size == best and allow) and _glob(value, path, whole=whole):
                best, verdict = size, allow
        return verdict


class GuardedScope:
    """The engagement scope minus forbidden paths, robots rules and paused hosts. Same interface as ``Scope``."""

    def __init__(self, guard: "Guard"):
        self._guard = guard
        self._take()

    def _take(self) -> None:
        rules = self._guard.rules
        plain = rules.scope
        self.include, self.exclude, self.ports = tuple(plain.include), tuple(plain.exclude), tuple(plain.ports)
        self._plain = plain
        self._rules = rules                     # last: another thread may be asking

    def allows_host(self, value: str) -> bool:
        return self._now().allows_host(value) and not self._guard.paused(value)

    def in_rules(self, value: str) -> bool:
        return self._now().allows_url(value)

    def _now(self):
        """The scope of the rules in force: they may have been replaced since."""
        if self._guard.rules is not self._rules:
            self._take()
        return self._plain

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
        self._since: Optional[float] = None     # when Auto was switched on
        self._used = 0.0                        # seconds of Auto before that: switching it on again gives no new time
        self._granted: Optional[Rules] = None
        self.changed: Callable[[Rules], None] = lambda rules: None      # told of tighter rules
        self.told: Callable[[str], None] = lambda kind: None            # "auto off", "host paused"
        self.valid: Callable[[], str] = lambda: ""      # why the permission no longer holds (workspace, scope, stop)
        self.crowded = ""                       # another process works on the same site (``alone.take``)
        self._alone = False                     # the running step was started by Auto, not by a yes
        self._robots: Dict[str, Robots] = {}
        self._answers: Dict[str, deque] = {}
        self._signs: Dict[str, _Signs] = {}
        self._paused: Dict[str, str] = {}
        self._next: Dict[str, float] = {}
        self.requests = 0
        self.queries = 0                        # GraphQL queries by POST that Auto sent
        self.held: List[dict] = []
        self._held_keys: set = set()

    # ── mode ─────────────────────────────────────────────────────────────────
    def auto(self) -> None:
        """Switch Auto on. Raises ``ValueError`` with everything that stands in the way."""
        blockers = self.rules.auto_blockers()
        left = self.rules.max_minutes * 60 - self.auto_seconds
        if self.crowded:
            blockers.append(self.crowded)
        if left <= 0:
            blockers.append(f"its time is used up ({self.rules.max_minutes} minutes)")
        if blockers:
            self.audit.write("auto refused", reasons=blockers)
            raise ValueError("Auto stays off: " + "; ".join(blockers))
        with self._lock:
            self._used, self._since = self.auto_seconds, self._clock()
            self.mode, self.reason = AUTO, ""
            self._until = self._since + left
            self._granted = self.rules
        self.audit.write("auto on", rules=self.rules.fingerprint(), minutes=self.rules.max_minutes)

    def manual(self, reason: str = "the operator switched to Manual") -> None:
        with self._lock:
            self._used, self._since = self.auto_seconds, None
            was, self.mode, self.reason = self.mode, MANUAL, reason
        if was == AUTO:
            self.audit.write("auto off", reason=reason)
            self.told("auto off")

    @property
    def auto_seconds(self) -> float:
        """How long Auto has been on in this run, over all its parts."""
        with self._lock:
            return self._used + (max(0.0, min(self._clock(), self._until) - self._since) if self._since is not None else 0.0)

    def carry(self, *, requests: int = 0, seconds: float = 0.0, paused: Optional[dict] = None, held: Iterable[dict] = ()) -> None:
        """Take over what an interrupted run had used and learned: nothing starts from zero again."""
        with self._lock:
            self.requests, self._used = max(self.requests, int(requests)), max(self._used, float(seconds))
            self._paused.update(paused or {})
            for row in held:
                key = (row.get("title"), json.dumps({k: v for k, v in row.items() if k not in ("title", "reason")}, sort_keys=True, default=str))
                if key not in self._held_keys and len(self.held) < 500:
                    self._held_keys.add(key)
                    self.held.append(row)

    def tighten(self, *, rate=None, max_requests=None, max_minutes=None, exclude: Iterable[str] = (), deny_paths: Iterable[str] = ()) -> Rules:
        """Stricter limits for a run that goes on, in either mode. Raises ``ValueError``, and changes nothing, when
        one of them would permit more than now."""
        with self._lock:
            old = self.rules
            given = {k: v for k, v in (("rate", rate), ("max_requests", max_requests), ("max_minutes", max_minutes)) if v is not None}
            new = replace(old, exclude=(*old.exclude, *exclude), deny_paths=(*old.deny_paths, *deny_paths), **given)
            new = replace(new, exclude=tuple(dict.fromkeys(new.exclude)))
            wider = looser(old, new)
            if wider:
                raise ValueError("limits can only get stricter while a hunt runs: " + "; ".join(wider))
            if new == old:
                return old
            if self._since is not None:
                self._until = min(self._until, self._since + new.max_minutes * 60 - self._used)
            if self._granted is old:
                self._granted = new
            self.rules = new
        self.changed(new)
        self.audit.write("limits tightened", rules=new.fingerprint(), rate=new.rate, max_requests=new.max_requests, max_minutes=new.max_minutes,
                         exclude=[e for e in new.exclude if e not in old.exclude], deny_paths=[p for p in new.deny_paths if p not in old.deny_paths])
        return new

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
        if not why and self.audit.broken:
            why = "the audit log cannot be written"
        if not why:
            try:
                why = self.valid()
            except Exception as exc:            # a doubt ends the permission
                why = f"the permission could not be checked ({type(exc).__name__})"
        if not why:
            return True
        self.manual(why)
        return False

    @property
    def seconds_left(self) -> int:
        return max(0, int(self._until - self._clock())) if self.mode == AUTO else 0

    # ── requests ─────────────────────────────────────────────────────────────
    def paused(self, host: str) -> str:
        return self._paused.get(_host(host), "")

    def resume_host(self, host: str) -> None:
        """Only the operator lifts a pause."""
        host = _host(host)
        with self._lock:
            self._paused.pop(host, None)
            self._answers.pop(host, None)
            self._signs.pop(host, None)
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
        paths, sent = _forms(u.path), _forms(raw)
        if not paths or not sent:
            return "the path is encoded too often to tell where it leads"
        paths |= sent
        for pattern in self.rules.deny_paths:
            if _denied(pattern, host, paths):
                return f"the rules exclude {pattern}"
        robots = self._robots.get(f"{u.scheme}://{u.netloc}")
        if robots and u.path != "/robots.txt":
            query = f"?{u.query}" if u.query else ""
            if not all(robots.allows(p + query) for p in paths):
                return "robots.txt disallows this path"
        return ""

    def knows_robots(self, url: str) -> bool:
        u = urlsplit(canonical_url(url))
        return not self.rules.respect_robots or f"{u.scheme}://{u.netloc}" in self._robots

    def learn_robots(self, url: str, status: int, text: str, ok: bool = True) -> Robots:
        """Take over the robots.txt of ``url``'s origin. Missing (4xx) = no limits; server error, 429 or no answer =
        closed (RFC 9309). A redirect is not followed here: give this the last answer of an in-scope chain."""
        u = urlsplit(canonical_url(url))
        if ok and 200 <= status < 300:
            robots = Robots(text)
        else:
            robots = Robots(closed=not ok or status >= 500 or status == 429 or status < 200)
        if self.rules.respect_robots:
            with self._lock:
                self._robots[f"{u.scheme}://{u.netloc}"] = robots
            self.audit.write("robots", origin=f"{u.scheme}://{u.netloc}", status=status, rules=len(robots.rules),
                             closed=robots.closed, delay=robots.delay)
        return robots

    def rate(self, host: str = "") -> float:
        """Requests per second for a host: the rules, or its slower robots.txt."""
        host = host and _host(host)
        with self._lock:
            known = list(self._robots.items())
        delays = [r.delay for o, r in known if not host or urlsplit(o).hostname == host]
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

    def vet(self, reqs) -> str:
        """Why these requests must not leave, when Auto alone let the running step through ("" = they may). Asked by every
        sender with the whole request: whatever a check or a tool makes of its step, no write goes out."""
        if not self._alone:
            return ""
        for req in reqs:
            if req.method in ALONE:
                why = self._still_acts(req)
                if not why:
                    continue
            else:
                why = not_a_read(req) if GRAPHQL in self.rules.allow else "Auto sends GET, HEAD and OPTIONS only"
            u = urlsplit(req.url)
            if why:
                self.hold(f"{req.method} {u.netloc}{u.path}", f"not sent: {why}", urls=[req.url], risk="state_changing")
                return f"held by Auto: {why}"
            self.queries += 1
            self.audit.write("graphql query", url=req.url, fields=asked_for(req))
        return ""

    def _still_acts(self, req) -> str:
        """Why a GET, HEAD or OPTIONS is no plain read after all. Steps and tools choose their addresses with the same words; this looks
        at what really leaves, so that none of them can forget one."""
        from ..active.tools.crawl import dangerous
        if any(overrides(k) and v.strip().upper() not in ALONE for k, v in req.headers) or writes_by_get(req):
            return "a header or the address turns it into a write"
        if dangerous(_PROBE.sub("=x", _SHOWS.sub("=", req.url))):
            return "the address looks like a log-out, a deletion or another action"
        for name, value in req.headers:              # some proxies go by these instead of the address
            if name.lower().replace("_", "-") in REROUTES:
                try:
                    other = canonical_url(urljoin(req.url, value.strip()))
                except (ValueError, UnicodeError):
                    return f"{name} leads to an address that cannot be read"
                why = self.refuses(other) or dangerous(other) and "it looks like a log-out, a deletion or another action"
                if why:
                    return f"{name} leads to an address that Auto leaves alone: {why}"
        return ""

    def ended(self) -> str:
        """Why a step that Auto let through must stop, for work that sends no request (DNS lookups)."""
        return self.check_time() or (self.reason or "Auto was switched off" if self._alone and not self.is_auto() else "")

    def started(self, alone: bool) -> None:
        """A step begins: ``alone`` when Auto let it through. Switching Auto off ends such a step at once."""
        self._alone = alone

    def pace(self, host: str, stop: threading.Event) -> None:
        """Wait for the next slot: the rules' rate covers all hosts together, a robots.txt delay its own host."""
        host = _host(host)
        with self._lock:
            now = self._clock()
            slot = max(now, self._next.get(host, 0.0), self._next.get("", 0.0))
            self._next[host], self._next[""] = slot + 1.0 / self.rate(host), slot + 1.0 / self.rules.rate
        if slot > now and stop.wait(slot - now):
            raise StopScan("stopped")
        late = self.check_time()
        if late:
            raise StopScan(late)

    def after(self, req, resp) -> None:
        """Observer of every answer: records it, and pauses a host that keeps refusing."""
        u = urlsplit(req.url)
        host, blocked = _host(u.hostname or ""), block_page(resp)
        bad = not resp.ok or resp.status in REFUSED or blocked
        self.audit.write("request", method=req.method, url=req.url, status=resp.status, ms=resp.elapsed_ms)
        with self._lock:
            seen = self._answers.setdefault(host, deque(maxlen=WINDOW))
            seen.append("" if not bad else "a block page" if blocked else f"status {resp.status}" if resp.ok else
                        "a cut connection" if RESET.search(resp.error) else "no answer")
            why = self._signs.setdefault(host, _Signs()).add(req, resp, u.path or "/", blocked, bad)
            if not why and sum(map(bool, seen)) >= REFUSALS:
                counted = {kind: list(seen).count(kind) for kind in seen if kind}
                why = "keeps refusing or not answering (" + ", ".join(f"{n} x {kind}" for kind, n in counted.items()) + ")"
                if self._signs[host].only_new():
                    why += "; only requests that had never worked before were refused, which looks like a filter that stops the tests"
            if not why or host in self._paused:
                return
            self._paused[host] = f"{host} {why}: paused, not pushed"
        self.audit.write("host paused", host=host, status=resp.status, error=resp.error[:200], reason=why)
        self.told("host paused")

    def journal(self, req, why: str) -> None:
        """A request that left without an answer that anybody saw (``Client.journal``): it has its line in the log all the same."""
        self.audit.write("request", method=req.method, url=req.url, status=0, ms=0, note=why)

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
        if risk == GRAPHQL:
            if GRAPHQL not in self.rules.allow:
                return "hold", "it sends GraphQL queries by POST: allow graphql-read, or start it yourself"
        elif str(method).upper() not in READ_METHODS or risk == "state_changing" or POSTING & set(checks):
            return "hold", "it can change data on the target: yours to start"
        if risk not in self.rules.allow:
            return "hold", f"risk class {risk} was not allowed for Auto"
        from ..active.tools.crawl import dangerous
        for url in urls:
            if dangerous(url):
                return "hold", f"{url}: the address looks like a log-out, a deletion or another action"
        return "allow", "inside the scope and the rules"

    def hold(self, title: str, reason: str, **detail) -> None:
        key = (title, json.dumps(detail, sort_keys=True, default=str))
        with self._lock:
            if key in self._held_keys or len(self.held) >= 500:
                return
            self._held_keys.add(key)
            self.held.append(mask({"title": title, "reason": reason, **detail}))
        self.audit.write("held", title=title, reason=reason)

    def snapshot(self) -> dict:
        auto = self.is_auto()
        return {"mode": AUTO if auto else MANUAL, "reason": self.reason, "seconds_left": self.seconds_left if auto else 0,
                "requests": self.requests, **({"graphql_queries": self.queries} if GRAPHQL in self.rules.allow else {}), "max_requests": self.rules.max_requests, "paused": dict(self._paused),
                "held": len(self.held), "rules": self.rules.to_dict(), "blockers": self.rules.auto_blockers(),
                "audit_error": self.audit.failed, "audit": {"lines": self.audit.count, "head": self.audit.head}}


class _Signs:
    """What one host's answers say about a ban, apart from how many refusals there were: pages that had worked are the
    control for it, because a filter that stops a payload leaves them alone. Every sign can only pause earlier."""

    def __init__(self):
        self.good: set = set()                  # reads that were answered
        self.turned: set = set()                # of those, the ones that now show a block page
        self.cut: list = []                     # paths of connections cut in a row
        self.waits: dict = {}                   # path -> seconds of a long Retry-After
        self.fresh = self.old = 0               # refused requests: never worked before, worked before

    def add(self, req, resp, path: str, blocked: bool, bad: bool) -> str:
        key = (req.method, req.url, req.headers)        # headers: another identity may well be refused there
        known = key in self.good
        if bad:
            self.old, self.fresh = self.old + known, self.fresh + (not known)
        elif req.method in READ_METHODS and resp.status < 400:
            self.turned.discard(key)
            if len(self.good) < 2000:
                self.good.add(key)
        if blocked and known:
            self.turned.add(key)
        if resp.ok:
            self.cut.clear()
        elif RESET.search(resp.error):
            self.cut.append(path)
        wait = retry_after(resp) if resp.status in REFUSED else 0.0
        if wait >= LONG_WAIT:
            self.waits[path] = wait
        if len(self.turned) >= TURNED:
            return f"now shows a block page on {len(self.turned)} pages that had answered before"
        if len(self.cut) >= RESETS and len(set(self.cut)) >= TURNED:
            return f"cut {len(self.cut)} connections in a row, on {len(set(self.cut))} different paths"
        if len(self.waits) >= 2:
            return f"asks on {len(self.waits)} paths to wait {int(max(self.waits.values()))} s (Retry-After)"
        return ""

    def only_new(self) -> bool:
        return self.fresh > 0 and not self.old and bool(self.good)
