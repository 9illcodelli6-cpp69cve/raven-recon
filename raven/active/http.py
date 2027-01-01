"""Requests, responses and the budgeted client every active check uses.

``Client`` does not talk to the network. It calls an injected ``send(dict) -> dict``:

* inside the app: ``raven.api.server.do_send`` (scope, pinned address, scheduler, budget,
  Emergency Stop),
* in the terminal: ``raven.sec_ai.cli.make_sender(scope, ...)`` (scope, pinned address),
* in tests: any callable with the same contract.

On top of that it adds a second, independent scope check, a request budget, a per-host
rate limit, a pause on HTTP 429/503 with ``Retry-After``, and observers that see every
exchange (the engine uses one to run the passive analyzers on live traffic).

``bind_credentials`` keeps the operator's session to the hosts the operator named: a wildcard
scope also covers hosts somebody else runs (a taken-over subdomain, a user-content host).

``TimedResponse`` is what both library-based senders read answers with: one overall deadline.
"""
from __future__ import annotations

import http.client
import io
import re
import shlex
import threading
import time
from collections import deque
from dataclasses import dataclass, field, replace
from types import SimpleNamespace
from typing import Any, Callable, Iterable, Mapping, Optional
from urllib.parse import urlsplit

from ..scope import hostname
from ..security.redaction import redact

CREDENTIAL_HEADERS = frozenset({
    "authorization", "cookie", "proxy-authorization", "x-api-key", "x-auth-token",
    "x-csrf-token", "x-xsrf-token", "x-access-token", "api-key",
})
READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE", "PROPFIND", "REPORT", "SEARCH", "QUERY"})
MAX_RETRY_AFTER = 30.0
MAX_CURL_BODY = 20_000
RESPONSE_TIMEOUTS = 3           # a whole response may take this many read timeouts
_SECRET_NAME = re.compile(r"auth|cookie|token|key|secret|session|csrf|xsrf|passw|credential|jwt|bearer|(?:^|[-_])(?:sid|sso|ticket)(?:$|[-_])", re.I)
_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


def is_credential(name: str) -> bool:
    """Header names that hold a session or key, custom ones (``X-Session``) included."""
    low = name.lower()
    return low in CREDENTIAL_HEADERS or bool(_SECRET_NAME.search(low)) and not low.startswith(("sec-", "access-control-", "user-agent"))


class _TimedReader(io.RawIOBase):
    """Socket reads that also end when the whole response is overdue."""

    def __init__(self, sock):
        self._sock, self._raw, self._each = sock, sock.makefile("rb", buffering=0), sock.gettimeout()
        self._end = None if self._each is None else time.monotonic() + RESPONSE_TIMEOUTS * self._each

    def readable(self):
        return True

    def readinto(self, buffer):
        if self._end is not None:
            left = self._end - time.monotonic()
            if left <= 0:
                raise TimeoutError("the response took too long")
            self._sock.settimeout(min(self._each, left))
        return self._raw.readinto(buffer)

    def close(self):
        if not self.closed:
            self._raw.close()
        super().close()


class TimedResponse(http.client.HTTPResponse):
    """``http.client`` renews its timeout with every byte, so a server that drips (or sends
    endless ``100 Continue`` heads) could hold a worker for hours. This one cannot."""

    def __init__(self, sock, *args, **kw):
        super().__init__(SimpleNamespace(makefile=lambda *_: io.BufferedReader(_TimedReader(sock))), *args, **kw)


def _shell(text: str) -> str:
    """One quoted word for bash. Control characters are written as escapes: raw ones could end a
    terminal's bracketed paste and run the rest of the line."""
    if not _CONTROL.search(text):
        return shlex.quote(text)
    text = text.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n")
    return "$'" + _CONTROL.sub(lambda m: "\\u%04x" % ord(m[0]), text) + "'"


class StopScan(Exception):
    """The scan must end now: operator stop, Emergency Stop or exhausted budget."""


def _pairs(headers: Any) -> tuple:
    if headers is None:
        return ()
    items = headers.items() if isinstance(headers, Mapping) else headers
    return tuple((str(k), str(v)) for k, v in items)


@dataclass(frozen=True)
class Req:
    """One immutable request. ``headers`` is a tuple of pairs (a mapping is accepted)."""

    url: str
    method: str = "GET"
    headers: tuple = ()
    body: str = ""

    def __post_init__(self):
        object.__setattr__(self, "method", str(self.method or "GET").upper())
        object.__setattr__(self, "headers", _pairs(self.headers))
        object.__setattr__(self, "body", self.body or "")

    def header(self, name: str, default: str = "") -> str:
        low = name.lower()
        return next((v for k, v in self.headers if k.lower() == low), default)

    def with_header(self, name: str, value: Optional[str]) -> "Req":
        """Copy with ``name`` set (``None`` removes it)."""
        low = name.lower()
        kept = tuple((k, v) for k, v in self.headers if k.lower() != low)
        return replace(self, headers=kept if value is None else kept + ((name, str(value)),))

    def with_(self, **changes) -> "Req":
        return replace(self, **changes)

    @property
    def content_type(self) -> str:
        return self.header("content-type").split(";")[0].strip().lower()

    @property
    def state_changing(self) -> bool:
        """True unless the method is known to be a read: an imported file can name any method."""
        return self.method not in READ_METHODS

    def redacted_headers(self) -> dict:
        return {k: ("[redacted]" if is_credential(k) else v) for k, v in self.headers}

    def to_dict(self) -> dict:
        """Display form: credential headers are masked."""
        return {"method": self.method, "url": self.url, "headers": self.redacted_headers(),
                "body": redact(self.body[:4000])}

    def to_curl(self) -> str:
        """Copy-paste reproduction. Credentials become placeholders, never values."""
        parts = ["curl", "-sk", "-i", "-X", self.method]
        for k, v in self.headers:
            shown = f"<your {k.lower()}>" if is_credential(k) else v
            parts += ["-H", f"{k}: {shown}"]
        if self.body:
            # --data-raw: with --data-binary a body that starts with "@" names a local file to upload.
            cut = len(self.body) - MAX_CURL_BODY
            parts += ["--data-raw", self.body if cut <= 0 else f"{self.body[:MAX_CURL_BODY]}... [{cut} more characters]"]
        parts.append(self.url)
        return " ".join(map(_shell, parts))


@dataclass
class Resp:
    """What came back. ``ok`` means an HTTP response was received (any status)."""

    ok: bool = False
    status: int = 0
    headers: dict = field(default_factory=dict)   # lower-case names
    body: str = ""
    elapsed_ms: int = 0
    error: str = ""
    blocked: bool = False
    truncated: bool = False
    header_pairs: tuple = ()        # as received, duplicates kept (Set-Cookie)
    raw: bytes = b""                # body bytes when the sender provides them
    via: Optional["Via"] = field(default=None, repr=False, compare=False)     # how the client got it; never stored

    def header_all(self, name: str) -> list:
        """Every value of a header that can repeat."""
        low = name.lower()
        return [v for k, v in self.header_pairs if k.lower() == low] or [v for v in [self.header(low)] if v]

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    @property
    def content_type(self) -> str:
        return self.header("content-type").split(";")[0].strip().lower()

    @property
    def is_html(self) -> bool:
        return self.content_type in ("text/html", "application/xhtml+xml") or (
            not self.content_type and "<html" in self.body[:2000].lower())

    @property
    def is_json(self) -> bool:
        ct = self.content_type
        return ct == "application/json" or ct.endswith("+json") or (
            not ct and self.body.lstrip()[:1] in ("{", "["))

    def snippet(self, needle: str = "", around: int = 80) -> str:
        """Short, credential-redacted excerpt (around ``needle`` when given)."""
        text = self.body
        i = text.find(needle) if needle else 0
        if i < 0:
            return ""
        cut = text[max(0, i - around): i + len(needle) + around] if needle else text[:around * 2]
        return redact(" ".join(cut.split()))[:400]

    @classmethod
    def from_result(cls, r: Mapping) -> "Resp":
        return cls(ok=bool(r.get("ok")) and not r.get("blocked"), status=int(r.get("status") or 0),
                   headers={str(k).lower(): str(v) for k, v in (r.get("headers") or {}).items()},
                   body=str(r.get("body") or ""), elapsed_ms=int(r.get("elapsed_ms") or 0),
                   error=str(r.get("error") or "")[:500], blocked=bool(r.get("blocked")),
                   truncated=bool(r.get("truncated")), raw=r.get("raw") or b"",
                   header_pairs=tuple((str(k), str(v)) for k, v in r.get("header_pairs") or ()))


Observer = Callable[[Req, Resp], None]


class Tape:
    """The last exchanges of one thread with one client: a finding takes its proof and its comparison
    answers from here (``evidence.attach``), so that no tool has to hand them over. Memory only."""

    ITEMS, CHARS = 40, 8_000_000

    def __init__(self, client):
        self.client, self.seen = client, deque(maxlen=self.ITEMS)

    def add(self, resp: Resp) -> None:
        self.seen.append(resp)
        while len(self.seen) > 1 and sum(len(r.body) for r in self.seen) > self.CHARS:
            self.seen.popleft()


@dataclass(frozen=True)
class Via:
    """``sent``: the request exactly as it went out, credentials included."""

    sent: Req
    tape: Tape


class Client:
    """Budgeted, rate-limited, scope-checked front of an injected sender. Thread-safe."""

    def __init__(self, send: Callable[[dict], Mapping], *, allows_url: Callable[[str], bool],
                 max_requests: int = 2000, rate: float = 5.0, headers: Any = None,
                 stop: Optional[threading.Event] = None, clock=time.monotonic):
        if max_requests < 1 or rate <= 0:
            raise ValueError("max_requests and rate must be positive")
        self._send, self._allows = send, allows_url
        self.max_requests, self.rate = int(max_requests), float(rate)
        self.headers = _pairs(headers)
        self.stop = stop or threading.Event()
        self.sent = 0
        self.errors = 0
        self.observers: list = []
        self.withheld: set = set()               # hosts that did not get the session headers
        self.accounts: dict = {}                 # label -> headers of the operator's other accounts
        self._tapes = threading.local()
        self.secrets: set = set()                # credentials of the operator's other accounts: bound to the same hosts
        self.always: tuple = ()                  # headers for every request, anonymous ones too (the program asks for them)
        self.record: Optional[Callable] = None   # told of raw exchanges that observers cannot parse: (Req, Resp)
        self.ended: Callable[[], str] = lambda: ""            # why work without requests (DNS) must stop too
        self._bound: Optional[dict] = None       # host -> schemes named for it; None = every host
        self.keeper: Any = None                  # raven.active.login.LoginSession: renews the session
        self.gate: Optional[Callable[[str], None]] = None     # asked before each request; may raise StopScan
        self._clock = clock
        self._lock = threading.Lock()
        self._next: dict = {}
        self.total_rate = False                  # one rate for all hosts together instead of one per host

    def allows(self, url: str) -> bool:
        try:
            return bool(self._allows(url))
        except Exception:
            return False

    def bind_credentials(self, urls: Iterable[str] = (), hosts: Iterable[str] = ()) -> None:
        """Send the credentials among the default headers only to these hosts: the ones the
        operator named. Over plain http only where no https URL of that host was the one named."""
        bound: dict = {}
        for url in urls:
            try:
                u = urlsplit(str(url).strip())
                bound.setdefault(hostname(u.hostname or ""), set()).add(u.scheme.lower())
            except ValueError:
                continue
        for host in hosts:
            try:
                bound.setdefault(hostname(str(host)), set())
            except ValueError:
                continue
        self._bound = bound

    def also_bind(self, url: str) -> bool:
        """One more URL the operator named. False when its host is named for https only."""
        if not self.sends_credentials(url):
            u = urlsplit(url)
            self._bound = {hostname(u.hostname or ""): {u.scheme.lower()}, **self._bound}
        return self.sends_credentials(url)

    def sends_credentials(self, url: str) -> bool:
        if self._bound is None:
            return True
        try:
            u = urlsplit(url)
            schemes = self._bound.get(hostname(u.hostname or ""))
        except ValueError:
            return False
        return schemes is not None and (not schemes or u.scheme.lower() == "https" or "http" in schemes)

    def prepare(self, req: Req, *, identity: bool = True) -> Req:
        """``req`` with the default headers it is sent with. A check may copy a default credential
        into its own request; towards a host it is not meant for it is taken out there as well."""
        if identity and self.keeper is not None:
            req = self.keeper.fill(req)
        own = [*(v for k, v in self.headers if is_credential(k)), *self.secrets]
        bound = bool(own) and not self.sends_credentials(req.url)
        merged = {k.lower(): (k, v) for k, v in (*self.always, *(self.headers if identity else ())) if not (bound and is_credential(k))}
        dropped = bound and identity and any(is_credential(k) for k, _ in self.headers)
        for k, v in req.headers:
            if bound and any(v == secret or len(secret) >= 8 and secret in v for secret in own):
                dropped = True
                continue
            merged[k.lower()] = (k, v)
        if dropped:
            self.withheld.add((urlsplit(req.url).hostname or "").lower())
        return req.with_(headers=tuple(merged.values()))

    def withheld_note(self) -> str:
        """What the operator must know about hosts that were tested without the session."""
        hosts = sorted(self.withheld)
        return "" if not hosts else (
            "session headers were not sent to " + ", ".join(hosts[:10]) + (f" and {len(hosts) - 10} more" if len(hosts) > 10 else "")
            + ": not a host (or https origin) you named. Name it as a target, or allow every in-scope host (--session-all-hosts)")

    def halted(self) -> bool:
        return self.stop.is_set() or bool(self.ended())

    @property
    def remaining(self) -> int:
        return max(0, self.max_requests - self.sent)

    def admit(self, host: str) -> None:
        """Count one request and wait for its slot. Raises ``StopScan``."""
        if self.keeper is not None:
            self.keeper.wait()                   # another thread is logging in again
        with self._lock:
            if self.stop.is_set():
                raise StopScan("stopped")
            if self.sent >= self.max_requests:
                raise StopScan(f"request budget reached ({self.max_requests})")
            self.sent += 1
            now = self._clock()
            keys = (host, "") if self.total_rate else (host,)
            slot = max(now, *(self._next.get(k, 0.0) for k in keys))
            self._next.update(dict.fromkeys(keys, slot + 1.0 / self.rate))
        delay = slot - now
        if delay > 0 and self.stop.wait(delay):
            raise StopScan("stopped")
        if self.gate is not None:                # last, so an answer given while it waited still counts
            self.gate(host)

    def back_off(self, host: str, resp: Resp) -> None:
        if resp.status not in (429, 503):
            return
        raw = resp.header("retry-after")
        if resp.status == 503 and not raw:
            return
        try:
            wait = float(raw)
        except ValueError:
            wait = 5.0
        wait = min(max(wait, 1.0), MAX_RETRY_AFTER)
        with self._lock:
            self._next[host] = max(self._next.get(host, 0.0), self._clock() + wait)

    def send(self, req: Req, *, identity: bool = True) -> Resp:
        """Send one request. ``identity=False`` leaves out the client's default headers
        (the anonymous side of an authorization check). With a ``keeper``, a read that met an
        ended session is sent once more after the session was renewed."""
        sent, resp = self.exchange(req, identity=identity)
        if self.keeper is not None and self.keeper.renewed(sent, resp) and identity and not req.state_changing:
            resp = self.exchange(req)[1]
        return resp

    def exchange(self, req: Req, *, identity: bool = True, observe: bool = True) -> tuple:
        """``(request as sent, response)``: every gate of ``send``, without session renewal.
        ``observe=False`` keeps the observers out (a login carries the operator's password)."""
        if not self.allows(req.url):
            return req, Resp(blocked=True, error="outside the engagement scope")
        host = (urlsplit(req.url).hostname or "").lower()
        self.admit(host)
        sent = self.prepare(req, identity=identity)
        resp = Resp.from_result(self._send({"method": req.method, "url": req.url, "body": req.body,
                                            "headers": dict(sent.headers)}) or {})
        if resp.blocked and any(w in resp.error.lower() for w in ("budget", "stopped", "emergency")):
            raise StopScan(resp.error)
        if not resp.ok:
            self.errors += 1
        elif observe:                            # a login carries the password: it is not kept
            tape = self._tapes.__dict__.setdefault("tape", Tape(self))
            resp.via = Via(sent, tape)
            tape.add(resp)
        self.back_off(host, resp)
        for watch in list(self.observers) if observe else ():
            try:
                watch(req, resp)
            except Exception:  # an observer must never break a scan
                pass
        return sent, resp

    def get(self, url: str, **kw) -> Resp:
        return self.send(Req(url), **kw)

    def many(self, reqs: Iterable[Req]) -> list:
        return [self.send(r) for r in reqs]
