"""Requests, responses and the budgeted client every active check uses.

``Client`` does not talk to the network. It calls an injected ``send(dict) -> dict``:

* inside the app: ``raven.api.server.do_send`` (scope, pinned address, scheduler, budget,
  Emergency Stop),
* in the terminal: ``raven.sec_ai.cli.make_sender(scope, ...)`` (scope, pinned address),
* in tests: any callable with the same contract.

On top of that it adds a second, independent scope check, a request budget, a per-host
rate limit that slows down for a host that is throttling (``raven.active.pace``), a limit on login
attempts (``raven.active.loginguard``), and observers that see every exchange (the engine uses one to
run the passive analyzers on live traffic).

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
import _thread
from collections import deque
from dataclasses import dataclass, field, replace
from types import SimpleNamespace
from typing import Any, Callable, Iterable, Mapping, Optional
from urllib.parse import urlsplit

from ..scope import hostname
from ..security.redaction import redact
from .loginguard import LoginGuard, LoginHeld
from .pace import Pace

CREDENTIAL_HEADERS = frozenset({
    "authorization", "cookie", "proxy-authorization", "x-api-key", "x-auth-token",
    "x-csrf-token", "x-xsrf-token", "x-access-token", "api-key",
})
READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE", "PROPFIND", "REPORT", "SEARCH", "QUERY"})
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
        self.over = False                       # the response is complete: what is buffered behind it may be asked for

    def readable(self):
        return True

    def readinto(self, buffer):
        if self.over:
            return None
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

    stray = False                               # bytes came behind the end of the response

    def __init__(self, sock, *args, **kw):
        self._timed = _TimedReader(sock)
        super().__init__(SimpleNamespace(makefile=lambda *_: io.BufferedReader(self._timed)), *args, **kw)

    def _close_conn(self):
        self._timed.over = True
        try:
            self.stray = bool(self.fp.peek(1))
        except (OSError, ValueError, AttributeError):
            self.stray = True
        super()._close_conn()


_PLAIN_ON_TLS = re.compile(r"plain HTTP request was sent to (?:an )?HTTPS|speaking plain HTTP to an SSL|client sent an HTTP request to an HTTPS", re.I)
_NO_TLS = re.compile(r"SSL\w*Error.*(?:WRONG_VERSION_NUMBER|RECORD_LAYER_FAILURE|HTTP_REQUEST|UNKNOWN_PROTOCOL|PACKET_LENGTH_TOO_LONG)", re.S)


def wrong_scheme(url: str, error: str = "", head: bytes = b"", body: str = "") -> str:
    """A plain sentence when the scheme of ``url`` is not what its port speaks, else "". Nothing is tried with the other
    scheme: that is the operator's to correct. ``head``: first bytes of an answer that is no HTTP."""
    u = urlsplit(url)
    if u.scheme == "https" and _NO_TLS.search(error):
        return f"wrong scheme: {u.netloc} does not speak TLS, so https:// does not work there. Give the address as http://{u.netloc}"
    if u.scheme == "http" and (head[:2] == b"\x15\x03" or error.startswith("BadStatusLine: \x15\x03") or _PLAIN_ON_TLS.search(body[:2000])):
        return f"wrong scheme: {u.netloc} speaks TLS, so http:// does not work there. Give the address as https://{u.netloc}"
    return ""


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
        if not needle:
            return redact(" ".join(text[:around * 2 + 500].split()))[:min(400, around * 2)]
        # Masked before it is cut: half a session value would not be recognised any more.
        end = i + len(needle)
        before, after = redact(text[max(0, i - around - 500): i]), redact(text[end: end + around + 500])
        return redact(" ".join((before[-around:] + needle + after[:around]).split()))[:400]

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


def _bare(req: Req, whole: bool) -> Req:
    """What a log may hold of a request: no headers, no body, and of a login no query either."""
    return Req(req.url if whole else req.url.partition("?")[0], req.method)


def stop_on_signal(event: threading.Event) -> Callable:
    """A signal handler that sets ``event``. It runs in the main thread, perhaps while that thread is inside
    ``event.wait()`` and holds the event's lock: set there and then, both would wait for ever. So another thread sets it."""
    return lambda *_: _thread.start_new_thread(event.set, ()) and None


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
        self.journal: Callable[[Req, str], None] = lambda req, why: None     # told of requests that left and that no observer or ``record`` sees
        self.record: Optional[Callable] = None   # told of raw exchanges that observers cannot parse: (Req, Resp)
        self.ended: Callable[[], str] = lambda: ""            # why work without requests (DNS) must stop too
        self._bound: Optional[dict] = None       # host -> schemes named for it; None = every host
        self.keeper: Any = None                  # raven.active.login.LoginSession: renews the session
        self.gate: Optional[Callable[[str], None]] = None     # asked before each request; may raise StopScan
        self.vet: Optional[Callable[[Iterable[Req]], str]] = None      # why whole requests must not leave ("" = they may), a login's own aside
        self._clock = clock
        self._lock = threading.Lock()
        self._next: dict = {}
        self._hold: dict = {}                    # host -> end of the pause it asked for
        self.total_rate = False                  # one rate for all hosts together instead of one per host
        self.pace = Pace(lambda: self._clock())  # slower than ``rate`` where a host asks for it, never faster
        self.logins = LoginGuard()               # shared with the raw and the HTTP/2 sender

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

    def keep_home(self, public: Iterable[tuple] = ()) -> None:
        """For a run that goes to hosts nobody named: a default header that tells who the account is (``X-User-Ref``) stays with the
        named hosts like a session. ``public``: the headers the program asked for, which go everywhere."""
        known = {(k.lower(), v) for k, v in public}
        self.secrets |= {v for k, v in self.headers if k.lower().startswith("x-") and len(v) >= 8 and (k.lower(), v) not in known}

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
        merged = {k.lower(): (k, v) for k, v in (*self.always, *(self.headers if identity else ()))
                  if not (bound and (is_credential(k) or v in self.secrets))}
        dropped = bound and identity and any(is_credential(k) or v in self.secrets for k, v in self.headers)
        repeated: set = set()
        for k, v in req.headers:
            if bound and any(v == secret or len(secret) >= 8 and secret in v for secret in own):
                dropped = True
                continue
            low = k.lower()
            if low in repeated:              # the senders take one value per name: a list means the same (RFC 9110, 5.3)
                v = merged[low][1] + ("; " if low == "cookie" else ", ") + v
            repeated.add(low)
            merged[low] = (k, v)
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
        while True:
            with self._lock:
                now = self._clock()
                keys = (host, "") if self.total_rate else (host,)
                slot = max(now, *(self._next.get(k, 0.0) for k in keys))
                self._next.update(dict.fromkeys(keys, slot + 1.0 / self.rate))
                self._next[host] = slot + self.pace.factor(host) / self.rate
            delay = slot - now
            if delay > 0 and self.stop.wait(delay):
                raise StopScan("stopped")
            if self._hold.get(host, 0.0) <= slot:
                break                            # else the host asked for a pause meanwhile: queue again behind it
        if self.gate is not None:                # last, so an answer given while it waited still counts
            self.gate(host)

    def back_off(self, host: str, resp: Resp, url: str = "", sent: Optional[float] = None) -> None:
        """``sent``: when the request left, so that one burst of refusals slows the host down once."""
        wait = self.pace.after(host, resp, url, sent)
        if wait:
            with self._lock:
                self._hold[host] = self._next[host] = max(self._next.get(host, 0.0), self._clock() + wait)

    def notes(self) -> list:
        """What the operator must know about what was not sent, or sent more slowly."""
        return [n for n in [self.withheld_note()] if n] + self.logins.notes() + self.pace.notes(self.rate)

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
        why = self.pace.closed(req.url)
        if why:
            return req, Resp(blocked=True, error=why)
        host = (urlsplit(req.url).hostname or "").lower()
        resp = Resp(blocked=True, error="not sent")
        asked = (self.prepare(req, identity=identity),)
        why = self.vet(asked) if self.vet is not None and observe else ""
        if why:
            return req, Resp(blocked=True, error=why)
        try:
            ticket = self.logins.claim(asked, self.stop, own=not observe)
        except LoginHeld as exc:
            return req, Resp(blocked=True, error=str(exc))
        try:
            self.admit(host)
            sent, at = self.prepare(req, identity=identity), self._clock()
            wire = {"method": req.method, "url": req.url, "body": req.body, "headers": dict(sent.headers)}
            result = self._send(wire) or {}
            if result.get("stale"):              # the server had closed the idle connection: once more, as a request of its own
                self.journal(_bare(req, observe), "the server closed the idle connection, sent again")
                self.admit(host)
                at, result = self._clock(), self._send({**wire, "fresh": True}) or {}
            resp = Resp.from_result(result)
            if not resp.ok:
                resp.error = wrong_scheme(req.url, resp.error) or resp.error
        finally:
            if ticket is not None:
                self.logins.settle(ticket, asked, [resp])
        if not observe and not resp.blocked:
            self.journal(_bare(req, False), f"login or session check, status {resp.status}")
        if resp.blocked and any(w in resp.error.lower() for w in ("budget", "stopped", "emergency")):
            raise StopScan(resp.error)
        if not resp.ok:
            self.errors += 1
        elif observe:                            # a login carries the password: it is not kept
            tape = self._tapes.__dict__.setdefault("tape", Tape(self))
            resp.via = Via(sent, tape)
            tape.add(resp)
        if ticket is None:
            self.logins.saw(sent, resp)
        self.back_off(host, resp, req.url, at)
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
