"""Requests, responses and the budgeted client every active check uses.

``Client`` does not talk to the network. It calls an injected ``send(dict) -> dict``:

* inside the app: ``raven.api.server.do_send`` (scope, pinned address, scheduler, budget,
  Emergency Stop),
* in the terminal: ``raven.sec_ai.cli.make_sender(scope, ...)`` (scope, pinned address),
* in tests: any callable with the same contract.

On top of that it adds a second, independent scope check, a request budget, a per-host
rate limit, a pause on HTTP 429/503 with ``Retry-After``, and observers that see every
exchange (the engine uses one to run the passive analyzers on live traffic).
"""
from __future__ import annotations

import shlex
import threading
import time
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Iterable, Mapping, Optional
from urllib.parse import urlsplit

from ..security.redaction import redact

CREDENTIAL_HEADERS = frozenset({
    "authorization", "cookie", "proxy-authorization", "x-api-key", "x-auth-token",
    "x-csrf-token", "x-xsrf-token", "x-access-token", "api-key",
})
STATE_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
MAX_RETRY_AFTER = 30.0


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
        return self.method in STATE_CHANGING

    def redacted_headers(self) -> dict:
        return {k: ("[redacted]" if k.lower() in CREDENTIAL_HEADERS else v) for k, v in self.headers}

    def to_dict(self) -> dict:
        """Display form: credential headers are masked."""
        return {"method": self.method, "url": self.url, "headers": self.redacted_headers(),
                "body": redact(self.body[:4000])}

    def to_curl(self) -> str:
        """Copy-paste reproduction. Credentials become placeholders, never values."""
        parts = ["curl", "-sk", "-i", "-X", self.method]
        for k, v in self.headers:
            shown = f"<your {k.lower()}>" if k.lower() in CREDENTIAL_HEADERS else v
            parts += ["-H", f"{k}: {shown}"]
        if self.body:
            parts += ["--data-binary", self.body]
        parts.append(self.url)
        return " ".join(shlex.quote(p) for p in parts)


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
                   error=str(r.get("error") or ""), blocked=bool(r.get("blocked")),
                   truncated=bool(r.get("truncated")), raw=r.get("raw") or b"",
                   header_pairs=tuple((str(k), str(v)) for k, v in r.get("header_pairs") or ()))


Observer = Callable[[Req, Resp], None]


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
        self._clock = clock
        self._lock = threading.Lock()
        self._next: dict = {}

    def allows(self, url: str) -> bool:
        try:
            return bool(self._allows(url))
        except Exception:
            return False

    @property
    def remaining(self) -> int:
        return max(0, self.max_requests - self.sent)

    def admit(self, host: str) -> None:
        """Count one request and wait for its slot. Raises ``StopScan``."""
        with self._lock:
            if self.stop.is_set():
                raise StopScan("stopped")
            if self.sent >= self.max_requests:
                raise StopScan(f"request budget reached ({self.max_requests})")
            self.sent += 1
            now = self._clock()
            slot = max(now, self._next.get(host, 0.0))
            self._next[host] = slot + 1.0 / self.rate
        delay = slot - now
        if delay > 0 and self.stop.wait(delay):
            raise StopScan("stopped")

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
        (the anonymous side of an authorization check)."""
        if not self.allows(req.url):
            return Resp(blocked=True, error="outside the engagement scope")
        host = (urlsplit(req.url).hostname or "").lower()
        self.admit(host)
        headers = {}
        for k, v in (self.headers if identity else ()):
            headers[k.lower()] = (k, v)
        for k, v in req.headers:
            headers[k.lower()] = (k, v)
        resp = Resp.from_result(self._send({"method": req.method, "url": req.url,
                                            "headers": dict(headers.values()), "body": req.body}) or {})
        if resp.blocked and any(w in resp.error.lower() for w in ("budget", "stopped", "emergency")):
            raise StopScan(resp.error)
        if not resp.ok:
            self.errors += 1
        self.back_off(host, resp)
        for observe in list(self.observers):
            try:
                observe(req, resp)
            except Exception:  # an observer must never break a scan
                pass
        return resp

    def get(self, url: str, **kw) -> Resp:
        return self.send(Req(url), **kw)

    def many(self, reqs: Iterable[Req]) -> list:
        return [self.send(r) for r in reqs]
