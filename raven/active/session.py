"""What a scan or tool needs to run, and the contract for standalone tools.

A *tool* is a module in ``raven/active/tools/`` with::

    NAME = "params"                       # command name
    HELP = "one line"
    PARAMS = (Param("url", "Target URL", required=True), ...)
    def run(session, params: dict) -> ToolResult: ...

The same declaration drives the command line, the local API and the web UI.
"""
from __future__ import annotations

import math
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

from .compare import Baseline
from .http import Client, Req, Resp, is_credential
from .idledger import IdLedger
from .oob import NoOob, Oob
from .raw import RawSender

_LOGIN_PAGE = re.compile(r"/(?:log-?_?in|sign-?_?in|logon|sso|oauth2?|saml|auth(?:enticate|orize)?)(?:[/?.;]|$)", re.I)
MAX_BASELINE_CHARS = 64_000_000         # response text kept for reuse; older baselines are learned again


@dataclass(frozen=True)
class Param:
    name: str
    help: str = ""
    kind: str = "str"               # str | int | float | bool | list | text | choice
    default: Any = None
    required: bool = False
    choices: tuple = ()
    file: bool = False              # text content; the CLI reads it from a path
    binary: bool = False            # with file=True: the value is bytes
    local: bool = False             # names a path on this machine: command line only

    def coerce(self, value):
        if value is None or value == "":
            if self.required:
                raise ValueError(f"{self.name} is required")
            return self.default if self.kind != "list" else list(self.default or ())
        if self.binary:
            if not isinstance(value, (bytes, bytearray)):
                raise ValueError(f"{self.name} must be binary data")
            return bytes(value)
        if self.kind == "bool":
            if not isinstance(value, bool):
                raise ValueError(f"{self.name} must be true or false")
            return value
        if self.kind in ("int", "float"):
            if isinstance(value, bool):
                raise ValueError(f"{self.name} must be a number")
            try:
                number = int(value) if self.kind == "int" else float(value)
                if not math.isfinite(number):
                    raise ValueError
                return number
            except (TypeError, ValueError, OverflowError):
                raise ValueError(f"{self.name} must be a number") from None
        if self.kind == "list":
            items = value if isinstance(value, (list, tuple)) else str(value).splitlines()
            return [str(v).strip() for v in items if str(v).strip()]
        if self.kind == "choice" and str(value) not in self.choices:
            raise ValueError(f"{self.name} must be one of {', '.join(self.choices)}")
        return str(value)


def coerce_params(module, raw: dict) -> dict:
    known = {p.name: p for p in module.PARAMS}
    extra = sorted(set(raw) - set(known))
    if extra:
        raise ValueError("unknown parameter: " + ", ".join(extra))
    return {name: p.coerce(raw.get(name)) for name, p in known.items()}


def named_targets(module, params: dict) -> tuple:
    """``(urls, hosts)`` the operator named in a tool's parameters: where the session may go.
    A file counts only when it is the tool's required input (the requests or the specification)."""
    from .seeds import parse
    urls, hosts = [], []
    for p in module.PARAMS:
        value = params.get(p.name)
        if p.binary or not value:
            continue
        if p.file:
            for block in re.split(r"(?m)^###.*$", value) if p.required else ():
                try:
                    urls += [r.url for r in parse(block.strip())]
                except ValueError:
                    pass
                hosts += [h.partition(":")[0] for h in re.findall(r"(?im)^host:[ \t]*([^\s\[\]]+)[ \t\r]*$", block[:65536])]
            continue
        for item in value if isinstance(value, list) else [value]:
            if isinstance(item, str) and len(item) < 8192:
                (urls if "://" in item else hosts).append(item)
    return urls, hosts


class BoundRawSender(RawSender):
    """The raw sender with the client's rule for where session headers go (``Client.prepare``)."""

    def head_lines(self, req: Req, *, identity: bool = True) -> list:
        return super().head_lines(self.client.prepare(req, identity=identity), identity=False)


def asks_for_login(resp: Resp) -> bool:
    """401 or a redirect to a sign-in page: the caller has no session, whatever it asked for. A 403 may be a
    refusal of a signed-in caller."""
    return resp.ok and (resp.status == 401 or 300 <= resp.status < 400 and bool(_LOGIN_PAGE.search(resp.header("location"))))


def signed_out(session: "Session", reqs, tries: int = 4) -> str:
    """Why account A's session looks dead, or ''. Sends up to ``tries`` captured reads: a normal answer that an
    anonymous caller does not get ends the doubt, and so does the absence of any demand for a sign-in."""
    def bare(headers):
        return tuple((k, v) for k, v in headers if not is_credential(k))
    reads = [r for r in reqs if r.method == "GET"][:tries]
    refused = []
    for req in reads if any(len(bare(h)) < len(h) for h in (session.client.headers, *(r.headers for r in reads))) else ():
        resp = session.client.send(req)
        if asks_for_login(resp):
            refused.append(f"{urlsplit(req.url).path or '/'} ({resp.status})")
        elif resp.ok and 200 <= resp.status < 300:
            anon = session.client.send(req.with_(headers=bare((*session.client.headers, *req.headers))), identity=False)
            if not 200 <= anon.status < 300:
                return ""
    return "" if not refused else ("account A is not signed in (session expired or wrong): " + ", ".join(refused)
                                   + " asked for a sign-in. What needs the session is NOT tested: renew it and run again")


@dataclass
class ToolResult:
    """``data`` is JSON-able; ``lines`` is the human summary; ``findings`` are candidates."""

    data: Any = None
    lines: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    urls: list = field(default_factory=list)    # in-scope URLs discovered (stored in the workspace)
    hosts: list = field(default_factory=list)   # in-scope hosts discovered
    requests: list = field(default_factory=list)    # in-scope Req objects that are no plain GET (method, body, content type)

    def to_dict(self) -> dict:
        return {"data": self.data, "lines": list(self.lines), "urls": list(self.urls), "hosts": list(self.hosts),
                "findings": [f.to_dict() for f in sorted(self.findings, key=lambda f: f.rank)]}


@dataclass
class Session:
    """Everything a check or tool may use. Nothing else may send traffic."""

    client: Client
    scope: Any                                   # raven.scope.Scope
    oob: Oob = field(default_factory=NoOob)
    allow_risk: tuple = ("safe",)                # + "intrusive", "state_changing"
    identities: dict = field(default_factory=dict)   # label -> header dict, or login.Identity (operator's own accounts)
    allow_private: bool = False
    raw_send: Optional[Callable] = None          # scoped raw-socket sender (race / framing), if available
    dns: Any = None                              # raven.active.dns.Resolver, if available
    login: Any = None                            # raven.active.login.LoginSession, if the operator gave a recipe
    ledger: IdLedger = field(default_factory=IdLedger)     # ids each account was given, kept from one tool to the next
    log: Callable[[str], None] = lambda text: None
    partial: Optional[Callable[[], "ToolResult"]] = None   # what a tool has so far, read after StopScan
    notes: list = field(default_factory=list)    # tests that could not be done, for ``ScanReport.skipped``
    only_path: str = ""                          # set while one finding is proven again: a host check that goes through a list of paths asks for this one
    _baselines: dict = field(default_factory=OrderedDict)
    _lock: Any = field(default_factory=threading.Lock)

    def __post_init__(self):
        secrets = {v for headers in self.identities.values() for k, v in dict(headers).items()
                   if v and (is_credential(k) or k.lower().startswith("x-") and len(v) >= 8)}
        if secrets and isinstance(getattr(self.client, "secrets", None), set):
            self.client.secrets |= secrets
        if self.identities and isinstance(getattr(self.client, "accounts", None), dict):
            self.client.accounts = {k: dict(v) for k, v in self.identities.items()}

    def allows_risk(self, risk: str) -> bool:
        return risk in self.allow_risk

    def note(self, text: str) -> None:
        """A check says what it could not test, and why. The same text counts once."""
        with self._lock:
            if text in self.notes:
                return
            self.notes.append(text)
        self.log(text)

    def send(self, req: Req, **kw) -> Resp:
        return self.client.send(req, **kw)

    def stopped_result(self, exc) -> "ToolResult":
        """The result of a tool that was stopped: what it had collected, plus the reason."""
        try:
            result = self.partial() if self.partial else ToolResult()
        except Exception:                # a half-built result must not hide the stop
            result = ToolResult()
        result.lines = [*result.lines, f"stopped: {exc}" + ("; partial results kept" if self.partial else "")]
        return result

    def baseline(self, req: Req, samples: int = 2, reflected=()) -> Optional[Baseline]:
        """Learned (and cached) baseline for ``req``; None when the target does not answer."""
        key = (req, samples)
        with self._lock:
            if key in self._baselines:
                self._baselines.move_to_end(key)
                return self._baselines[key]
        got = [r for r in (self.client.send(req) for _ in range(samples)) if r.ok]
        for r in got:
            r.raw = b""                  # the text is enough, and a big target has many of these
        value = Baseline(got, reflected) if got else None
        with self._lock:
            self._baselines[key] = value
            kept = 0
            for old in reversed(list(self._baselines)):
                kept += sum(len(s.body) for s in self._baselines[old].samples) if self._baselines[old] else 0
                if kept > MAX_BASELINE_CHARS and old != key:
                    del self._baselines[old]
        return value
