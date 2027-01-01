"""What a scan or tool needs to run, and the contract for standalone tools.

A *tool* is a module in ``raven/active/tools/`` with::

    NAME = "params"                       # command name
    HELP = "one line"
    PARAMS = (Param("url", "Target URL", required=True), ...)
    def run(session, params: dict) -> ToolResult: ...

The same declaration drives the command line, the local API and the web UI.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from .compare import Baseline
from .http import Client, Req, Resp
from .oob import NoOob, Oob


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
                return int(value) if self.kind == "int" else float(value)
            except (TypeError, ValueError):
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


@dataclass
class ToolResult:
    """``data`` is JSON-able; ``lines`` is the human summary; ``findings`` are candidates."""

    data: Any = None
    lines: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    urls: list = field(default_factory=list)    # in-scope URLs discovered (stored in the workspace)
    hosts: list = field(default_factory=list)   # in-scope hosts discovered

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
    identities: dict = field(default_factory=dict)   # label -> header dict (operator's own accounts)
    allow_private: bool = False
    raw_send: Optional[Callable] = None          # scoped raw-socket sender (race / framing), if available
    dns: Any = None                              # raven.active.dns.Resolver, if available
    log: Callable[[str], None] = lambda text: None
    partial: Optional[Callable[[], "ToolResult"]] = None   # what a tool has so far, read after StopScan
    _baselines: dict = field(default_factory=dict)
    _lock: Any = field(default_factory=threading.Lock)

    def allows_risk(self, risk: str) -> bool:
        return risk in self.allow_risk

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
                return self._baselines[key]
        got = [r for r in (self.client.send(req) for _ in range(samples)) if r.ok]
        value = Baseline(got, reflected) if got else None
        with self._lock:
            self._baselines[key] = value
        return value
