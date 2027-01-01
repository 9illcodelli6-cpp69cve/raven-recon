"""Out-of-band interactions: the interface checks use.

Blind SSRF, XXE, command injection ... can only be proved when the target contacts a
host we control. A check asks for a handle, puts ``handle.url`` / ``handle.host`` into its
payload, and the engine polls at the end of the scan; a hit carrying that handle's token
turns into a confirmed finding.

``NoOob`` is the default: OOB testing needs a server the operator chose
(``raven.active.interactsh``), because every interaction discloses to that server that a
target was tested.
"""
from __future__ import annotations

import secrets
import threading
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class Interaction:
    token: str
    protocol: str                 # dns | http | smtp | ...
    remote: str = ""
    at: str = ""
    raw: str = ""                 # redacted excerpt


@dataclass
class OobHandle:
    token: str
    host: str
    finding: Any = None           # Finding template to emit on a hit
    label: str = ""

    @property
    def url(self) -> str:
        return f"http://{self.host}/"


@dataclass
class Oob:
    """Base: hands out handles and matches interactions to them."""

    domain: str = ""
    handles: dict = field(default_factory=dict)

    def __post_init__(self):
        self._lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return bool(self.domain)

    def make_token(self) -> str:
        return secrets.token_hex(8)

    def new(self, finding=None, label: str = "") -> Optional[OobHandle]:
        """A fresh handle, or None when OOB testing is off."""
        if not self.enabled:
            return None
        token = self.make_token()
        handle = OobHandle(token, f"{token}.{self.domain}", finding, label)
        with self._lock:
            self.handles[token] = handle
        return handle

    def poll(self) -> list:
        """Interactions seen since the last poll."""
        return []

    def close(self) -> None:
        pass


class NoOob(Oob):
    """OOB testing off."""
