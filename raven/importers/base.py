"""Shared contract for importers.

Importers are offline parsers over researcher-supplied files. The parsed text is
still untrusted (an exported HAR or collection can come from anywhere), so every
importer bounds its input, never evaluates content and never follows references
to other files or URLs.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

MAX_IMPORT_BYTES = 64 * 1024 * 1024
MAX_ITEMS = 50_000
SENSITIVE_HEADERS = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token",
})


class ImportError_(ValueError):
    """The supplied file is not a valid document of the expected format."""


@dataclass
class ImportedRequest:
    """One HTTP request (and optionally its response) recovered from a file."""

    method: str
    url: str
    headers: dict = field(default_factory=dict)
    body: Optional[str] = None
    name: str = ""                       # label from the source file, if any
    source: str = ""                     # importer id, e.g. "har"
    response_status: Optional[int] = None
    response_headers: dict = field(default_factory=dict)
    response_body: Optional[str] = None
    tags: tuple = ()
    header_pairs: tuple = ()             # as recorded, repeated names kept (where the format has them)
    response_header_pairs: tuple = ()

    def redacted_headers(self) -> dict:
        """Headers with credential-bearing values masked, for display and export."""
        return {
            k: ("[redacted]" if k.lower() in SENSITIVE_HEADERS else v)
            for k, v in self.headers.items()
        }

    def to_dict(self, redact: bool = True) -> dict:
        return {
            "method": self.method,
            "url": self.url,
            "headers": self.redacted_headers() if redact else dict(self.headers),
            "body": self.body,
            "name": self.name,
            "source": self.source,
            "response_status": self.response_status,
            "tags": list(self.tags),
        }


@dataclass
class ImportResult:
    """What an importer recovered, what it skipped and why."""

    source: str
    requests: list = field(default_factory=list)       # list[ImportedRequest]
    skipped: list = field(default_factory=list)        # list[{"item": str, "reason": str}]
    warnings: list = field(default_factory=list)       # list[str]
    meta: dict = field(default_factory=dict)

    def skip(self, item: str, reason: str) -> None:
        self.skipped.append({"item": str(item)[:300], "reason": reason})

    def summary(self) -> dict:
        return {
            "source": self.source,
            "imported": len(self.requests),
            "skipped": len(self.skipped),
            "warnings": len(self.warnings),
        }


def in_scope(url: str, scope) -> bool:
    """True when ``scope`` is None (no filtering requested) or allows ``url``."""
    if scope is None:
        return True
    try:
        return bool(scope.allows_url(url))
    except Exception:
        return False
