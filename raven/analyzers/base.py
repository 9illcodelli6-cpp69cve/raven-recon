"""Shared contract for passive analyzers.

Design rules every analyzer follows:

* **Offline and pure.** Input is data already captured (headers, bodies, URLs,
  JavaScript text). No network, no filesystem writes, no subprocesses.
* **Hostile input.** Everything analysed is target-controlled. Bound the work
  before any regular expression runs, never ``eval``/``exec``, never expand XML
  entities, never trust a path found in the data.
* **Signals, not verdicts.** ``severity`` is a review priority. A human verifies
  the behaviour before it becomes a finding.
* **No secrets in evidence.** Credentials and tokens are redacted before they are
  placed in ``evidence`` or ``detail``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

SEVERITIES = ("info", "low", "medium", "high")
_SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}

# Hard ceiling for any single text an analyzer scans (bytes/characters).
MAX_INPUT_CHARS = 2_000_000
MAX_EVIDENCE_CHARS = 300


def clip(value: Any, limit: int = MAX_EVIDENCE_CHARS) -> str:
    """Printable, single-line, length-bounded text for evidence fields."""
    text = str(value)[: max(int(limit) * 4, 1024)]
    text = "".join(c if c.isprintable() else " " for c in text)
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: max(limit - 1, 0)] + "…"


def redact(secret: Any, keep: int = 4) -> str:
    """Mask a credential-like value, keeping at most ``keep`` leading characters.

    Short values are masked completely so the redacted form never reveals most
    of the secret.
    """
    text = str(secret)
    if len(text) <= keep * 3:
        return "*" * min(len(text), 8) if text else ""
    return f"{text[:keep]}…[redacted {len(text) - keep} chars]"


def bound(text: Any, limit: int = MAX_INPUT_CHARS) -> str:
    """Return ``text`` as ``str`` cut to ``limit`` characters (bytes are decoded leniently)."""
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text[:limit]).decode("utf-8", "replace")
    return str(text)[:limit]


@dataclass(frozen=True)
class Signal:
    """One explainable review signal produced by a passive analyzer."""

    analyzer: str                 # module id, e.g. "csp"
    kind: str                     # stable machine id, e.g. "csp.unsafe-inline"
    title: str                    # one human-readable line
    severity: str = "info"        # review priority: info | low | medium | high
    confidence: float = 0.5       # 0.0 – 1.0, how sure the analyzer is of the observation
    evidence: str = ""            # short, redacted excerpt that triggered the signal
    location: str = ""            # header name, JSON path, "line:col", URL …
    detail: dict = field(default_factory=dict)
    references: tuple = ()        # documentation links (OWASP, MDN, RFC)

    def __post_init__(self):
        if self.severity not in _SEVERITY_RANK:
            raise ValueError(f"severity must be one of {SEVERITIES}")
        if not isinstance(self.confidence, (int, float)) or not 0.0 <= float(self.confidence) <= 1.0:
            raise ValueError("confidence must be between 0.0 and 1.0")
        if not self.analyzer or not self.kind or not self.title:
            raise ValueError("analyzer, kind and title are required")
        object.__setattr__(self, "confidence", float(self.confidence))
        object.__setattr__(self, "evidence", clip(self.evidence))
        object.__setattr__(self, "references", tuple(self.references))

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self.severity]

    def to_dict(self) -> dict:
        return {
            "analyzer": self.analyzer,
            "kind": self.kind,
            "title": self.title,
            "severity": self.severity,
            "confidence": round(self.confidence, 3),
            "evidence": self.evidence,
            "location": self.location,
            "detail": dict(self.detail),
            "references": list(self.references),
        }


def sort_signals(signals: Iterable[Signal]) -> list[Signal]:
    """Highest review priority first, then confidence, then a stable key."""
    return sorted(signals, key=lambda s: (-s.rank, -s.confidence, s.kind, s.location))
