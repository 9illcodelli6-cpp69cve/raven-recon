"""Passive analyzers: offline review signals from data RAVEN has already captured.

Every module in this package is pure and offline. Nothing here opens a socket,
resolves a name or sends a request, so the single scoped egress path
(``raven.api.server.do_send``) stays the only way traffic reaches a target.

Analyzers return :class:`raven.analyzers.base.Signal` objects. A signal is a
*review priority*, never a vulnerability verdict: a human confirms it by hand
before anything is reported.
"""
from .base import Signal, SEVERITIES, clip, redact, sort_signals

__all__ = ["Signal", "SEVERITIES", "clip", "redact", "sort_signals"]
