"""Local trust for SENSITIVE operations, kept separate from the page token (H02).

Why this exists
---------------
``SESSION_TOKEN`` is inlined into the served page so same-origin JavaScript can call
the API. Anything that can ``GET /`` on loopback (any local process, any tab that
manages to read the page) can therefore read it: it is a CSRF token, not proof that
the caller is the researcher's own RAVEN window. It must never be the only thing that
unlocks a sensitive operation (host command execution, loading a model file,
replacing the stored API key).

What this module provides
-------------------------
A per-process ``LocalTrust`` object that issues short-lived *trusted sessions* only
through an out-of-band channel that is NOT served over HTTP:

* desktop mode (pywebview): ``launch.py`` exposes ``trusted_session()`` on the
  window's ``js_api`` bridge. The bridge is only reachable from the RAVEN window's own
  page, not from another process that fetches ``/``.
* browser mode: there is no bridge, so no trusted session can be issued and every
  sensitive operation stays refused (fail closed).

A session value is random, held only in memory, expires after ``ttl_s`` and is never
valid after a restart (a new process has a new, empty session table).

Honest limits (documented, not hidden)
--------------------------------------
* Script running inside the RAVEN window itself (e.g. an XSS in the page) can call the
  bridge too. This control separates "can read the page" from "is the page"; it does
  not defend against code already executing in the page.
* Another program running as the SAME operating-system user can still inspect or
  debug the RAVEN process. Nothing here isolates processes of one OS account from
  each other.
"""
from __future__ import annotations

import secrets
import threading
import time
from typing import Callable, Dict, Optional

TRUSTED_SESSION_HEADER = "X-RAVEN-Trusted-Session"
DEFAULT_TTL_S = 8 * 3600
_MAX_SESSIONS = 16


class LocalTrust:
    """In-memory issuer/verifier of trusted local sessions for one process."""

    def __init__(self, ttl_s: float = DEFAULT_TTL_S,
                 clock: Callable[[], float] = time.monotonic):
        self._ttl = float(ttl_s)
        self._clock = clock
        self._lock = threading.Lock()
        self._sessions: Dict[str, float] = {}   # value -> expiry (monotonic)
        # Out-of-band channel availability. False until a trusted launcher (the
        # desktop window) registers itself; browser mode never does.
        self._channel_registered = False

    # ── channel ────────────────────────────────────────────────────────────────
    def register_channel(self) -> None:
        """Called by the desktop launcher once its private js_api bridge exists."""
        with self._lock:
            self._channel_registered = True

    def unregister_channel(self) -> None:
        """No trusted channel any more (e.g. the window failed): revoke everything."""
        with self._lock:
            self._channel_registered = False
            self._sessions.clear()

    def channel_available(self) -> bool:
        with self._lock:
            return self._channel_registered

    # ── sessions ───────────────────────────────────────────────────────────────
    def issue(self) -> Optional[str]:
        """Issue a new session value, or None when no trusted channel exists."""
        with self._lock:
            if not self._channel_registered:
                return None
            self._prune_locked()
            while len(self._sessions) >= _MAX_SESSIONS:
                oldest = min(self._sessions, key=self._sessions.get)
                del self._sessions[oldest]
            value = secrets.token_urlsafe(32)
            self._sessions[value] = self._clock() + self._ttl
        try:   # H09: a session value is never printed in clear in errors/logs
            from .redaction import register_secret
            register_secret(value)
        except Exception:
            pass
        return value

    def verify(self, value: Optional[str]) -> bool:
        """Constant-time check of a presented session value (None/empty -> False)."""
        if not isinstance(value, str) or not value:
            return False
        try:
            candidate = value.encode("ascii")
        except UnicodeEncodeError:
            return False
        now = self._clock()
        ok = False
        with self._lock:
            for known, expiry in list(self._sessions.items()):
                if secrets.compare_digest(candidate, known.encode("ascii")):
                    if expiry > now:
                        ok = True
                    else:
                        del self._sessions[known]
        return ok

    def revoke_all(self) -> None:
        with self._lock:
            self._sessions.clear()

    def active_count(self) -> int:
        with self._lock:
            self._prune_locked()
            return len(self._sessions)

    def _prune_locked(self) -> None:
        now = self._clock()
        for k in [k for k, exp in self._sessions.items() if exp <= now]:
            del self._sessions[k]

    def describe(self) -> dict:
        """Non-secret status for the UI (never includes a session value)."""
        return {"channel": "desktop-bridge" if self.channel_available() else "none",
                "sensitive_operations": "available" if self.channel_available()
                else "disabled (no trusted local channel: browser mode)"}
