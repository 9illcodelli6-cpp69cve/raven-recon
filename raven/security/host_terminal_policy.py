"""Server-side policy for host command execution from the web UI (H01).

``POST /api/v7/terminal/run`` used to hand any command to the host shell for whoever
held the page token. That is now OFF by default, decided on the server, not by hiding
a button.

Execution is allowed only when ALL of these hold:

1. the operator explicitly opted in with ``RAVEN_HOST_TERMINAL=sandboxed``;
2. an isolation (sandbox) backend is actually available; and
3. the request carries a valid trusted local session (see ``local_trust``), which the
   route checks separately.

There is NO fallback: when the setting cannot be read, the value is anything else,
or no sandbox backend exists, execution is refused. RAVEN currently ships no sandbox
backend, so ``sandbox_available()`` returns False and the terminal stays disabled in
every configuration until a real isolation layer is added and wired here.
"""
from __future__ import annotations

import os
from typing import Callable, Mapping, Optional

ENV_VAR = "RAVEN_HOST_TERMINAL"
OPT_IN_VALUE = "sandboxed"

REASON_DEFAULT_OFF = ("host command execution is disabled by default "
                      f"(set {ENV_VAR}={OPT_IN_VALUE} and provide a sandbox to enable)")
REASON_NO_SANDBOX = ("host command execution is disabled: no isolation (sandbox) "
                     "backend is available, and RAVEN never falls back to "
                     "running commands unsandboxed")
REASON_SETTINGS_UNREADABLE = ("host command execution is disabled: the terminal "
                              "setting could not be read")
REASON_UNTRUSTED = ("host command execution needs a trusted local session "
                    "(desktop window); a page token alone is not enough")


def sandbox_available() -> bool:
    """True only when a real isolation backend exists. None is shipped today."""
    return False


def decide(env: Optional[Mapping[str, str]] = None,
           sandbox_probe: Callable[[], bool] = sandbox_available) -> dict:
    """Return ``{"exec_enabled": bool, "reason": str}``. Never raises.

    Any error while reading the setting or probing the sandbox counts as DISABLED.
    """
    try:
        source = os.environ if env is None else env
        raw = source.get(ENV_VAR)
        value = (raw or "").strip().lower() if isinstance(raw, str) or raw is None else None
        if value is None:
            return {"exec_enabled": False, "reason": REASON_SETTINGS_UNREADABLE}
    except Exception:
        return {"exec_enabled": False, "reason": REASON_SETTINGS_UNREADABLE}
    if value != OPT_IN_VALUE:
        return {"exec_enabled": False, "reason": REASON_DEFAULT_OFF}
    try:
        isolated = sandbox_probe() is True
    except Exception:
        isolated = False
    if not isolated:
        return {"exec_enabled": False, "reason": REASON_NO_SANDBOX}
    return {"exec_enabled": True, "reason": ""}
