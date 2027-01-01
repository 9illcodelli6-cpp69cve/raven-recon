"""The labs are broken on purpose, so they may only ever listen on this machine."""
from __future__ import annotations

import ipaddress


def only(host: str) -> str:
    """Return `host` when it is a loopback address literal, else stop the program. Names are refused: they can be pointed elsewhere."""
    try:
        if ipaddress.ip_address(host).is_loopback:
            return host
    except ValueError:
        pass
    raise SystemExit(f"refusing to listen on {host!r}: this server is vulnerable on purpose and is for 127.0.0.1 or ::1 only")
