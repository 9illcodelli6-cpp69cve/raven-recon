"""One run at a time may work alone on a site. Two processes know nothing of each other: each would keep to the program's rate
and budget, and the target would get both. The app, ``raven-active auto`` and the MCP server hold the same locks."""
from __future__ import annotations

import hashlib
import ipaddress
from pathlib import Path
from typing import List, Optional, Tuple

from .rules import Rules


def sites(rules: Rules) -> List[str]:
    """The registrable domains (and addresses) of the scope, without this machine."""
    from ..active.graph import site_of
    out = []
    for entry in rules.include:
        host = entry.removeprefix("*.")
        try:
            if ipaddress.ip_address(host).is_loopback:
                continue
        except ValueError:
            pass
        out.append(site_of(host))
    return sorted(set(out))


def take(rules: Rules, folder: Optional[Path] = None) -> Tuple[list, str]:
    """``(locks to release at the end, why Auto may not be on)``. Of a site that is taken nothing is held, so the other goes on."""
    from ..mcp_server.lock import Lock
    from ..platform_paths import resolve_data_root, user_data_dir
    names = sites(rules)
    if not names:
        return [], ""
    held: list = []
    try:
        folder = folder or (resolve_data_root() or user_data_dir()) / "mcp" / "scopes"
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        for name in names:
            held.append(Lock(folder / f"site-{hashlib.sha256(name.encode()).hexdigest()[:16]}.lock", name))
    except (ValueError, OSError) as exc:
        for lock in held:
            lock.release()
        return [], str(exc) if isinstance(exc, ValueError) else f"no lock could be made ({exc.strerror}), so a second run would not be noticed"
    return held, ""
