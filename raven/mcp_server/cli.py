"""``raven-active serve-mcp``: RAVEN for Claude Code and other MCP clients, inside limits you fix here.

    raven-active serve-mcp --profile ~/bb/acme/profile.json --check          shows the limits, sends nothing
    claude mcp add --scope local raven -- /path/to/raven-active serve-mcp --profile ~/bb/acme/profile.json --session ~/bb/acme/session.json

The client starts this command and talks to it over standard input and output. Scope, rules, budget, session and mode
come from these options only; the agent cannot change them. Manual (default) asks you before each step that sends,
through the client's own dialog; a client without such dialogs gets nothing sent. Auto needs the same as "auto".

--session is a JSON file only you can read (chmod 600):
    {"headers": {"Cookie": "sid=..."}, "identities": {"second": {"Cookie": "sid=..."}}, "hosts": ["app.example.com"]}
"hosts" says where these headers go (default: the hosts the scope names without a wildcard), over https unless you
write an http:// address. It does not restrict the agent's own shell: see docs.
"""
from __future__ import annotations

import json
import os
import re
import signal
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

from ..analysis import clean
from ..autopilot.guard import AUTO, MANUAL, MODES, Guard
from ..autopilot.rules import _once

HELP = "MCP server: lets Claude Code drive RAVEN inside limits you fix at the start"
_SESSION_KEYS = {"headers", "identities", "hosts"}
_LABEL = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}", re.I)


def add_arguments(p) -> None:
    p.add_argument("--profile", type=Path, metavar="FILE", required=True, help="engagement profile (JSON): scope, limits, rules")
    p.add_argument("--policy", type=Path, metavar="FILE", help="text of the program's rules page; can only make the limits stricter")
    p.add_argument("--session", type=Path, metavar="FILE", help="session headers and second accounts (JSON, readable by you only)")
    p.add_argument("--login", type=Path, metavar="RECIPE", help="login recipe (JSON) for your own test account")
    p.add_argument("--mode", choices=MODES, default=MANUAL, help="manual (default) asks you before each step that sends; auto does not")
    p.add_argument("--rules-reviewed", action="store_true",
                   help="you read the program's rules and they allow automated testing (needed for auto)")
    p.add_argument("--data", type=Path, metavar="DIR", help="workspace folder for findings, notes and the audit log (default: one per scope)")
    p.add_argument("--allow-private", action="store_true", help="allow private/loopback targets (your own lab only)")
    p.add_argument("--oob-server", metavar="HOST", help="interactsh server you chose, for blind checks (off by default)")
    p.add_argument("--check", action="store_true", help="show the limits and what is missing, then end. Sends nothing")


def _mine(path: Path, secret: bool = False) -> Path:
    """A file or folder that nobody but the operator can change (``secret``: or read)."""
    path = path.expanduser().resolve(strict=True)
    if os.name != "nt":
        st = path.stat()
        if st.st_uid != os.getuid():
            raise ValueError(f"{path} belongs to another user")
        if st.st_mode & (0o077 if secret else 0o022):
            raise ValueError(f"{path} can be {'read' if secret else 'changed'} by others: chmod {'600' if secret else 'go-w'} it")
    return path


def _pairs(value, what: str) -> tuple:
    if not isinstance(value, dict) or not all(isinstance(v, str) for v in value.values()):
        raise ValueError(f"{what} must be an object of header names and texts")
    for k, v in value.items():
        if not re.fullmatch(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,80}", k) or not v or any(ord(c) < 32 or ord(c) > 255 for c in v):
            raise ValueError(f"{what}: a header name or value is not valid")
    return tuple(value.items())


def load_access(path, login, rules):
    """The session file. Its errors never repeat a value."""
    from .host import Access
    data: dict = {}
    if path is not None:
        path = _mine(path, secret=True)
        if path.stat().st_size > 200_000:
            raise ValueError("the session file is too large")
        try:
            data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_once)
        except (ValueError, RecursionError):
            raise ValueError("the session file is not valid JSON, or gives a key twice") from None
        if not isinstance(data, dict) or set(data) - _SESSION_KEYS:
            raise ValueError("the session file takes " + ", ".join(sorted(_SESSION_KEYS)))
    labels, hosts = data.get("identities", {}), data.get("hosts", [])
    if not isinstance(labels, dict) or any(not _LABEL.fullmatch(k) or k.lower() in ("session", "anonymous") for k in labels):
        raise ValueError("identities: names of letters, digits, - and _, other than session and anonymous")
    if not isinstance(hosts, list) or not all(isinstance(h, str) for h in hosts):
        raise ValueError("hosts must be a list of hosts or addresses")
    for h in hosts:
        if "*" in h or not (rules.scope.allows_url(h) if "://" in h else rules.scope.allows_host(h)):
            raise ValueError(f"hosts: {h[:100]} is not one host inside the scope")
    return Access(_pairs(data.get("headers", {}), "headers"), tuple((k, _pairs(v, f"identities.{k}")) for k, v in labels.items()),
                  tuple(hosts), _mine(login) if login else None)


def prepare(args):
    """The ``Setup`` of these options. Raises ``ValueError``; sends nothing."""
    from ..autopilot.cli import rules_from
    from ..platform_paths import resolve_data_root, user_data_dir
    from .host import Setup, scope_id
    profile = _mine(args.profile)
    rules = rules_from(SimpleNamespace(
        scope=[], exclude=[], profile=profile, policy=_mine(args.policy) if args.policy else None, rules_reviewed=args.rules_reviewed,
        allow=[], deny_path=[], rate=None, budget=None, minutes=None, header=[]))
    access = load_access(args.session, args.login, rules)
    home = (resolve_data_root() or user_data_dir()) / "mcp"
    folder = args.data.expanduser() if args.data else home / scope_id(rules)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    folder = _mine(folder)
    here = Path.cwd().resolve()
    inside = [f for f in (profile, args.policy, args.session) if f and here != Path(here.anchor) and here in f.expanduser().resolve().parents]
    return Setup(rules, folder, home / "scopes", args.mode, access, args.allow_private, args.oob_server, tuple(
        f"{f} lies in the folder the agent works in: it could change your limits for the next start. Keep it elsewhere" for f in inside))


def check(setup) -> int:
    """What the server would work with. 0 = it can start in this mode."""
    from ..autopilot.cli import _show_rules
    rules, access = setup.rules, setup.access
    lines = [f"mode       {setup.mode}", *_show_rules(Guard(rules)), f"workspace  {setup.folder}",
             f"session    {len(access.headers)} header(s)" + (", login recipe" if access.login else "")
             + (f", other accounts: {', '.join(k for k, _ in access.identities)}" if access.identities else ""),
             *(f"warning    {w}" for w in setup.warnings), *(f"auto needs {b}" for b in rules.auto_blockers())]
    for line in lines:
        print(clean(line, 600))
    return 2 if setup.mode == AUTO and rules.auto_blockers() else 0


def _streams() -> tuple:
    """The protocol's own copies of standard input and output. Whatever else prints goes to standard error, and a child
    process or ``input()`` reads nothing: one stray line would break the protocol."""
    source, sink = os.dup(0), os.dup(1)
    null = os.open(os.devnull, os.O_RDONLY)
    os.dup2(null, 0)
    os.close(null)
    os.dup2(2, 1)
    return os.fdopen(source, "rb"), os.fdopen(sink, "wb")


def run(args) -> int:
    setup = prepare(args)
    if args.check:
        return check(setup)
    source, sink = _streams()
    for line in (*setup.warnings, *(["waiting for an MCP client on standard input. Add it to Claude Code with: claude mcp add"]
                                    if source.isatty() else [])):
        print(clean(line, 600), file=sys.stderr, flush=True)
    code = serve(setup, source, sink)
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (OSError, ValueError):       # the client has gone
            pass
    os._exit(code)          # a worker that still waits for a slow answer must not keep the process, and its traffic, alive


def serve(setup, source, sink) -> int:
    """Until the client closes the input or the process is told to end. Then everything stops."""
    from ..active.http import stop_on_signal
    from .approval import Approver
    from .host import Host
    from .protocol import Server
    from .tools import INSTRUCTIONS, Toolset
    approver = Approver()
    host = Host(setup, approver)
    try:
        server = Server(source, sink, Toolset(host), {"name": "raven-recon", "version": _version()}, INSTRUCTIONS)
        approver.request, approver.capabilities = server.request, lambda: server.capabilities
        if threading.current_thread() is threading.main_thread():
            for name in ("SIGTERM", "SIGINT", "SIGHUP"):
                if hasattr(signal, name):
                    signal.signal(getattr(signal, name), stop_on_signal(server.closed))
        server.serve()
    finally:
        host.close()
    return 0


def _version() -> str:
    from .. import __version__
    return str(__version__)
