"""RAVEN V7 Agent Environment Tool Registration — Part 04.

Registers all agent-environment tools with the shared ToolRegistry.

Wave 10 (A10-AGENT): the handlers are no longer a silent ``_noop`` returning
``{"status":"not_dispatched"}``. Each descriptor binds to a REAL handler on a live
subsystem, or is marked EXPLICITLY ``UNAVAILABLE`` (never a silent pass):

* ``env.fs.read/write/list/delete`` -> the workspace-jailed ``FilesystemTools``
  (path-traversal blocked by that module). ``env.fs.delete`` never deletes the jail
  root, removes a directory only on an explicit ``recursive`` request (refused for
  agent tiers unless the composer opted in), and is classed ``Sensitive`` so the
  fail-closed gate requires researcher approval for it.
* ``env.terminal.run`` -> the canonical ``ProcessExecutor`` (``shell=False``,
  argv-only, hidden window, provenance-stamped). For agent tiers a command carrying
  shell metacharacters is rejected before any spawn, so model output can never reach
  a raw shell. The dispatcher additionally gates it on ``ProcessAnalyzer`` and — with
  no risk_class declared — the fail-closed gate treats process execution as SENSITIVE
  (requires researcher approval). This is intentional, not a gap. Agent tiers may run
  only the programs of ``_AGENT_PROGRAMS``, with arguments inside the workspace; the
  command runs in the workspace jail with a minimal environment. ``timeout_s`` is honoured (clamped).
* ``env.wsl.run`` / ``env.script.run`` -> no safe canonical backend yet, so they are
  registered with ``availability="UNAVAILABLE"`` (EXPLICITLY unavailable).

``register_env_tools(registry)`` (one-argument) is preserved for existing callers and
tests; passing ``deps`` binds the real backends. Without ``deps`` every handler is an
explicit ``unavailable`` handler — still never ``not_dispatched``.
"""
from __future__ import annotations

import os
import re
import shutil
from dataclasses import dataclass
from typing import Optional

from raven.runtime.execution import ActorKind
from raven.runtime.tools import ToolDescriptor, ToolRegistry, SideEffectClass

# Local filesystem tools are read/write of the workspace; classify them so the
# fail-closed dispatcher gate maps them correctly instead of defaulting SENSITIVE.
# Deleting can destroy irreplaceable workspace data (recon.db, scope.json), so it is
# never a low-risk agent action: Sensitive => the gate requires researcher approval.
_FS_RISK = {
    "env.fs.read":   "SafeReadOnly",
    "env.fs.list":   "SafeReadOnly",
    "env.fs.write":  "LowRiskStateChange",
    "env.fs.delete": "Sensitive",
}

_AGENT_TIERS = (ActorKind.RAVEN_AGENT, ActorKind.PROGRAM_AGENT)


@dataclass
class EnvToolDeps:
    """Live backends the real env handlers close over."""
    fs: object = None                 # agent_env.filesystem.FilesystemTools
    process_executor: object = None   # runtime.process_executor.ProcessExecutor
    actor: ActorKind = ActorKind.RAVEN_AGENT
    workspace_id: Optional[str] = None
    # Explicit, off-by-default composer opt-in (an auditable researcher decision made
    # in code, never from tool arguments) allowing agent tiers to delete directories.
    allow_agent_recursive_delete: bool = False


def _descriptors():
    return [
        ToolDescriptor(
            tool_id="env.terminal.run",
            name="Terminal Run",
            description="Execute a shell command (PowerShell/bash/cmd). Output is untrusted data.",
            required_capability="ProcessAnalyzer",
            side_effect_class=SideEffectClass.PROCESS_EXECUTION,
            input_schema={
                "type": "object",
                "required": ["command"],
                "properties": {
                    "command":  {"type": "string"},
                    "shell":    {"type": "string"},
                    "timeout_s": {"type": "integer"},
                },
            },
        ),
        ToolDescriptor(
            tool_id="env.fs.read",
            name="File Read",
            description="Read a file from the workspace. Path is workspace-relative.",
            required_capability="FileReadWorkspace",
            side_effect_class=SideEffectClass.LOCAL_READ,
            input_schema={
                "type": "object",
                "required": ["path"],
                "properties": {"path": {"type": "string"}},
            },
        ),
        ToolDescriptor(
            tool_id="env.fs.write",
            name="File Write",
            description="Write content to a workspace file.",
            required_capability="FileWriteWorkspace",
            side_effect_class=SideEffectClass.LOCAL_WRITE,
            input_schema={
                "type": "object",
                "required": ["path", "content"],
                "properties": {
                    "path":    {"type": "string"},
                    "content": {"type": "string"},
                },
            },
        ),
        ToolDescriptor(
            tool_id="env.fs.list",
            name="File List",
            description="List files in a workspace directory.",
            required_capability="FileReadWorkspace",
            side_effect_class=SideEffectClass.LOCAL_READ,
            input_schema={
                "type": "object",
                "properties": {"path": {"type": "string"}},
            },
        ),
        ToolDescriptor(
            tool_id="env.fs.delete",
            name="File Delete",
            description="Delete a file from the workspace.",
            required_capability="FileWriteWorkspace",
            side_effect_class=SideEffectClass.LOCAL_WRITE,
            input_schema={
                "type": "object",
                "required": ["path"],
                "properties": {"path": {"type": "string"},
                               "recursive": {"type": "boolean"}},
            },
        ),
        ToolDescriptor(
            tool_id="env.wsl.run",
            name="WSL Run",
            description="Execute a command inside WSL/Kali. Output is untrusted data.",
            required_capability="ProcessAnalyzer",
            side_effect_class=SideEffectClass.PROCESS_EXECUTION,
            input_schema={
                "type": "object",
                "required": ["command"],
                "properties": {
                    "command": {"type": "string"},
                    "distro":  {"type": "string"},
                },
            },
        ),
        ToolDescriptor(
            tool_id="env.script.run",
            name="Script Run",
            description="Execute a script (Python/PowerShell/bash) from the Script Workshop.",
            required_capability="ProcessAnalyzer",
            side_effect_class=SideEffectClass.PROCESS_EXECUTION,
            input_schema={
                "type": "object",
                "required": ["code", "language"],
                "properties": {
                    "code":      {"type": "string"},
                    "language":  {"type": "string"},
                    "script_id": {"type": "string"},
                },
            },
        ),
    ]


def _unavailable(reason: str):
    def _h(args: dict) -> dict:
        return {"status": "unavailable", "reason": reason}
    return _h


def _fs_handlers(fs, actor: Optional[ActorKind] = None,
                 allow_agent_recursive_delete: bool = False):
    def _read(args: dict) -> dict:
        r = fs.read(str(args.get("path", "")))
        return {"status": "ok" if r.success else "error", "path": r.path,
                "content": r.content, "size": r.size, "error": r.error}

    def _write(args: dict) -> dict:
        r = fs.write(str(args.get("path", "")), str(args.get("content", "")))
        return {"status": "ok" if r.success else "error", "path": r.path,
                "bytes_written": r.bytes_written, "error": r.error}

    def _list(args: dict) -> dict:
        if getattr(fs, "root", "") is None:
            return {"status": "unavailable", "entries": [],
                    "error": "no active workspace"}
        entries = fs.list_dir(str(args.get("path", ".")))
        return {"status": "ok", "entries": [e.to_dict() for e in entries]}

    def _delete(args: dict) -> dict:
        path = str(args.get("path", "") or "")
        recursive = args.get("recursive", False) is True
        if (recursive and (actor in _AGENT_TIERS or actor is None)
                and not allow_agent_recursive_delete):
            return {"status": "denied", "deleted": False, "path": path,
                    "error": "recursive delete is not permitted for the agent tier"}
        remove = getattr(fs, "remove", None)
        if callable(remove):
            r = remove(path, recursive=recursive)
            if r.deleted:
                return {"status": "ok", "deleted": True, "path": path, "error": None}
            return {"status": "denied" if r.refused else "error", "deleted": False,
                    "path": path, "error": r.error}
        ok = fs.delete(path)
        return {"status": "ok" if ok else "error", "deleted": bool(ok), "path": path}

    return {"env.fs.read": _read, "env.fs.write": _write,
            "env.fs.list": _list, "env.fs.delete": _delete}


# What an agent tier may run on this machine: programs that read or compute and cannot be talked into starting
# another program, writing a file or reaching a host. An allow-list, because a list of forbidden programs and flags
# (``awk 'BEGIN{system(..)}'``, ``find -exec``, ``python3 x.py`` after ``env.fs.write``) is never complete. Anything
# else belongs in the sandbox of ``raven.sec_ai.agent``, which hides this machine.
_AGENT_PROGRAMS = frozenset((
    "whoami", "id", "uname", "date", "pwd", "echo", "printf", "true", "false", "sleep",
    "ls", "cat", "head", "tail", "wc", "cut", "tr", "stat", "du", "basename", "dirname", "grep", "cmp", "diff",
    "base64", "od", "strings", "md5sum", "sha1sum", "sha256sum", "sha512sum",
))
_OUTSIDE = re.compile(r"(?:^|[=:,]|^-[A-Za-z]+)(?:/|~|[A-Za-z]:[\\/])|(?:^|[/\\=])\.\.(?:[/\\]|$)")


def _agent_executable_reason(argv) -> Optional[str]:
    """Why an agent tier may not run ``argv``. None => acceptable."""
    exe = argv[0]
    if not exe or any("\x00" in a for a in argv):
        return "empty executable"
    base = re.split(r"[\\/]", exe)[-1].lower().removesuffix(".exe")
    found = shutil.which(base)
    if found is None:
        return f"executable not found on PATH: {base}"
    if exe.lower().removesuffix(".exe") != base and os.path.normcase(exe) != os.path.normcase(found):
        return "only a bare command name, or the path it resolves to, is accepted"
    if base not in _AGENT_PROGRAMS:
        return f"'{base}' is not one of the local programs an agent may run"
    outside = next((a for a in argv[1:] if _OUTSIDE.search(a)), None)
    if outside is not None:
        return f"argument {outside!r} points outside the workspace"
    return None


def _terminal_handler(deps: EnvToolDeps):
    """Route env.terminal.run through the canonical ProcessExecutor (never raw shell)."""
    import shlex
    from raven.runtime import process_executor as _pe
    from raven.runtime.process_executor import ProcessSpec, SHELL_METACHARACTERS

    max_timeout = float(getattr(_pe, "MAX_DEFAULT_TIMEOUT_S", 60.0))
    pexec = deps.process_executor
    actor = deps.actor or ActorKind.RAVEN_AGENT
    agent_tier = actor in _AGENT_TIERS

    def _h(args: dict) -> dict:
        if pexec is None:
            return {"status": "unavailable",
                    "reason": "env.terminal.run not bound to a ProcessExecutor"}
        command = str(args.get("command", "") or "")
        # Agent tiers are argv-only: a command carrying shell metacharacters is
        # refused before any spawn. Model output can never reach a raw shell.
        if agent_tier and SHELL_METACHARACTERS.search(command):
            return {"status": "denied",
                    "error": "argv-only: shell metacharacters are rejected for the agent tier"}
        timeout_s = None
        raw_timeout = args.get("timeout_s")
        if raw_timeout is not None:
            if (isinstance(raw_timeout, bool) or not isinstance(raw_timeout, (int, float))
                    or raw_timeout <= 0):
                return {"status": "invalid", "error": "timeout_s must be a positive number"}
            timeout_s = float(min(float(raw_timeout), max_timeout))
        try:
            argv = shlex.split(command, posix=(os.name != "nt"))
        except ValueError as exc:
            return {"status": "invalid", "error": f"unparsable command: {exc}"}
        if not argv:
            return {"status": "invalid", "error": "empty command"}
        cwd = None
        env_mode = "scrubbed_inherit"
        if agent_tier:
            reason = _agent_executable_reason(argv)
            if reason:
                return {"status": "denied", "error": f"argv-only: {reason}"}
            # Run inside the workspace jail with a minimal, secret-free environment.
            env_mode = "minimal"
            fs = deps.fs
            if fs is not None:
                cwd = getattr(fs, "root", None)
        spec = ProcessSpec(
            argv=argv,
            cwd=cwd,
            env_mode=env_mode,
            timeout_s=timeout_s,
            actor=actor,
            tool_id="env.terminal.run",
            workspace_id=deps.workspace_id,
            execution_profile="PROCESS",
            task_id=_current_task_id(),
        )
        result = pexec.execute(spec)
        out = result.to_dict()
        out["status"] = result.status.value
        return out

    return _h


def register_env_tools(registry: ToolRegistry, deps: Optional[EnvToolDeps] = None) -> int:
    """Register all Part 04 environment tools. Returns count registered.

    ``deps`` (optional) binds real backends. Without it every handler is an explicit
    ``unavailable`` handler — never ``not_dispatched``.
    """
    tools = _descriptors()

    # Explicitly-unavailable tools (no safe canonical backend yet).
    unavailable_ids = {"env.wsl.run", "env.script.run"}

    handlers = {}
    if deps is not None and deps.fs is not None:
        handlers.update(_fs_handlers(
            deps.fs, actor=deps.actor,
            allow_agent_recursive_delete=bool(deps.allow_agent_recursive_delete)))
    if deps is not None:
        handlers["env.terminal.run"] = _terminal_handler(deps)

    registered = 0
    for tool in tools:
        if tool.tool_id in unavailable_ids:
            tool.availability = "UNAVAILABLE"
            tool.metadata.setdefault("unavailable_reason",
                                     "no safe canonical backend wired this phase")
            registry.register(tool, _unavailable(
                f"{tool.tool_id} is explicitly unavailable (no canonical backend)"))
            registered += 1
            continue
        if tool.tool_id in _FS_RISK:
            tool.metadata.setdefault("risk_class", _FS_RISK[tool.tool_id])
        handler = handlers.get(tool.tool_id)
        if handler is None:
            handler = _unavailable(
                f"{tool.tool_id} not bound to a live backend (no deps)")
        registry.register(tool, handler)
        registered += 1
    return registered


def _current_task_id():
    """The agent task this terminal call belongs to (see runtime.tools.CURRENT_TASK_ID)."""
    try:
        from ..runtime.tools import CURRENT_TASK_ID
        return CURRENT_TASK_ID.get()
    except Exception:
        return None
