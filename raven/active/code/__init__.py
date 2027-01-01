"""Data flow through source code, read offline: where outside data reaches a dangerous call.

``project`` reads the folder and resolves names, three front ends (``pyfront``, ``phpfront``, ``jsfront``) turn a file into the
small tree of ``ir``, ``flow`` carries outside data through it with ``calls`` (libraries, callbacks) and ``checks`` (conditions), ``catalog``,
``clean`` and ``sources`` hold what the engine knows about languages and frameworks, and ``report`` ranks the result.
Nothing of the project is imported, built or run, and nothing is sent.
"""
from __future__ import annotations

import sys
import threading
import time

from .flow import Engine
from .project import Project, TreeError, read
from .report import Routes, candidates

_LIMIT = 40_000
_LOCK = threading.Lock()


def analyse(project: Project, seconds: float = 0.0) -> tuple:
    """``(engine, candidates)``. ``seconds``: stop after this time and keep what was found."""
    from ..routes import extract
    from ..routes.tree import Tree
    routes, note = [], ""
    with _LOCK:                                                    # the recursion limit belongs to the whole interpreter
        old = sys.getrecursionlimit()
        sys.setrecursionlimit(max(old, _LIMIT))
        try:
            began = time.monotonic()
            try:
                routes = extract(Tree({n: t for n, t in project.texts.items() if n.endswith((".py", ".php", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".mts", ".cts"))})).routes
            except (ValueError, LookupError, TypeError, AttributeError, RecursionError) as exc:
                note = f"routes were not read: {type(exc).__name__}"
            engine = Engine(project, began + seconds if seconds else 0.0)
            engine.route_seconds = time.monotonic() - began
            index = Routes(routes)
            engine.routes, engine.route_note, engine.route_count = index.types(), note, len(routes)
            engine.run()
            return engine, candidates(engine, index)
        finally:
            sys.setrecursionlimit(old)


__all__ = ["Engine", "Project", "TreeError", "analyse", "read"]
