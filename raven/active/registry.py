"""Explicit list of check modules (no directory scanning, so the frozen app works too)."""
from __future__ import annotations

import importlib

from .model import Check

CHECK_MODULES = (
)
TOOL_MODULES = (
)

_CHECKS: dict = {}
_ERRORS: dict = {}
_LOADED = False


def register(cls):
    """Class decorator: ``@register class MyCheck(Check)``."""
    check = cls()
    if not isinstance(check, Check):
        raise TypeError("a check must derive from Check")
    if check.info.id in _CHECKS and type(_CHECKS[check.info.id]).__qualname__ != cls.__qualname__:
        raise ValueError(f"duplicate check id {check.info.id}")
    _CHECKS[check.info.id] = check
    return cls


def load() -> dict:
    """All checks by id. A broken module is recorded in :func:`errors`, never fatal."""
    global _LOADED
    if not _LOADED:
        _LOADED = True
        for name in CHECK_MODULES:
            try:
                importlib.import_module(f"raven.active.checks.{name}")
            except Exception as exc:
                _ERRORS[name] = f"{type(exc).__name__}: {exc}"
    return dict(_CHECKS)


def errors() -> dict:
    return dict(_ERRORS)


def tools() -> dict:
    """Tool modules by name (see ``raven.active.session`` for the contract)."""
    out = {}
    for name in TOOL_MODULES:
        try:
            mod = importlib.import_module(f"raven.active.tools.{name}")
            out[mod.NAME] = mod
        except Exception as exc:
            _ERRORS["tools." + name] = f"{type(exc).__name__}: {exc}"
    return out


def select(ids=(), tags=(), exclude=(), allow_risk=("safe",)) -> list:
    """Checks to run: by id or tag (none given = all), filtered by accepted risk."""
    checks = load()
    unknown = [i for i in (*ids, *exclude) if i not in checks]
    if unknown:
        raise ValueError("unknown check id: " + ", ".join(sorted(unknown)))
    out = []
    for cid, check in sorted(checks.items()):
        if cid in exclude or check.info.risk not in allow_risk:
            continue
        if (ids or tags) and cid not in ids and not set(tags) & set(check.info.tags):
            continue
        out.append(check)
    return out
