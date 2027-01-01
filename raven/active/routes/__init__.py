"""HTTP routes of a source tree, read offline: see :func:`extract`.

One module per framework family turns tokens (``lex``) into routers and endpoints (``model``); ``tree``
reads the files with limits, ``audit`` compares the guards of sibling routes and ``openapi`` writes the
import file for the live tools. Nothing of the tree is imported, built or run.
"""
from __future__ import annotations

from importlib import import_module

from . import gaps, schemas
from .model import Result, compose
from .tree import Tree, TreeError, read_tree

MODULES = ("js", "nest", "nextjs", "python", "django", "rails", "php", "jvm", "dotnet", "golang", "rust", "wordpress", "odoo", "aioweb", "jaxrs", "phpfiles")

_BROKEN = (RecursionError, ArithmeticError, LookupError, TypeError, ValueError, AttributeError, StopIteration)


def extract(tree: Tree) -> Result:
    """Routes of all supported frameworks. An extractor that fails is noted and does not end the others."""
    res = Result()
    for name in MODULES:
        try:
            compose(import_module(f"{__name__}.{name}").extract(tree, res), res)
        except _BROKEN as exc:
            res.note(f"the {name} extractor stopped: {type(exc).__name__}: {str(exc)[:200]}; its routes are missing or incomplete")
    for step in (gaps.scan, schemas.apply):
        try:
            step(tree, res)
        except _BROKEN as exc:
            res.note(f"the {step.__module__.rpartition('.')[2]} step stopped: {type(exc).__name__}: {str(exc)[:200]}")
    res.notes = tree.done() + res.notes
    res.routes.sort(key=lambda r: (r.path, r.method, r.file, r.line))
    return res


__all__ = ["Result", "Tree", "TreeError", "extract", "read_tree"]
