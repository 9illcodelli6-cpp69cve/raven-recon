"""Marked example projects for the ``code`` tool. ``HIT class`` in a line says that a path must end there; a sample marked
``safe`` is a look-alike in which no path may be found. ``dev_*`` were used while the engine was written. ``round2_*``
and ``round3_*`` were written afterwards, measured once, and only then used for fixes. ``held_*`` was written last and only measured."""
from __future__ import annotations

import re
from pathlib import Path

from raven.active.code import analyse
from raven.active.code.project import Project

HERE = Path(__file__).parent


def load(name: str) -> list:
    """``[(sample name, {file: text}, {(class, file, line)})]``."""
    out = []
    for block in re.split(r"(?m)^=== ", (HERE / name).read_text(encoding="utf-8"))[1:]:
        head, _, rest = block.partition("\n")
        title, kind = head.split()
        files, hits = {}, set()
        for part in re.split(r"(?m)^--- ", rest)[1:]:
            file, _, text = part.partition("\n")
            files[file] = text
            hits |= {(cls, file, n) for n, line in enumerate(text.split("\n"), 1) for cls in re.findall(r"HIT (\w+)", line)}
        assert (kind == "vuln") == bool(hits), title
        out.append((title, files, hits))
    return out


def found(files: dict, weak: bool = False) -> set:
    engine, rows = analyse(Project(files))
    assert not engine.project.failed and not engine.project.odd, (engine.project.failed, engine.project.odd)
    assert not engine.errors and not engine.cut, (engine.errors, engine.cut)
    return {(c["class"], c["file"], c["line"]) for c in rows if weak or c["certainty"] != "assumed" and c["score"]}


def measure(name: str) -> tuple:
    """``(hits, missed, wrong)`` as lists of ``(sample, place)``."""
    good, missed, wrong = [], [], []
    for title, files, hits in load(name):
        got = found(files)
        good += [(title, h) for h in sorted(got & hits)]
        missed += [(title, h) for h in sorted(hits - got)]
        wrong += [(title, h) for h in sorted(got - hits)]
    return good, missed, wrong
