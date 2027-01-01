"""RAVEN skills: ``raven/skills/<name>/SKILL.md`` playbooks, loaded on demand.

Only a short index goes into the system prompt: the general playbooks by name and the library as packs
with counts. ``find_skill`` searches the library and ``load_skill`` fetches the full text when a task
needs it (keeps every request small and the cached prefix stable). The playbooks are RAVEN's own text,
part of this repo. Their front matter is described in ``raven.claude.skill_schema``.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional

from . import skill_schema as schema

SKILLS_DIR = Path(__file__).resolve().parent.parent / "skills"
_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}$")
MAX_SKILL_CHARS = 60_000
FIELDS = ("pack", "mode", "when", "cwe", "checks", "tools", "ops")
_CACHE: Dict[Path, List[Dict[str, str]]] = {}


def parse(path: Path) -> Optional[Dict[str, str]]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    meta: Dict[str, str] = {}
    body = text
    if text.startswith("---"):
        end = text.find("\n---", 3)
        if end != -1:
            for line in text[3:end].splitlines():
                k, sep, v = line.partition(":")
                if sep:
                    meta[k.strip()] = v.strip().strip('"').strip("'")
            body = text[end + 4:].lstrip("\n")
    name = meta.get("name") or path.parent.name
    if not _NAME.match(name) or name != path.parent.name:
        return None
    out = {"name": name, "description": meta.get("description", "").strip(), "body": body}
    out.update({f: meta.get(f, "") for f in FIELDS})
    out["pack"] = out["pack"] or "core"
    return out


def index(skills_dir: Path = SKILLS_DIR) -> List[Dict[str, str]]:
    """Every skill without its body. The shipped folder is read once per process."""
    if skills_dir in _CACHE:
        return [dict(r) for r in _CACHE[skills_dir]]
    out = []
    for p in sorted(skills_dir.glob("*/SKILL.md")):
        s = None if p.is_symlink() else parse(p)
        if s:
            out.append({k: v for k, v in s.items() if k != "body"})
    if skills_dir == SKILLS_DIR:
        _CACHE[skills_dir] = [dict(r) for r in out]
    return out


def load(name: str, skills_dir: Path = SKILLS_DIR) -> Optional[str]:
    if not isinstance(name, str) or not _NAME.match(name.strip()):
        return None
    p = skills_dir / name.strip() / "SKILL.md"
    if not p.is_file() or p.is_symlink():
        return None
    s = parse(p)
    return s["body"][:MAX_SKILL_CHARS] if s else None


def search(query: str = "", pack: str = "", mode: str = "", limit: int = 12,
           skills_dir: Path = SKILLS_DIR) -> List[Dict[str, str]]:
    """Library skills that fit the words of ``query``, best first (all of them without a query)."""
    words = [w for w in re.findall(r"[a-z0-9_.]+", str(query).lower()) if len(w) > 1][:20]
    scored = []
    for row in index(skills_dir):
        if pack and row["pack"] != pack or mode and row["mode"] != mode:
            continue
        name, text = set(row["name"].split("-")), (row["description"] + " " + row["when"] + " " + row["cwe"]).lower()
        score = sum(5 if w in name else 3 if w in row["name"] else 1 if w in text else 0 for w in words)
        if score or not words:
            scored.append((-score, row["name"], row))
    return [r for _, _, r in sorted(scored, key=lambda t: t[:2])][:max(1, int(limit))]


def for_facts(facts, skills_dir: Path = SKILLS_DIR) -> List[Dict[str, object]]:
    """Library skills whose ``when`` fits the facts of a target, with the reason."""
    out = []
    for row in index(skills_dir):
        if row["pack"] == "core" or not row["when"]:
            continue
        try:
            why = schema.matches(row["when"], facts)
        except ValueError:
            continue
        if why:
            out.append({**row, "because": why})
    return out


def packs(skills_dir: Path = SKILLS_DIR) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for row in index(skills_dir):
        counts[row["pack"]] = counts.get(row["pack"], 0) + 1
    return {p: counts[p] for p in schema.PACKS if p in counts}


def index_text(skills_dir: Path = SKILLS_DIR) -> str:
    rows = index(skills_dir)
    if not rows:
        return "(no skills installed)"
    lines = [f"- {r['name']}: {r['description']}" for r in rows if r["pack"] == "core"]
    library = {p: n for p, n in packs(skills_dir).items() if p != "core"}
    if library:
        lines.append(f"\nLibrary: {sum(library.values())} focused skills. Search it with find_skill, then load_skill.")
        lines += [f"- {p} ({n}): {schema.PACKS[p]}" for p, n in library.items()]
    return "\n".join(lines)
