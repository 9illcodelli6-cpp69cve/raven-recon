#!/usr/bin/env python3
"""Check skill files: python3 scripts/check_skills.py [name ...]   (no name = all library skills)

Prints every problem and the pairs that repeat each other. Exit code 1 when there is one."""
import sys
from itertools import combinations
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from raven import toolkit  # noqa: E402
from raven.active import registry  # noqa: E402
from raven.claude import skill_schema as schema, skills  # noqa: E402

MAX_OVERLAP = 0.25


def main(names) -> int:
    checks = {cid: c.info.risk for cid, c in registry.load().items()}
    tools, ops = registry.tools(), {d["id"] for d in toolkit.describe_all(None)["operations"]}
    rows, bad = [], 0
    for path in sorted(skills.SKILLS_DIR.glob("*/SKILL.md")):
        skill = skills.parse(path)
        if skill is None:
            print(f"{path.parent.name}: unreadable front matter, or name differs from the folder")
            bad += 1
            continue
        if skill["pack"] == "core":
            continue
        rows.append((skill["name"], schema.shingles(skill["body"])))
        if names and skill["name"] not in names:
            continue
        for problem in schema.validate(skill, checks, tools, ops):
            print(f"{skill['name']}: {problem}")
            bad += 1
    for (a, sa), (b, sb) in combinations(rows, 2):
        if (not names or a in names or b in names) and schema.overlap(sa, sb) > MAX_OVERLAP:
            print(f"{a} / {b}: {schema.overlap(sa, sb):.0%} of the text is the same")
            bad += 1
    print(f"{len(rows)} library skills, {bad} problems")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(set(sys.argv[1:])))
