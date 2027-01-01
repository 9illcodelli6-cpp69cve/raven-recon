#!/usr/bin/env python3
"""Check skill files: python3 scripts/check_skills.py [name ...]   (no name = all library skills)

Prints every problem and the pairs that repeat each other. Exit code 1 when there is one. Nothing is sent: the
``raven-active`` command lines in the text are parsed by the real command line and looked at, never run."""
import contextlib
import io
import re
import shlex
import sys
from itertools import combinations
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from raven import toolkit  # noqa: E402
from raven.active import cli, registry  # noqa: E402
from raven.active.session import coerce_params  # noqa: E402
from raven.autopilot.hunt import OPERATOR_TOOLS  # noqa: E402
from raven.claude import skill_schema as schema, skills  # noqa: E402

MAX_OVERLAP = 0.25
WRITES = frozenset(t for t, risk in OPERATOR_TOOLS.items() if risk == "state_changing")
_SPAN = re.compile(r"^ *```.*?^ *```|`[^`\n]+`", re.M | re.S)
_CALL = re.compile(r"toolkit_run\(\"([\w.]+)\"(?:,\s*(\{[^`\n]*\}))?")
_SCAN = re.compile(r"active_scan\([^`\n]*?checks=\[([^\]]*)\]")
_OP = re.compile(r"`((?:%s)\.[a-z0-9_]+)" % "|".join(toolkit.GROUPS))
_PARSER = cli.parser()


def commands(body: str) -> list:
    """Every ``raven-active ...`` line in a code span or code block, as text."""
    out = []
    for span in _SPAN.findall(body):
        for line in span.replace("\\\n", " ").splitlines():
            line = line.strip().strip("`").strip()
            if line.startswith("raven-active"):
                out.append(line)
    return out


def command_problem(line: str) -> str:
    """Why a command line could not be used as written, or ``""``.

    ``raven-active TOOL`` alone is a mention. ``...`` marks a shortened line: only its options are checked.
    ``<words>`` is a placeholder."""
    try:
        words = shlex.split(re.sub(r"<[^<>]{1,60}>", "PLACE", line))[1:]
    except ValueError as exc:
        return str(exc)
    subs = next(a for a in _PARSER._actions if a.dest == "active_command").choices
    if not words or words[0] not in subs:
        return f"no such command {words[:1]}"
    if len(words) == 1:
        return ""
    if "..." in words:
        known = {o for a in subs[words[0]]._actions for o in a.option_strings}
        unknown = [w for w in words if w.startswith("-") and w.split("=")[0] not in known]
        return f"unknown option {unknown}" if unknown else ""
    text = io.StringIO()
    try:
        with contextlib.redirect_stderr(text):
            args = _PARSER.parse_args(words)
    except SystemExit:
        return (text.getvalue().strip().splitlines() or ["does not parse"])[-1]
    tool = registry.tools().get(words[0])
    try:
        if tool:
            params = coerce_params(tool, {p.name: b"x" if p.binary else "x" if p.file and getattr(args, p.name)
                                          else getattr(args, p.name) for p in tool.PARAMS})
            if hasattr(tool, "offline") and tool.offline(params):
                return ""
        return _use_problem(words[0], args, tool)
    except ValueError as exc:
        return str(exc)


def _use_problem(name: str, args, tool) -> str:
    if not hasattr(args, "scope"):
        return ""
    allow = {"safe", *(cli.RISK_FLAGS[a] for a in args.allow)}
    if name in WRITES and "state_changing" not in allow:
        return "writes: needs --allow state-changing"
    if name == "ports" and "intrusive" not in allow:
        return "needs --allow intrusive"
    for cid in [*args.check, *args.skip] if name == "scan" else ():         # "race --check" is an address
        check = registry.load().get(cid)
        if check is None:
            return f"no such check {cid}"
        if cid in args.check and check.info.risk not in allow:
            return f"{cid} needs --allow {check.info.risk.replace('_', '-')}"
        if cid in args.check and check.info.needs_oob and not args.oob_server:
            return f"{cid} needs --oob-server"
    if name == "auto" and args.profile:
        return ""
    scope = cli._scope(args)                     # raises without --scope
    urls = list(getattr(args, "targets", ()))
    for p in tool.PARAMS if tool else ():
        if not p.file and p.name in ("url", "urls", "read_urls", "base_url", "history_url", "check"):
            value = getattr(args, p.name) or []
            urls += value if isinstance(value, list) else [value]
    for url in urls:
        u = urlsplit(url)
        if u.hostname and not scope.allows_url(url):
            return f"{u.hostname} is not covered by --scope"
    return ""


def text_problems(body: str, checks: dict, params: dict) -> list:
    """What the text names and RAVEN does not have. ``params`` maps operation id to its parameter names."""
    out = [f"command: {why}: {line[:120]}" for line in commands(body) if (why := command_problem(line))]
    for listed in _SCAN.findall(body):
        for cid in re.findall(r"[a-z]+\.[a-z0-9_]+", listed):
            if checks.get(cid) != "safe":
                out.append(f"active_scan: {cid} is {checks.get(cid) or 'unknown'}, the agent can run safe checks only")
    out += [f"operation {op!r} does not exist" for op in set(_OP.findall(body)) if op not in params]
    for op, given in _CALL.findall(body):
        keys = re.findall(r"\w+", re.sub(r":\s*(?:\[[^\]]*\]|\{[^}]*\}|\"[^\"]*\"|[^,{}]+)", "", given))
        out += [f"{op} has no parameter {k!r}" for k in keys if k not in params.get(op, ())]
    return out


def main(names) -> int:
    checks = {cid: c.info.risk for cid, c in registry.load().items()}
    tools, ops = registry.tools(), {d["id"]: [p["name"] for p in d["params"]] for d in toolkit.describe_all(None)["operations"]}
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
        for problem in schema.validate(skill, checks, tools, ops) + text_problems(skill["body"], checks, ops):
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
