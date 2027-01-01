"""Follow outside data through source code to dangerous calls, offline: Python, PHP and JavaScript/TypeScript.

Reads a folder you may audit and lists candidate paths from request data (Flask, Django, FastAPI, Odoo, Tornado, aiohttp; WordPress,
Laravel, Symfony, plain PHP; Express, Koa, Fastify, Nest, Next, browser addresses) to SQL, commands, files, server-side
requests, templates, deserialisation, redirects, HTML, code and XML. Calls are followed across files, through fields, results and
callbacks; a cleaner counts only for the class it fits, and a check only when it really limits the value. Sends no request;
nothing in the folder is imported, built or run, and symbolic links are not followed.

Each candidate has its steps as file:line, how certain every step is (exact, by name, assumed), the conditions passed on the way,
the route it belongs to and what would disprove it. They are ``tentative``: prove one in your own copy first. Not followed: data
that is stored and read again later, template files, reflection, by-reference parameters. "No path" never means safe.
"""
from __future__ import annotations

from collections import Counter
from urllib.parse import quote

from ...analyzers.base import clip
from ..code import analyse, read
from ..code.catalog import CLASSES
from ..code.report import markdown, tally
from ..model import Finding
from ..session import Param, ToolResult

NAME = "code"
HELP = "offline: outside data followed to dangerous calls in Python, PHP and JavaScript/TypeScript source"
NEEDS_TARGET = False
PARAMS = (
    Param("path", "local source folder or file to read (required)", local=True),
    Param("classes", "only these classes: " + ", ".join(CLASSES), "list"),
    Param("only", "only candidates whose file or route contains one of these texts", "list"),
    Param("weak", "also list paths through library calls whose effect is not known", "bool", False),
    Param("everything", "also read tests and fixtures", "bool", False),
    Param("seconds", "stop after this many seconds and report what was found", "int", 300),
)

MAX_FINDINGS = 300
MAX_LISTED = 40
LIMITS = ("data that is stored (database, file, cache, session) and read again later is not followed", "template files are not read: a value passed to a template that prints it unescaped is not seen",
          "reflection, by-reference parameters, and code generated at run time are not followed")


def _finding(c: dict) -> Finding:
    where = f"{c['file']}:{c['line']}"
    way = " -> ".join(f"{s['file']}:{s['line']}" for s in c["steps"][:12])
    route = f" Route {c['route']['method']} {c['route']['path']}." if "route" in c else ""
    return Finding(
        check_id="code." + c["class"], title=c["title"], severity=c["severity"], confidence="tentative", method=c["route"]["method"] if "route" in c and c["route"]["method"] != "ANY" else "GET",
        url=f"file://{quote(c['file'], safe='/@._-+')}#L{c['line']}", param=clip(c["input"], 200), point=f"L{c['line']}", cwe=c["cwe"],
        evidence=f"{c['input']} reaches {c['sink']} at {where} in {len(c['steps'])} steps ({c['certainty']}): {way}.{route}",
        description="Candidate from reading the source, not a proven finding. Against it: " + "; ".join(c["disproof"]) + ".", remediation=c["fix"],
        detail={k: c[k] for k in ("file", "line", "function", "certainty", "score", "steps", "checks", "disproof", "also") if c.get(k)} | ({"route": c["route"]} if "route" in c else {}))


def run(session, params) -> ToolResult:
    if not params.get("path"):
        raise ValueError("--path is required: a local source folder or file")
    wanted = {c.strip().lower() for c in params.get("classes") or ()}
    unknown = sorted(wanted - set(CLASSES))
    if unknown:
        raise ValueError("unknown class: " + ", ".join(unknown) + "; known are " + ", ".join(CLASSES))
    seconds = params.get("seconds") if params.get("seconds") is not None else 300
    if not 1 <= seconds <= 7200:
        raise ValueError("seconds must be between 1 and 7200")
    project = read(params["path"], bool(params.get("everything")))
    engine, rows = analyse(project, seconds)
    if wanted:
        rows = [c for c in rows if c["class"] in wanted]
    if params.get("only"):
        keep = [w.lower() for w in params["only"]]
        rows = [c for c in rows if any(w in (c["file"] + " " + c.get("route", {}).get("path", "") + " " + c["steps"][0]["file"]).lower() for w in keep)]
    weak = [c for c in rows if c["certainty"] == "assumed"]
    if not params.get("weak"):
        rows = [c for c in rows if c["certainty"] != "assumed"]
    langs = Counter({"py": "Python", "php": "PHP", "js": "JavaScript/TypeScript"}[project.lang(f)] for f in project.texts)
    data = _data(project, engine, rows, weak if not params.get("weak") else [], langs)
    head = [f"{len(project.texts)} files ({', '.join(f'{n} {c}' for n, c in langs.most_common())}), {len(project.parsed)} read in full because outside data enters there or is passed there, {engine.route_count} routes known",
            f"{len(rows)} candidates" + (": " + tally(rows) if rows else "") + (f"; {len(weak)} more go through unknown library calls (weak)" if weak and not params.get("weak") else "")]
    lines = list(head)
    for c in rows[:MAX_LISTED]:
        route = f" [{c['route']['method']} {c['route']['path']}{', ' + ', '.join(c['route']['guards'][:2]) if c['route']['guards'] else ''}]" if "route" in c else ""
        lines.append(f"  {c['score']:3} {c['class']:9} {c['file']}:{c['line']} {c['sink']} <- {clip(c['input'], 60)}{clip(route, 120)} {c['certainty']}")
    if len(rows) > MAX_LISTED:
        lines.append(f"  ... {len(rows) - MAX_LISTED} more in the JSON and Markdown output")
    lines += ["note: " + n for n in data["notes"][:10]]
    data["markdown"] = markdown(rows, head, data["notes"])
    return ToolResult(data=data, lines=lines, findings=[_finding(c) for c in rows[:MAX_FINDINGS]])


def _data(project, engine, rows, weak, langs) -> dict:
    """What was found, what was read and, as plainly, what was not."""
    notes = list(project.notes)
    if engine.out_of_time:
        notes.append(f"the time limit was reached: {engine.out_of_time} of {engine.seeded} files with outside data were not analysed")
    if project.failed:
        notes.append(f"{len(project.failed)} files could not be parsed: " + clip(", ".join(f"{f} ({why})" for f, why in list(project.failed.items())[:5]), 400))
    places = sum(len(v) for v in project.odd.values())
    if places:
        notes.append(f"{places} places in {len(project.odd)} files were not understood and skipped, e.g. " + clip(", ".join(f"{f}:{r[0][0]} {r[0][1]}" for f, r in list(project.odd.items())[:5]), 400))
    if project.others:
        notes.append("not analysed: " + ", ".join(f"{n} {what}" for what, n in project.others.most_common(12)))
    if engine.cut:
        notes.append(f"{len(engine.cut)} functions were too long to follow to the end: " + clip(", ".join(engine.cut[:5]), 300))
    if engine.errors:
        notes.append(f"the engine failed on {len(engine.errors)} functions, so they are not covered: " + clip("; ".join(engine.errors[:3]), 400))
    if engine.deep_cut:
        notes.append(f"{engine.deep_cut} calls were nested too deeply to follow")
    if engine.route_note:
        notes.append(engine.route_note)
    if len(rows) > MAX_FINDINGS:
        notes.append(f"{len(rows) - MAX_FINDINGS} candidates are only in data.candidates")
    notes += LIMITS
    return {
        "candidates": rows, "weak": weak[:200],
        "ended_at_a_cleaner": [{"class": cls, "file": file, "line": line, "input": label} for (cls, file, line), (label, _) in sorted(engine.stopped.items())][:500],
        "files": {"languages": dict(langs), "parsed": len(project.parsed), "with_outside_data": engine.seeded, "not_parsed": project.failed,
                  "not_understood": [{"file": f, "line": line, "what": what} for f, places in sorted(project.odd.items()) for line, what in places][:1000], "other_languages": dict(project.others)},
        "not_followed": engine.cut[:200], "engine_errors": engine.errors[:50], "notes": notes,
    }
