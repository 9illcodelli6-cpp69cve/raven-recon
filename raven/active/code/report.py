"""Candidates out of the engine's hits: one per dangerous place, ranked, with the way the data took, the route it belongs to
and what would show that it is none."""
from __future__ import annotations

import re
from collections import Counter

from ...analyzers.base import clip
from ...security.redaction import redact
from .catalog import CLASSES
from .flow import Hit

CERTAIN = ("exact", "by name", "assumed")
_LEVEL = {"medium": "low", "low": "info", "info": "info"}
_WEIGHT = {"cmd": 60, "code": 60, "deser": 58, "sql": 56, "include": 55, "template": 52, "upload": 50, "path": 45, "ssrf": 45, "xss": 38, "nosql": 30, "archive": 30, "xml": 28, "redirect": 24}
_KIND = {"input": 20, "file": 20, "url": 16, "own url": 8, "author": 10, "header": 10, "cookie": 6, "rpc": 6}
_ACCESS = re.compile(r"auth|login|logged|permission|capabilit|current_user_can|nonce|csrf|admin|role|owner|token|referer|can\(|policy|has_group", re.I)
_KINDS = {"header": "a request header: no other person's browser sends it", "cookie": "a cookie: needs a way to set it", "author": "the content of a post: needs an account that can write one",
          "rpc": "an argument of a public model method: needs a login and the access right", "own url": "the page's own address", "url": "the address a victim opens"}


class Routes:
    """Which route a function or a line belongs to, from ``raven.active.routes``."""

    def __init__(self, routes=()):
        self.by_name, self.by_file = {}, {}
        for r in routes:
            last = re.split(r"[.@:\\/#]+", r.handler.split("(")[0].strip())
            self.by_name.setdefault(last[-1], []).append((r, last))
            self.by_file.setdefault(r.file, []).append(r)
        for rows in self.by_file.values():
            rows.sort(key=lambda r: r.line)

    def find(self, func, file: str, line: int):
        if func is not None and func.name:
            rows = []
            for r, names in self.by_name.get(func.name, ()):
                owner = names[-2] if len(names) > 1 else ""
                if func.cls is not None and owner == func.cls.name or r.file == func.file and (func.cls is None or not owner or owner == func.cls.name or owner in ("self", "this")):
                    rows.append(r)
                elif func.cls is None and r.file != func.file and len(self.by_name[func.name]) == 1:
                    rows.append(r)
            if rows:
                return rows[0]
            inside = [r for r in self.by_file.get(func.file, ()) if func.line - 6 <= r.line <= line and (func.cls is None or r.line >= func.line - 6)]
            return inside[-1] if inside else None
        before = [r for r in self.by_file.get(file, ()) if r.line <= line]
        return before[-1] if before and (func is None or before[-1].line >= func.line - 8) else None

    def types(self) -> dict:
        """``{(file, function): {path parameter: type}}`` for handlers named in route files."""
        out: dict = {}
        for r in (r for rows in self.by_file.values() for r in rows):
            names = re.split(r"[.@:\\/#]+", r.handler.split("(")[0].strip())
            params = {p["name"]: p["type"] for p in r.params if p["in"] == "path"}
            if names[-1] and params:
                out.setdefault(names[-1], []).append((names, r.file, params))
        return out


def _code(project, file, line) -> str:
    unit = project.unit(file)
    return clip(redact(clip(unit.text(line), 300)), 200) if unit else ""


def steps(project, h: Hit) -> list:
    """The way from the source to the dangerous place, as file, line and code."""
    o = h.taint.origin
    rows = [{"file": o.file, "line": o.line, "note": "input: " + h.taint.label()}]
    for s in h.taint.trail.rows() if h.taint.trail else ():
        if rows[-1]["file"] == s.file and rows[-1]["line"] == s.line:
            if s.note:
                rows[-1]["note"] = (rows[-1]["note"] + "; " + s.note).strip("; ")
        else:
            rows.append({"file": s.file, "line": s.line, "note": s.note})
    if (rows[-1]["file"], rows[-1]["line"]) != (h.file, h.line):
        rows.append({"file": h.file, "line": h.line, "note": ""})
    rows[-1]["note"] = (rows[-1]["note"] + "; " + h.what).strip("; ")
    for r in rows:
        r["code"] = _code(project, r["file"], r["line"])
    return rows


def _related(checks, rows, label) -> list:
    """Checks that are about the data or about who asks."""
    names = {w for r in rows for w in re.findall(r"\$?\w{2,}", r["code"].split("=")[0])} | set(re.findall(r"\w{2,}", label)[1:])
    names -= {"if", "const", "let", "var", "return", "await", "self", "this", "$this", "request", "req", "res", "async", "function", "def"}
    return [c for c in checks if _ACCESS.search(c[2]) or names & set(re.findall(r"\$?\w{2,}", c[2]))][:6]


def candidate(project, hits: list, routes: Routes) -> dict:
    """One dangerous place with the best way to it; the other inputs that reach it are listed."""
    h = hits[0]
    t, cls = h.taint, h.cls
    title, cwe, severity, disproof, fix = CLASSES[cls]
    rows = steps(project, h)
    route = routes.find(t.origin.func, t.origin.file, t.origin.line)
    checks = _related(h.checks, rows, t.label())
    score = _WEIGHT[cls] + _KIND.get(t.origin.kind, 10) + (20, 8, -15)[t.cert] - 3 * len(checks) - min(len(rows), 10)
    against = [f"it is no finding if {disproof}"]
    if t.cert == 1:
        against.append("a call on this path was matched by its name only: make sure the cited function is the one that is called")
    elif t.cert == 2:
        against.append("the data went through a library function whose effect is not known here: look at what it returns")
    if t.origin.kind in _KINDS:
        against.append(f"the input is {_KINDS[t.origin.kind]}")
    if cls == "sql" and "slashed" in t.marks and "raw" not in t.marks and "q" in t.marks:
        severity, score = "info", score - 45
        against.append("WordPress adds slashes to request data and the value stands inside quotes here, so a quote cannot end the string unless wp_unslash() runs before")
    elif cls == "sql" and "esc" in t.marks:
        against.append("the value is escaped, which only helps between quotes, and here it stands outside them")
    if checks:
        against.append("these conditions are passed on the way: read whether one of them limits the value or who can send it")
    if t.cert or t.origin.kind in ("rpc", "author", "cookie", "header"):
        severity = _LEVEL[severity]
    row = {
        "class": cls, "title": title, "severity": severity, "cwe": cwe, "certainty": CERTAIN[t.cert], "score": max(score, 0), "input": t.label(), "input_kind": t.origin.kind,
        "file": h.file, "line": h.line, "function": h.where, "sink": h.what, "steps": rows,
        "checks": [{"file": f, "line": n, "code": redact(text)} for f, n, text in checks], "disproof": against, "fix": fix,
        "also": [{"input": x.taint.label(), "file": x.taint.origin.file, "line": x.taint.origin.line} for x in hits[1:12]],
    }
    if route is not None:
        row["route"] = {"method": route.method, "path": route.path, "file": route.file, "line": route.line, "guards": [g.name for g in route.effective][:6], "public": route.public}
        row["score"] += 6 if not route.protected and not route.blind else 0
    return row


def candidates(engine, routes: Routes) -> list:
    groups: dict = {}
    for h in engine.results.values():
        groups.setdefault((h.cls, h.file, h.line), []).append(h)
    out = []
    for hits in groups.values():
        hits.sort(key=lambda h: (h.taint.cert, -_KIND.get(h.taint.origin.kind, 10), h.taint.trail.n if h.taint.trail else 0, h.taint.origin.file, h.taint.origin.line, h.taint.label()))
        out.append(candidate(engine.project, hits, routes))
    taken = {(c["file"], c["line"]) for c in out if c["class"] == "include"}
    out = [c for c in out if not (c["class"] == "path" and (c["file"], c["line"]) in taken)]
    return sorted(out, key=lambda c: (-c["score"], c["file"], c["line"], c["class"]))


def markdown(rows: list, head: list, notes: list) -> str:
    """The report for reading: every candidate with its steps."""
    line = lambda s: re.sub(r"([\\`*|\[\]])", r"\\\1", str(s)).replace("<", "&lt;")
    span = lambda s: "`" + str(s).replace("`", "'") + "`"
    out = ["# Source to sink candidates", "", *(line(x) for x in head), "", "Candidates from reading the source. Follow the steps in the code and prove each one in your own copy before you report it.", ""]
    for i, c in enumerate(rows, 1):
        out += [f"## {i}. {c['title']}", "", f"- **Where:** {span(c['file'] + ':' + str(c['line']))} in {span(c['function'] or 'the file itself')}, {span(c['sink'])}", f"- **Input:** {span(c['input'])}",
                f"- **Severity:** {c['severity']}, path {c['certainty']}, {c['cwe']}"]
        if "route" in c:
            r = c["route"]
            out.append(f"- **Route:** {span(r['method'] + ' ' + r['path'])}" + (f", guards {span(', '.join(r['guards']))}" if r["guards"] else ", declared public" if r["public"] else ", no guard recognised"))
        out += ["", *(f"{n}. {span(s['file'] + ':' + str(s['line']))} {span(s['code'])}" + (f" ({line(s['note'])})" if s["note"] else "") for n, s in enumerate(c["steps"], 1)), ""]
        if c["checks"]:
            out += ["Conditions on the way:", "", *(f"- {span(x['file'] + ':' + str(x['line']))} {span(x['code'])}" for x in c["checks"]), ""]
        out += ["Against it:", "", *(f"- {line(x)}" for x in c["disproof"]), ""]
        if c["also"]:
            out += ["Other inputs that reach it: " + ", ".join(span(x["input"]) for x in c["also"]), ""]
        out += [f"Fix: {line(c['fix'])}", ""]
    if not rows:
        out += ["No path found. That does not show that the code is safe.", ""]
    return "\n".join(out + (["## Not covered", "", *(f"- {line(n)}" for n in notes), ""] if notes else []))


def tally(rows) -> str:
    return ", ".join(f"{n} {c}" for c, n in Counter(r["class"] for r in rows).most_common())
