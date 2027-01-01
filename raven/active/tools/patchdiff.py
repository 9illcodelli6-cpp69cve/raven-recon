"""What changed in an open-source project that matters for security: two versions, a patch file, or its history. Offline.

    raven-active patchdiff CLONE --old v1.4.2 --new v1.4.3      two tags, branches or commits
    raven-active patchdiff CLONE --new 4f2c1e                   one commit against its parent
    raven-active patchdiff CLONE --patch fix.diff               a patch: is it in this tree, and who else has the same code?
    raven-active patchdiff CLONE --history 2000                 quiet fixes, vanished guards, unfixed siblings, old credentials

Sends nothing and starts nothing. The clone's objects are read by RAVEN itself, not by the git program, because a clone's own
configuration can make git run programs; its configuration, hooks, attributes and working files are not opened.

Changes are ranked by what they do: a guard or check removed or added, escaping, a dangerous call with new arguments, access
opened, versions, tests whose name speaks of a weakness. Everything goes by names and shapes. Each entry is a place to read
with the question to ask there; none of them is a vulnerability, and a place that is not listed is not safe because of that.
"""
from __future__ import annotations

from pathlib import Path
from urllib.parse import quote

from ...analyzers.base import clip
from ..gitread import survey
from ..gitread.diff import read_patch
from ..gitread.objects import GitError, Repo, Spent
from ..gitread.signals import safe_text
from ..model import Finding
from ..session import Param, ToolResult

NAME = "patchdiff"
HELP = "offline: security-relevant changes between two versions or in a patch, quiet fixes and vanished guards in the history"
NEEDS_TARGET = False
PARAMS = (
    Param("path", "local git clone, or a .diff/.patch file", required=True, local=True),
    Param("old", "older tag, branch or commit (default: the parent of --new)"),
    Param("new", "newer tag, branch or commit (default: HEAD)"),
    Param("patch", "patch file to look at instead of two versions", file=True),
    Param("history", "how many commits to mine (default: 500 before HEAD, or up to 500 between --old and --new; none with --new or --patch alone)", "int"),
    Param("only", "keep files whose path contains one of these texts", "list"),
    Param("seconds", "time limit for reading", "int", 600),
)

MAX_COMMITS = 50_000
MAX_LISTED = 40
MAX_FINDINGS = 300
NOT_TESTED = ["Nothing was run or requested: whether the code is reachable and what it answers is not known.",
              "Checks in a service, a proxy, a base class, a configuration file or the database are not seen."]

# kind of signal -> (severity of a lead, CWE, title, what to check by hand)
LEADS = {
    "guard_removed": ("low", "CWE-862", "A guard is gone in the newer version", "Read the function and everything that calls or wraps it in the newer version: does another guard still ask who the caller is? If not, call it "
                      "without a session and as a second account of your own."),
    "check_removed": ("info", "CWE-20", "A check is gone in the newer version", "Look for the same condition in the callers, a validator or a shared helper. If it is nowhere, send the value it used to refuse."),
    "escape_removed": ("info", "CWE-116", "Escaping or cleaning is gone in the newer version", "Follow the value to where it is used: is it escaped there now, by the template, the query builder or a wrapper?"),
    "weakened": ("low", "CWE-693", "A safe form was replaced by an unsafe one", "Find out who controls the value that reaches this line and whether it is checked before."),
    "public_added": ("low", "CWE-862", "Access was opened", "Is this route meant for everyone? Compare it with its siblings and with the documentation, then call it without a session."),
    "permission_changed": ("info", "CWE-863", "A guard asks for something else now", "Compare the old and the new permission: which role gains access, and do the sibling routes ask for the same?"),
    "sink_changed": ("info", "CWE-20", "Arguments of a dangerous call changed", "Which argument changed, and can a user reach it? If the change is a repair, the older version is the interesting one."),
    "sink_added": ("info", "CWE-20", "New dangerous call built from text", "Trace each variable of the call back to its origin."),
    "dependency_downgraded": ("info", "CWE-1395", "A dependency went back to an older version", "Look up what the newer version had repaired and whether the project uses that part."),
    "link_added": ("info", "CWE-59", "A symbolic link was added", "Does it point outside the project, and is it followed when files are served or unpacked?"),
}
_FIXED = ("info", "CWE-693", "The newer version adds protection here, the older one lacks it",
          "Read the old code: what could a caller do before this change? Check which released versions still have it, and try the old behaviour only on a copy you run yourself.")
_FIX = "Keep the guard or check in one shared place that every route passes, and add a test that fails without it."


def _url(where: str) -> str:
    path, _, line = where.rpartition(":")
    return f"file://{quote(path, safe='/@._-+')}#L{line}"


def _finding(kind: str, severity: str, cwe: str, title: str, evidence: str, where: str, label: str, check: str, detail: dict) -> Finding:
    return Finding(check_id="patchdiff." + kind, title=title, severity=severity, confidence="tentative", method="READ", url=_url(where), evidence=evidence, param=clip(label, 200), point="L" + where.rpartition(":")[2],
                   cwe=cwe, remediation=_FIX, description="Lead from comparing source code, not a finding. Check by hand: " + check, detail={**detail, "check_by_hand": check, "not_tested": NOT_TESTED})


def _item(it: survey.Item) -> dict:
    return {"file": it.path, "function": it.func, "line": it.line, "score": it.score, "new_function": it.fresh, "test": it.test,
            "signals": [{"kind": s.kind, "text": safe_text(s.text, 400), "line": s.line, "weight": round(s.weight, 2)} for s in it.signals[:20]], "excerpt": it.excerpt, "routes": it.routes}


def _question(it: survey.Item) -> tuple:
    """Kind, severity, CWE, title and question of the strongest signal that is a lead."""
    for s in it.signals:
        if s.kind in LEADS and not (s.kind == "sink_added" and s.weight < 4) and s.weight >= 2.5:
            severity, cwe, title, check = LEADS[s.kind]
            return s.kind, severity if it.routes or s.weight >= 8 else "info", s.note if s.note.startswith("CWE-") else cwe, title, check
        if s.kind in survey.FIXES and s.weight >= 4:
            severity, cwe, title, check = _FIXED
            return "fixed_later", severity, s.note if s.note.startswith("CWE-") else cwe, title, check
    return ()


def _reached(routes: list) -> str:
    return "; reached from " + ", ".join(r["route"] for r in routes[:3]) + (f" and {len(routes) - 3} more" if len(routes) > 3 else "") if routes else ""


def _where(path: str, line: int, func: str) -> str:
    return clip(f"{path}:{line}" + (f" {func}()" if func else ""), 200)


def _compare(out: ToolResult, changes: list, now: survey.Version, touched: dict) -> None:
    out.data["notes"] += [f"{clip(c.path, 200)}: only the first {survey.MAX_HUNKS:,} of {len(c.hunks):,} changed places were looked at" for c in changes if len(c.hunks) > survey.MAX_HUNKS]
    items = [it for c in changes for it in survey.examine(c)]
    survey.settle_moves(items, changes)
    tests, visited = [it for it in items if it.test], survey.visited_by(changes)
    items = [it for it in items if not it.test and it.score >= 1]
    for it in sorted(items, key=lambda i: -i.score)[:300]:
        it.routes = now.reach(it.path, it.func, it.line)
    items.sort(key=lambda i: (-i.score, i.path, i.line))
    rows = []
    out.lines.append(f"{len(changes)} files compared, {len(items)} changed places with a signal")
    for n, it in enumerate(items):
        row = _item(it)
        row["commits"] = touched.get(it.path, [])
        row["siblings"] = now.siblings(it, visited) if n < 100 and it.old and any(s.weight >= 4 for s in it.has(survey.FIXES)) else []
        asked = _question(it)
        row["check_by_hand"] = asked[4] if asked else ""
        rows.append(row)
        if n < MAX_LISTED:
            out.lines.append(f"  {it.score:5.1f} {_where(it.path, it.line, it.func)}{_reached(it.routes)}")
            out.lines += ["          " + s["text"] for s in row["signals"][:3]]
            out.lines += ["          not repaired: " + _same(s) for s in row["siblings"][:3]]
        if asked and len(out.findings) < MAX_FINDINGS:
            kind, severity, cwe, title, check = asked
            out.findings.append(_finding(kind, severity, cwe, title, "; ".join(s["text"] for s in row["signals"][:3]) + _reached(it.routes), f"{it.path}:{it.line}", it.func, check,
                                         {k: row[k] for k in ("file", "function", "line", "excerpt", "routes", "commits")}))
        _siblings(out, row["siblings"], f"the change in {it.path} {it.func}()")
    if len(items) > MAX_LISTED:
        out.lines.append(f"  ... {len(items) - MAX_LISTED} more in the JSON output")
    out.data["changes"] = rows[:2000]
    out.data["tests"] = [{"file": it.path, "line": s.line, "kind": s.kind, "text": safe_text(s.text, 300)} for it in tests for s in it.signals][:300]
    if out.data["tests"]:
        out.lines.append(f"{len(out.data['tests'])} tests whose name speaks of a weakness were added or removed: they say what the authors had in mind")
        out.lines += [f"  {t['file']}:{t['line']} {t['text']}" for t in out.data["tests"][:10]]


def _same(s: dict) -> str:
    """One line about a place that looks like the code before a fix."""
    return f"{s['at']} {s['function']}() " + (f"still has: {s['still']}" if s["still"] else f"is {s['likeness']:.0%} alike and lacks {', '.join(s['lacks'])}")


def _siblings(out: ToolResult, rows: list, source: str) -> None:
    told = {f.url for f in out.findings if f.check_id == "patchdiff.unfixed_sibling"}
    for s in rows:
        if len(out.findings) < MAX_FINDINGS and _url(s["at"]) not in told:
            out.findings.append(_finding("unfixed_sibling", "low" if s["likeness"] >= 0.6 else "info", "CWE-693", "A place that still has the shape a fix changed elsewhere",
                                         f"{_same(s)}; the other place was repaired by {source}", s["at"], s["function"],
                                         "Put both functions side by side. Is the repaired weakness possible here too, or does another layer already stop it?", dict(s)))


def _history(out: ToolResult, mined: survey.Mined) -> None:
    out.data["history"] = {
        "commits": mined.commits, "first": mined.first, "last": mined.last,
        "fixes": [{"commit": f.commit.short, "date": f.commit.day, "subject": safe_text(f.commit.subject, 160), "message_names_it": f.named, "files": f.files, "score": f.score, "tests": [safe_text(t, 160) for t in f.tests],
                   "siblings": f.siblings[:12], "places": [_item(it) for it in f.items]} for f in mined.fixes[:200]],
        "vanished_guards": mined.vanished[:200], "reverted": mined.reverted[:50], "old_secrets": mined.secrets[:200]}
    quiet = [f for f in mined.fixes if not f.named]
    out.lines.append(f"history: {mined.commits} commits from {mined.first} to {mined.last}; {len(mined.fixes)} look like a repair ({len(quiet)} without a word about it), {len(mined.vanished)} guards vanished, "
                     f"{len(mined.reverted)} reverts that took protection away, {len(mined.secrets)} credential-shaped values only in old commits")
    for f in mined.fixes[:15]:
        out.lines.append(f"  {f.score:5.1f} {f.commit.short} {f.commit.day} {'quiet' if not f.named else 'says ' + f.named}: {safe_text(f.commit.subject, 100)}")
        it = f.items[0]
        out.lines.append(f"          {_where(it.path, it.line, it.func)}: {safe_text(next(s.text for s in it.signals if s.kind in survey.FIXES), 160)}{_reached(it.routes)}")
        out.lines += ["          not repaired: " + _same(s) for s in f.siblings[:3]]
    for f in mined.fixes[:60]:
        _siblings(out, f.siblings[:6], f"commit {f.commit.short}")
    for f in quiet[:30]:
        it = f.items[0]
        out.findings.append(_finding("quiet_fix", "info", _FIXED[1], "A repair whose message does not say so", f"commit {f.commit.short} of {f.commit.day}, {safe_text(f.commit.subject, 120)}: "
                                     + "; ".join(safe_text(s.text, 200) for s in it.has(survey.FIXES)[:3]) + _reached(it.routes), f"{it.path}:{it.line}", it.func,
                                     "Read the code before the commit: was it reachable, and do supported release branches still have it?", {"commit": f.commit.short, "date": f.commit.day, "excerpt": it.excerpt, "routes": it.routes}))
    for v in mined.vanished[:60]:
        out.lines.append(f"  vanished: {clip(v['what'], 160)} in {v['commit']} ({v['date']}), {v['at']} {v['function']}(){_reached(v['routes'])}")
        out.findings.append(_finding("vanished_guard", "low" if v["routes"] and v["still_defined"] else "info", "CWE-862", "A guard that an old commit removed has no successor",
                                     f"{v['what']} in commit {v['commit']} of {v['date']} ({v['subject']}); {v['function']} has no recognised guard today{_reached(v['routes'])}", v["at"], v["function"],
                                     "Read the commit: was the guard moved to a router, a base class or a proxy? If you find no successor, call the route without a session and as a second account of your own.", dict(v)))
    for r in mined.reverted[:20]:
        where = r["what"][0].split(": ")[0]
        out.lines.append(f"  reverted: {r['commit']} ({r['date']}) {r['subject']}: {clip(r['what'][0], 200)}")
        out.findings.append(_finding("reverted_fix", "low", "CWE-693", "A revert took protection away", f"commit {r['commit']} of {r['date']}, {r['subject']}: " + "; ".join(r["what"][:3]),
                                     where if where.rpartition(":")[2].isdigit() else where.rpartition(":")[0] + ":1", r["commit"], "Was the protection put back later in another form? Look at the newer commits of the same file.", dict(r)))
    for s in mined.secrets[:60]:
        out.lines.append(f"  old credential shape: {s['title']} {clip(s['redacted'], 80)} in {s['commit']} ({s['date']}) {s['file']}:{s['line']}")
        out.findings.append(_finding("old_secret", "info" if s["test"] else "low", "CWE-540", "Credential-shaped value that only old commits hold",
                                     f"{s['title']}: {s['redacted']} (fingerprint {s['fingerprint']}), added in commit {s['commit']} of {s['date']}"
                                     + ("" if s["looked_up"] else "; it is encoded, so whether the present tree still holds it was not checked"), f"{s['file']}:{s['line']}", s["rule"],
                                     "Is it a real value or a sample? Deleting it from the code does not withdraw it. Do not use it: report that it must be replaced, unless the program's rules allow you to test it.", dict(s)))


def _load(value: str) -> tuple:
    changes, head = read_patch(value)
    return [c for c in changes if c.hunks and not (survey.foreign(c.path) or survey.sg.LOCK.search(c.path))], head


def run(session, params) -> ToolResult:
    """``session`` is None: there is nothing to send."""
    path = params.get("path")
    if not path:
        raise ValueError("path is required: a local git clone")
    log = getattr(session, "log", None) or (lambda text: None)
    only = params.get("only") or ()
    count, old, new = params.get("history"), params.get("old") or "", params.get("new") or ""
    seconds = params.get("seconds")
    if count is not None and not 0 <= count <= MAX_COMMITS:
        raise ValueError(f"history must be 0 to {MAX_COMMITS:,}")
    if not 1 <= seconds <= 86_400:
        raise ValueError("seconds must be 1 to 86,400")
    out = ToolResult(data={"path": clip(path, 400), "notes": []})
    notes = out.data["notes"]
    top = Path(path).expanduser()
    if top.is_file():
        if params.get("patch") or old or new or count:
            raise ValueError("a patch file alone has no versions or history: give the clone as path and the patch with --patch")
        if top.stat().st_size > 50_000_000:
            raise ValueError("the patch file is over 50 MB")
        changes, head = _load(top.read_text(encoding="utf-8", errors="replace"))
        out.data["message"] = safe_text(head, 600)
        _compare(out, [c for c in changes if not only or any(w in c.path for w in only)], survey.Version({}), {})
        notes.append("only the lines of the patch were seen: give the clone as path and the patch with --patch for functions, routes and siblings")
    else:
        if params.get("patch") and old:
            raise ValueError("give either --patch (with --new for the version to hold it against) or --old, not both")
        _clone(out, Repo(path, seconds), params.get("patch") or "", old, new, count, only, log)
    out.findings.sort(key=lambda f: f.rank)
    out.lines += ["note: " + clip(n, 400) for n in notes]
    out.lines.append("Every entry is a place to read, not a vulnerability. What to check by hand is in each finding.")
    return out


def _clone(out: ToolResult, repo: Repo, patch: str, old: str, new: str, count, only, log) -> None:
    notes, reader = out.data["notes"], survey.Reader(repo, only)
    head = repo.resolve(new or "HEAD")
    out.data["new"] = {"commit": head.short, "date": head.day, "subject": safe_text(head.subject, 160)}
    base = repo.resolve(old) if old else None
    if new and not old and not patch:
        if not head.parents:
            raise GitError("this commit has no parent to compare with: give --old")
        base = repo.commit(head.parents[0])
    log("reading the newer tree")
    now = survey.Version.of(repo, head)
    everything = repo.files(head.tree)
    mined = None
    if patch:
        changes, message = _load(patch)
        changes = [c for c in changes if reader.wanted(c.path)]
        out.data["message"] = safe_text(message, 600)

        def read(path):
            try:
                return reader.text(everything[path]) if path in everything else None
            except Spent:
                raise
            except GitError:
                return None
        said = survey.fit_patch(changes, read)
        out.data["patch_state"] = said
        out.lines.append(f"patch against {head.short} ({head.day}): {said}")
    steps = count if count is not None else 0 if patch or new and not old else 500
    if steps:
        without = {c.id for c in repo.history(base, MAX_COMMITS)} if old else set()
        commits = repo.history(head, steps, without)
        log(f"reading {len(commits)} commits")
        mined = survey.mine(reader, commits, now, everything, log)
        notes += mined.notes
    if base and not patch:
        out.data["old"] = {"commit": base.short, "date": base.day, "subject": safe_text(base.subject, 160)}
        out.lines.append(f"{base.short} ({base.day}) -> {head.short} ({head.day})")
        if base.when > head.when:
            notes.append("the version given as old is younger than the one given as new")
        reader.skipped.clear()
        changes = reader.changes(base.tree, head.tree)
    if base or patch:
        _compare(out, changes, now, mined.touched if mined else {})
        notes += [f"not compared: {n} {what}" for what, n in reader.skipped.most_common()]
    if mined:
        _history(out, mined)
    notes += repo.notes + now.tree.done()
