"""Audit Solidity source offline: data-flow findings, entry-point and role tables, call graph, invariant-test skeleton.

Reads a folder, a file, a ``// File:`` concatenation or an Etherscan / standard-json source. It
sends no request, compiles nothing and contacts no chain. Every entry point is walked with its
modifiers and internal calls expanded across files and inheritance; findings come from those traces and
are at most ``firm``. The pragma decides which rules apply: before 0.8 arithmetic wraps, before 0.5 the old call,
constructor and storage defaults hold. What it cannot see: behaviour of external contracts, economic design,
exact arithmetic, loops beyond one pass, and most of inline assembly.
"""
from __future__ import annotations

from urllib.parse import quote

from ...analyzers.base import clip
from ...analyzers.solidity_lint import lint_solidity
from ..model import SEVERITIES, Finding
from ..session import Param, ToolResult
from ..web3 import audit
from ..web3.detect import DETECTORS, analyse
from ..web3.project import Project, SourceError, read_path, split_sources

NAME = "contract"
HELP = "offline Solidity audit: data-flow findings, entry points, roles, invariant skeleton"
NEEDS_TARGET = False
PARAMS = (
    Param("files", "Solidity source: one file, '// File: path' concatenation, or Etherscan / standard-json", "text", file=True),
    Param("path", "local .sol file or project folder to read instead", local=True),
    Param("contracts", "limit the result to these contract names", "list"),
    Param("everything", "also analyse lib/, test/, script/ and mock files", "bool", False),
    Param("info", "also show the info bucket (missing events, zero address, lint notes)", "bool", False),
    Param("invariants", "generate a Foundry invariant-test skeleton per contract", "bool", False),
)

MAX_FINDINGS = 300


def _finding(h) -> Finding:
    title, cwe, fix, refs = DETECTORS[h.kind]
    return Finding(
        check_id="contract." + h.kind, title=h.title or title, severity=h.severity, confidence=h.confidence,
        url=f"file://{quote(h.unit.name, safe='/@._-+')}#L{h.line}", evidence=h.evidence, param=h.where, point=f"L{h.line}", cwe=cwe,
        remediation=fix, references=refs, description="Static data-flow candidate: read the cited lines and reproduce it locally before reporting.",
        detail={**h.detail, "file": h.unit.name, "line": h.line, "code": clip(h.unit.sf._lex.text.splitlines()[h.line - 1].strip(), 200)})


def audit_sources(files: dict, *, wanted=None, everything: bool = False, info: bool = False, invariants: bool = False, contracts=()) -> ToolResult:
    """Analyse ``{path: source}``; the reusable entry point behind :func:`run`."""
    project = Project(files, wanted=wanted, everything=everything)
    analyses, hits = analyse(project, info)
    if contracts:
        known = {a.c.name for a in analyses}
        unknown = sorted(set(contracts) - known)
        if unknown:
            raise ValueError("no such contract: " + ", ".join(unknown) + "; found " + ", ".join(sorted(known)[:40]))
        names = {c.name for a in analyses if a.c.name in contracts for c in a.c.linear}
        hits = [h for h in hits if h.where.split(".")[0] in names]
        analyses = [a for a in analyses if a.c.name in contracts]
    hits.sort(key=lambda h: (-SEVERITIES.index(h.severity), h.confidence != "firm", h.unit.name, h.line))
    data = {
        "files": [{"path": u.name, "contracts": [c.name for c in u.contracts], "analysed": not (u.skip or u.vendor)} for u in project.units.values()],
        "contracts": [{"name": a.c.name, "file": a.c.unit.name, "inherits": [c.name for c in a.c.linear[1:]],
                       "source_missing": sorted({b for c in a.c.linear for b in c.missing})} for a in analyses],
        "entry_points": [r for a in analyses for r in audit.entry_points(a)],
        "roles": [r for a in analyses for r in audit.roles(a)],
        "write_matrix": {a.c.name: audit.write_matrix(a) for a in analyses},
        "trust": [r for a in analyses for r in audit.trust(a)],
        "call_graph_mermaid": audit.call_graph(analyses),
        "notes": project.notes[:50],
    }
    if invariants:
        data["invariant_tests"] = {a.c.name: audit.invariant_skeleton(a) for a in analyses if a.c.kind == "contract" and id(a.c) not in project.children}
    if info:
        data["lint"] = [{"file": u.name, **s.to_dict()} for u in project.units.values() if not (u.skip or u.vendor)
                        for s in lint_solidity(u.sf)][:500]
    count = {s: sum(h.severity == s for h in hits) for s in reversed(SEVERITIES)}
    entries = [r for r in data["entry_points"] if "view" not in r["who"]]
    lines = [f"{len(analyses)} contracts in {sum(f['analysed'] for f in data['files'])} files, {len(entries)} state-changing entry points",
             "findings: " + (", ".join(f"{n} {s}" for s, n in count.items() if n) or "none above info")]
    for r in entries[:60]:
        lines.append(f"  {r['contract']}.{r['function']}: {r['who']}" + ("; " + ", ".join(r["value"]) if r["value"] else ""))
    lines += ["note: " + n for n in project.notes[:8]]
    lines += [f"invariant skeleton for {n} is in data.invariant_tests (complete the TODOs)" for n in data.get("invariant_tests", ())]
    return ToolResult(data=data, lines=lines, findings=[_finding(h) for h in hits[:MAX_FINDINGS]])


def run(session, params) -> ToolResult:
    opts = {k: params.get(k) for k in ("everything", "info", "invariants", "contracts")}
    opts = {k: v for k, v in opts.items() if v}
    if params.get("path"):
        files, notes, wanted = read_path(params["path"], bool(params.get("everything")))
        result = audit_sources(files, wanted=set(wanted), **opts)
        result.data["notes"] = notes + result.data["notes"]
        result.lines += ["note: " + n for n in notes[:5]]
        return result
    if not (params.get("files") or "").strip():
        raise SourceError("give files (source text) or path (a .sol file or folder)")
    return audit_sources(split_sources(params["files"]), **opts)
