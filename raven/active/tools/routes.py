"""Read the HTTP attack surface from source code, offline: routes, their guards and where those are inconsistent.

Frameworks: Express, Koa, Fastify, NestJS, Next.js; Flask, FastAPI, Django with REST framework; Rails; Laravel,
Symfony; Spring MVC and WebFlux; ASP.NET Core; Go (net/http, gin, echo, chi, gorilla, fiber); Rust (axum, actix,
Rocket). Sends no request. The tree is read as data with size limits; nothing in it is imported, built or run
and symbolic links are not followed.

Leads (``routes.*``) are ``tentative`` and at most ``low``: a route without a recognised guard among guarded
siblings, a write without one, a login check where the siblings check a role, a decorator in a place where it has no
effect. Guards are recognised by name (``requireAuth``, ``@PreAuthorize``, ``before_action :authenticate_user!``) and by
what a handler's own body does; a check in a service, a proxy or the database is not seen, and a name can
mislead. Confirm every lead with two of your own accounts on the running application.

With ``base_url`` or ``openapi_out`` the routes also become an OpenAPI document for
``raven-active scan --import`` and ``raven-active apitest --spec``. Paths computed at run time are listed apart, never guessed.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from urllib.parse import quote

from ...analyzers.base import clip
from ..model import Finding
from ..routes import audit, extract, openapi
from ..routes.model import ANY
from ..routes.tree import Tree, read_tree
from ..session import Param, ToolResult

NAME = "routes"
HELP = "offline: routes, guards and guard gaps from a source tree, as seeds for scan and apitest"
NEEDS_TARGET = False
PARAMS = (
    Param("path", "local source folder or file to read", required=True, local=True),
    Param("base_url", "server the routes live on, for the OpenAPI document"),
    Param("openapi_out", "write the OpenAPI document to this file", local=True),
    Param("only", "keep routes whose 'METHOD /path file' contains one of these texts", "list"),
    Param("unmounted", "also put routes with an unknown prefix into the OpenAPI document", "bool", False),
    Param("everything", "also read tests and fixtures", "bool", False),
)

MAX_FINDINGS = 400
MAX_LISTED = 120
_CWE = {"weaker_guard": "CWE-863"}
_FIX = "Apply the guard to the whole router or class and mark the public routes explicitly, so that a new route is closed by default."
_REFS = ("https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/",)


def _finding(lead: audit.Lead) -> Finding:
    return Finding(
        check_id="routes." + lead.kind, title=lead.title, severity=lead.severity, confidence="tentative", method=lead.method,
        url=f"file://{quote(lead.file, safe='/@._-+')}#L{lead.line}", evidence=lead.evidence, param=clip(lead.label, 200), point=f"L{lead.line}",
        cwe=_CWE.get(lead.kind, "CWE-862"), remediation=_FIX, references=_REFS,
        description="Lead from reading the source, not a finding. The check may sit in a service, a proxy or a place the tool does not read. "
                    "Read the cited lines, then request the route without a session and as a second account of your own.",
        detail={"file": lead.file, "line": lead.line, "route": lead.label, "siblings": list(lead.siblings)})


def analyse(tree: Tree, *, base_url: str = "", only=(), unmounted: bool = False, seeds: bool = False) -> ToolResult:
    """Routes, leads and (with ``base_url`` or ``seeds``) the OpenAPI document of a tree already read."""
    base = openapi.check_base(base_url) if base_url else ""
    res = extract(tree)
    found = audit.leads(res)
    if only:
        keep = [w.lower() for w in only]
        match = lambda text: any(w in text.lower() for w in keep)
        res.routes = [r for r in res.routes if match(f"{r.method} {r.path} {r.file}")]
        found = [x for x in found if match(f"{x.label} {x.file}")]
    routes = res.routes
    frameworks = Counter(r.framework for r in routes)
    guards = Counter(g.name for r in routes for g in r.guards if g.kind in ("auth", "role"))
    lost = [r for r in routes if not r.mounted]
    blind = sum(bool(r.blind) for r in routes)
    data = {
        "frameworks": dict(frameworks.most_common()), "routes": [r.to_dict() for r in routes if not r.action],
        "server_actions": [r.to_dict() for r in routes if r.action], "unresolved": res.unresolved,
        "guards": [{"name": n, "routes": c} for n, c in guards.most_common(200)],
        "leads": [{"kind": x.kind, "severity": x.severity, "route": x.label, "file": x.file, "line": x.line, "why": x.evidence, "siblings": list(x.siblings)} for x in found],
        "unguarded_writes": [f"{r.method} {r.path} {r.file}:{r.line}" for r in routes if audit.writes(r) and not (r.protected or r.public or r.blind)][:2000],
        "notes": res.notes,
    }
    lines = [f"{len(routes)} routes in {len({r.file for r in routes})} files: " + (", ".join(f"{n} {c}" for n, c in frameworks.most_common()) or "no supported framework recognised"),
             f"{sum(r.protected for r in routes)} with a recognised guard, {len(data['unguarded_writes'])} writes without one, {len(res.unresolved)} computed paths, "
             f"{len(lost)} with an unknown prefix" + (f", {blind} whose controller or view is not in the tree (no statement about their guards)" if blind else "")]
    for name in frameworks:
        if not any(r.protected for r in routes if r.framework == name):
            lines.append(f"no guard was recognised in any {name} route: access control may sit elsewhere, so no leads are given for them")
    for r in routes[:MAX_LISTED]:
        marks = ", ".join(g.name for g in r.effective[:3]) or ("public" if r.public else r.blind or "no guard")
        lines.append(f"  {r.method:6} {clip(r.path, 120)}{'' if r.mounted else ' (prefix unknown)'} -> {clip(r.handler, 60)} [{clip(marks, 100)}] {r.file}:{r.line}")
    if len(routes) > MAX_LISTED:
        lines.append(f"  ... {len(routes) - MAX_LISTED} more in the JSON output")
    lines += [f"computed at run time: {u['text']} {u['file']}:{u['line']}" for u in res.unresolved[:15]]
    if res.dropped:
        data["notes"].append(f"{res.dropped} further entries were dropped at the size limit")
    if len(found) > MAX_FINDINGS:
        data["notes"].append(f"{len(found) - MAX_FINDINGS} leads are only in data.leads")
    if base or seeds:
        doc, left = openapi.document(res, base, unmounted=unmounted)
        data["openapi"] = doc
        lines.append(f"OpenAPI document with {sum(map(len, doc['paths'].values()))} operations" + (f"; {left} routes left out (unknown prefix or limit)" if left else ""))
        if any(r.method == ANY for r in routes):
            lines.append("routes that accept any method are in the document as GET")
    lines += ["note: " + n for n in data["notes"][:12]]
    return ToolResult(data=data, lines=lines, findings=[_finding(x) for x in found[:MAX_FINDINGS]])


def run(session, params) -> ToolResult:
    if not params.get("path"):
        raise ValueError("path is required: a local source folder")
    out = params.get("openapi_out")
    base = params.get("base_url") or ""
    if base:
        openapi.check_base(base)                     # before the long part
    result = analyse(read_tree(params["path"], bool(params.get("everything"))), base_url=base, only=params.get("only") or (),
                     unmounted=bool(params.get("unmounted")), seeds=bool(out))
    if out:
        target = Path(out).expanduser()
        target.write_text(json.dumps(result.data["openapi"], indent=1, ensure_ascii=True), encoding="utf-8")
        result.lines.append(f"written: {target} (raven-active scan --import {target}{'' if base else ' --base-url https://YOUR-TARGET'})")
    return result
