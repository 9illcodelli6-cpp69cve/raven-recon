"""Read the HTTP attack surface from source code, offline: routes, their guards and where those are inconsistent.

Frameworks: Express, Koa, Fastify, NestJS, Next.js; Flask, FastAPI, Django with REST framework, aiohttp, Tornado, Odoo;
Rails; Laravel, Symfony, WordPress, plain PHP pages; Spring MVC and WebFlux, JAX-RS, servlets; ASP.NET Core; Go (net/http,
gin, echo, chi, gorilla, fiber); Rust (axum, actix, Rocket). Sends no request. The tree is read as data with size
limits; nothing in it is imported, built or run and symbolic links are not followed.

A guard is judged by its body: does a request without a login get past it? Where the body is in the tree that answer
counts and the name does not. Where it is not, a clear name counts ("by": "name"), and a vague one such as
``validateUser`` is ``unknown``. Rust and ASP.NET Core guards are still judged by name and by a 401/403 in their body.
A check in a service, a proxy or the database is not seen.

Leads (``routes.*``) are ``tentative`` and at most ``low``; the clearest contradiction comes first: the one open route
among guarded siblings, a guard that stops nobody, sudo() by an id of the caller, an action that checks only a nonce, a
request body that goes into a model as a whole. Confirm every lead with two of your own accounts on the running application.

Registrations through the project's own helpers and tables are followed where that is simple. Paths computed at run
time and calls that look like a registration but were not understood are counted and listed, never guessed.

With ``base_url`` or ``openapi_out`` the routes also become an OpenAPI document for ``raven-active scan --import`` and
``raven-active apitest --spec``; a finding of such a run names the source line of its route. ``spec`` compares the
source with a published description: routes it leaves out, and fields it shows but does not offer for writing.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from urllib.parse import quote, urlsplit

from ...analyzers.base import clip
from ..model import Finding
from ..routes import audit, extract, openapi, schemas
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
    Param("spec", "published OpenAPI or Swagger file to compare with: undocumented routes and unoffered fields", local=True),
)

MAX_FINDINGS = 400
MAX_LISTED = 120
MAX_SPEC = 20_000_000
_CWE = {"weaker_guard": "CWE-863", "login_only": "CWE-863", "nonce_only": "CWE-863", "sudo_by_id": "CWE-639", "csrf_off": "CWE-352", "csrf_outlier": "CWE-352", "mass_assignment": "CWE-915",
        "redirect_without_exit": "CWE-698", "tenant_outlier": "CWE-639"}
_FIXES = {"mass_assignment": "Bind the request to an explicit list of writable fields, and set role, owner and state fields in code only.",
          "csrf_off": "Keep CSRF protection on for routes that use the browser session.", "csrf_outlier": "Apply the CSRF check to every write that uses the browser session.",
          "nonce_only": "Check current_user_can() for the action besides the nonce.", "login_only": "Check current_user_can() for the action.",
          "redirect_without_exit": "End the request after the refusal (exit, return, Abort).", "guard_ineffective": "Make the guard end the request when there is no valid login, and test it without one.",
          "sudo_by_id": "Check the access of the caller before sudo(), for example with _document_check_access() or the record rules."}
_FIX = "Apply the guard to the whole router or class and mark the public routes explicitly, so that a new route is closed by default."
_REFS = ("https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/",)


def _finding(lead: audit.Lead) -> Finding:
    return Finding(
        check_id="routes." + lead.kind, title=lead.title, severity=lead.severity, confidence="tentative", method=lead.method,
        url=f"file://{quote(lead.file, safe='/@._-+')}#L{lead.line}", evidence=lead.evidence, param=clip(lead.label, 200), point=f"L{lead.line}",
        cwe=_CWE.get(lead.kind, "CWE-862"), remediation=_FIXES.get(lead.kind, _FIX), references=_REFS,
        description="Lead from reading the source, not a finding. The check may sit in a service, a proxy or a place the tool does not read. "
                    "Read the cited lines, then request the route without a session and as a second account of your own.",
        detail={"file": lead.file, "line": lead.line, "route": lead.label, "siblings": list(lead.siblings), **({"share_of_siblings": round(lead.share, 2)} if lead.siblings else {})})


def compare(res, text: str) -> dict:
    """What a published description leaves out: routes of the source, and fields its own responses show."""
    try:
        from .apitest import Api
        api = Api(text)
        gaps = schemas.spec_gaps(text)
    except ValueError as exc:
        raise ValueError(f"spec could not be read: {exc}") from None
    shape = lambda path: re.sub(r"\{[^}]*\}", "{}", path.rstrip("/") or "/")
    bases = {shape(urlsplit(op.base).path) for op in api.operations if op.base} | {"/"}
    known = {(op.method, shape(("" if b == "/" else b) + op.path)) for op in api.operations for b in bases}
    paths = {p for _, p in known}
    missing = [r for r in res.routes if not r.action and r.mounted and ((r.method, shape(r.path)) not in known if r.method != ANY else shape(r.path) not in paths)]
    return {"operations": len(api.operations), "undocumented": [{"route": f"{r.method} {r.path}", "file": r.file, "line": r.line, "state": r.state} for r in missing][:2000], "unoffered_fields": gaps}


def analyse(tree: Tree, *, base_url: str = "", only=(), unmounted: bool = False, seeds: bool = False, spec: str = "") -> ToolResult:
    """Routes, leads and (with ``base_url`` or ``seeds``) the OpenAPI document of a tree already read."""
    base = openapi.check_base(base_url) if base_url else ""
    res = extract(tree)
    against = compare(res, spec) if spec else None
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
        "guard_states": dict(Counter(r.state for r in routes)), "not_understood": res.missed,
        "mass_assignment": [{"route": f"{r.method} {r.path}", **r.binds} for r in routes if r.binds][:2000], "notes": res.notes,
    }
    if against:
        data["spec"] = against
    by_name = sum(r.protected and not any(g.by == "body" or g.kind == "denial" for g in r.effective) for r in routes)
    data["guarded_by_name_only"] = by_name
    unsure = data["guard_states"].get("unknown", 0) - blind
    lines = [f"{len(routes)} routes in {len({r.file for r in routes})} files: " + (", ".join(f"{n} {c}" for n, c in frameworks.most_common()) or "no supported framework recognised"),
             f"{sum(r.protected for r in routes)} with a recognised guard{f' ({by_name} by its name only, its code was not read)' if by_name else ''}, {len(data['unguarded_writes'])} writes without one, {len(res.unresolved)} computed paths, "
             f"{len(lost)} with an unknown prefix" + (f", {blind} whose controller or view is not in the tree (no statement about their guards)" if blind else "") + (f", {unsure} with a guard that could not be judged" if unsure > 0 else "")]
    if res.missed:
        lines.append(f"{len(res.missed)} calls look like a route registration and were not understood, so this list is not complete:")
        lines += [f"  ? {clip(m['text'], 140)} {m['file']}:{m['line']}" for m in res.missed[:15]]
    if found:
        lines.append(f"{len(found)} leads, the clearest first:")
        lines += [f"  {x.severity:4} {x.kind}: {clip(x.label, 100)} {x.file}:{x.line}" for x in found[:12]]
    if against:
        lines.append(f"compared with {against['operations']} documented operations: {len(against['undocumented'])} routes of the source are not in the description, e.g. "
                     + "; ".join(r["route"] for r in against["undocumented"][:5]) if against["undocumented"] else f"all routes are among the {against['operations']} documented operations")
        lines += [f"  fields that the responses show and {op} does not offer: {', '.join(names[:8])}" for op, names in list(against["unoffered_fields"].items())[:10]]
    for name in frameworks:
        if not any(r.protected for r in routes if r.framework == name):
            lines.append(f"no guard was recognised in any {name} route: access control may sit elsewhere, so no leads are given for them")
    for r in routes[:MAX_LISTED]:
        marks = ", ".join(g.name for g in r.effective[:3]) or ("public" if r.public else r.blind or ("not judged: " + next(g.name for g in r.guards if g.kind == "unknown") if r.state == "unknown" else "no guard"))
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
    spec = ""
    if params.get("spec"):
        file = Path(params["spec"]).expanduser()
        if file.stat().st_size > MAX_SPEC:
            raise ValueError(f"spec is larger than {MAX_SPEC:,} bytes")
        spec = file.read_text(encoding="utf-8", errors="replace")
    result = analyse(read_tree(params["path"], bool(params.get("everything"))), base_url=base, only=params.get("only") or (),
                     unmounted=bool(params.get("unmounted")), seeds=bool(out), spec=spec)
    if out:
        target = Path(out).expanduser()
        target.write_text(json.dumps(result.data["openapi"], indent=1, ensure_ascii=True), encoding="utf-8")
        result.lines.append(f"written: {target} (raven-active scan --import {target}{'' if base else ' --base-url https://YOUR-TARGET'})")
    return result
