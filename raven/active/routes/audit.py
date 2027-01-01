"""Leads from comparing routes: one without a guard among guarded siblings, writes without a guard."""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass

from .model import ANY, WRITES, Result, Route

# Addresses that are open by design in most applications.
_OPEN = frozenset("""login signin signup register registration logout signout oauth oauth2 sso saml callback webhook webhooks hook hooks health healthz healthcheck
    livez readyz ping status version docs openapi swagger redoc forgot reset confirm confirmation activate refresh token tokens csrf public static assets favicon
    robots sitemap auth authenticate session sessions contact newsletter subscribe unsubscribe verify""".split())
_NO_RESOURCE = frozenset(("api", "rest", "v", ""))


@dataclass
class Lead:
    kind: str                       # unguarded_sibling | unguarded_write | weaker_guard | guard_not_applied
    severity: str
    title: str
    evidence: str
    file: str
    line: int
    label: str                      # "POST /x"
    method: str = "GET"
    siblings: tuple = ()


def open_by_name(r: Route) -> bool:
    return any(w.lower() in _OPEN for seg in r.path.split("/") if "{" not in seg for w in re.findall(r"[A-Za-z]+\d?|\d+", seg))


def writes(r: Route) -> bool:
    return r.method in WRITES or r.method == ANY


def resource(path: str) -> str:
    """``/api/v1/users`` for ``/api/v1/users/{id}/roles``; empty when only generic words are left."""
    out = []
    for seg in path.strip("/").split("/"):
        if "{" in seg:
            break
        out.append(seg)
        if len(out) >= 2 and re.sub(r"\d", "", out[-1].lower()) not in _NO_RESOURCE and re.sub(r"\d", "", out[-2].lower()) not in _NO_RESOURCE:
            break
    return "/" + "/".join(out) if out and re.sub(r"\d", "", out[-1].lower()) not in _NO_RESOURCE else ""


def _named(r: Route) -> list:
    """Guards that prove an intent: a bare 401 in a handler does not (every login answers one)."""
    return [g for g in r.effective if g.kind in ("auth", "role")]


def _show(r: Route) -> str:
    return f"{r.method} {r.path} ({', '.join(g.name for g in _named(r)[:2])})"


def leads(res: Result) -> list:
    """Leads, strongest first. None of them is a finding: the check may sit in a place the tool cannot see."""
    routes = res.routes
    groups, prefixes = defaultdict(list), defaultdict(list)
    for r in routes:
        if r.group:
            groups[r.group].append(r)
        where = resource(r.path) if not r.action and r.mounted else ""
        if where:
            prefixes[r.framework, where].append(r)
    guarded_frameworks = {r.framework for r in routes if _named(r)}
    stats = {id(v): [s for s in v if _named(s)] for d in (groups, prefixes) for v in d.values()}
    out, seen = [], set()

    def add(kind, severity, title, evidence, r, siblings=()):
        key = (kind, r.file, r.line, r.method, r.path)
        if key not in seen:
            seen.add(key)
            out.append(Lead(kind, severity, title, evidence, r.file, r.line, f"{r.method} {r.path}", r.method if r.method != ANY else "GET", tuple(siblings)))

    for r in routes:
        if r.protected or r.public or r.blind or open_by_name(r):
            continue
        for rows, what in ((groups.get(r.group, []), "router or class"), (prefixes.get((r.framework, resource(r.path)), []), "path prefix")):
            guarded = stats.get(id(rows), [])
            if not guarded or not writes(r) and len(guarded) * 2 <= len(rows):
                continue
            other = sorted(guarded, key=lambda s: (not writes(s), s.path != r.path, s.line))[:3]
            add("unguarded_sibling", "low" if writes(r) else "info", "Route without a guard, while its siblings have one",
                f"No guard was recognised on {r.method} {r.path} -> {r.handler or '?'}. {len(guarded)} of {len(rows)} routes of the same {what} have one, e.g. "
                + "; ".join(_show(s) for s in other), r, [_show(s) for s in other])
            break
        else:
            if writes(r) and r.framework in guarded_frameworks:
                add("unguarded_write", "info", "State-changing route without a recognised guard",
                    f"No guard was recognised on {r.method} {r.path} -> {r.handler or '?'}, and none of its siblings has one; other {r.framework} routes of this project do", r)
    for rows in groups.values():
        change = [r for r in rows if writes(r) and _named(r)]
        strong = [r for r in change if any(g.kind == "role" for g in _named(r))]
        if len(strong) < 2 or len(strong) * 2 < len(change):
            continue
        have = {id(r) for r in strong}
        for r in change:
            if id(r) not in have and not open_by_name(r):
                add("weaker_guard", "info", "Write route checks the login only, while its siblings also check a role",
                    f"{_show(r)} has no role or permission check; {len(strong)} of {len(change)} writes of the same router or class have one, e.g. "
                    + "; ".join(_show(s) for s in strong[:3]), r, [_show(s) for s in strong[:3]])
    for kind, label, guard, file, line, name in res.hints:
        out.append(Lead(kind, "low", "Guard decorator above the route decorator has no effect",
                        f"{guard} stands above the route decorator of {name} ({label}), so the function registered for the URL is the one without it", file, line, label, label.split(" ")[0].split("/")[0]))
    rank = {"low": 0, "info": 1}
    order = {"guard_not_applied": 0, "unguarded_sibling": 1, "weaker_guard": 2, "unguarded_write": 3}
    return sorted(out, key=lambda x: (rank[x.severity], order[x.kind], x.file, x.line))
