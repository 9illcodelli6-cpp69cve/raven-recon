"""Leads from comparing routes: one without a guard among guarded siblings, writes without a guard."""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass

from ...analyzers.base import clip
from .model import ANY, METHODS, WRITES, Result, Route

# Addresses that are open by design in most applications.
_OPEN = frozenset("""login signin signup register registration logout signout oauth oauth2 sso saml callback webhook webhooks hook hooks health healthz healthcheck
    livez readyz ping status version docs openapi swagger redoc forgot reset confirm confirmation activate refresh token tokens csrf public static assets favicon
    robots sitemap auth authenticate session sessions contact newsletter subscribe unsubscribe verify""".split())
_NO_RESOURCE = frozenset(("api", "rest", "v", ""))


@dataclass
class Lead:
    kind: str                       # a key of _ORDER
    severity: str
    title: str
    evidence: str
    file: str
    line: int
    label: str                      # "POST /x"
    method: str = "GET"
    siblings: tuple = ()
    share: float = 0.0              # part of the comparable routes that have what this one lacks


# The clearer the contradiction inside the project, the earlier in the list.
_ORDER = {k: n for n, k in enumerate((
    "guard_outlier", "guard_ineffective", "guard_not_applied", "redirect_without_exit", "sudo_by_id", "nonce_only", "login_only", "public_write",
    "permission_missing", "mass_assignment",
    "unguarded_sibling", "tenant_outlier", "csrf_outlier", "csrf_off", "weaker_guard", "unguarded_write", "verb_tampering", "unjudged_guard"))}
MIN_HOLDERS, MIN_SHARE = 3, 0.75    # an outlier: this many siblings have a guard, and this part of them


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
    tables = [v for d in (groups, prefixes) for v in d.values()]
    stats = {id(v): [s for s in v if _named(s)] for v in tables}
    # routes that are open by design or could not be judged say nothing about the rule of the group
    judged = {id(v): sum(bool(_named(s)) or not (s.public or s.state == "unknown" or open_by_name(s)) for s in v) for v in tables}
    out, seen, unsure = [], set(), defaultdict(list)
    told = {(file, line) for _, _, _, _, file, line, _ in res.found}      # an extractor said it more exactly

    def add(kind, severity, title, evidence, r, siblings=(), share=0.0):
        key = (kind, r.file, r.line, r.method, r.path)
        if key not in seen:
            seen.add(key)
            out.append(Lead(kind, severity, title, evidence, r.file, r.line, f"{r.method} {r.path}", r.method if r.method != ANY else "GET", tuple(siblings), share))

    for r in routes:
        if r.protected or r.public or r.blind or open_by_name(r) or (r.file, r.line) in told:
            continue
        if r.state == "unknown":
            g = next(g for g in r.guards if g.kind == "unknown")
            unsure[g.at or g.name].append((g, r))
            continue
        for rows, what in ((groups.get(r.group, []), "router or class"), (prefixes.get((r.framework, resource(r.path)), []), "path prefix")):
            guarded = stats.get(id(rows), [])
            share = len(guarded) / max(judged.get(id(rows), 0), 1)
            outlier = len(guarded) >= MIN_HOLDERS and share >= MIN_SHARE
            if not guarded or not writes(r) and len(guarded) * 2 <= len(rows):
                continue
            other = sorted(guarded, key=lambda s: (not writes(s), s.path != r.path, s.line))[:3]
            add("guard_outlier" if outlier else "unguarded_sibling", "low" if outlier or writes(r) else "info",
                "One of few routes without a guard, while nearly all its siblings have one" if outlier else "Route without a guard, while its siblings have one",
                f"No guard was recognised on {r.method} {r.path} -> {r.handler or '?'}{_read(r)}. {len(guarded)} of {len(rows)} routes of the same {what} have one, e.g. "
                + "; ".join(_show(s) for s in other), r, [_show(s) for s in other], share)
            break
        else:
            if writes(r) and r.framework in guarded_frameworks:
                add("unguarded_write", "info", "State-changing route without a recognised guard",
                    f"No guard was recognised on {r.method} {r.path} -> {r.handler or '?'}{_read(r)}, and none of its siblings has one; other {r.framework} routes of this project do", r)
    for rows in groups.values():
        change = [r for r in rows if writes(r) and _named(r)]
        strong = [r for r in change if any(g.kind == "role" for g in _named(r))]
        have = {id(r) for r in strong}
        for r in change if len(strong) >= 2 and len(strong) * 2 >= len(change) else ():
            if id(r) not in have and not open_by_name(r):
                add("weaker_guard", "info", "Write route checks the login only, while its siblings also check a role",
                    f"{_show(r)} has no role or permission check; {len(strong)} of {len(change)} writes of the same router or class have one, e.g. "
                    + "; ".join(_show(s) for s in strong[:3]), r, [_show(s) for s in strong[:3]], len(strong) / len(change))
        for kind, of, title, lacks in (("tenant", [r for r in rows if _named(r)], "Route without the tenant scope its siblings have", "no tenant or organisation scope"),
                                       ("csrf", [r for r in rows if writes(r) and not r.public], "Write route without the CSRF check its siblings have", "no CSRF check")):
            holders = [r for r in of if any(g.kind == kind for g in r.guards)]
            if len(holders) < MIN_HOLDERS or len(holders) < MIN_SHARE * len(of):
                continue
            for r in of:
                if not any(g.kind in (kind, "unknown") for g in r.guards) and not open_by_name(r) and (r.file, r.line) not in told:
                    names = [f"{s.method} {s.path} ({next(g.name for g in s.guards if g.kind == kind)})" for s in holders[:3]]
                    add(kind + "_outlier", "low" if kind == "tenant" else "info", title, f"{r.method} {r.path} -> {r.handler or '?'} has {lacks}; {len(holders)} of {len(of)} comparable routes of the "
                        "same router or class have one, e.g. " + "; ".join(names), r, names, len(holders) / len(of))
    for at, (name, why, flaw) in res.flaws.items():
        users = [r for r in routes if any(g.at == at and g.kind not in ("auth", "role") for g in r.guards)]
        if not users:
            continue
        first = next((r for r in users if writes(r)), users[0])
        alone = [r for r in users if not r.protected]
        file, _, line = at.rpartition(":")
        out.append(Lead("guard_ineffective", "low" if alone and flaw != "passes a request without a login" else "info", f"Guard {clip(name, 60)} does not stop a request without a login",
                        f"{name} ({at}): {why}. {len(users)} routes use it, {len(alone)} of them have no other guard, e.g. " + "; ".join(f"{r.method} {r.path}" for r in (alone or users)[:3]),
                        file, int(line), f"{first.method} {first.path}", first.method if first.method != ANY else "GET", share=1.0))
    for at, rows in unsure.items():
        g, r = next(((g, r) for g, r in rows if writes(r)), rows[0])
        out.append(Lead("unjudged_guard", "info", f"Guard {clip(g.name, 60)} could not be judged",
                        f"{g.name}{f' ({g.at})' if g.at else ', which is not in the tree,'} may or may not check a login{f': {g.why}' if g.why else ''}. {len(rows)} routes depend on it, e.g. "
                        + "; ".join(f"{r.method} {r.path}" for _, r in rows[:3]), r.file, r.line, f"{r.method} {r.path}", r.method if r.method != ANY else "GET"))
    for kind, label, guard, file, line, name in res.hints:
        out.append(Lead(kind, "low", "Guard decorator above the route decorator has no effect",
                        f"{guard} stands above the route decorator of {name} ({label}), so the function registered for the URL is the one without it", file, line, label, label.split(" ")[0].split("/")[0]))
    for kind, severity, title, evidence, file, line, label in res.found:
        verb = label.split(" ")[0]
        out.append(Lead(kind, severity, title, evidence, file, line, label, verb if verb in METHODS else "GET"))
    rank = {"low": 0, "info": 1}
    return sorted(out, key=lambda x: (rank[x.severity], _ORDER.get(x.kind, 99), -x.share, x.file, x.line))


def _read(r: Route) -> str:
    """What was there instead of a guard, when its body was read."""
    seen = [f"{g.name}: {g.why}" for g in r.guards if g.kind in ("other", "csrf") and g.why][:2]
    return f" ({clip('; '.join(seen), 200)})" if seen else ""
