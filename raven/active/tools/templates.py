"""Run your own local copy of nuclei templates (HTTP subset) through RAVEN's scoped client.

Nothing is bundled or downloaded: point ``--dir`` at a template file or folder you have. Every request obeys
the scope, budget and rate of the session. Supported: path and raw requests, payloads, variables, helper
functions, status/word/regex/binary/size/dsl matchers, regex/kval/json/dsl extractors, multi-request
templates, a ``flow`` that only chains ``http(n)`` with ``&&``, ``||`` and parentheses, redirects inside the scope, and
out-of-band matchers when an OOB server is configured.
Templates that need something else are skipped, with the reason.

Safety: dos, brute-force, credential-stuffing and token-spray templates never run. fuzz, intrusive, default-login,
time-delay and similar templates need the "intrusive" opt-in; POST/PUT/PATCH/DELETE and other writing methods need "state_changing".
A match is dropped when a random path next to the matched URL matches as well. Matches without such a control (answers
to POST and the like) and matches that rest on a status code or a version number are "tentative".

Traffic per target: one request for the technology fingerprint, then what each template asks for (at most 200
requests), plus one control request per match. Identical GET requests of different templates are sent once.
"""
from __future__ import annotations

import re
from collections import Counter
from fnmatch import fnmatchcase

from ...analyzers.tech_fingerprint import fingerprint, implied
from ..http import Req
from ..model import SEVERITIES
from ..nuclei.dsl import DslError
from ..nuclei.loader import Skip, Template, iter_files, load_template, read_file
from ..nuclei.runner import Exhausted, Runner, RunState, Target, TargetDown
from ..session import Param, Session, ToolResult

NAME = "templates"
HELP = "Run your local nuclei templates (HTTP subset) through the scoped client"
PARAMS = (
    Param("url", "Base URL to test", kind="list", required=True),
    Param("dir", "Your local template file or folder", local=True),
    Param("templates", "One template as YAML text", kind="text", file=True),
    Param("severity", "Only these severities (comma list)"),
    Param("tags", "Only templates with one of these tags (comma list)"),
    Param("exclude_tags", "Leave out templates with one of these tags (comma list)"),
    Param("ids", "Only these template ids (comma list, * allowed)"),
    Param("max_templates", "Most templates to run per target", kind="int", default=500),
    Param("tech_aware", "Run templates for the detected technology first", kind="bool", default=True),
)
MAX_LISTED = 300


def _csv(text) -> set:
    return {w.strip().lower() for w in (text or "").split(",") if w.strip()}


def wanted(t: Template, severity: set, tags: set, exclude: set, ids: set) -> bool:
    own = set(t.tags)
    return ((not severity or t.severity in severity) and (not tags or bool(tags & own)) and not exclude & own
            and (not ids or any(fnmatchcase(t.id.lower(), i) for i in ids)))


def refusal(t: Template, session: Session) -> str:
    """Why the session's risk settings or OOB setup rule this template out ("" = may run)."""
    if t.intrusive and not session.allows_risk("intrusive"):
        return f"needs the intrusive opt-in ({t.intrusive})"
    if t.state_changing and not session.allows_risk("state_changing"):
        return f"needs the state_changing opt-in ({t.state_changing})"
    if t.uses_oob and not session.oob.enabled:
        return "needs an out-of-band server"
    return ""


def technologies(runner: Runner, target: Target) -> set:
    """Lower-case name tokens of what the target's start page shows (``{"wordpress", "php", "nginx"}``)."""
    resp, _ = runner.fetch(Req(target.env["BaseURL"]), RunState({}))
    if not resp.ok:
        return set()
    found = implied(fingerprint(resp.headers, resp.body, url=target.url))
    return {w for t in found for w in (re.sub(r"[^a-z0-9]+", "-", t.name.lower()).strip("-"), *t.name.lower().split())}


def run(session: Session, params: dict) -> ToolResult:
    if bool(params["dir"]) == bool(params["templates"]):
        raise ValueError("give either dir (a template file or folder) or templates (YAML text)")
    severity = _csv(params["severity"])
    if severity - set(SEVERITIES):
        raise ValueError("severity must be a comma list of " + ", ".join(SEVERITIES))
    if params["max_templates"] < 1:
        raise ValueError("max_templates must be positive")
    targets = [Target(u) for u in dict.fromkeys(params["url"])]
    chosen = (severity, _csv(params["tags"]), _csv(params["exclude_tags"]), _csv(params["ids"]))

    if params["dir"]:
        root, files = iter_files(params["dir"])
        sources = ((str(p), lambda p=p: read_file(p)) for p in files)
    else:
        root, sources = None, iter([("", lambda: params["templates"])])
    reasons, listed, loaded, total, filtered = Counter(), [], [], 0, 0

    def skip(name: str, why: str) -> None:
        reasons[why] += 1
        if len(listed) < MAX_LISTED:
            listed.append({"template": name, "reason": why})

    for path, read in sources:
        if session.client.stop.is_set():
            break
        total += 1
        try:
            t = load_template(read(), path, root)
        except (Skip, OSError) as exc:
            skip(path, str(exc) if isinstance(exc, Skip) else "file cannot be read")
            continue
        if not wanted(t, *chosen):
            filtered += 1
            continue
        why = refusal(t, session)
        if why:
            skip(t.id, why)
        else:
            loaded.append(t)
    loaded.sort(key=lambda t: -SEVERITIES.index(t.severity))

    runner, ran, over, lines = Runner(session), 0, 0, []
    ended = ""
    try:
        for target in targets:
            if not session.client.allows(target.env["BaseURL"]):
                lines.append(f"not tested: {target.url} is outside the scope")
                continue
            runner.new_target()
            order = loaded
            try:
                if params["tech_aware"] and loaded:
                    tech = technologies(runner, target)
                    order = sorted(loaded, key=lambda t: not tech & set(t.tags))
                over = max(0, len(order) - params["max_templates"])
                for t in order[:params["max_templates"]]:
                    try:
                        runner.run(t, target)
                        ran += 1
                    except DslError as exc:
                        skip(t.id, str(exc)[:120])
            except TargetDown:
                lines.append(f"{target.url} stopped answering; the remaining templates were not run on it")
    except Exhausted:
        ended = "request budget used up" if session.client.remaining <= 0 else "stopped by the operator"
        lines.append(f"ended early: {ended}")

    runner.collect_oob()

    summary = [f"{total} template files: {len(loaded)} runnable, {sum(reasons.values())} skipped, {filtered} filtered out",
               f"{ran} template runs on {len(targets)} target(s), {runner.sent} requests, "
               f"{runner.cache_hits} answered from the page cache, {len(runner.findings)} matches"]
    if over:
        summary.append(f"{over} templates left out by max_templates={params['max_templates']}")
    if runner.generic:
        summary.append(f"{len(runner.generic)} matches dropped: a random path matches the same way")
    summary += [f"skipped {n}: {why}" for why, n in reasons.most_common(15)]
    if len(reasons) > 15:
        summary.append(f"... and {len(reasons) - 15} other reasons")
    data = {"files": total, "loaded": len(loaded), "filtered": filtered, "ran": ran, "requests": runner.sent,
            "cache_hits": runner.cache_hits, "left_out": over, "ended": ended, "skipped": dict(reasons.most_common()),
            "skipped_templates": listed, "generic_matches": runner.generic[:MAX_LISTED],
            "matches": [{"id": f.detail["template"], "url": f.url, "severity": f.severity, "confidence": f.confidence,
                         "extracted": f.detail["extracted"]} for f in runner.findings]}
    return ToolResult(data=data, lines=summary + lines, findings=runner.findings,
                      urls=list(dict.fromkeys(f.url for f in runner.findings)))
