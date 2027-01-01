"""The run as Markdown: what is proven, what is only a lead, what waits for the operator, what was not tested."""
from __future__ import annotations

import re
from typing import List

LABEL = {"reproduced": "proven again", "cannot_confirm": "could not be confirmed", "not_reproduced": "not seen again",
         "not_run": "not re-run"}


def _t(value, limit: int = 300) -> str:
    """Text a target may have written, as one harmless Markdown line."""
    text = " ".join(str(value).split())
    text = text if len(text) <= limit else text[:limit] + "…"
    return re.sub(r"([\\`*_{}\[\]<>|#!])", r"\\\1", text)


def _code(value, limit: int = 1500) -> str:
    text = str(value).replace("\r", "")[:limit]
    fence = "`" * (max([2, *(len(m) for m in re.findall(r"`+", text))]) + 1)
    return f"{fence}\n{text}\n{fence}"


def to_markdown(result: dict, guard: dict) -> str:
    rules, findings = guard["rules"], result["findings"]
    proven = [f for f in findings if f["proof"]["verdict"] == "reproduced"]
    gone = [f for f in findings if f["proof"]["verdict"] == "not_reproduced"]
    open_ = [f for f in findings if f not in proven and f not in gone]
    out: List[str] = ["# RAVEN hunt", ""]
    out += [f"- **Mode:** {result['mode']}", f"- **Scope:** {_t(', '.join(rules['include']), 1000)}"
            + (f" (without {_t(', '.join(rules['exclude']), 600)})" if rules["exclude"] else ""),
            f"- **Requests:** {result['requests_sent']} of at most {rules['max_requests']}, {rules['rate']:g} per second and host",
            f"- **Time:** {result['elapsed_s']:g} s" + (f", stopped early: {_t(result['stopped'])}" if result["stopped"] else ""),
            f"- **Result:** {len(proven)} proven again, {len(open_)} to check by hand, {len(gone)} not seen again", ""]
    out += ["Nothing here was submitted. Every entry is a candidate until you have confirmed its impact yourself.", ""]
    for title, rows in (("Proven again", proven), ("To check by hand", open_)):
        if not rows:
            continue
        out += [f"## {title}", ""]
        for i, f in enumerate(rows, 1):
            out += [f"### {i}. {_t(f['title'])} ({f['severity']}, {f['confidence']})", "",
                    f"- **Where:** {f['method']} {_t(f['url'], 600)}" + (f", {f['point']} `{_t(f['param'], 80)}`" if f.get("param") else ""),
                    f"- **Check:** {f['check_id']}" + (f", {f['cwe']}" if f.get("cwe") else ""),
                    f"- **Evidence:** {_t(f['evidence'], 600)}",
                    f"- **Second run:** {LABEL[f['proof']['verdict']]}" + (f": {_t(f['proof']['reason'])}" if f["proof"].get("reason") else "")]
            if f.get("remediation"):
                out.append(f"- **Fix:** {_t(f['remediation'], 500)}")
            if f.get("reproduce"):
                out += ["", _code("\n".join(f["reproduce"][:3]))]
            out.append("")
    if gone:
        out += ["## Not seen again", "", *(f"- {_t(f['title'])}: {_t(f['url'])}" for f in gone), ""]
    if result["chains"]:
        out += ["## Chains worth trying", "", "Suggestions: the links were seen separately.", ""]
        for c in result["chains"][:15]:
            out += [f"- **{_t(c['title'])}** ({c['severity_before']} to {c['severity_after']}, {c['confidence']}): {_t(c['gives'])} "
                    f"To prove it: {_t(c['prove'], 500)}"]
        out.append("")
    ran = [s for s in result["skills"] if s["ran"]]
    yours = [s for s in result["skills"] if s["mode"] != "auto" and s["because"] != ["always"]]
    if ran:
        out += [f"## Skills that ran ({len(ran)})", "", *(f"- `{s['name']}`: {', '.join(s['ran'][:10])}" for s in ran), ""]
    if yours:
        out += [f"## Skills that fit and need you ({len(yours)})", "",
                *(f"- `{s['name']}` ({', '.join(_t(b, 60) for b in s['because'][:3])}): {_t(s['description'])}" for s in yours[:40]), ""]
    if result["held"]:
        out += ["## Held for you", "", *(f"- {_t(h['title'])}: {_t(h['reason'])}" for h in result["held"][:60]), ""]
    gaps = [*result["not_tested"], *result["errors"]]
    refused = [s for s in result["steps"] if s["state"] in ("refused", "declined", "failed")]
    if gaps or refused or guard["paused"]:
        out += ["## Not tested", "", *(f"- {_t(h)}" for h in guard["paused"].values()),
                *(f"- {_t(s['title'])}: {_t(s['note'])}" for s in refused[:60]), *(f"- {_t(g)}" for g in gaps[:80]), ""]
    if rules["notes"]:
        out += ["## The program's rules, as read", "", *(f"- {_t(n, 400)}" for n in rules["notes"]), ""]
    return "\n".join(out)
