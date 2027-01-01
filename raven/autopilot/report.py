"""The run as Markdown: what is proven, what is only a lead, what waits for the operator, what was not tested."""
from __future__ import annotations

import re
from typing import List

from ..analysis import clean
from .guard import mask

LABEL = {"reproduced": "proven again", "cannot_confirm": "could not be confirmed", "not_reproduced": "not seen again",
         "not_run": "not re-run"}


def _plain(value) -> str:
    """One line without control characters, terminal codes and text-direction tricks, secrets masked."""
    return mask(clean(" ".join(str(value).split()), 20_000))


def _cut(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit] + "…"


def _t(value, limit: int = 300) -> str:
    """Text a target may have written, as harmless Markdown: no link, image, code, heading or HTML.
    A bare address would become a link in most viewers, so its scheme is taken apart."""
    text = re.sub(r"([\\`*_{}\[\]<>|#!~&])", r"\\\1", _cut(_plain(value), limit))
    return re.sub(r"(?i)\b(https?|ftp)://|\bwww\.", lambda m: m[0].replace(":", "\\:").replace(".", "\\."), text)


def _span(value, limit: int = 600) -> str:
    """Inside a code span only the closing backtick is special."""
    return "`" + _cut(_plain(value), limit).replace("`", "%60") + "`"


def _code(lines, limit: int = 1500) -> str:
    """A curl command that does not fit is left out: half of one would do something else."""
    text = "\n".join(line if len(line) <= limit else "(too long to show: see result.json)" for line in map(_plain, lines))
    fence = "`" * max([3, *(len(m) + 1 for m in re.findall(r"`+", text))])
    return f"{fence}\n{text}\n{fence}"


def to_markdown(result: dict, guard: dict) -> str:
    rules, findings = guard["rules"], result["findings"]
    proven = [f for f in findings if f["proof"]["verdict"] == "reproduced"]
    gone = [f for f in findings if f["proof"]["verdict"] == "not_reproduced"]
    open_ = [f for f in findings if f not in proven and f not in gone]
    out: List[str] = ["# RAVEN hunt", ""]
    ended = f", {guard['mode']} at the end" if guard["mode"] != result["mode"] else ""
    out += [f"- **Mode:** {result['mode']}{ended}", f"- **Scope:** {_t(', '.join(rules['include']), 1000)}"
            + (f" (without {_t(', '.join(rules['exclude']), 600)})" if rules["exclude"] else ""),
            f"- **Requests:** {result['requests_sent']} of at most {rules['max_requests']}, {rules['rate']:g} per second in total",
            f"- **Time:** {result['elapsed_s']:g} s" + (f", stopped early: {_t(result['stopped'])}" if result["stopped"] else ""),
            f"- **Result:** {len(proven)} proven again, {len(open_)} to check by hand, {len(gone)} not seen again", ""]
    out += ["Nothing here was submitted. Every entry is a candidate until you have confirmed its impact yourself.", ""]
    for title, rows in (("Proven again", proven), ("To check by hand", open_)):
        if not rows:
            continue
        out += [f"## {title}", ""]
        for i, f in enumerate(rows, 1):
            out += [f"### {i}. {_t(f['title'])} ({_t(f['severity'])}, {_t(f['confidence'])})", "",
                    f"- **Where:** {_t(f['method'])} {_span(f['url'])}" + (f", {_t(f['point'])} {_span(f['param'], 80)}" if f.get("param") else ""),
                    f"- **Check:** {_t(f['check_id'])}" + (f", {_t(f['cwe'])}" if f.get("cwe") else ""),
                    f"- **Evidence:** {_t(f['evidence'], 600)}",
                    f"- **Second run:** {LABEL[f['proof']['verdict']]}" + (f": {_t(f['proof']['reason'])}" if f["proof"].get("reason") else "")]
            if f.get("remediation"):
                out.append(f"- **Fix:** {_t(f['remediation'], 500)}")
            if f.get("reproduce"):
                out += ["", _code(f["reproduce"][:3])]
            out.append("")
    if gone:
        out += ["## Not seen again", "", *(f"- {_t(f['title'])}: {_span(f['url'], 300)}" for f in gone), ""]
    if result["chains"]:
        out += ["## Chains worth trying", "", "Suggestions: the links were seen separately.", ""]
        for c in result["chains"][:15]:
            out += [f"- **{_t(c['title'])}** ({c['severity_before']} to {c['severity_after']}, {c['confidence']}): {_t(c['gives'])} "
                    f"To prove it: {_t(c['prove'], 500)}"]
        out.append("")
    said = [s for s in result["steps"] if s.get("output")]
    if said:
        out += ["## What the tools said", ""]
        for s in said[:40]:
            out += [f"- **{_t(s['title'])}**", *(f"  - {_t(line)}" for line in s["output"])]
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
