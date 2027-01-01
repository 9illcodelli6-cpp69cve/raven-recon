"""The run as Markdown: what is proven, what is only a lead, what waits for the operator, what was not tested."""
from __future__ import annotations

import re
from typing import List
from urllib.parse import urlsplit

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


def _code(lines, limit: int = 1500, plain=_plain) -> str:
    """A curl command that does not fit is left out: half of one would do something else."""
    text = "\n".join(line if len(line) <= limit else "(too long to show: see result.json)" for line in map(plain, lines))
    fence = "`" * max([3, *(len(m) + 1 for m in re.findall(r"`+", text))])
    return f"{fence}\n{text}\n{fence}"


def _short(url: str) -> str:
    """Path and query: the host is in the head of the report."""
    u = urlsplit(url)
    return (u.path or "/") + (f"?{u.query}" if u.query else "")


def serious(signal: dict) -> bool:
    """A passive signal that must not get lost among the hints about headers and caches: a leaked secret, a debug
    route, an error with internals, bulk personal data."""
    return signal.get("severity") in ("medium", "high") and (
        str(signal.get("kind", "")).startswith(("secrets.", "debug_endpoints.", "error_leak.", "pii.")) or signal.get("severity") == "high")


def _is_lead(signal: dict) -> bool:
    return str(signal.get("kind", "")).startswith("logic.")


def signal_rows(result: dict) -> tuple:
    """``(serious signals, one per kind and address; {kind: count} of the others that are at least medium)``."""
    rows, others = {}, {}
    for s in result.get("signals") or ():
        if s.get("finding"):                         # listed there
            continue
        if serious(s):
            rows.setdefault((s.get("kind"), str(s.get("url", "")).partition("?")[0], (s.get("detail") or {}).get("fingerprint")), s)
        elif s.get("severity") in ("medium", "high") and not _is_lead(s):
            others[s.get("kind")] = others.get(s.get("kind"), 0) + 1
    return list(rows.values()), dict(sorted(others.items(), key=lambda kv: -kv[1]))


def summary_lines(result: dict, limit: int = 12) -> List[str]:
    """Signals and gaps for the terminal. Whoever prints them cleans them."""
    rows, others = signal_rows(result)
    out = [f"SIGNAL   {s.get('severity', '').upper():6} {s.get('title')}  {s.get('url')}  {mask(str(s.get('evidence', '')))[:120]}"
           + (f"  ({s['again']})" if s.get("again") else "") for s in rows[:limit]]
    if len(rows) > limit:
        out.append(f"         and {len(rows) - limit} more serious signals, see the report")
    if others:
        out.append("other signals: " + ", ".join(f"{k} x{n}" for k, n in list(others.items())[:6]))
    cov = result.get("coverage") or {}
    if cov.get("pairs"):
        out.append(f"coverage: {cov['tested']} of {cov['pairs']} tests ({cov['requests']} requests x {cov['checks']} checks) really ran"
                   + (f"; most often not: {cov['gaps'][0]['why']}" if cov.get("gaps") else ""))
    ends = result.get("endpoints") or {}
    left = [f"{ends[k]} {text}" for k, text in (("never_probed_total", "never probed"), ("one_account_total", "tried as one account only")) if ends.get(k)]
    if left:
        out.append(f"endpoints: {ends['found']} found, {', '.join(left)}")
    return out


def _endpoints(found: dict, limit: int = 60) -> list:
    """Endpoints that the run knows and did not really test, and those it saw through one account's eyes only."""
    if not found.get("found"):
        return []
    line = lambda row, why: f"- {_t(row['method'], 20)} {_span(row['url'], 300)}: {_t(why)}"  # noqa: E731
    out = []
    for name, title, said, why in (
            ("never_probed", "Endpoints found but never probed", "No check of their own came to a result there. Look at them by hand.", "why"),
            ("one_account", "Endpoints tried as one account only", "Who else may read or change them was not tested.", "as")):
        rows, total = found.get(name) or [], found.get(name + "_total", 0)
        if rows:
            out += [f"## {title} ({total} of {found['found']})", "", said, "",
                    *(line(r, r[why] if why == "why" else f"only as {'your session' if r[why] == 'session' else r[why]}") for r in rows[:limit])]
            out += [f"- and {total - min(len(rows), limit)} more" + (", see result.json" if len(rows) > limit else "")] if total > min(len(rows), limit) else []
            out.append("")
    if not found.get("accounts"):
        out += ["No session was given: everything was tested as an anonymous visitor only.", ""]
    if found.get("not_kept"):
        out += [f"{found['not_kept']} more requests were found than are kept; they were not tested.", ""]
    return out


def _next_steps(steps: list, limit: int = 20) -> List[str]:
    if not steps:
        return []
    out = [f"## Next steps for you ({len(steps)})", "", "Auto did not send these. What they could show is a guess from their names, the likely most valuable first. Each command runs in Manual and "
           "may change data: use your own test accounts, and put your sessions where it says `<...>`. The commands keep to the host in `--scope`, not to your excluded paths.", ""]
    for i, s in enumerate(steps[:limit], 1):
        out += [f"### {i}. {_t(s['title'])}", "", f"- **Why it waits:** {_t(s['reason'])}"]
        out += [f"- **Could show:** {_t('; '.join(s['could_show']), 600)}"] if s.get("could_show") else []
        out += [f"- **First:** {_t(b, 400)}" for b in s.get("before") or ()] + [f"- **By hand:** {_t(b, 400)}" for b in s.get("by_hand") or ()]
        out += [f"- **Request:** {_span(s['file'], 200)}"] if s.get("file") else []
        out += ["", _code(s["commands"], plain=lambda c: clean(c, 20_000)), ""] if s.get("commands") else [""]
    return [*out, f"{len(steps) - limit} more are in result.json.", ""] if len(steps) > limit else out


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
            *([f"- **Also allowed:** GraphQL queries by POST, one at a time, never a mutation ({guard.get('graphql_queries', 0)} sent)"] if "graphql_read" in rules["allow"] else []),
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
    signals, others = signal_rows(result)
    if signals or others:
        out += ["## Signals worth a look", "", "Seen in answers in passing. No finding yet, and the values are masked.", ""]
        out += [f"- **{_t(s.get('title'))}** ({_t(s.get('severity'))}): {_span(s.get('url', ''), 300)}"
                + (f", {_t(s.get('evidence'), 200)}" if s.get("evidence") else "") + (f". {_t(s['again'])}" if s.get("again") else "")
                for s in signals[:40]]
        out += [f"- {len(signals) - 40} more like these are in result.json"] if len(signals) > 40 else []
        out += [f"- Others, medium: {_t(', '.join(f'{k} ({n})' for k, n in others.items()), 600)}"] if others else []
        out.append("")
    if leads := [s for s in result.get("signals") or () if _is_lead(s)]:
        out += ["## Business logic to try by hand", "", "The shape of these requests raises the question. A sound endpoint has the same shape, so this is no finding.", ""]
        out += [f"- **{_t(s.get('title'))}**: {_t(s.get('evidence'), 400)} {_t('; '.join((s.get('detail') or {}).get('try_by_hand') or ()), 500)}" for s in leads[:20]]
        out += [f"- {len(leads) - 20} more are in result.json"] if len(leads) > 20 else []
        out.append("")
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
    if result.get("named_hosts"):
        out += ["## Hosts taken over from answers", "", "In scope, and visited like the others: robots.txt first.", "",
                *(f"- {_span(h['origin'], 200)}: named by {_t(h['source'])}" for h in result["named_hosts"][:60]), ""]
    out += _next_steps(result.get("next_steps") or [])
    if result["held"]:
        out += ["## Held for you", "", *(f"- {_t(h['title'])}: {_t(h['reason'])}" for h in result["held"][:60]), ""]
    out += _endpoints(result.get("endpoints") or {})
    cov = result.get("coverage") or {}
    gaps = [*result["not_tested"], *result["errors"]]
    refused = [s for s in result["steps"] if s["state"] in ("refused", "declined", "failed")]
    if gaps or refused or guard["paused"] or cov.get("gaps"):
        out += ["## What was not tested", ""]
        if cov.get("pairs"):
            out += [f"{cov['tested']} of {cov['pairs']} tests really ran ({cov['requests']} requests, {cov['checks']} checks each). "
                    "No finding on the rest means nothing:", ""]
            for g in cov["gaps"][:25]:
                shown = ", ".join(_span(f"{x.partition(' ')[0]} {_short(x.partition(' ')[2])}", 120) for x in g["examples"][:3])
                out.append(f"- {g['requests']} request(s), up to {g['checks']} check(s) each: {_t(g['why'])} (e.g. {shown})")
        out += [*(f"- {_t(h)}" for h in guard["paused"].values()),
                *(f"- {_t(s['title'])}: {_t(s['note'])}" for s in refused[:60]), *(f"- {_t(g)}" for g in gaps[:80]), ""]
    if rules["notes"]:
        out += ["## The program's rules, as read", "", *(f"- {_t(n, 400)}" for n in rules["notes"]), ""]
    return "\n".join(out)
