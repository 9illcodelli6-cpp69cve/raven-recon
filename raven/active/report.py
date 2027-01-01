"""Scan output as Markdown or SARIF (JSON is ``ScanReport.to_dict``)."""
from __future__ import annotations

import re
from urllib.parse import quote

from .engine import ScanReport

MAX_UNTESTED = 50


def _line(text) -> str:
    """Target text as plain Markdown text: no link, image (a tracking request in most viewers),
    code span, table cell or HTML."""
    return re.sub(r"([\\`*|\[\]])", r"\\\1", " ".join(str(text).split())).replace("<", "&lt;")


def _span(text) -> str:
    """Inside a code span nothing but the closing backtick is special."""
    return "`" + " ".join(str(text).split()).replace("`", "%60") + "`"


def _code(text) -> str:
    text = str(text)
    fence = "```"
    while fence in text:
        fence += "`"
    return f"{fence}\n{text}\n{fence}"


def exchange_text(exchange) -> str:
    """Head and excerpt of the answer that shows the finding, as it was recorded (redacted)."""
    from .evidence import raw_text
    try:
        return raw_text(exchange)[1]
    except (KeyError, TypeError, ValueError):
        return ""


def leads(signals: list) -> list:
    """The signals that are places to try something by hand."""
    return [s for s in signals if str(s.get("kind")).startswith("logic.")]


def lead_lines(signals: list, most: int = 8) -> list:
    rows = leads(signals)
    return [f"try by hand: {s['title']}: {s['evidence']} Start with: {(s['detail'].get('try_by_hand') or [''])[0]}"
            + (f" ({s['pages'] - 1} more addresses)" if s.get("pages", 1) > 1 else "") for s in rows[:most]] + (
        [f"try by hand: {len(rows) - most} more in the --md and --json output"] if len(rows) > most else [])


def to_markdown(report: ScanReport, title: str = "RAVEN active scan") -> str:
    s = report.to_dict()["stats"]
    out = [f"# {title}", "",
           f"{s['requests_sent']} requests, {s['targets']} targets, {s['points']} insertion points, "
           f"{len(s['checks'])} checks, {s['elapsed_s']} s." + (f" Stopped early: {_line(s['stopped'])}." if s["stopped"] else ""),
           "", "Findings are candidates. Confirm each one by hand before you report it.", ""]
    if not report.findings:
        out += ["No findings.", ""]
    for i, f in enumerate(report.findings, 1):
        d = f.to_dict()
        out += [f"## {i}. {_line(f.title)}", "",
                f"- **Severity:** {f.severity}", f"- **Confidence:** {f.confidence}",
                f"- **Where:** {_line(f.method)} {_span(f.url)}" + (f", {f.point} {_span(f.param)}" if f.param else ""),
                f"- **Check:** `{f.check_id}`" + (f" ({f.cwe})" if f.cwe else ""), "",
                f"**Evidence:** {_line(f.evidence)}", ""]
        if f.description:
            out += [_line(f.description), ""]
        if d["reproduce"]:
            out += ["**Reproduce:**", "", _code("\n".join(d["reproduce"])), ""]
        gaps = f.detail.get("not_tested")
        if isinstance(gaps, (list, tuple)) and gaps:
            out += [f"**Not covered by this finding:** {_line(' '.join(map(str, gaps[:10])))}", ""]
        answer = exchange_text(f.detail.get("exchange"))
        if answer:
            out += ["**Recorded answer:**", "", _code(answer), ""]
        if f.remediation:
            out += [f"**Fix:** {_line(f.remediation)}", ""]
    hints = leads(report.signals)
    if hints:
        out += ["## To try by hand", "", "Leads, not findings: a sound endpoint has the same shape. RAVEN has sent nothing for these.", ""]
        for s in hints[:50]:
            out += [f"- **{_line(s['title'])}** ({', '.join(_span(u) for u in s['urls'][:5])}{' ...' if s['pages'] > 5 else ''}). {_line(s['evidence'])}",
                    *(f"  - {_line(t)}" for t in s["detail"].get("try_by_hand", ()))]
        out.append("")
    if report.signals:
        out += ["## Passive review signals", "", "One row per host and place. The JSON output lists the pages.", "",
                "| Severity | Signal | Where | Pages |", "|---|---|---|---|"]
        out += [f"| {g['severity']} | {_line(g['title'])} | {_line(g['url'][:120])} | {g.get('pages', g['count'])} |" for g in report.signals[:100]]
        out.append("")
    cov = report.coverage
    if cov or report.skipped or report.errors:
        out += ["## Not tested", ""]
        if cov:
            out += [_line(cov.line()) + " Clean means: the check ran and every probe got a normal answer. It is not a proof of safety.", ""]
        notes = report.skipped + report.errors
        out += [f"- {_line(x)}" for x in notes[:100]] + ([f"- and {len(notes) - 100} more"] if len(notes) > 100 else []) + [""]
        bare = cov.summary(MAX_UNTESTED) if cov else {"untested": []}
        if bare["untested"]:
            out += ["**Endpoints without a single finished test:**", ""]
            out += [f"- {_line(u['method'])} {_span(u['endpoint'])}: {_line(u['outcome'].replace('_', ' '))}, {_line(u['reason'])}" for u in bare["untested"]]
            more = bare["endpoints_untested"] - len(bare["untested"])
            out += ([f"- and {more} more"] if more else []) + [""]
    return "\n".join(out)


_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def _plain(text) -> str:
    """SARIF viewers turn ``[text](target)`` in a message into a link."""
    return re.sub(r"([\\\[\]])", r"\\\1", str(text))


def to_sarif(report: ScanReport) -> dict:
    rules, results = {}, []
    for f in report.findings:
        rules.setdefault(f.check_id, {"id": f.check_id, "shortDescription": {"text": _plain(f.title)},
                                      "properties": {"tags": [f.cwe] if f.cwe else []}})
        results.append({"ruleId": f.check_id, "level": _LEVEL[f.severity],
                        "message": {"text": _plain(f"{f.title} ({f.confidence}). {f.evidence}")},
                        "locations": [{"physicalLocation": {"artifactLocation": {
                            "uri": quote(f.url, safe="%/:?#[]@!$&'()*+,;=-._~", errors="replace")}}}],
                        "properties": {"confidence": f.confidence, "severity": f.severity, "param": f.param}})
    notes = ([report.coverage.line()] if report.coverage else []) + report.skipped[:100] + report.errors[:100]
    ran = {"executionSuccessful": not report.stopped, "toolExecutionNotifications": [
        {"level": "note", "message": {"text": _plain(n)}} for n in notes]}
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "RAVEN active", "rules": list(rules.values())}},
                      "invocations": [ran], "results": results}]}
