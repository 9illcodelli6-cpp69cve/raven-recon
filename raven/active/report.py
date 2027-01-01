"""Scan output as Markdown or SARIF (JSON is ``ScanReport.to_dict``)."""
from __future__ import annotations

from .engine import ScanReport


def _line(text) -> str:
    return " ".join(str(text).split()).replace("|", "\\|").replace("<", "&lt;")


def _code(text) -> str:
    text = str(text)
    fence = "```"
    while fence in text:
        fence += "`"
    return f"{fence}\n{text}\n{fence}"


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
                f"- **Where:** {f.method} `{_line(f.url).replace('`', '%60')}`" + (f", {f.point} `{_line(f.param)}`" if f.param else ""),
                f"- **Check:** `{f.check_id}`" + (f" ({f.cwe})" if f.cwe else ""), "",
                f"**Evidence:** {_line(f.evidence)}", ""]
        if f.description:
            out += [_line(f.description), ""]
        if d["reproduce"]:
            out += ["**Reproduce:**", "", _code("\n".join(d["reproduce"])), ""]
        if f.remediation:
            out += [f"**Fix:** {_line(f.remediation)}", ""]
    if report.signals:
        out += ["## Passive review signals", "", "| Severity | Signal | Where | Seen |", "|---|---|---|---|"]
        out += [f"| {g['severity']} | {_line(g['title'])} | {_line(g['url'])[:120]} | {g['count']} |" for g in report.signals[:100]]
        out.append("")
    if report.skipped or report.errors:
        out += ["## Not tested", ""] + [f"- {_line(x)}" for x in (report.skipped + report.errors)[:100]] + [""]
    return "\n".join(out)


_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_sarif(report: ScanReport) -> dict:
    rules, results = {}, []
    for f in report.findings:
        rules.setdefault(f.check_id, {"id": f.check_id, "shortDescription": {"text": f.title},
                                      "properties": {"tags": [f.cwe] if f.cwe else []}})
        results.append({"ruleId": f.check_id, "level": _LEVEL[f.severity],
                        "message": {"text": f"{f.title} ({f.confidence}). {f.evidence}"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.url}}}],
                        "properties": {"confidence": f.confidence, "severity": f.severity, "param": f.param}})
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "RAVEN active", "rules": list(rules.values())}}, "results": results}]}
