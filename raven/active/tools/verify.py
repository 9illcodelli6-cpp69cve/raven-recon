"""Check saved findings again: is it still there, was it fixed?

``content`` is the JSON of a scan (``raven-active scan --json``), a job the app saved, one proof capsule or a
list of them. Every finding of a check is run again with a fresh baseline, on its own insertion point only, and
gets one verdict: ``reproduced``, ``not_reproduced`` or ``cannot_confirm`` with the reason (``raven.active.proof``
has the rules). Findings made by tools are listed, not run. ``make`` sends nothing and returns the capsules,
which hold no credentials, for ``data.capsules`` to be saved and verified later.

Requests: per finding and round 3 plus what its check sends (1 to 25 for most, about 100 for
``exposure.files``, never more than 150 through the client and 23 raw), inside the session's budget. The defaults are 2 rounds;
a round that decides the verdict is the last one. One file: at most 500 findings.

Use files you trust: a capsule is a request that is sent with your session. The scope, the risk classes and
the rule for where session headers go apply as in a scan, and the file never adds a host to them.
"""
from __future__ import annotations

from ..model import SEVERITIES
from ..proof import MAX_ITEMS, MAX_ROUNDS, OTHER_REQUEST, VERDICTS, Verdict, load, verify
from ..seeds import parse
from ..session import Param, Session, ToolResult

NAME = "verify"
HELP = "check saved findings or proof capsules again: still there, fixed, or not decidable"
# Not marked as required: the hosts in a required file would count as named by the operator and get the session.
PARAMS = (
    Param("content", "scan JSON or proof capsule(s); required", kind="text", file=True),
    Param("ids", "only these check ids", kind="list"),
    Param("min_severity", "leave out findings below this severity", kind="choice", choices=SEVERITIES),
    Param("rounds", f"independent runs per finding (1 to {MAX_ROUNDS})", kind="int", default=2),
    Param("requests", "file with the original requests (HAR, Burp, curl ...) for findings whose request held a secret",
          kind="text", file=True),
    Param("make", "only make the capsules, send nothing", kind="bool", default=False),
)


def _originals(text: str) -> dict:
    """Requests of the operator's file by method and path."""
    out: dict = {}
    for req in parse(text) if text else ():
        out.setdefault((req.method, req.url.split("?")[0]), []).append(req)
    return out


def _verify(session, item, rounds: int, originals: dict) -> Verdict:
    if item.capsule is None:
        return Verdict("cannot_confirm", item.error, {"check_id": item.label})
    r, got = item.capsule["request"], None
    for req in originals.get((r["method"], r["url"].split("?")[0]), ())[:50] if r["omitted"] else ():
        got = verify(session, item.capsule, rounds, request=req)
        if got.reason != OTHER_REQUEST:
            return got
    return got or verify(session, item.capsule, rounds)


def _line(v: dict) -> str:
    point = f" [{v['point']['kind']}:{v['point']['name']}]" if v["point"] else f" [{v['param']}]" if v["param"] else ""
    return f"{v['verdict']:15} {v['severity'] or '-':9} {v['check_id']:26} {(v['url'] or '-')[:120]}{point[:80]}  {v['reason']}"


def run(session: Session, params: dict) -> ToolResult:
    if not params["content"]:
        raise ValueError("content is required: a scan JSON or proof capsules")
    if not 1 <= params["rounds"] <= MAX_ROUNDS:
        raise ValueError(f"rounds must be 1 to {MAX_ROUNDS}")
    items, left_out = load(params["content"])
    least = SEVERITIES.index(params["min_severity"] or "info")
    wanted = [i for i in items if (not params["ids"] or i.label in params["ids"])
              and (i.capsule is None or SEVERITIES.index(i.capsule["severity"]) >= least)]
    notes = [f"only the first {MAX_ITEMS} entries were read, {left_out} were left out"] if left_out else []
    if len(wanted) < len(items):
        notes.append(f"{len(items) - len(wanted)} finding(s) not selected")
    if params["make"]:
        made = [i.capsule for i in wanted if i.capsule]
        return ToolResult(data={"capsules": made}, lines=[
            f"{len(made)} capsule(s) made, nothing sent", *(f"no capsule: {i.label}: {i.error}" for i in wanted if not i.capsule), *notes])

    originals, verdicts = _originals(params["requests"]), []

    def result() -> ToolResult:
        rows = [v.to_dict() for v in verdicts]
        count = {k: sum(r["verdict"] == k for r in rows) for k in VERDICTS}
        waiting = len(wanted) - len(rows)
        tail = [f"{count['reproduced']} reproduced, {count['not_reproduced']} not reproduced, "
                f"{count['cannot_confirm']} cannot be confirmed" + (f", {waiting} not run" if waiting else "")
                + f"; {sum(r['requests'] for r in rows)} requests, {params['rounds']} round(s) each at most"]
        return ToolResult(data={"verdicts": rows, "summary": {**count, "not_run": waiting}}, lines=[*map(_line, rows), *tail, *notes],
                          findings=[v.finding for v in verdicts if v.finding])

    session.partial = result
    for item in wanted:
        verdicts.append(_verify(session, item, params["rounds"], originals))
        session.log(_line(verdicts[-1].to_dict()))
    return result()
