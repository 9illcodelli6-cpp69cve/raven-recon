"""Check saved findings again: is it still there, was it fixed?

``content`` is the JSON of a scan (``raven-active scan --json``), a job the app saved, one proof capsule or a
list of them. Every finding of a check is run again with a fresh baseline, on its own insertion point only, and
gets one verdict: ``reproduced``, ``not_reproduced`` or ``cannot_confirm`` with the reason (``raven.active.proof``
has the rules). Findings made by tools (authz, apitest, graphql ...) have no check to run again: the exact requests
of their record are replayed with your sessions, next to the comparison requests. ``make`` sends nothing and returns
the capsules, which hold no credentials, for ``data.capsules`` to be saved and verified later.

``script`` and ``pack`` send nothing either. ``script`` writes, per finding, a stand-alone Python script and a curl
script that repeat the recorded requests (``raven.active.repro``); ``pack`` writes a redacted evidence ZIP with the
exchanges and these scripts.

Requests: per finding and round 3 plus what its check sends (1 to 25 for most, about 100 for
``exposure.files``, never more than 150 through the client and 23 raw), inside the session's budget. The defaults are 2 rounds;
a round that decides the verdict is the last one. One file: at most 500 findings.

Use files you trust: a capsule is a request that is sent with your session. The scope, the risk classes and
the rule for where session headers go apply as in a scan, and the file never adds a host to them.
"""
from __future__ import annotations

import hashlib
import os
import re
import tempfile
from pathlib import Path

from .. import repro
from ..model import SEVERITIES
from ..proof import MAX_ITEMS, MAX_ROUNDS, OTHER_REQUEST, VERDICTS, Verdict, entries, load, verify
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
    Param("script", "folder: write a stand-alone Python and curl script per finding, send nothing", local=True),
    Param("pack", "folder: write a redacted evidence ZIP per finding, send nothing", local=True),
)


def offline(params: dict) -> bool:
    """These only write files: no scope and no session needed."""
    return bool(params["make"] or params["script"] or params["pack"])


def _originals(text: str) -> dict:
    """Requests of the operator's file by method and path."""
    out: dict = {}
    for req in parse(text) if text else ():
        out.setdefault((req.method, req.url.split("?")[0]), []).append(req)
    return out


def _verify(session, item, rounds: int, originals: dict) -> Verdict:
    if item.capsule is None:
        return Verdict("cannot_confirm", item.error, {"check_id": item.label})
    if item.capsule["scope"] == "exchange":
        return verify(session, item.capsule, rounds)
    r, got = item.capsule["request"], None
    for req in originals.get((r["method"], r["url"].split("?")[0]), ())[:50] if r["omitted"] else ():
        got = verify(session, item.capsule, rounds, request=req)
        if got.reason != OTHER_REQUEST:
            return got
    return got or verify(session, item.capsule, rounds)


def _line(v: dict) -> str:
    at = v["point"] or {}
    point = f" [{at['kind']}:{at['name']}]" if at else f" [{v['param']}]" if v["param"] else ""
    return f"{v['verdict']:15} {v['severity'] or '-':9} {v['check_id']:26} {(v['url'] or '-')[:120]}{point[:80]}  {v['reason']}"


def _save(folder: Path, name: str, data: bytes, mode: int = 0o600) -> str:
    """Written beside and renamed: an existing link or a half-written file is replaced, never followed."""
    handle, temp = tempfile.mkstemp(dir=folder)
    with os.fdopen(handle, "wb") as out:
        out.write(data)
    os.chmod(temp, mode)
    os.replace(temp, folder / name)
    return str(folder / name)


def _write(params: dict, least: int) -> ToolResult:
    from ...reportkit import evidence_pack
    lines, files, count = [], [], 0
    for n, f in enumerate(entries(params["content"])[:MAX_ITEMS], 1):
        f = f if isinstance(f, dict) else {}
        cid, level = str(f.get("check_id"))[:100], f.get("severity")
        if params["ids"] and cid not in params["ids"] or level in SEVERITIES and SEVERITIES.index(level) < least:
            continue
        detail, title = f.get("detail"), str(f.get("title") or cid)
        exchange = detail.get("exchange") if isinstance(detail, dict) else f.get("exchange")
        if not isinstance(exchange, dict):
            lines.append(f"no script: {cid}: the finding holds no recorded exchange (older version, or no answer was seen)")
            continue
        digest = hashlib.sha256(repr((cid, f.get("url"), f.get("param"))).encode("utf-8", "replace")).hexdigest()[:6]
        name = f"{n:02}-{re.sub(r'[^a-z0-9_-]+', '-', cid.lower()).strip('-')[:60] or 'finding'}-{digest}"
        scripts = {}
        for end, render in ((".py", repro.python_script), (".sh", repro.curl_script)):
            try:
                scripts[name + end] = render(exchange, title)
            except ValueError as exc:
                if f"no script: {cid}: {exc}" not in lines:
                    lines.append(f"no script: {cid}: {exc}")
        count += bool(scripts)
        if params["script"]:
            folder = Path(params["script"]).expanduser()
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
            files += [_save(folder, k, v.encode(), 0o700) for k, v in scripts.items()]
        if params["pack"]:
            folder = Path(params["pack"]).expanduser()
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
            try:
                pack = evidence_pack.from_finding(f, scripts)
                files.append(_save(folder, name + ".zip", evidence_pack.build_zip(pack)))
                lines += [f"look at: {name}.zip: {c.message}" + (f" ({c.item})" if c.item else "")
                          for c in evidence_pack.preflight(pack) if c.level != "info" and not c.item.endswith(tuple(scripts))]
            except ValueError as exc:
                lines.append(f"no pack: {cid}: {exc}")
    return ToolResult(data={"files": files}, lines=[f"{len(files)} file(s) for {count} finding(s) with a script, nothing sent", *files, *lines])


def run(session: Session, params: dict) -> ToolResult:
    if not params["content"]:
        raise ValueError("content is required: a scan JSON or proof capsules")
    if params["script"] or params["pack"]:
        return _write(params, SEVERITIES.index(params["min_severity"] or "info"))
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
