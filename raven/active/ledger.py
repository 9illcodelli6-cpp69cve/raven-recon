"""Findings over several runs, for the command line: ``scan --ledger DIR`` and ``raven-active ledger DIR``.

DIR holds a RAVEN workspace database (``recon.db``), so it may be the folder of a workspace of the app: both then
share one list. The rules are in ``raven.canonical_service``: a finding is *gone* only when its check ran on the same
input and stayed silent, or ``verify`` did not reproduce it, never because a run does not mention it; a finding you
dismissed stays dismissed.
"""
from __future__ import annotations

import json
import uuid
from contextlib import contextmanager
from pathlib import Path

from ..analysis import clean


@contextmanager
def _open(folder: Path):
    from ..canonical_service import CanonicalService
    from ..store import Store
    store = Store(Path(folder).expanduser())
    try:
        wid = store.get_workspace_id() or uuid.uuid4().hex
        yield store, CanonicalService(store, wid, "command line"), wid
    finally:
        store.close()


def quiet_places(report) -> set:
    """(check, endpoint, input) where every test of the scan came to a clean end; empty without coverage data."""
    clean, rest = set(), set()
    for check, place, mark in report.coverage.rows() if getattr(report, "coverage", None) else ():
        (clean if mark.outcome == "clean" else rest).add((check, place.endpoint, place.point))
    return clean - rest


def update(folder: Path, findings: list, verdicts=(), quiet=()) -> list:
    """Enter one run. Every finding gets ``detail["ledger"]``; returns lines for the operator."""
    with _open(folder) as (_, service, _):
        count: dict = {}
        for f in findings:
            entry = service.record_active_finding(f.to_dict())
            f.detail["ledger"] = entry
            count[entry["ledger"]] = count.get(entry["ledger"], 0) + 1
        for verdict in verdicts:
            service.record_verdict(verdict)
        gone = service.record_quiet(quiet)
    words = {"back": "back after it was gone", "dismissed": "dismissed by you (not shown)"}
    lines = [", ".join(f"{n} {words.get(k, k)}" for k, n in sorted(count.items()))] if count else []
    return [f"ledger: {line}" for line in [*lines, *([f"{gone} no longer there"] if gone else [])]]


def show(folder: Path, dismiss: str = "", note: str = "") -> int:
    """Print the list with its history, or dismiss one entry for good."""
    if not (Path(folder).expanduser() / "recon.db").is_file():
        raise ValueError(f"{folder} holds no ledger: make one with scan --ledger {folder}")
    with _open(folder) as (store, service, wid):
        rows = [r for r in store.get_findings(wid, limit=100_000) if r["dedupe_key"]]
        if dismiss:
            hits = [r for r in rows if len(dismiss) >= 6 and r["id"].startswith(dismiss)]
            if len(hits) != 1:
                raise ValueError("give the id of one finding, as the list shows it")
            got = service.submit_review(hits[0]["id"], "dismissed", note=note)
            if got.get("error"):
                raise ValueError(got["error"])
            print(f"dismissed: {clean(hits[0]['title'], 200)}")
            return 0
        for r in rows:
            state = "dismissed" if r["review_status"] == "dismissed" else r["presence"]
            print(f"{r['id'][:8]}  {state:9} {r['severity']:8} seen {r['seen_count']}x, {r['created_at'][:10]} to {r['last_seen'][:10]}  "
                  f"{clean(r['title'], 120)}  {clean(json.loads(r['dedupe_key'])[2], 160)}")
            for v in store.get_verifications(r["id"], wid)[-5:]:
                print(f"          {v['timestamp'][:16]}  {v['status']}: {clean(v['note'], 200)}")
        print(f"{len(rows)} finding(s)")
    return 0
