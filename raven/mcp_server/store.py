"""What a workspace keeps between two starts: findings and notes. Files of the operator, mode 0600, no session values."""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Iterable, List, Optional
from urllib.parse import urlsplit, urlunsplit

from ..active.model import CONFIDENCES, SEVERITIES
from ..analysis import family

MAX_FINDINGS, MAX_NOTES, MAX_FILE = 2000, 1000, 64 * 1024 * 1024
VERDICTS = ("reproduced", "cannot_confirm", "not_reproduced", "not_run")
_NOT_RUN = {"verdict": "not_run", "reason": "not proven again yet"}


def _rows(path: Path, needs: tuple) -> List[dict]:
    """A file the agent may have edited: read as data, refused when it is not what was written here."""
    if not path.exists():
        return []
    if path.stat().st_size > MAX_FILE:
        raise ValueError(f"{path} is too large")
    try:
        rows = json.loads(path.read_text(encoding="utf-8"))
        good = isinstance(rows, list) and all(isinstance(r, dict) and all(isinstance(r.get(k), str) for k in needs) for r in rows)
    except (ValueError, RecursionError):
        good = False
    if not good:
        raise ValueError(f"{path} is damaged: move it away to start with an empty one")
    return rows


def _write(path: Path, rows: list) -> None:
    new = path.with_suffix(".new")
    new.unlink(missing_ok=True)
    with os.fdopen(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as fh:
        json.dump(rows, fh, ensure_ascii=True, default=str)
    os.replace(new, path)


def _rank(row: dict) -> tuple:
    return -SEVERITIES.index(row["severity"]), -CONFIDENCES.index(row["confidence"]), row["check_id"], row["url"]


class Store:
    """Takes only text that ``Host.hide`` has cleaned."""

    def __init__(self, folder: Path):
        self._findings, self._notes = folder / "findings.json", folder / "notes.json"
        self._lock = threading.Lock()
        self.rows = {r["id"]: r for r in _rows(self._findings, ("id", "check_id", "url", "title", "severity", "confidence"))
                     if r["severity"] in SEVERITIES and r["confidence"] in CONFIDENCES and isinstance(r.get("proof"), dict)}
        self.notes = _rows(self._notes, ("text",))

    @staticmethod
    def id_of(row: dict) -> str:
        """The same for the same check, endpoint family and input, in every run."""
        u = urlsplit(row["url"])
        base = family(urlunsplit((u.scheme, u.netloc, u.path, "", "")))
        return "f" + hashlib.sha256(json.dumps([row["check_id"], base, row.get("point"), row.get("param")]).encode()).hexdigest()[:10]

    def add(self, rows: Iterable[dict]) -> List[str]:
        """The best proven version of each finding stays; a verdict of a second run replaces an older one."""
        ids = []
        with self._lock:
            before = json.dumps(list(self.rows.values()), default=str)
            for row in rows:
                row["id"] = fid = self.id_of(row)
                proof = row.get("proof") or _NOT_RUN
                old = self.rows.get(fid)
                if old is None and len(self.rows) >= MAX_FINDINGS:
                    continue
                if old is not None:
                    proof = proof if proof["verdict"] != "not_run" else old["proof"]
                    row = old if _rank(old)[:2] < _rank(row)[:2] else row
                self.rows[fid] = {**row, "proof": proof}
                ids.append(fid)
            if json.dumps(list(self.rows.values()), default=str) != before:
                _write(self._findings, list(self.rows.values()))
        return list(dict.fromkeys(ids))

    def proven(self, fid: str, verdict: dict) -> None:
        with self._lock:
            self.rows[fid]["proof"] = verdict
            _write(self._findings, list(self.rows.values()))

    def find(self, least: str = "info", contains: str = "", verdict: str = "") -> List[dict]:
        want = contains.lower()
        with self._lock:
            rows = sorted(self.rows.values(), key=_rank)
        return [r for r in rows if SEVERITIES.index(r["severity"]) >= SEVERITIES.index(least)
                and want in f"{r['check_id']} {r['title']} {r['url']} {r.get('param', '')}".lower()
                and (not verdict or r["proof"].get("verdict") == verdict)]

    def get(self, fid: str) -> Optional[dict]:
        return self.rows.get(fid)

    def note(self, text: str, url: str = "") -> int:
        with self._lock:
            if len(self.notes) >= MAX_NOTES:
                raise ValueError(f"the workspace already holds {MAX_NOTES} notes")
            self.notes.append({"at": time.strftime("%Y-%m-%d %H:%M", time.gmtime()), "url": url, "text": text})
            _write(self._notes, self.notes)
            return len(self.notes)
