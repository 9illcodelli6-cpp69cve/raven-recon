"""What the tools of one agent run answered, each under an id (``obs-7``).

An HTTP exchange keeps the request as it was sent and the whole response as RAVEN received it, not only the part
shown to the model: a finding has to quote from here (``claims``). With a folder each observation is a file that
only the owner can read, so a resumed run still has its evidence; without one they stay in memory.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any, Dict, List, Optional

MAX_BODY = 2_000_000
_ID = re.compile(r"obs-(\d{1,6})")


@dataclass
class Observation:
    id: str
    tool: str
    input: str                                  # as the operator saw it
    text: str                                   # as the model saw it
    error: bool = False
    request: Optional[Dict[str, Any]] = None    # only for an HTTP exchange that got an answer
    response: Optional[Dict[str, Any]] = None
    t: float = field(default_factory=time.time)

    @property
    def digest(self) -> str:
        """Equal for equal answers: a clock in a header or the time taken does not make an answer new."""
        what = [self.text]
        if self.response:
            what = [self.response.get("status"), self.response.get("body"),
                    next((v for k, v in (self.response.get("headers") or {}).items() if k.lower() == "location"), "")]
        return hashlib.sha256(json.dumps([self.tool, *what]).encode()).hexdigest()

    def line(self) -> str:
        """One line for the overview that replaces old results. Only facts RAVEN knows, no text of the target but its URL."""
        call = " ".join(self.input.split())[:200]
        if self.response:
            result = f"HTTP {self.response.get('status')}, {len(self.response.get('body') or '')} characters"
        elif self.error or self.text.startswith(("DENIED", "HELD", "BLOCKED")):
            result = " ".join(self.text.split())[:120]
        else:
            result = f"{len(self.text)} characters"
        return f"{self.id} {self.tool} {call} -> {result}"


class ObservationLog:
    def __init__(self, folder: Optional[Path] = None):
        self._folder, self._lock = Path(folder) if folder else None, threading.Lock()
        self._kept: Dict[str, Observation] = {}
        self._lines: Dict[str, str] = {}
        self._same: Dict[str, List[str]] = {}       # request -> ids that sent exactly it
        self._next = 1
        if self._folder and self._folder.is_dir():
            for path in sorted(self._folder.glob("obs-*.json"), key=lambda p: (len(p.name), p.name)):
                seen = self._read(path)
                if seen:
                    self._index(seen)
                    self._next = max(self._next, int(_ID.fullmatch(seen.id)[1]) + 1)

    def new_id(self) -> str:
        with self._lock:
            self._next += 1
            return f"obs-{self._next - 1}"

    def add(self, seen: Observation) -> Observation:
        if seen.response and len(seen.response.get("body") or "") > MAX_BODY:
            seen.response = {**seen.response, "body": seen.response["body"][:MAX_BODY], "cut": True}
        if self._folder:
            from ..sec_ai.agent import _write_nofollow
            try:
                self._folder.mkdir(mode=0o700, parents=True, exist_ok=True)
                _write_nofollow(self._folder, seen.id + ".json", json.dumps(asdict(seen)))
            except OSError:
                self._kept[seen.id] = seen          # disk full: this process still has it
        else:
            self._kept[seen.id] = seen
        self._index(seen)
        return seen

    def _index(self, seen: Observation) -> None:
        with self._lock:
            self._lines[seen.id] = seen.line()
            if seen.request:
                self._same.setdefault(json.dumps(seen.request, sort_keys=True), []).append(seen.id)

    def _read(self, path: Path) -> Optional[Observation]:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            seen = Observation(**{f.name: raw[f.name] for f in fields(Observation)})
            return seen if seen.id == path.stem and _ID.fullmatch(seen.id) else None
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def get(self, oid: Any) -> Optional[Observation]:
        oid = str(oid or "").strip()
        if not _ID.fullmatch(oid) or oid not in self._lines:
            return None
        return self._kept.get(oid) or (self._read(self._folder / f"{oid}.json") if self._folder else None)

    def all(self) -> List[Observation]:
        with self._lock:
            ids = list(self._lines)
        return [seen for seen in map(self.get, ids) if seen]

    def repeats(self, seen: Observation) -> List[Observation]:
        """The other times exactly this request was sent."""
        ids = self._same.get(json.dumps(seen.request, sort_keys=True), [])
        return [o for o in (self.get(i) for i in ids if i != seen.id) if o]

    def lines(self) -> List[str]:
        with self._lock:
            return list(self._lines.values())

    def forget(self, keep: set) -> None:
        """Delete every observation but ``keep``: the run is over and nothing refers to the rest."""
        for oid in set(self._lines) - keep:
            self._kept.pop(oid, None)
            self._lines.pop(oid, None)
            if self._folder:
                (self._folder / f"{oid}.json").unlink(missing_ok=True)
