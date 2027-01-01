"""What Claude has cost so far, and an optional limit per day that no call can pass.

One row per API call (time, kind, run id, tokens, estimated dollars, never any content) in a small SQLite file
that the app and the terminal share. Before a call its worst case is reserved, so several runs at once cannot pass
the daily limit together; afterwards the row is set to what the answer reports. A call whose end is unknown (time
out, connection lost) keeps the worst case, because it may have been billed. The SDK's own hidden retries of a
chat call are not seen here; the agent switches those off and retries itself.

With an unreadable file nothing is sent: a limit that cannot be checked counts as reached.
"""
from __future__ import annotations

import contextlib
import os
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from .client import ClaudeUnavailable

_SCHEMA = """
CREATE TABLE IF NOT EXISTS calls(id INTEGER PRIMARY KEY, t REAL NOT NULL, day TEXT NOT NULL, kind TEXT NOT NULL,
    run TEXT NOT NULL, usd REAL NOT NULL, state TEXT NOT NULL, tokens_in INTEGER DEFAULT 0, tokens_out INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS calls_day ON calls(day);
CREATE TABLE IF NOT EXISTS settings(name TEXT PRIMARY KEY, value REAL);
"""


class CapReached(ClaudeUnavailable):
    """The next call could pass the daily limit."""


class CostLedger:
    def __init__(self, data_root: Path, clock: Callable[[], float] = time.time):
        self.path, self._clock = Path(data_root) / "claude" / "costs.db", clock

    @contextlib.contextmanager
    def _db(self):
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if not self.path.exists():
                os.close(os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600))
            db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
            try:
                db.executescript(_SCHEMA)
                db.execute("BEGIN IMMEDIATE")
                yield db
                db.execute("COMMIT")
            finally:
                db.close()                   # without COMMIT this rolls back
        except (sqlite3.Error, OSError) as exc:
            raise ClaudeUnavailable(f"The cost record {self.path} cannot be used ({exc}); nothing was sent.") from exc

    def _day(self) -> str:
        return time.strftime("%Y-%m-%d", time.localtime(self._clock()))

    @staticmethod
    def _cap(db) -> Optional[float]:
        row = db.execute("SELECT value FROM settings WHERE name='daily_cap_usd'").fetchone()
        return row[0] if row else None

    def _spent(self, db, day: str) -> float:
        return db.execute("SELECT COALESCE(SUM(usd), 0) FROM calls WHERE day=?", (day,)).fetchone()[0]

    def set_cap(self, usd: Optional[float]) -> None:
        with self._db() as db:
            db.execute("DELETE FROM settings WHERE name='daily_cap_usd'")
            if usd is not None:
                db.execute("INSERT INTO settings VALUES('daily_cap_usd', ?)", (float(usd),))

    def reserve(self, kind: str, run: str, worst_usd: float) -> int:
        day = self._day()
        with self._db() as db:
            cap, spent = self._cap(db), self._spent(db, day)
            if cap is not None and spent + worst_usd > cap:
                raise CapReached(f"Daily Claude limit: ${spent:.2f} of ${cap:.2f} used today and the next call could cost "
                                 f"up to ${worst_usd:.2f}. Raise the limit in Settings → Claude or go on tomorrow.")
            return db.execute("INSERT INTO calls(t, day, kind, run, usd, state) VALUES(?,?,?,?,?,'open')",
                              (self._clock(), day, kind, run, worst_usd)).lastrowid

    def settle(self, ticket: int, usd: Optional[float], tokens_in: int = 0, tokens_out: int = 0) -> None:
        """``usd`` None: the end of the call is unknown, the worst case stays. It also stays when the file cannot be
        written now: the answer is paid for and is not thrown away for that."""
        with contextlib.suppress(ClaudeUnavailable), self._db() as db:
            if usd is None:
                db.execute("UPDATE calls SET state='unconfirmed' WHERE id=?", (ticket,))
            else:
                db.execute("UPDATE calls SET state='done', usd=?, tokens_in=?, tokens_out=? WHERE id=?",
                           (usd, tokens_in, tokens_out, ticket))

    def summary(self, days: int = 30) -> Dict[str, Any]:
        if not self.path.exists():
            return {"today_usd": 0.0, "daily_cap_usd": None, "days": []}
        with self._db() as db:
            rows = db.execute("SELECT day, kind, COUNT(*), SUM(usd) FROM calls GROUP BY day, kind ORDER BY day DESC, kind").fetchall()
            cap, today = self._cap(db), self._spent(db, self._day())
        by_day: Dict[str, Dict[str, Any]] = {}
        for day, kind, n, usd in rows:
            d = by_day.setdefault(day, {"day": day, "usd": 0.0, "calls": 0, "kinds": {}})
            d["usd"], d["calls"], d["kinds"][kind] = round(d["usd"] + usd, 4), d["calls"] + n, round(usd, 4)
        return {"today_usd": round(today, 4), "daily_cap_usd": cap, "days": list(by_day.values())[:days]}
