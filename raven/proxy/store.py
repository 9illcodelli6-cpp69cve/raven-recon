"""The record: one SQLite file per workspace, written by one background thread.

``submit`` never waits. Captured bytes count against one memory limit; when the disk cannot keep up,
bodies are left out first and the row says so, and what had to be dropped completely is counted.
Before anything is written, ``mask.Vault`` replaces credentials. A value recognised as a credential
only later (a token first seen in an unnamed place) is then also replaced in the rows already stored.
A compressed body that cannot be unpacked is not stored, because it cannot be checked.

Search uses an FTS5 trigram index (any text of three or more characters). Each distinct body is
indexed once, large ones when there is nothing else to do; what is not indexed yet, and everything on
an old SQLite, is scanned, so answers are complete either way.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import queue
import re
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Optional
from urllib.parse import parse_qsl, quote, unquote, urlsplit

from .ca import create_private, private_file
from .mask import _MASK, Vault
from .wire import decode, values

MEMORY = 256 * 1024 * 1024              # captured bytes not yet written
HEADS = 64 * 1024 * 1024                # the same for heads, so that bodies go first
QUEUE = 10_000
INDEX_NOW = 256 * 1024                  # larger bodies are indexed when there is nothing to record
UNPACKED = 4                            # an unpacked body may be this many times the body limit
KEEP_DAYS, KEEP_BYTES = 14, 2 * 1024 ** 3
MAX_SEEDS = 2000
_MEDIA = re.compile(r"(?:image/(?!svg)|font/|audio/|video/|application/(?:font|x-font|vnd\.ms-fontobject))", re.I)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS exchanges(
  id INTEGER PRIMARY KEY AUTOINCREMENT, started REAL NOT NULL, label TEXT NOT NULL, method TEXT NOT NULL,
  scheme TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL, url TEXT NOT NULL, status INTEGER NOT NULL,
  mime TEXT NOT NULL, req_head TEXT NOT NULL, resp_head TEXT NOT NULL, req_body INTEGER, resp_body INTEGER,
  req_len INTEGER NOT NULL, resp_len INTEGER NOT NULL, req_sha TEXT NOT NULL, resp_sha TEXT NOT NULL,
  ms INTEGER NOT NULL, truncated INTEGER NOT NULL, notes TEXT NOT NULL, error TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS by_host ON exchanges(host, id);
CREATE INDEX IF NOT EXISTS by_request_body ON exchanges(req_body);
CREATE INDEX IF NOT EXISTS by_response_body ON exchanges(resp_body);
CREATE TABLE IF NOT EXISTS bodies(id INTEGER PRIMARY KEY AUTOINCREMENT, sha TEXT UNIQUE NOT NULL, data BLOB NOT NULL, indexed INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS not_indexed ON bodies(id) WHERE indexed = 0;
CREATE TABLE IF NOT EXISTS messages(
  exchange INTEGER NOT NULL, seq INTEGER NOT NULL, ts REAL NOT NULL, direction TEXT NOT NULL, kind TEXT NOT NULL,
  size INTEGER NOT NULL, payload BLOB NOT NULL, PRIMARY KEY(exchange, seq)) WITHOUT ROWID;
"""
_INDEX = """
CREATE VIRTUAL TABLE IF NOT EXISTS find_head USING fts5(text, tokenize='trigram', content='', contentless_delete=1);
CREATE VIRTUAL TABLE IF NOT EXISTS find_body USING fts5(text, tokenize='trigram', content='', contentless_delete=1);
"""


@dataclass
class Exchange:
    """One request with its answer, as captured. Unmasked: lives in memory only."""

    label: str
    scheme: str
    host: str
    port: int
    method: str = ""
    target: str = "/"
    started: float = field(default_factory=time.time)
    request: list = field(default_factory=list)      # header pairs as sent to the target
    response: list = field(default_factory=list)     # header pairs as received
    version: str = "HTTP/1.1"
    status: int = 0
    reason: str = ""
    req_body: Optional["Tee"] = None
    resp_body: Optional["Tee"] = None
    ms: int = 0
    notes: list = field(default_factory=list)
    error: str = ""
    id: int = 0                                      # given by the writer
    held: int = 0                                    # bytes of its heads that count against the limit

    @property
    def origin(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        default = 443 if self.scheme == "https" else 80
        return f"{self.scheme}://{host}" + ("" if self.port == default else f":{self.port}")


@dataclass
class _Message:
    exchange: Exchange
    seq: int
    ts: float
    direction: str
    kind: str
    size: int
    payload: bytes


class Tee:
    """Keeps the first ``cap`` bytes of a body and the length and SHA-256 of all of it."""

    def __init__(self, store: "TrafficStore", cap: int):
        self._store, self._cap = store, cap
        self.data, self.size, self._hash = bytearray(), 0, hashlib.sha256()
        self.short = ""                              # why bytes are missing
        self.complete = False

    def feed(self, piece: bytes) -> None:
        self.size += len(piece)
        self._hash.update(piece)
        room = self._cap - len(self.data)
        if self.short or not room:
            self.short = self.short or f"only the first {self._cap} bytes are kept"
            return
        part = piece[:room]
        if not self._store.reserve(len(part)):
            self.short = "the rest was not kept: recording is behind"
            return
        self.data += part
        if len(part) < len(piece):
            self.short = f"only the first {self._cap} bytes are kept"

    def sha256(self) -> str:
        return self._hash.hexdigest()

    def release(self) -> None:
        self._store.release(len(self.data))
        self.data = bytearray()


def _has(haystack, needle: str) -> int:
    text = haystack if isinstance(haystack, str) else bytes(haystack or b"").decode("utf-8", "replace")
    return int(needle in text.lower())


class TrafficStore:
    """``writer=True`` starts the recording thread. Without it the file must exist and is only read
    or trimmed. Methods that read are for the thread that made the object."""

    def __init__(self, folder: Path, *, writer: bool = False, cap: int = 2 * 1024 * 1024,
                 log: Callable[[str], None] = lambda text: None, index: bool = True):
        self.path, self.cap, self._log = Path(folder) / "traffic.db", cap, log
        self.vault = Vault()
        self.stats = {"recorded": 0, "messages": 0, "bodies_cut": 0, "lost": 0}
        if writer and not self.path.exists():
            with contextlib.suppress(FileExistsError):       # a second proxy of this workspace was faster
                create_private(self.path, b"")
        if not self.path.exists():
            raise ValueError(f"no record in {folder}: nothing was browsed there yet")
        private_file(self.path)
        self._index = index
        self.db = self._open()
        self._used, self._heads_used, self._pending, self._lock = 0, 0, 0, threading.Lock()
        self._queue: queue.Queue = queue.Queue(QUEUE)
        # Opened here, so that a database that cannot be written stops the start and not the recording.
        self._thread = threading.Thread(target=self._write, args=(self._open(),), name="raven-proxy-store", daemon=True) if writer else None
        if self._thread:
            self._thread.start()

    def _open(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=15, isolation_level=None, check_same_thread=False)
        db.row_factory = sqlite3.Row
        db.create_function("has", 2, _has, deterministic=True)
        for pragma in ("journal_mode=WAL", "synchronous=NORMAL", "secure_delete=ON", "trusted_schema=OFF"):
            db.execute("PRAGMA " + pragma)
        db.executescript(_SCHEMA)
        if self._index:
            try:
                db.executescript(_INDEX)
            except sqlite3.OperationalError:         # SQLite before 3.43 or without FTS5: everything is scanned
                self._index = False
        return db

    # ── taking in (any thread, never waits) ──────────────────────────────────

    def reserve(self, size: int) -> bool:
        with self._lock:
            if self._used + size > MEMORY:
                return False
            self._used += size
            return True

    def release(self, size: int) -> None:
        with self._lock:
            self._used -= size

    def tee(self) -> Tee:
        return Tee(self, self.cap)

    def submit(self, ex: Exchange) -> None:
        tees = [t for t in (ex.req_body, ex.resp_body) if t]
        ex.held = sum(len(k) + len(v) + 200 for k, v in (*ex.request, *ex.response)) + len(ex.target)
        with self._lock:
            full = self._heads_used + ex.held > HEADS
            self._heads_used += 0 if full else ex.held
        if not full:
            return self._put(ex, tees)
        for tee in tees:
            tee.release()
        self._count("lost")

    def _let_go(self, ex: Exchange) -> None:
        with self._lock:
            self._heads_used -= ex.held
        ex.held = 0

    def message(self, ex: Exchange, seq: int, direction: str, kind: str, size: int, payload: bytes) -> None:
        if not self.reserve(len(payload)):
            payload, kind = b"", kind + " (not kept)"
        self._put(_Message(ex, seq, time.time(), direction, kind, size, payload), [])

    def _put(self, item, tees) -> None:
        with self._lock:
            self._pending += 1
        try:
            self._queue.put_nowait(item)
        except queue.Full:
            self._done(1)
            for tee in tees:
                tee.release()
            if isinstance(item, _Message):
                self.release(len(item.payload))
            else:
                self._let_go(item)
            self._count("lost")

    def _done(self, count: int) -> None:
        with self._lock:
            self._pending -= count

    def _count(self, name: str, by: int = 1) -> None:
        with self._lock:
            self.stats[name] += by

    # ── writing (one thread) ─────────────────────────────────────────────────

    def _write(self, db) -> None:
        self._first = tuple(db.execute(f"SELECT ifnull(max(id), 0) FROM {t}").fetchone()[0] for t in ("exchanges", "bodies"))
        self._rewritten = done = False
        while not done:
            try:
                batch = [self._queue.get(timeout=0.3)]
            except queue.Empty:
                self._quiet(db)
                continue
            with contextlib.suppress(queue.Empty):
                while len(batch) < 64:
                    batch.append(self._queue.get_nowait())
            done = None in batch
            self._save(db, [item for item in batch if item is not None])
        self._index_bodies(db, time.monotonic() + 10)
        with contextlib.suppress(sqlite3.Error):
            if self._rewritten:
                self._purge(db)
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        db.close()

    def _purge(self, db) -> None:
        """A contentless index keeps the words of deleted rows until it is merged."""
        for name in ("find_head", "find_body") if self._index else ():
            db.execute(f"INSERT INTO {name}({name}) VALUES('optimize')")

    def _quiet(self, db) -> None:
        """Nothing to record: index a few bodies, looking at the queue in between."""
        self._index_bodies(db, time.monotonic() + 1, lambda: not self._queue.empty())

    def _save(self, db, batch: list) -> None:
        try:
            db.execute("BEGIN IMMEDIATE")
            for item in batch:
                db.execute("SAVEPOINT item")
                try:
                    self._message(db, item) if isinstance(item, _Message) else self._exchange(db, item)
                except sqlite3.Error:
                    raise
                except Exception as exc:             # odd data must cost one row, not the recording
                    db.execute("ROLLBACK TO item")
                    self._count("lost")
                    self._log(f"one exchange was not recorded ({type(exc).__name__})")
                db.execute("RELEASE item")
            self._clean_up(db)
            db.execute("COMMIT")
        except Exception as exc:
            self._count("lost", len(batch))
            self._log(f"WARNING: {len(batch)} exchanges were not recorded: {exc}")
            with contextlib.suppress(sqlite3.Error):
                db.execute("ROLLBACK")
        finally:
            for item in batch:
                if isinstance(item, _Message):
                    self.release(len(item.payload))
                else:
                    self._let_go(item)
                    for tee in filter(None, (item.req_body, item.resp_body)):
                        tee.release()
            self._done(len(batch))

    def _readable(self, ex: Exchange, tee: Optional[Tee], pairs: list, what: str) -> tuple:
        """``(text as latin-1 or None, notes)`` of a captured body, unpacked."""
        if tee is None or not tee.size:
            return None, []
        notes = [f"{what} body: {tee.short}"] if tee.short else []
        mime = (values(pairs, "content-type") or [""])[0]
        if _MEDIA.match(mime) and what == "answer":
            return None, [f"{what} body: media, only length and hash are kept"]
        data, note = decode(",".join(values(pairs, "content-encoding")), bytes(tee.data), UNPACKED * self.cap)
        if data is None:
            return None, [f"{what} body: not kept, {note}, so it cannot be checked for credentials"]
        charset = re.search(r"charset=\"?(utf-?16\w{0,3}|utf-?32\w{0,3})", mime, re.I)
        if charset or data[:2] in (b"\xff\xfe", b"\xfe\xff"):
            with contextlib.suppress(UnicodeError, LookupError):
                data = data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else charset[1]).encode("utf-8", "replace")
        return data.decode("latin-1"), notes + ([f"{what} body: {note}"] if note else [])

    def _exchange(self, db, ex: Exchange) -> None:
        vault, host = self.vault, ex.host
        notes = list(ex.notes)
        bodies = []
        for tee, pairs, what in ((ex.req_body, ex.request, "request"), (ex.resp_body, ex.response, "answer")):
            text, more = self._readable(ex, tee, pairs, what)
            notes += more
            mime = (values(pairs, "content-type") or [""])[0].split(";")[0].strip().lower()
            bodies.append((text, mime, what))
        with vault.sent():
            url = vault.url(ex.origin + ex.target, host)
            request = vault.headers(ex.request, host, answer=False)
            texts = [None if (t := bodies[0][0]) is None else vault.body(t, bodies[0][1], host, answer=False)]
        response = vault.headers(ex.response, host, answer=True)
        texts.append(None if (t := bodies[1][0]) is None else vault.body(t, bodies[1][1], host, answer=True))
        # A second pass: a value named in one part of the exchange may stand unnamed in another.
        first = f"{ex.method} {vault.known(vault.url(ex.target, host))} {ex.version}"
        heads = ["\r\n".join([line, *(f"{k}: {v}" for k, v in pairs)]) if line else ""
                 for line, pairs in ((first, request), (f"{ex.version} {ex.status} {ex.reason}" if ex.status else "", response))]
        url, heads = vault.known(url), [vault.known(h) for h in heads]
        row = []
        for (original, _, _), text, tee in zip(bodies, texts, (ex.req_body, ex.resp_body)):
            size, sha, ref = (tee.size, tee.sha256(), None) if tee and tee.size else (0, "", None)
            if text is not None:
                text = vault.known(text)
                if text != original:
                    sha = vault.digest(sha)
                ref = self._body(db, text.encode("latin-1", "replace"))
            row += [ref, size, sha]
        cut = any(t is not None and (t.short or not t.complete) for t in (ex.req_body, ex.resp_body))
        if cut:
            self._count("bodies_cut")
        ex.id = db.execute(
            "INSERT INTO exchanges(started,label,method,scheme,host,port,url,status,mime,req_head,resp_head,req_body,req_len,req_sha,"
            "resp_body,resp_len,resp_sha,ms,truncated,notes,error) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (ex.started, ex.label, ex.method, ex.scheme, host, ex.port, _utf8(url), ex.status, bodies[1][1][:200], *map(_utf8, heads),
             *row, ex.ms, int(cut), json.dumps(notes), vault.known(ex.error)[:500])).lastrowid
        if self._index:
            db.execute("INSERT INTO find_head(rowid, text) VALUES(?,?)", (ex.id, _utf8("\n".join((url, *heads)))))
        self._count("recorded")

    def _message(self, db, m: _Message) -> None:
        if not m.exchange.id:
            raise ValueError("its handshake was not recorded")
        text = m.payload.decode("latin-1")
        if m.kind == "text":
            with self.vault.sent(m.direction != "in"):
                text = self.vault.body(text, "", m.exchange.host, answer=m.direction == "in")
        db.execute("INSERT OR IGNORE INTO messages VALUES(?,?,?,?,?,?,?)",
                   (m.exchange.id, m.seq, m.ts, m.direction, m.kind, m.size, self.vault.known(text).encode("latin-1", "replace")))
        self._count("messages")

    def _body(self, db, data: bytes) -> int:
        sha = hashlib.sha256(data).hexdigest()
        new = db.execute("INSERT OR IGNORE INTO bodies(sha, data) VALUES(?,?)", (sha, data)).rowcount
        i = db.execute("SELECT id FROM bodies WHERE sha=?", (sha,)).fetchone()[0]
        if new and len(data) <= INDEX_NOW:
            self._index_body(db, i, data)
        return i

    def _index_body(self, db, i: int, data: bytes) -> None:
        if self._index:
            db.execute("INSERT OR REPLACE INTO find_body(rowid, text) VALUES(?,?)", (i, data.decode("utf-8", "replace")))
            db.execute("UPDATE bodies SET indexed=1 WHERE id=?", (i,))

    def _clean_up(self, db) -> None:
        """Replace values that turned out to be credentials in what this run has already stored."""
        known = self.vault.known
        for value in self.vault.news():
            exact, needle = value.encode("latin-1", "replace"), _utf8(value).lower()
            for row in db.execute(f"SELECT id, url, req_head, resp_head FROM exchanges WHERE id>? AND id IN ({self._heads(needle)})",
                                  (self._first[0], *self._args(needle))).fetchall():
                old = [row["url"], row["req_head"], row["resp_head"]]
                new = [known(text) for text in old]
                if new != old:
                    self._rewritten = True
                    db.execute("UPDATE exchanges SET url=?, req_head=?, resp_head=? WHERE id=?", (*new, row["id"]))
                    if self._index:
                        db.execute("DELETE FROM find_head WHERE rowid=?", (row["id"],))
                        db.execute("INSERT INTO find_head(rowid, text) VALUES(?,?)", (row["id"], "\n".join(new)))
            scan = "SELECT id FROM bodies WHERE id>? AND indexed=0 AND instr(data, ?)" if self._index else \
                "SELECT id FROM bodies WHERE id>? AND instr(data, ?)"
            ids = {r[0] for r in db.execute(scan, (self._first[1], exact))}
            if self._index:
                ids |= {r[0] for r in db.execute("SELECT rowid FROM find_body WHERE find_body MATCH ?", self._args(needle))}
            for i in ids:
                self._rewrite(db, i)
            for row in db.execute("SELECT exchange, seq, payload FROM messages WHERE exchange>? AND instr(payload, ?)",
                                  (self._first[0], exact)).fetchall():
                new = known(bytes(row["payload"]).decode("latin-1")).encode("latin-1", "replace")
                db.execute("UPDATE messages SET payload=? WHERE exchange=? AND seq=?", (new, row["exchange"], row["seq"]))

    def _rewrite(self, db, i: int) -> None:
        """Store body ``i`` again without the credentials known by now."""
        row = db.execute("SELECT data FROM bodies WHERE id=?", (i,)).fetchone()
        old = bytes(row["data"]).decode("latin-1") if row else ""
        new = self.vault.known(old)
        if new == old:
            return
        self._rewritten = True
        other = self._body(db, new.encode("latin-1", "replace"))
        for side in ("req", "resp"):
            for ex in db.execute(f"SELECT id, {side}_sha FROM exchanges WHERE {side}_body=?", (i,)).fetchall():
                sha = ex[1] if ex[1].startswith("keyed:") else self.vault.digest(ex[1])
                db.execute(f"UPDATE exchanges SET {side}_body=?, {side}_sha=? WHERE id=?", (other, sha, ex["id"]))
        self._drop_bodies(db, [i])

    def _drop_bodies(self, db, ids: Iterable[int]) -> None:
        for i in ids:
            db.execute("DELETE FROM bodies WHERE id=?", (i,))
            if self._index:
                db.execute("DELETE FROM find_body WHERE rowid=?", (i,))

    def _index_bodies(self, db, until: float, enough: Callable[[], bool] = lambda: False) -> None:
        while self._index and time.monotonic() < until and not enough():
            try:
                row = db.execute("SELECT id, data FROM bodies WHERE indexed=0 LIMIT 1").fetchone()
                if row is None:
                    return
                db.execute("BEGIN IMMEDIATE")
                self._index_body(db, row["id"], bytes(row["data"]))
                db.execute("COMMIT")
            except sqlite3.Error:
                with contextlib.suppress(sqlite3.Error):
                    db.execute("ROLLBACK")
                return

    def flush(self, seconds: float = 10) -> None:
        """Wait until what was submitted is written."""
        end = time.monotonic() + seconds
        while self._pending and time.monotonic() < end:
            time.sleep(0.005)

    def close(self) -> None:
        if self._thread and self._thread.is_alive():
            self._queue.put(None)
            self._thread.join(60)
            with self._lock:                         # what came after the end, or was not reached in a minute
                self.stats["lost"] += self._pending
                self._pending = 0
        self.db.close()

    # ── reading ──────────────────────────────────────────────────────────────

    def _heads(self, needle: str) -> str:
        """SQL for the ids of exchanges whose URL or heads may contain the needle."""
        return "SELECT rowid FROM find_head WHERE find_head MATCH ?" if self._index and len(needle) > 2 else \
            "SELECT id FROM exchanges WHERE has(url || char(10) || req_head || char(10) || resp_head, ?)"

    def _bodies(self, needle: str) -> str:
        if self._index and len(needle) > 2:
            return "SELECT rowid FROM find_body WHERE find_body MATCH ? UNION SELECT id FROM bodies WHERE indexed=0 AND has(data, ?)"
        return "SELECT id FROM bodies WHERE has(data, ?) OR has(data, ?)"

    def _args(self, needle: str, count: int = 1) -> tuple:
        quoted = '"' + needle.replace('"', '""') + '"' if self._index and len(needle) > 2 else needle
        return (quoted,) if count == 1 else (quoted, needle)

    def search(self, text: str, *, host: str = "", label: str = "", limit: int = 50) -> list:
        """Newest exchanges that contain ``text`` (any case): rows with ``found`` naming the parts."""
        needle = text.lower()
        if not needle.strip():
            raise ValueError("give a text to search for")
        bodies = {r[0] for r in self.db.execute(self._bodies(needle), self._args(needle, 2))}
        places: dict = {}
        for (i,) in self.db.execute(self._heads(needle), self._args(needle)):
            places.setdefault(i, []).append("head")
        marks = ",".join("?" * 500)
        ids = sorted(bodies)
        for start in range(0, len(ids), 500):
            part = ids[start:start + 500]
            part += [-1] * (500 - len(part))
            for side, name in (("req_body", "request body"), ("resp_body", "answer body")):
                for (i,) in self.db.execute(f"SELECT id FROM exchanges WHERE {side} IN ({marks})", part):
                    places.setdefault(i, []).append(name)
        for (i,) in self.db.execute("SELECT DISTINCT exchange FROM messages WHERE has(payload, ?)", (needle,)):
            places.setdefault(i, []).append("WebSocket message")
        out = []
        for i in sorted(places, reverse=True):
            row = self.row(i)
            if row and (not host or row["host"] == host) and (not label or row["label"] == label):
                out.append({**row, "found": places[i]})
                if len(out) >= limit:
                    break
        return out

    def row(self, i: int) -> Optional[dict]:
        got = self.db.execute("SELECT id,started,label,method,host,url,status,mime,req_len,resp_len,ms,truncated,error FROM exchanges "
                              "WHERE id=?", (i,)).fetchone()
        return dict(got) if got else None

    def get(self, i: int) -> Optional[dict]:
        """Everything about one exchange; bodies as bytes."""
        got = self.db.execute("SELECT e.*, a.data AS req_data, b.data AS resp_data FROM exchanges e LEFT JOIN bodies a ON a.id=e.req_body "
                              "LEFT JOIN bodies b ON b.id=e.resp_body WHERE e.id=?", (i,)).fetchone()
        if got is None:
            return None
        out = dict(got)
        out["notes"] = json.loads(out["notes"])
        out["messages"] = [dict(m) for m in self.db.execute("SELECT seq,ts,direction,kind,size,payload FROM messages WHERE exchange=? "
                                                            "ORDER BY seq", (i,))]
        return out

    def recent(self, *, host: str = "", label: str = "", limit: int = 50) -> list:
        ids = self.db.execute("SELECT id FROM exchanges WHERE (:host='' OR host=:host) AND (:label='' OR label=:label) ORDER BY id DESC LIMIT :most",
                              {"host": host, "label": label, "most": limit}).fetchall()
        return [self.row(r[0]) for r in ids]

    def hosts(self) -> list:
        return [dict(r) for r in self.db.execute("SELECT host, label, count(*) AS exchanges, max(started) AS last FROM exchanges "
                                                 "GROUP BY host, label ORDER BY exchanges DESC")]

    def trace(self, value: str, *, host: str = "", limit: int = 40) -> dict:
        """Where ``value`` came from: in time order, each exchange that carries it as a whole value,
        and whether the server showed it before the browser first sent it."""
        value = value.strip()
        if len(value) < 3:
            raise ValueError("a value to trace needs at least 3 characters")
        forms = {value, quote(value, safe=""), json.dumps(value)[1:-1]}
        rx = re.compile("|".join(r"(?<![A-Za-z0-9])" + re.escape(f) + r"(?![A-Za-z0-9])" for f in sorted(forms, key=len, reverse=True)))
        ids = sorted({r["id"] for f in forms for r in self.search(f, host=host, limit=5000)})
        steps, total = [], 0
        for i in ids:
            ex = self.get(i)
            sent = _places_request(ex, rx)
            shown = _places_answer(ex, rx)
            for m in ex["messages"]:
                if rx.search(bytes(m["payload"]).decode("utf-8", "replace")):
                    (sent if m["direction"] == "out" else shown).append(f"WebSocket message {m['seq']}")
            if not sent and not shown:
                continue
            total += 1
            if len(steps) < limit:
                steps.append({"id": i, "label": ex["label"], "method": ex["method"], "url": ex["url"], "status": ex["status"],
                              "sent": sent, "shown": shown})
        source = next((s for s in steps if s["shown"]), None)
        use = next((s for s in steps if s["sent"]), None)
        if not steps:
            verdict = "not in the record (credentials are stored as placeholders and cannot be traced by value)"
        elif use and (source is None or use["id"] <= source["id"]):
            verdict = f"first sent by the browser in #{use['id']}; no earlier answer shows it: typed, computed by a script, or from before the record"
        else:
            verdict = f"first shown by the server in #{source['id']}" + (f", first sent in #{use['id']}" if use else ", never sent")
        return {"value": value, "verdict": verdict, "exchanges": total, "steps": steps}

    # ── exports ──────────────────────────────────────────────────────────────

    def har(self, *, host: str = "", label: str = "", limit: int = 5000) -> dict:
        """HAR 1.2 of the newest exchanges, through the importer's redaction."""
        import base64
        from ..importers.base import ImportedRequest
        from ..importers.har import _binary_bytes, _scrub_body, export_har
        from ..security.redaction import redact
        items, extra = [], []
        for row in reversed(self.recent(host=host, label=label, limit=limit)):
            ex = self.get(row["id"])
            sent, got = _pairs(ex["req_head"]), _pairs(ex["resp_head"])
            data = bytes(ex["resp_data"] or b"")
            binary = _binary_bytes(data[:4096])
            stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ex["started"])) + ".%03dZ" % (ex["started"] % 1 * 1000)
            items.append(ImportedRequest(
                ex["method"], ex["url"], _dict(sent), bytes(ex["req_data"]).decode("utf-8", "replace") if ex["req_data"] else None,
                name=f"#{ex['id']} {ex['label']}" + (f" ({ex['error']})" if ex["error"] else ""), source="raven-proxy",
                response_status=ex["status"] or None, response_headers=_dict([(k, v) for k, v in got if k.lower() != "content-encoding"]),
                response_body=None if binary or ex["resp_data"] is None else data.decode("utf-8", "replace"),
                tags=("started:" + stamp, f"time_ms:{ex['ms']}", "proto:http/1.1")))
            extra.append((ex, data if binary else b""))
        doc = export_har(items, creator_name="RAVEN proxy")
        for entry, (ex, data) in zip(doc["log"]["entries"], extra):
            content = entry["response"]["content"]
            if data:
                content.update(size=len(data), text=base64.b64encode(data).decode(), encoding="base64")
            if ex["truncated"]:
                entry["_truncated"] = True
            if ex["messages"]:
                entry["_webSocketMessages"] = [
                    {"type": "send" if m["direction"] == "out" else "receive", "time": m["ts"], "opcode": 1 if m["kind"] == "text" else 2,
                     "data": redact(_scrub_body(bytes(m["payload"]).decode("utf-8", "replace"), "")) if m["kind"] == "text"
                     else base64.b64encode(bytes(m["payload"])).decode()}
                    for m in ex["messages"] if m["kind"] in ("text", "binary")]
        return doc

    def seeds(self, *, host: str = "", label: str = "", limit: int = MAX_SEEDS) -> tuple:
        """``(HAR document, notes)`` with one request per endpoint and parameter set, newest good answer
        first, without credentials: what ``scan``, ``auto --import`` and ``authz`` read."""
        from ..active.engine import request_key
        from ..active.http import Req, is_credential
        from ..importers.base import ImportedRequest
        from ..importers.har import export_har
        best: dict = {}
        left = 0
        for row in self.recent(host=host, label=label, limit=50_000):
            if row["error"] or row["status"] in (0, 304) or row["method"] in ("CONNECT", "OPTIONS") or _MEDIA.match(row["mime"]) \
                    or row["mime"] in ("text/css",) or row["truncated"] and row["req_len"] > self.cap:
                continue
            ex = self.get(row["id"])
            body = bytes(ex["req_data"] or b"").decode("utf-8", "replace")
            if _MASK.search(body) or row["req_len"] and not body:
                left += 1                            # a placeholder in place of a token would only be refused
                continue
            url, mark, query = ex["url"].partition("?")
            query = "&".join(p for p in query.split("&") if not _MASK.search(p))
            if _MASK.search(url):
                left += 1
                continue
            headers = [(k, v) for k, v in _pairs(ex["req_head"]) if not is_credential(k) and not _MASK.search(v)
                       and k.lower() not in ("if-none-match", "if-modified-since", "if-range", "range") and not k.lower().startswith("sec-")]
            req = Req(url + (mark + query if query else ""), ex["method"], tuple(headers), body)
            key = request_key(req)
            good = 200 <= ex["status"] < 300
            if key not in best or good and not best[key][0]:
                best[key] = good, req, ex["id"]
        chosen = sorted(best.values(), key=lambda v: (not v[0], -v[2]))[:limit]
        items = [ImportedRequest(r.method, r.url, dict(r.headers), r.body or None, name=f"#{i}", source="raven-proxy")
                 for _, r, i in chosen]
        notes = [f"{len(items)} requests" + (f", {len(best) - len(items)} more than the limit of {limit} were left out" if len(best) > limit else "")]
        if left:
            notes.append(f"{left} exchanges were left out: their address or body needs a credential that is not stored")
        writes = sum(r.state_changing for _, r, _ in chosen)
        if writes:
            notes.append(f"{writes} of them can change data: scan sends those only with --allow state-changing")
        return export_har(items, creator_name="RAVEN proxy seeds"), notes

    # ── removing ─────────────────────────────────────────────────────────────

    def forget(self, *, host: str = "", before: float = 0.0, everything: bool = False) -> int:
        """Delete exchanges of a host, or older ones, or all; returns how many. The bytes are overwritten."""
        if not (host or before or everything):
            raise ValueError("say what to delete")
        where, args = ("1", ()) if everything else ("host=?", (host,)) if host else ("started<?", (before,))
        db = self.db
        db.execute("BEGIN IMMEDIATE")
        try:
            ids = [r[0] for r in db.execute(f"SELECT id FROM exchanges WHERE {where}", args)]
            for i in ids:
                db.execute("DELETE FROM exchanges WHERE id=?", (i,))
                db.execute("DELETE FROM messages WHERE exchange=?", (i,))
                if self._index:
                    db.execute("DELETE FROM find_head WHERE rowid=?", (i,))
            self._drop_bodies(db, [r[0] for r in db.execute(
                "SELECT id FROM bodies b WHERE NOT EXISTS(SELECT 1 FROM exchanges WHERE req_body=b.id) "
                "AND NOT EXISTS(SELECT 1 FROM exchanges WHERE resp_body=b.id)").fetchall()])
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
        if ids:
            self._purge(db)
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return len(ids)

    def prune(self, days: int = KEEP_DAYS, size: int = KEEP_BYTES) -> int:
        """Retention: what is older than ``days``, then the oldest until the file's content fits ``size``."""
        gone = self.forget(before=time.time() - days * 86400)
        while self._content() > size:
            row = self.db.execute("SELECT started FROM exchanges ORDER BY id LIMIT 1 OFFSET "
                                  "(SELECT count(*) / 10 + 1 FROM exchanges)").fetchone()
            count = self.forget(before=row[0]) if row else self.forget(everything=True)
            gone += count
            if not count:
                break
        return gone

    def _content(self) -> int:
        pages, free, size = (self.db.execute("PRAGMA " + p).fetchone()[0] for p in ("page_count", "freelist_count", "page_size"))
        return (pages - free) * size


def _utf8(text: str) -> str:
    """Latin-1 text of the wire as the text it stands for."""
    return text.encode("latin-1", "replace").decode("utf-8", "replace")


def _pairs(head: str) -> list:
    return [(k, v) for k, sep, v in (line.partition(": ") for line in head.split("\r\n")[1:]) if sep]


def _dict(pairs: list) -> dict:
    out: dict = {}
    for k, v in pairs:
        same = next((o for o in out if o.lower() == k.lower()), k)
        out[same] = f"{out[same]}\n{v}" if same in out and k.lower() == "set-cookie" else f"{out[same]}, {v}" if same in out else v
    return out


def _places_request(ex: dict, rx) -> list:
    out = []
    u = urlsplit(ex["url"])
    out += [f"path segment {n}" for n, part in enumerate(u.path.split("/")) if rx.search(part) or rx.search(unquote(part))]
    out += [f"query {k}" for k, v in parse_qsl(u.query, keep_blank_values=True) if rx.search(v)]
    out += [f"header {k}" for k, v in _pairs(ex["req_head"]) if rx.search(v) and k.lower() not in ("referer", "host")]
    return out + _places_body(ex["req_data"], rx)


def _places_answer(ex: dict, rx) -> list:
    return [f"header {k}" for k, v in _pairs(ex["resp_head"]) if rx.search(v)] + _places_body(ex["resp_data"], rx)


def _places_body(data, rx) -> list:
    """JSON paths, form fields, or just "body" for the places of the value."""
    if not data:
        return []
    text = bytes(data).decode("utf-8", "replace")
    if not rx.search(text):
        return []
    found: list = []
    if text.lstrip()[:1] in ("{", "["):
        try:
            stack = [(json.loads(text), "")]
            while stack and len(found) < 5:
                node, path = stack.pop()
                if isinstance(node, dict):
                    stack += reversed([(v, f"{path}.{k}" if path else str(k)) for k, v in node.items()])
                elif isinstance(node, list):
                    stack += reversed([(v, f"{path}[{n}]") for n, v in enumerate(node)])
                elif node is not None and rx.search(node if isinstance(node, str) else json.dumps(node)):
                    found.append(f"body {path}")
        except (ValueError, RecursionError):
            pass
    elif "=" in text[:200] and not re.search(r"[\s<{]", text[:200]):
        found = [f"body {k}" for k, v in parse_qsl(text, keep_blank_values=True) if rx.search(v)][:5]
    return found or ["body"]
