"""The folder of one hunt: what a killed process leaves behind, and what ``--resume`` starts from.

    hunt.json        the rules, the options, which accounts were used (names, never values) and how it ended
    state.json       everything done so far, replaced before each step
    findings.jsonl   each finding as soon as it turns up (``raven-active verify --content`` reads it)
    signals.jsonl    each passive signal of a scan the first time it is seen
    cells.jsonl      each test of the scanner as soon as it came to a result
    spent            requests and seconds of Auto that are used up, written before each request
    tighten-*.json   stricter limits from another terminal, taken and deleted by the running hunt

Only the owner can read it. It holds addresses, request bodies and object ids of the target as they are, because they
are needed again; session values are left out and have to be given again. A request that carried one in its address or
body is not kept. ``kill -9`` at any moment costs at most the step that was running: a scan then goes on after its last
finished test, any other step is repeated. The audit log lies beside the folder and goes on as one chain.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional

from ..active.coverage import Coverage, Mark, Place
from ..active.http import Req, is_credential
from ..active.idledger import IdLedger, Known
from ..active.model import Finding
from .guard import Audit, Guard
from .rules import GRAPHQL, Rules, restored

VERSION = 1
MAX_FILE = 500 * 1024 * 1024
ENDED = ("complete", "stopped")                 # its report was written; "running" (or killed) and "waiting" were not done
_TIGHTEN = {"rate", "max_requests", "max_minutes", "exclude", "deny_paths"}


def _replace(path: Path, text: str) -> None:
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")       # mode 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(text)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, path)
    except BaseException:
        os.unlink(temp)
        raise


def _dumps(value) -> str:
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), default=str)


def _lines(path: Path) -> Iterable:
    """The whole lines of a file that a killed process may have left with half a line at its end."""
    if not path.is_file() or path.stat().st_size > MAX_FILE:
        return
    with open(path, "rb") as fh:
        for line in fh:
            if line.endswith(b"\n"):
                try:
                    yield json.loads(line)
                except ValueError:
                    continue


def digest(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class Saved:
    """Made by ``new`` or ``open``, both of which lock the folder. Problems with the disk never end a hunt: they are
    told once (``problem``), and the hunt can then not be resumed from there."""

    def __init__(self, folder: Path, header: dict, lock):
        self.folder, self.header, self._file_lock = folder, header, lock
        self.sites: list = []                           # locks of the sites it works on (``alone.take``)
        self.problem = ""
        self.hide: Callable = lambda value: value       # takes session values out of a JSON value
        self._lock = threading.Lock()
        self._files: dict = {}
        self._noted: set = set()
        self._looked = 0.0

    # ── opening ──────────────────────────────────────────────────────────────
    @staticmethod
    def _take(folder: Path):
        from ..mcp_server.lock import Lock
        try:
            return Lock(folder / "lock", "this hunt")
        except ValueError:
            raise ValueError("this hunt is running in another process") from None

    @staticmethod
    def vacant(folder: Path) -> None:
        """Raises ``ValueError`` when a new hunt there would wipe out one whose results are nowhere else."""
        if (folder / "state.json").exists() and _header(folder).get("state") not in ENDED:
            raise ValueError(f"{folder.parent} holds a hunt that did not end: go on with --resume {folder.parent}, or name another folder")

    @classmethod
    def new(cls, folder: Path, guard: Guard, *, options: dict, targets: Iterable[str], accounts: dict, imports: Iterable[Path] = (),
            loose: Iterable[str] = (), files: Optional[dict] = None) -> "Saved":
        """``loose``: switches that widen where traffic or sessions go (``allow_private``); ``files``: coverage and ledger."""
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(folder, 0o700)
        lock = cls._take(folder)
        try:
            cls.vacant(folder)
            for name in ("hunt.json", "state.json", "findings.jsonl", "cells.jsonl", "signals.jsonl", "spent", *(p.name for p in folder.glob("tighten-*.json"))):
                (folder / name).unlink(missing_ok=True)
            rules = guard.rules
            out = cls(folder, {
                "raven_hunt": VERSION, "state": "running", "why": "", "rules": rules.to_dict(), "was": "", "options": options, "targets": list(targets),
                "accounts": accounts, "loose": sorted(loose), "imports": [[str(Path(p).expanduser().resolve()), digest(Path(p).expanduser())] for p in imports],
                "files": files or {}, "audit": guard.audit.path.name if guard.audit.path else ""}, lock)
            out._write_header()
            guard.audit.write("hunt", hunt=folder.name, rules=rules.fingerprint())
            out._follow(guard)
            return out
        except BaseException:
            lock.release()
            raise

    @classmethod
    def open(cls, folder: Path) -> "Saved":
        if folder.is_symlink() or not (folder / "hunt.json").is_file():
            raise ValueError(f"{folder.parent} holds no hunt that can be resumed (it needs the folder {folder.name} that --out makes)")
        lock = cls._take(folder)
        try:
            header = _header(folder)
            if header.get("raven_hunt") != VERSION:
                raise ValueError("the saved hunt is damaged or from another version of RAVEN")
            if header.get("state") == "complete":
                raise ValueError("this hunt is finished: there is nothing to resume")
            return cls(folder, header, lock)
        except BaseException:
            lock.release()
            raise

    def rules(self) -> Rules:
        return restored(self.header.get("rules"))

    def audit(self) -> Audit:
        """The log of the run, to go on in. Its newest rules must be the saved ones: an edited ``hunt.json`` shows."""
        state = self._state()
        path = self.folder.parent / Path(str(self.header.get("audit") or "-")).name
        audit = Audit.resume(path, str((state or {}).get("head") or ""))
        known = [row.get("rules") for row in _lines(path) if row.get("event") == "hunt" and row.get("hunt") == self.folder.name]
        if not known or known[-1] not in (self.rules().fingerprint(), self.header.get("was")):
            raise ValueError("the saved rules are not the ones in the audit log: start a new hunt")
        return audit

    def same_accounts(self, accounts: dict) -> None:
        was = self.header.get("accounts") or {}
        if was != accounts:
            told = lambda a: ", ".join([*a.get("headers", ()), *(f"account {i}" for i in a.get("identities", ())), *(["a login recipe"] if a.get("login") else [])]) or "none"   # noqa: E731
            raise ValueError(f"this hunt ran with these sessions: {told(was)}; now given: {told(accounts)}. Give the same ones (values may be new), "
                             "or start a new hunt: results of one account say nothing about another")

    def take_up(self, guard: Guard) -> None:
        """What was used and learned goes into ``guard``, whose rules may be stricter than the saved ones."""
        state = self._state() or {}
        requests, seconds = self._spent()
        logged = _logged(_lines(guard.audit.path or Path("-")))
        guard.carry(requests=max(requests, int(state.get("requests") or 0), logged.requests),
                    seconds=max(seconds, float(state.get("seconds") or 0), logged.seconds),
                    paused={**(state.get("paused") or {}), **logged.paused}, held=state.get("held") or ())
        if GRAPHQL in guard.rules.allow:                         # the log has each one, the state only those before its last copy
            guard.queries = sum(row.get("event") == "graphql query" for row in _lines(guard.audit.path or Path("-")))
        guard.audit.write("resumed", requests=guard.requests, auto_seconds=round(guard.auto_seconds), cut_bytes=guard.audit.cut, was=self.header.get("state"))
        self._rules(guard)
        self.header.update(state="running", why="")
        self._write_header()
        self._follow(guard)

    def _follow(self, guard: Guard) -> None:
        guard.changed = lambda rules: self._rules(guard)
        self.spent(guard)

    # ── writing ──────────────────────────────────────────────────────────────
    def _safely(self, work: Callable[[], None]) -> None:
        try:
            work()
        except (OSError, ValueError) as exc:
            self.problem = self.problem or f"the hunt could not be saved ({getattr(exc, 'strerror', '') or type(exc).__name__}): it can only be resumed from before"

    def _write_header(self) -> None:
        self._safely(lambda: _replace(self.folder / "hunt.json", json.dumps(self.header, indent=1)))

    def _rules(self, guard: Guard) -> None:
        """Here before they are in the audit log: a kill in between must not make the two disagree (``was``)."""
        self.header.update(was=self.rules().fingerprint(), rules=guard.rules.to_dict())
        self._write_header()
        guard.audit.write("hunt", hunt=self.folder.name, rules=guard.rules.fingerprint())

    def _append(self, name: str, row) -> None:
        def work():
            if name not in self._files:
                fd = os.open(self.folder / name, os.O_RDWR | os.O_CREAT, 0o600)
                end = os.lseek(fd, 0, os.SEEK_END)
                while end and os.lseek(fd, end - 1, os.SEEK_SET) >= 0 and os.read(fd, 1) != b"\n":      # half a line of a killed process
                    end -= 1
                os.ftruncate(fd, end)
                os.lseek(fd, end, os.SEEK_SET)
                self._files[name] = os.fdopen(fd, "wb", buffering=0)
            self._files[name].write(_dumps(self.hide(row)).encode() + b"\n")
        with self._lock:
            self._safely(work)

    def finding(self, f: Finding) -> None:
        mark = (f.key(), f.rank, f.evidence)
        if mark not in self._noted:
            self._noted.add(mark)
            self._append("findings.jsonl", {**f.to_dict(), "sent": _row(f.request), "steps": [_row(s) for s in f.steps]})

    def cell(self, check: str, where: Place, mark: Mark) -> None:
        self._append("cells.jsonl", [check, *where, *mark])

    def signal(self, row: dict) -> None:
        self._append("signals.jsonl", row)

    def spent(self, guard: Guard) -> None:
        def work():
            if "spent" not in self._files:
                self._files["spent"] = os.fdopen(os.open(self.folder / "spent", os.O_WRONLY | os.O_CREAT, 0o600), "wb", buffering=0)
            self._files["spent"].seek(0)
            self._files["spent"].write(b"%012d %015.3f\n" % (guard.requests, guard.auto_seconds))
        with self._lock:
            self._safely(work)

    def state(self, data: dict) -> None:
        self._safely(lambda: _replace(self.folder / "state.json", _dumps(self.hide(data))))

    def end(self, result: dict) -> None:
        """Once the report of this part is safe somewhere."""
        self.close("waiting" if result["paused"] else "stopped" if result["stopped"] else "complete", result["stopped"])

    def close(self, state: str, why: str = "") -> None:
        """A finished hunt keeps its findings only: requests and ids of the target are not needed any more."""
        self.header.update(state=state, why=why[:300])
        self._write_header()
        with self._lock:
            for fh in self._files.values():
                fh.close()
            self._files.clear()
        if state == "complete":
            for name in ("state.json", "cells.jsonl", "signals.jsonl", "spent"):
                (self.folder / name).unlink(missing_ok=True)

    def release(self) -> None:
        for lock in (*self.sites, self._file_lock):
            lock.release()

    # ── reading ──────────────────────────────────────────────────────────────
    def _state(self) -> Optional[dict]:
        path = self.folder / "state.json"
        if not path.is_file():
            return None                              # killed before its first step
        try:
            if path.stat().st_size > MAX_FILE:
                raise ValueError("too large")
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("no object")
            return data
        except (ValueError, RecursionError):
            raise ValueError("the saved state of this hunt is damaged") from None

    def _spent(self) -> tuple:
        try:
            requests, seconds = (self.folder / "spent").read_text("ascii").split()
            return int(requests), float(seconds)
        except (OSError, ValueError):
            return 0, 0.0

    def cells(self) -> Coverage:
        out = Coverage()
        for row in _lines(self.folder / "cells.jsonl"):
            try:
                check, *rest = row
                out.put(check, Place(*rest[:5]), Mark(*rest[5:]))
            except (TypeError, ValueError, KeyError):
                continue
        return out

    def findings(self) -> List[Finding]:
        out = []
        for row in _lines(self.folder / "findings.jsonl"):
            try:
                out.append(_kept(row))
            except (KeyError, TypeError, ValueError):
                continue
        self._noted.update((f.key(), f.rank, f.evidence) for f in out)
        return out

    # ── stricter limits from another terminal ────────────────────────────────
    def orders(self, now: float) -> List[tuple]:
        """``(change, error)`` of each waiting file, which is then gone. Looks at most once a second."""
        out: list = []
        with self._lock:                                 # many workers ask, one of them gets the file
            if now - self._looked < 1.0:
                return out
            self._looked = now
            for path in sorted(self.folder.glob("tighten-*.json")):
                change, error = {}, ""
                try:
                    change = tightening(json.loads(path.read_text(encoding="utf-8")))
                except (OSError, ValueError) as exc:
                    error = str(exc)[:200]
                path.unlink(missing_ok=True)
                out.append((change, error))
        return out


@dataclass
class _Logged:
    requests: int = 0
    seconds: float = 0.0
    paused: dict = field(default_factory=dict)


def _logged(rows: Iterable[dict]) -> _Logged:
    """What the audit log itself says was used up, and which hosts kept refusing. The state is older than the last step of a killed
    run, and unlike the log it can be edited without a trace."""
    out, on, last = _Logged(), None, 0.0
    for row in rows:
        event, now = row.get("event"), float(row.get("t") or 0)
        if event in ("auto off", "resumed") and on is not None:
            out.seconds, on = out.seconds + max(0.0, (now if event == "auto off" else last) - on), None
        if event == "auto on":
            on = now if on is None else on
        elif event == "request":
            out.requests += 1
        elif event == "host paused":
            out.paused[str(row.get("host"))] = f"{row.get('host')} {row.get('reason')}: paused, not pushed"
        elif event == "host resumed":
            out.paused.pop(str(row.get("host")), None)
        last = now
    out.seconds += max(0.0, last - on) if on is not None else 0.0
    return out


def _header(folder: Path) -> dict:
    try:
        data = json.loads((folder / "hunt.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def tightening(data) -> dict:
    """A change of limits as ``Guard.tighten`` takes it. Raises ``ValueError``."""
    if not isinstance(data, dict) or set(data) - _TIGHTEN:
        raise ValueError("limits are " + ", ".join(sorted(_TIGHTEN)))
    for name in ("exclude", "deny_paths"):
        if name in data and not (isinstance(data[name], list) and len(data[name]) <= 500 and all(isinstance(v, str) for v in data[name])):
            raise ValueError(f"{name} must be a list of texts")
    return data


def hand_over(folder: Path, change: dict) -> bool:
    """Leave stricter limits for the hunt in ``folder``. Checked against its rules first. True when it is running."""
    guard = Guard(restored(_header(folder).get("rules")) if _header(folder) else _nothing(folder))
    guard.tighten(**tightening(change))
    try:
        Saved._take(folder).release()
        running = False
    except ValueError:
        running = True
    _replace(folder / f"tighten-{time.time_ns()}.json", json.dumps(change))
    return running


def _nothing(folder: Path):
    raise ValueError(f"{folder.parent} holds no hunt")


def overview(base: Path, limit: int = 20) -> list:
    """Hunts below ``base`` that can be resumed, the newest first."""
    out = []
    for folder in sorted(base.glob("hunt-*"), key=lambda p: p.name, reverse=True) if base.is_dir() else ():
        header = _header(folder)
        if header.get("raven_hunt") == VERSION and header.get("state") != "complete" and (folder / "state.json").is_file():
            out.append({"id": folder.name, "state": "interrupted" if header["state"] == "running" else header["state"], "why": header.get("why") or "", "targets": header.get("targets", [])[:5],
                        "accounts": header.get("accounts")})
        if len(out) >= limit:
            break
    return out


# ── requests and findings ────────────────────────────────────────────────────

def _row(req: Optional[Req], **more) -> Optional[dict]:
    """A request without its credentials, whose names are kept."""
    if req is None:
        return None
    secret = sorted({k.lower() for k, _ in req.headers if is_credential(k)})
    return {"url": req.url, "method": req.method, "headers": [[k, v] for k, v in req.headers if not is_credential(k)], "body": req.body,
            **({"without": secret} if secret else {}), **more}


def _req(row: Optional[dict]) -> Optional[Req]:
    return None if row is None else Req(row["url"], row["method"], tuple((k, v) for k, v in row["headers"]), row["body"])


@dataclass
class Kept(Finding):
    """A finding of an earlier part of the run. Its answer is not kept, what the report shows of it is."""

    shown: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {**super().to_dict(), **self.shown}


def _kept(row: dict) -> Kept:
    names = ("check_id", "title", "severity", "confidence", "url", "evidence", "method", "param", "point", "description", "remediation", "cwe", "detail", "origin")
    return Kept(**{k: row[k] for k in names}, references=tuple(row["references"]), request=_req(row["sent"]),
                steps=[_req(s) for s in row["steps"]], shown={k: row[k] for k in ("request", "response", "reproduce")})


def secrets_of(session, seeds: Iterable[Req] = ()):
    """``hide`` for this session: session values, also the ones a login renewed since, are replaced in any JSON value."""
    from ..active.app import _Mask
    fixed = _Mask()
    for name, value in [*((k, v) for hs in session.identities.values() for k, v in dict(hs).items()), *((k, v) for r in seeds for k, v in r.headers)]:
        if is_credential(name) or session.identities and value in session.client.secrets:
            fixed.add(name, value)

    def hide(value):
        mask = _Mask()
        mask.values = list(fixed.values)
        for name, secret in [*session.client.headers, *((k, v) for i in session.identities.values() for k, v in dict(i).items())]:
            if is_credential(name):
                mask.add(name, secret)
        if not mask.values:
            return value
        text = _dumps(value)
        return mask.obj(json.loads(text)) if any(v in text or json.dumps(v)[1:-1] in text for v in mask.values) else value
    return hide


# ── the state of a Hunt ──────────────────────────────────────────────────────

_SETS = ("_met", "_refused", "_marks")
_RESULT = ("steps", "not_tested", "errors", "named_hosts")


def dump(h) -> dict:
    """What ``Hunt`` needs to go on after the steps it has finished. Work that was begun and not finished is left out:
    see ``Hunt._claim``."""
    surface, keys = h.surface, {}

    def at(key):
        return keys.setdefault(key, len(keys)) if isinstance(key, tuple) else key       # a text: the host of a host check

    def grouped(pairs) -> dict:
        out: Dict[str, list] = {}
        for check, key in pairs:
            out.setdefault(check, []).append(at(key))
        return out
    specs = list(dict.fromkeys(h._spec_of.values()))        # a document can have megabytes and many findings
    whys: Dict[str, list] = {}
    for pair, why in h._why.items():
        whys.setdefault(why, []).append(pair)
    with surface._lock:
        seen = {"requests": [_row(r, key=at(k)) for k, r in surface.requests.items()], "facts": [[at(k), sorted(f)] for k, f in surface._facts.items()],
                "origin": {o: sorted(f) for o, f in surface._origin.items()}, "given": sorted(surface.given), "descriptions": surface.descriptions,
                "docs": list(surface.docs), "names": surface.names, "over": surface.over}
    data = {
        "surface": seen, "tested": grouped(h._kept(h._tested)), "why": {why: grouped(pairs) for why, pairs in whys.items()},
        "tries": [[c, at(k), n] for (c, k), n in h._tries.items()], "status": [[at(k), v] for k, v in h._status.items()],
        "worked": [at(k) for k in h._worked],
        "done": [list(t) for t in h._kept(h._tools_done)], "seen": {name: sorted(h._kept(items)) for name, items in h._seen.items()},
        "ran": {name: sorted(items) for name, items in h._ran.items()}, "tool_data": h._tool_data, "later": h._later,
        "proof": [[list(k), v] for k, v in h._proof.items()], "specs": specs,
        "spec_of": [[list(k), specs.index(v)] for k, v in h._spec_of.items()],
        "replays": [[at(k), {**v, "with": sorted(v["with"])}] for k, v in h._replays.items()], "signals": list(h._signals.values()),
        "follow": {"asked": h._asked, "headers": h._by_script, "words": sorted(h._id_words), "forms": h._form_at, "better": [[at(k), n] for k, n in h._better.items() if n]},
        "ids": _ids(h._ledger), "session_ids": _ids(getattr(h.session, "ledger", None)),
        "number": h._number, "round": h._round_at, "elapsed": h._elapsed(), **{name: sorted(h._kept(getattr(h, name))) for name in _SETS},
        "result": {name: getattr(h.result, name) for name in _RESULT},
        "others": h._others, "requests": h.guard.requests, "seconds": h.guard.auto_seconds, "paused": dict(h.guard._paused), "held": h.guard.held, "head": h.guard.audit.head}
    return {**data, "keys": [[m, e, list(n)] for m, e, n in keys]}


def _ids(ledger) -> list:
    return [[who, asdict(k)] for holders in list(ledger._given.values()) for who, k in holders.items()] if ledger is not None else []


def _learned(ledger: Optional[IdLedger], rows: list) -> None:
    for who, k in rows if ledger is not None else ():
        known = Known(**{**k, "parents": tuple(map(tuple, k["parents"]))})
        ledger._given.setdefault((known.noun, known.value), {})[who] = known


def load(h, saved: Saved, seeds: Iterable[Req]) -> None:
    """``dump`` back into a new ``Hunt``. ``seeds``: the imported requests read again, for the sessions they bring."""
    from ..active.engine import group_signal, request_key
    h._findings += saved.findings()
    h._engine_coverage = h._half = saved.cells()
    data, rows = saved._state(), {}
    for row in _lines(saved.folder / "signals.jsonl"):
        group_signal(rows, row)
    if data is None:
        return
    try:
        surface, seen = h.surface, data["surface"]
        keys = [(m, e, tuple(n)) for m, e, n in data["keys"]]
        key = lambda i: keys[i] if isinstance(i, int) else i  # noqa: E731
        fresh, lost = {request_key(r): r for r in seeds}, 0
        for row in seen["requests"]:
            req, k = _req(row), key(row["key"])
            if row.get("without"):
                req = fresh.get(k)
            if req is None or _HIDDEN.search(req.url + req.body):
                lost += 1
                continue
            surface.requests[k] = req
        surface._facts.update({key(i): set(f) for i, f in seen["facts"]})
        surface._origin.update({o: set(f) for o, f in seen["origin"].items()})
        surface.given.update(seen["given"])
        surface.descriptions.update(seen["descriptions"]), surface.docs.update(dict.fromkeys(seen["docs"])), surface.names.update(seen["names"])
        surface.over = seen["over"]
        h._tested.update((c, key(i)) for c, items in data["tested"].items() for i in items)
        h._why.update({(c, key(i)): why for why, checks in data["why"].items() for c, items in checks.items() for i in items})
        h._tries.update({(c, key(i)): n for c, i, n in data["tries"]})
        h._status.update({key(i): v for i, v in data["status"]})
        h._worked.update(map(key, data["worked"]))
        h._tools_done.update(map(tuple, data["done"]))
        for name, items in data["seen"].items():
            h._seen.setdefault(name, set()).update(items)
        h._ran.update({name: set(items) for name, items in data["ran"].items()})
        h._tool_data.update(data["tool_data"])
        h._later.update(data["later"])
        h._proof.update({tuple(k): v for k, v in data["proof"]})
        h._spec_of.update({tuple(k): data["specs"][i] for k, i in data["spec_of"]})
        h._replays.update({key(i): {**v, "with": set(v["with"])} for i, v in data["replays"]})
        kept = data.get("follow") or {}
        h._asked.update(kept.get("asked") or {}), h._by_script.update(kept.get("headers") or {}), h._id_words.update(kept.get("words") or ())
        h._form_at.update(kept.get("forms") or {}), h._better.update({key(i): n for i, n in kept.get("better") or ()})
        for row in data["signals"]:
            group_signal(h._signals, row)
        _learned(h._ledger, data["ids"]), _learned(getattr(h.session, "ledger", None), data["session_ids"])
        for k, row in rows.items():                      # of the scan that was cut: the state has those of the finished ones
            h._signals.setdefault(k, row)
        h._number, h._round_at, h._before = data["number"], data["round"], data["elapsed"]
        h._sent_before, h._others = h._others - data["others"], data["others"]
        for name in _SETS:
            getattr(h, name).update(data[name])
        for name in _RESULT:
            getattr(h.result, name).extend(data["result"][name])
    except (KeyError, TypeError, ValueError, IndexError, AttributeError) as exc:
        raise ValueError(f"the saved state of this hunt is damaged ({type(exc).__name__})") from None
    h._recognise()
    h.result.not_tested = [n for n in h.result.not_tested if not n.endswith(_LOST)]        # of the part before this one
    if lost:
        h.result.not_tested.append(f"{lost} {_LOST}")


_LOST = "request(s) of the earlier part are left out: they carried a session of their own, which is not saved. Give the same import again to test them"
_HIDDEN = re.compile(re.escape("[REDACTED]") + "|" + re.escape("%5BREDACTED%5D"))
