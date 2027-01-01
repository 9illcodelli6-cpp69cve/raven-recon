"""Record your own browsing of in-scope hosts: a proxy on 127.0.0.1 with search and exports.

    raven-active proxy ./acme --scope "*.example.com" --browser          opens a separate browser window
    raven-active proxy ./acme --scope app.example.com --label b          for your second account, in parallel
    raven-active proxy ./acme --search "invoice_id"                      find a text in the record
    raven-active proxy ./acme --trace 481516                             which answer a value came from
    raven-active proxy ./acme --seeds seeds.har                          requests for scan, authz and auto
    raven-active proxy ./acme --har acme.har                             redacted HAR

Browsing is yours: the proxy sends only what your browser asks for, adds no session, and is not
counted against a scan's budget. Hosts outside ``--scope`` are blocked, or passed on unread and
unrecorded with ``--outside pass`` or ``--pass-host``. It listens on this machine only, wants the
password it prints, and checks the target's certificates. Credentials are replaced by placeholders
before anything is written to ``DIR/traffic.db``; the rest of the answers is stored as received, so
treat the folder as confidential. Only the command line can start it: no AI agent and no web page.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

from ...analysis import clean
from ..session import Param, ToolResult

NAME = "proxy"
HELP = "record your own browsing of in-scope hosts: local proxy with search, value trace, HAR and seeds (command line only)"
# The folder is required and local, so the app's API can never run this tool.
PARAMS = (
    Param("dir", "folder of this target's record, made if missing", required=True, local=True),
    Param("label", "name of the account you browse with", default="a"),
    Param("port", "port on 127.0.0.1 (0 = any free port)", kind="int", default=0),
    Param("browser", "open Chrome, Chromium or Edge with a throw-away profile; the run ends when you close it", kind="bool", default=False, local=True),
    Param("outside", "hosts outside the scope: block, or pass them on unread and unrecorded", kind="choice", choices=("block", "pass"), default="block"),
    Param("pass_host", "pass on this host (or *. wildcard) unread, block the others; repeat for more", kind="list", default=()),
    Param("rules", "match-and-replace rules for in-scope hosts (JSON), see docs", kind="text", file=True),
    Param("browse_rate", "most requests per second per host", kind="float", default=20.0),
    Param("max_body", "MiB kept of each body (1-16); length and hash always cover all of it", kind="int", default=2),
    Param("keep_days", "delete older records at the start of a run", kind="int", default=14),
    Param("seconds", "stop after this many seconds (0 = until Ctrl+C)", kind="int", default=0),
    Param("list", "show the newest recorded exchanges and stop", kind="bool", default=False),
    Param("search", "find exchanges that contain this text and stop"),
    Param("trace", "show where this value came from and stop"),
    Param("show", "print one exchange by its number and stop", kind="int"),
    Param("har", "write a redacted HAR to this file and stop", local=True),
    Param("seeds", "write requests for scan, authz and auto --import to this file and stop", local=True),
    Param("forget", "delete the records of this host ('all' for everything) and stop"),
    Param("host", "only this host (list, search, trace, har, seeds)"),
    Param("limit", "most rows (list, search) or requests (har, seeds)", kind="int"),
)
_READING = ("list", "search", "trace", "show", "har", "seeds", "forget")


def offline(params: dict) -> bool:
    """Reading the record needs no scope and no session."""
    return any(params.get(name) not in (None, "", False) for name in _READING)


def _line(row: dict) -> str:
    when = time.strftime("%m-%d %H:%M:%S", time.localtime(row["started"]))
    return (f"#{row['id']} {when} [{row['label']}] {row['status'] or '---'} {row['method']} {row['url'][:300]} {row['resp_len']} B"
            + (f" ({', '.join(row['found'])})" if row.get("found") else "") + (f"  ERROR: {row['error']}" if row["error"] else ""))


def _text(data, limit: int = 20_000) -> str:
    from ...importers.har import _binary_bytes
    data = bytes(data)
    if _binary_bytes(data[:4096]):
        return f"[{len(data)} bytes of binary data]"
    text = data.decode("utf-8", "replace")
    return text if len(text) <= limit else f"{text[:limit]}\n[{len(text) - limit} more characters are in the record]"


def _write(path: str, doc: dict) -> Path:
    """A new or replaced 0600 file."""
    target = Path(path).expanduser()
    part = target.with_name(target.name + f".{os.getpid()}.part")
    from ...proxy.ca import create_private
    try:
        create_private(part, json.dumps(doc, ensure_ascii=False, indent=1).encode("utf-8", "replace"))
        os.replace(part, target)
    finally:
        part.unlink(missing_ok=True)
    return target


def _read(params: dict) -> ToolResult:
    from ...proxy.store import TrafficStore
    store = TrafficStore(Path(params["dir"]).expanduser())
    host, limit = (params["host"] or "").lower(), params["limit"]
    if limit is not None and not 1 <= limit <= 100_000:
        raise ValueError("limit must be 1-100000")
    out = ToolResult(data={})
    try:
        if params["forget"]:
            whole = params["forget"] == "all"
            count = store.forget(everything=whole, host="" if whole else params["forget"].lower())
            out.lines.append(f"{count} exchanges deleted")
        if params["show"] is not None:
            ex = store.get(params["show"])
            if ex is None:
                raise ValueError(f"no exchange #{params['show']}")
            parts = [f"#{ex['id']} [{ex['label']}] {ex['url']}  {ex['ms']} ms", ex["req_head"], "",
                     _text(ex["req_data"]) if ex["req_data"] else "", "", ex["resp_head"], "", _text(ex["resp_data"]) if ex["resp_data"] else "",
                     *(f"{m['direction']:3} {m['kind']} {m['size']} B: {_text(m['payload'], 2000)}" for m in ex["messages"][:500])]
            parts += [f"note: {n}" for n in ex["notes"]] + ([f"error: {ex['error']}"] if ex["error"] else [])
            parts += [f"{name} body: {ex[k + '_len']} bytes, SHA-256 {ex[k + '_sha']}" for name, k in (("request", "req"), ("answer", "resp")) if ex[k + "_len"]]
            out.lines += "\n".join(parts).splitlines()
            out.data = {k: v for k, v in ex.items() if k not in ("req_data", "resp_data", "messages", "req_body", "resp_body")}
        if params["list"] or params["search"]:
            rows = store.search(params["search"], host=host, limit=limit or 50) if params["search"] else store.recent(host=host, limit=limit or 50)
            out.lines += [_line(r) for r in rows] + [f"{len(rows)} exchanges"]
            out.data["exchanges"] = rows
        if params["list"]:
            out.data["hosts"] = store.hosts()
            out.lines += [f"{h['host']} [{h['label']}]: {h['exchanges']}" for h in out.data["hosts"][:50]]
        if params["trace"]:
            found = store.trace(params["trace"], host=host)
            out.lines.append(f"{found['value']}: {found['verdict']}")
            out.lines += [f"#{s['id']} [{s['label']}] {s['method']} {s['url'][:200]}"
                          + (f"  sent in {', '.join(s['sent'])}" if s["sent"] else "") + (f"  shown in {', '.join(s['shown'])}" if s["shown"] else "")
                          for s in found["steps"]]
            out.data["trace"] = found
        if params["har"]:
            doc = store.har(host=host, limit=limit or 5000)
            out.lines.append(f"{len(doc['log']['entries'])} exchanges written to {_write(params['har'], doc)}, credentials removed. Answers can "
                             "still hold personal data: read it before you share it")
        if params["seeds"]:
            doc, notes = store.seeds(host=host, limit=limit or 2000)
            out.lines += [f"written to {_write(params['seeds'], doc)}", *notes,
                          "sessions are not in the file: give yours with -H or --login, e.g. raven-active scan --scope HOST --import FILE -H 'Cookie: ...'"]
    finally:
        store.close()
    return out


def _check(params: dict) -> None:
    if not re.fullmatch(r"[\w.-]{1,40}", params["label"]):
        raise ValueError("label: letters, digits, dot, dash and underscore, at most 40")
    if not 0 <= params["port"] <= 65535 or params["seconds"] < 0 or params["keep_days"] < 1:
        raise ValueError("port must be 0-65535, seconds 0 or more, keep-days 1 or more")
    if not 1 <= params["max_body"] <= 16 or not 0.1 <= params["browse_rate"] <= 200:
        raise ValueError("max-body must be 1-16 MiB and browse-rate 0.1-200")


def run(session, params: dict) -> ToolResult:
    params = {p.name: p.default if params.get(p.name) is None else params[p.name] for p in PARAMS}
    if offline(params):
        return _read(params)
    _check(params)
    try:
        from ...proxy.ca import Authority, create_private, private_folder
    except ImportError:
        raise ValueError("the proxy needs the Python package cryptography: pip install cryptography") from None
    from ...proxy.browser import Window, command_line
    from ...proxy.rules import load
    from ...proxy.server import RecordingProxy
    from ...proxy.store import TrafficStore
    folder, scope, say = Path(params["dir"]).expanduser(), session.scope, session.log
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    private_folder(folder)
    rules = load(params["rules"], scope) if params["rules"] else ()
    stop = session.client.stop
    authority = Authority(folder, scope)
    store = TrafficStore(folder, writer=True, cap=params["max_body"] * 1024 * 1024, log=say)
    config = folder / f"curl-{params['label']}.cfg"
    window = proxy = None
    lines: list = []
    try:
        if gone := store.prune(params["keep_days"]):
            lines.append(f"{gone} old exchanges deleted")
        proxy = RecordingProxy(scope, store, authority, label=params["label"], outside=params["outside"], pass_hosts=params["pass_host"],
                               rules=rules, allow_private=session.allow_private, rate=params["browse_rate"], stop=stop, log=say)
        port = proxy.start(params["port"])
        config.unlink(missing_ok=True)
        create_private(config, f'proxy = "http://raven:{proxy.password}@127.0.0.1:{port}"\ncacert = "{authority.cert_path.resolve().as_posix()}"\n'.encode())
        say(f"recording {', '.join(scope.include)} as '{params['label']}' on 127.0.0.1:{port}, other hosts: {params['outside']}")
        say(f"user raven, password {proxy.password} (new in every run)")
        say(f"curl:    curl -K {config} https://HOST/")
        say(f"status:  http://127.0.0.1:{port}/?key={proxy.key}")
        if session.client.headers:
            say("-H headers are not added to your browsing; use a rule if the program wants a marker header")
        if params["browser"]:
            door = proxy.open_door()
            window = Window(door, authority.leaf_hash(), f"http://127.0.0.1:{door}/?key={proxy.key}")
            for note in window.notes:
                say(note)
            say("the browser window uses the proxy; close it, or press Ctrl+C here, to stop")
        else:
            say("browser: " + command_line(port, authority.leaf_hash()))
            say("press Ctrl+C to stop")
        started = time.monotonic()
        while not stop.wait(0.3) and not (window and window.closed()) and not (params["seconds"] and time.monotonic() - started > params["seconds"]):
            pass
    finally:
        if window:
            window.close()
        if proxy:
            proxy.close()
        store.close()
        config.unlink(missing_ok=True)
    state = proxy.snapshot()
    counts = state["store"]
    lines.append(f"{counts['recorded']} exchanges and {counts['messages']} WebSocket messages recorded in {store.path}")
    lines += [f"{n} {text}" for n, text in ((counts["bodies_cut"], "bodies are incomplete (too large, or the transfer broke off)"),
                                            (counts["lost"], "exchanges or messages were LOST: recording could not keep up or failed")) if n]
    for name, title in (("blocked", "blocked"), ("passed", "passed on, not recorded"), ("refused_certificate", "refused raven's certificate")):
        if state[name]:
            most = sorted(state[name].items(), key=lambda kv: -kv[1])
            lines.append(f"{title}: " + clean(", ".join(f"{h} ({n})" for h, n in most[:20]), 900) + (f" and {len(most) - 20} more" if len(most) > 20 else ""))
    return ToolResult(lines=lines, data=state)
