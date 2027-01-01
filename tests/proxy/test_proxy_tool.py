"""``raven-active proxy``: the command, its exports in the other commands, and who can not start it."""
import json
import os
import re
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import unquote

import pytest

from raven.active import registry
from raven.active.cli import main
from raven.active.tools import proxy as tool
from raven.proxy import browser

from .lab import Origin, answer, ok, read_all, wait_for

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def origin():
    def reply(r):
        if r.target.startswith("/search"):
            return ok(f"<p>{unquote(r.target.partition('q=')[2])}</p>".encode(), "text/html")
        return ok(b'{"orders":[{"id":481516}]}' if r.target == "/orders" else b"{}", "application/json", "Set-Cookie: sid=TOOLCANARY123")
    made = Origin(reply)
    yield made
    made.close()


class Run:
    """The command in a thread; ``browse`` sends requests through it as soon as it listens."""

    def __init__(self, folder, origin, *args):
        self.folder, self.origin, self.code = folder, origin, None
        self._argv = ["proxy", str(folder), "--scope", f"127.0.0.1:{origin.port}", "--allow-private", *args]
        self._thread = threading.Thread(target=self._go, daemon=True)
        self._thread.start()
        self.config = folder / f"curl-{args[args.index('--label') + 1] if '--label' in args else 'a'}.cfg"
        assert wait_for(lambda: self.config.exists() and "cacert" in self.config.read_text(), 10)
        self.password, self.port = re.search(r"raven:([^@]+)@127\.0\.0\.1:(\d+)", self.config.read_text()).groups()

    def _go(self):
        self.code = main(self._argv)

    def browse(self, path, *lines):
        import base64
        auth = base64.b64encode(f"raven:{self.password}".encode()).decode()
        with socket.create_connection(("127.0.0.1", int(self.port)), 10) as s:
            s.sendall("\r\n".join([f"GET http://127.0.0.1:{self.origin.port}{path} HTTP/1.1", f"Host: 127.0.0.1:{self.origin.port}",
                                   f"Proxy-Authorization: Basic {auth}", "Connection: close", *lines, "", ""]).encode())
            return answer(read_all(s))

    def end(self, seconds=15):
        self._thread.join(seconds)
        return self.code


def test_record_then_search_trace_and_export(tmp_path, origin, capsys):
    folder = tmp_path / "acme"
    run = Run(folder, origin, "--seconds", "1", "--label", "b")
    assert run.browse("/orders", "Cookie: sid=TOOLCANARY123")[0] == 200
    assert run.browse("/orders/481516")[0] == 200
    assert run.end() == 0
    text = capsys.readouterr()
    assert "2 exchanges" in text.out and run.password in text.err and "TOOLCANARY" not in text.out + text.err
    assert not run.config.exists() and stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert main(["proxy", str(folder), "--search", "orders"]) == 0 and "#1" in (out := capsys.readouterr().out) and "[b] 200 GET" in out
    assert main(["proxy", str(folder), "--trace", "481516"]) == 0 and "first shown by the server in #1, first sent in #2" in capsys.readouterr().out
    assert main(["proxy", str(folder), "--show", "1"]) == 0 and "RAVEN.masked.sid" in capsys.readouterr().out
    assert main(["proxy", str(folder), "--list", "--limit", "1"]) == 0 and "1 exchanges" in capsys.readouterr().out
    har = tmp_path / "out.har"
    assert main(["proxy", str(folder), "--har", str(har)]) == 0
    assert stat.S_IMODE(har.stat().st_mode) == 0o600 and "TOOLCANARY" not in har.read_text() and len(json.loads(har.read_text())["log"]["entries"]) == 2
    assert main(["proxy", str(folder), "--forget", "all"]) == 0 and "2 exchanges deleted" in capsys.readouterr().out
    assert main(["proxy", str(folder), "--show", "1"]) == 2 and main(["proxy", str(tmp_path / "none"), "--list"]) == 2


def test_seeds_feed_scan_and_auto_and_authz(tmp_path, origin, capsys):
    folder, seeds = tmp_path / "acme", tmp_path / "seeds.har"
    run = Run(folder, origin, "--seconds", "1")
    run.browse("/search?q=hello")
    run.browse("/orders")
    assert run.end() == 0
    assert main(["proxy", str(folder), "--seeds", str(seeds)]) == 0 and "2 requests" in capsys.readouterr().out
    scope = ["--scope", f"127.0.0.1:{origin.port}", "--allow-private"]
    report = tmp_path / "r.json"
    code = main(["scan", *scope, "--import", str(seeds), "--tag", "xss", "--rate", "9999", "-q", "--json", str(report)])
    assert code == 1 and any(f["param"] == "q" and "xss" in f["check_id"] for f in json.loads(report.read_text())["findings"])
    before = len(origin.requests)
    assert main(["authz", *scope, "--requests", str(seeds), "-H", "Cookie: sid=owner", "--identity", "b=Cookie: sid=other", "--rate", "9999", "-q"]) in (0, 1)
    assert any(r.target == "/orders" and r.headers.get("cookie") == "sid=other" for r in origin.requests[before:])
    before = len(origin.requests)
    assert main(["auto", *scope, "--import", str(seeds), "--dry-run"]) == 0 and len(origin.requests) == before


def test_out_of_scope_and_bad_options(tmp_path, origin, capsys):
    base = ["proxy", str(tmp_path / "x"), "--scope", "app.test"]
    for extra in (["--max-body", "99"], ["--label", "a/b"], ["--browse-rate", "0"], ["--port", "70000"], ["--keep-days", "0"], ["--search", " "]):
        assert main([*base, *extra, "--seconds", "1"]) == 2, extra
    rules = tmp_path / "rules.json"
    rules.write_text('[{"host": "evil.test", "in": "request", "part": "header", "name": "X-A", "replace": "1"}]')
    assert main([*base, "--rules", str(rules), "--seconds", "1"]) == 2 and "evil.test is not in scope" in capsys.readouterr().err
    assert main(["proxy", str(tmp_path / "x")]) == 2 and "--scope is required" in capsys.readouterr().err


@pytest.mark.skipif(os.name != "posix", reason="a script stands for the browser")
def test_browser_window(tmp_path, origin, monkeypatch, capsys):
    """A script in the browser's place sees the flags, can use its door without a password, and ends the run by exiting."""
    fake, seen = tmp_path / "chrome", tmp_path / "argv.json"
    fake.write_text(f"#!{sys.executable}\nimport json, os, sys, urllib.request\n"
                    "proxy = next(a for a in sys.argv if a.startswith('--proxy-server=')).split('=', 1)[1]\n"
                    "opener = urllib.request.build_opener(urllib.request.ProxyHandler({'http': proxy}))\n"
                    f"body = opener.open('http://127.0.0.1:{origin.port}/orders').read().decode()\n"
                    "page = opener.open(sys.argv[-1]).read().decode()\n"
                    f"json.dump({{'argv': sys.argv, 'body': body, 'page': page, 'env': dict(os.environ)}}, open({str(seen)!r}, 'w'))\n")
    fake.chmod(0o755)
    monkeypatch.setenv("RAVEN_BROWSER", str(fake))
    monkeypatch.setenv("ACME_API_KEY", "x")
    monkeypatch.setenv("HTTPS_PROXY", "http://other.test")
    main(
        ["proxy", str(tmp_path / "acme"), "--scope", f"127.0.0.1:{origin.port}", "--allow-private", "--browser", "--seconds", "20"])
    got = json.loads(seen.read_text())
    flags = got["argv"]
    assert "481516" in got["body"] and "RAVEN proxy" in got["page"]
    profile = next(a for a in flags if a.startswith("--user-data-dir=")).split("=", 1)[1]
    assert "raven-browsing-" in profile and not os.path.exists(os.path.dirname(profile))
    assert any(re.fullmatch(r"--ignore-certificate-errors-spki-list=[A-Za-z0-9+/]{43}=", a) for a in flags) and "--proxy-bypass-list=<-loopback>" in flags
    assert "--ignore-certificate-errors" not in flags and "ACME_API_KEY" not in got["env"] and "HTTPS_PROXY" not in got["env"]
    assert "1 exchanges" in capsys.readouterr().out


def test_no_browser_found(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(browser, "find_browser", lambda: "")
    assert main(["proxy", str(tmp_path / "x"), "--scope", "app.test", "--browser"]) == 2
    assert "RAVEN_BROWSER" in capsys.readouterr().err and not list((tmp_path / "x").glob("curl-*"))


@pytest.mark.skipif(os.name != "posix", reason="SIGINT")
def test_ctrl_c_ends_it_cleanly(tmp_path):
    folder = tmp_path / "acme"
    child = subprocess.Popen([sys.executable, "-m", "raven.active", "proxy", str(folder), "--scope", "app.test"], cwd=ROOT,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert wait_for(lambda: (folder / "curl-a.cfg").exists(), 20)
    time.sleep(0.3)
    child.send_signal(signal.SIGINT)
    out, err = child.communicate(timeout=15)
    assert child.returncode == 0 and "0 exchanges" in out and "Traceback" not in err and not (folder / "curl-a.cfg").exists()


def test_the_app_and_its_agents_cannot_start_it(tmp_path):
    app = pytest.importorskip("raven.active.app")
    for params in ({}, {"dir": str(tmp_path)}, {"dir": str(tmp_path), "search": "x"}):
        with pytest.raises(ValueError):
            app.plan_tool("proxy", {"params": params})
    assert registry.tools()["proxy"] is tool
    # No agent-facing module names the proxy's package, command or record.
    for package in ("agent", "program_agent", "claude", "sec_ai", "agent_env", "ai", "native_ai", "autopilot", "api"):
        for path in (ROOT / "raven" / package).rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            assert not re.search(r"raven\.proxy|from \.+proxy|active\.tools\.proxy|traffic\.db|tools\(\)\[.proxy.\]", text), path


def test_catalogue_leaves_it_out():
    from types import SimpleNamespace
    from raven.active import app
    from raven.scope import Scope
    context = SimpleNamespace(scope=Scope(["app.test"], [], [443]))
    real, app._server = app._server, lambda: SimpleNamespace(_request_context=lambda: context)
    limits, app._limits = app._limits, lambda c: {}
    try:
        names = {t["name"] for t in app.list_catalog()["tools"]}
    finally:
        app._server, app._limits = real, limits
    assert "proxy" not in names and "oob-listen" in names
