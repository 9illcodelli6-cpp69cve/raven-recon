"""cmdi.* against a real ``sh -c`` with a fixed harmless prefix (echo) and no PATH, on loopback only."""
import random
import re
import shlex
import subprocess
import time
from types import SimpleNamespace

import pytest

from raven.active.checks import cmdi
from raven.active.checks.cmdi import CmdiEcho, CmdiOob, CmdiTime, echo_payload
from raven.active.engine import Scanner, ScanOptions
from raven.active.http import Req, Resp
from raven.active.oob import Interaction, Oob

from .lab import Lab, run_check

HTML = {"Content-Type": "text/html"}


def sh(command, path="/nonexistent"):
    """Only builtins run unless ``path`` is given; empty environment, root as working directory."""
    out = subprocess.run(["/bin/sh", "-c", command], env={"PATH": path}, cwd="/", stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=8, text=True,
                         errors="replace")        # echo turns the \123 of a split host name into one byte
    return out.stdout


def cmd_exe(line):
    """The part of cmd.exe that matters: ``&`` outside quotes, echo, rem (to end of line) and set /a."""
    out, command, quoted = "", "", False

    def run(c):
        c = c.lstrip()
        if c.startswith("echo "):
            return c[5:] + "\r\n"
        m = re.fullmatch(r"set /a (\d+)\*(\d+)\s*", c)
        return str(int(m[1]) * int(m[2])) if m else ""
    for ch in line + "&":
        if ch == '"':
            quoted = not quoted
        if ch == "&" and not quoted:
            if re.match(r"\s*rem \S", command):
                break
            out, command = out + run(command), ""
        else:
            command += ch
    return out


def scan(route, check=CmdiEcho, value="host1", allow=("safe", "intrusive"), **kw):
    lab = Lab({"/p": route})
    with lab.session(allow=allow, **kw) as s:
        found = run_check(s, check, Req(lab.url("/p?ip=" + value)))
    return found, lab.hits[2:]


def shell_page(template, clean=lambda v: v, runner=sh):
    return lambda r: "<pre>%s</pre>" % runner(template % clean(r.query["ip"]))


@pytest.mark.parametrize("template,context", [
    ("echo ping %s", "unquoted"), ("echo ping %s 2>&1 | cat", "unquoted"),
    ("echo ping '%s' -c 1", "single-quoted"), ('echo ping "%s" -c 1', "double-quoted"),
    (': "%s" -c 1', "double-quoted")])
def test_echo_in_every_context(template, context):
    found, hits = scan(shell_page(template), CmdiEcho())
    assert [f.confidence for f in found] == ["confirmed"] and len(hits) == 3
    d = found[0].detail
    assert d["context"] == context and d["separator"] == ";" and d["shell"].startswith("sh")
    assert found[0].severity == "critical" and found[0].steps


@pytest.mark.parametrize("bad,separator,cap", [(";", "|", 5), (";|&", "line break", 6)])
def test_other_separators(bad, separator, cap):
    clean = lambda v: re.sub(f"[{re.escape(bad)}]", "", v)
    found, hits = scan(shell_page(": %s", clean), CmdiEcho())
    assert found[0].detail["separator"] == separator and len(hits) <= cap
    assert found[0].detail["context"] == "unquoted"


def test_expansion_inside_double_quotes():
    """Quotes and ; are escaped, $( ) is not: no new command starts, but the shell still evaluates."""
    clean = lambda v: v.replace('"', '\\"')
    found, hits = scan(shell_page('echo ping "%s"', clean), CmdiEcho())
    assert found[0].detail["separator"] == "$( )" and "argument" in found[0].detail["context"] and len(hits) == 3


@pytest.mark.parametrize("template,context", [("ping %s -n 1", "unquoted"), ('ping "%s" -n 1', "double-quoted")])
def test_cmd_exe(template, context):
    found, hits = scan(shell_page(template, runner=cmd_exe), CmdiEcho())
    assert found[0].detail["shell"] == "cmd.exe" and found[0].detail["context"] == context and len(hits) == 4


def test_line_breaks_shown_as_br():
    runner = lambda c: cmd_exe(c).replace("\r\n", "<br />\n")
    assert scan(shell_page("ping %s", runner=runner), CmdiEcho())[0]


SAFE = {
    "quoted": shell_page("echo ping %s", shlex.quote),
    "verbatim": lambda r: "<p>ping %s</p>" % r.query["ip"],
    "static": lambda r: "<p>ok</p>",
    "always error": lambda r: (500, HTML, "error"),
    "random": lambda r: "<p>%d</p>" % time.monotonic_ns(),
    "calculator": lambda r: "<p>%s</p>" % re.sub(
        r"\$?\(?\(?(\d+)\*(\d+)\)?\)?", lambda m: str(int(m[1]) * int(m[2])), r.query["ip"]),
}


@pytest.mark.parametrize("name", SAFE)
def test_echo_safe(name):
    found, hits = scan(SAFE[name], CmdiEcho())
    assert not found and len(hits) <= 4


@pytest.mark.parametrize("sep", [";", "|", "\n", "cmd"])
def test_payload_never_matches_its_own_proof(sep):
    for evaluate in (True, False):
        suffix, patterns = echo_payload(sep, evaluate=evaluate)
        assert not any(re.search(p, suffix) for p in patterns)


# ── time ─────────────────────────────────────────────────────────────────────

@pytest.fixture
def quick(monkeypatch):
    monkeypatch.setattr(CmdiTime, "delays", (0.5, 0.3))


@pytest.mark.parametrize("template", [": %s", ": '%s' x", ': "%s" x'])
def test_time(quick, template):
    def route(r):
        sh(template % r.query["ip"], path="/usr/bin:/bin")
        return "done"
    found, hits = scan(route, CmdiTime())
    assert [f.confidence for f in found] == ["confirmed"] and len(hits) == 6
    assert found[0].detail["technique"] == "; sleep" and len(found[0].detail["elapsed_ms"]) == 6


def test_time_safe_pages(quick):
    def quoted(r):
        sh(": " + shlex.quote(r.query["ip"]), path="/usr/bin:/bin")
        return "done"
    calls = []

    def sometimes_slow(r):                            # slow once, for a reason that is not the payload
        calls.append(1)
        time.sleep(0.55 if len(calls) == 3 else 0)
        return "x"

    def slow_on_input(r):                             # slow for every unusual value, whatever the number
        time.sleep(0.55 if "sleep" in r.query["ip"] else 0)
        return "x"

    def always_slow(r):
        time.sleep(0.12)
        return "x"
    for route, cap in ((quoted, 3), (sometimes_slow, 4), (slow_on_input, 2), (always_slow, 3)):
        found, hits = scan(route, CmdiTime())
        assert not found and len(hits) <= cap


def test_server_that_stalls_now_and_then(monkeypatch):
    """Delays of exactly two or three seconds at random must not add up to a proof."""
    rng = random.Random(4)
    point = SimpleNamespace(request=Req("http://lab.test/p?ip=a"), kind="query", name="ip", append=lambda s: Req("http://lab.test/p?ip=a"))
    monkeypatch.setattr("raven.active.checks.cmdi.deletes", lambda p: False)
    answer = lambda *a: Resp(True, 200, {}, "x", elapsed_ms=rng.choice((20, 20, 20, 2020, 3020)))
    calm = SimpleNamespace(samples=[Resp(True, 200, {}, "x", elapsed_ms=20)])
    ctx = SimpleNamespace(send=answer, baseline=lambda r: calm)
    found = sum(bool(list(CmdiTime().run_point(ctx, point, None))) for _ in range(3000))
    assert found <= 30                                # about 0.4 %; with four measurements it was 3 %


@pytest.mark.parametrize("url,method", [("/file/delete?ip=a", "GET"), ("/p?ip=a&action=remove", "GET"), ("/p?ip=a", "DELETE")])
def test_deletions_get_no_probe(url, method):
    """``rm -r /srv/$ip/cache`` cut off after the value would delete too much."""
    lab = Lab({"/p": lambda r: "x", "/file/delete": lambda r: "x"})
    with lab.session(allow=("safe", "intrusive", "state_changing")) as s:
        for check in (CmdiEcho, CmdiTime, CmdiOob):
            assert run_check(s, check(), Req(lab.url(url), method), name="ip") == []
    assert len(lab.hits) == 2


def test_risk_and_delay_limits():
    assert CmdiTime.info.risk == "intrusive" and max(CmdiTime.delays) <= 5
    assert CmdiOob.info.needs_oob and CmdiEcho.info.risk == "safe"


# ── out of band ──────────────────────────────────────────────────────────────

class FakeOob(Oob):
    """Looked-up names become interactions, as on a real DNS server."""

    def __post_init__(self):
        super().__post_init__()
        self.names = []

    def poll(self):
        names, self.names = self.names, []
        return [Interaction(t, "dns", "192.0.2.1") for n in names for t in self.handles if t in n.split(".")]


NSLOOKUP = "nslookup() { echo \"DNS<$1>\"; }; "       # no lookup leaves the machine: a function records the name


def oob_scan(monkeypatch, route_for):
    from raven.active import registry
    monkeypatch.setattr(registry, "load", lambda: {"cmdi.oob": CmdiOob()})
    oob = FakeOob("oob.test")
    lab = Lab({"/p": route_for(oob)})
    with lab.session(oob=oob) as s:
        rep = Scanner(s, ScanOptions(oob_wait=0.05, passive=False)).run([lab.url("/p?ip=h")])
    assert not rep.errors
    return rep.findings, lab.hits[2:], oob


@pytest.mark.parametrize("template", [": %s", ": '%s' x", ': "%s" x'])
def test_oob(monkeypatch, template):
    def route_for(oob):
        def route(r):
            oob.names += re.findall(r"DNS<(.*?)>", sh(NSLOOKUP + template.replace(": ", "echo ") % r.query["ip"]))
            return "queued"
        return route
    found, hits, oob = oob_scan(monkeypatch, route_for)
    assert [(f.check_id, f.confidence, f.param) for f in found] == [("cmdi.oob", "confirmed", "ip")]
    assert len(hits) == 3 and found[0].request and found[0].detail["interactions"]


def test_oob_ignores_software_that_resolves_names_in_the_request(monkeypatch):
    def route_for(oob):
        def route(r):
            oob.names += re.findall(r"[\w.-]+\.oob\.test", r.query["ip"])
            return "logged"
        return route
    found, hits, oob = oob_scan(monkeypatch, route_for)
    assert not found and len(oob.handles) == 3


def test_oob_off_sends_nothing():
    found, hits = scan(SAFE["static"], CmdiOob())
    assert not found and not hits


def test_commands_are_only_the_documented_ones():
    source = open(cmdi.__file__, encoding="utf-8").read()
    assert not re.search(r"/etc/|whoami|\bcat \b|\$\{?[A-Z]{3,}|%[A-Z]{3,}%|>\s*/", source)
