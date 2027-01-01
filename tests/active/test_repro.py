"""Stand-alone scripts and exact replay: the three answers, what they refuse, and hostile values in a finding."""
import ast
import copy
import json
import os
import shutil
import subprocess
import sys
import zipfile

import pytest

from raven.active import proof, repro
from raven.active.http import Req
from raven.active.tools import verify as tool
from raven.active.session import coerce_params

from .lab import Lab
from .test_tool_authz import A, B, BASE, GONE, NO, authed, fixed_order, js, run_matrix, vulnerable_order
from .test_tool_verify import HTML, LOGIN, PAGE, Switch, after, fixed, vulnerable

CURL = pytest.mark.skipif(not (shutil.which("curl") and shutil.which("bash")), reason="needs bash and curl")
WORDS = {0: "reproduced", 1: "not reproduced", 2: "cannot tell"}


def start(path, *args, **env):
    """Exit code and output of a script, without waiting between requests."""
    clean = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy") and not k.startswith("RAVEN")}
    if path.suffix == ".py":
        code = f"import runpy, sys, time; time.sleep = lambda s: None; sys.argv = {[str(path), *args]!r}; runpy.run_path({str(path)!r}, run_name='__main__')"
        command = [sys.executable, "-I", "-c", code]
    else:
        quick = path.parent / "bin"
        quick.mkdir(exist_ok=True)
        (quick / "sleep").write_text("#!/bin/sh\n")
        (quick / "sleep").chmod(0o755)
        clean["PATH"] = f"{quick}:{clean['PATH']}"
        command = ["bash", str(path), *args]
    got = subprocess.run(command, env={**clean, **env}, capture_output=True, text=True, timeout=60, cwd=path.parent)
    assert "fixed" not in got.stdout.lower() and not got.stderr, got
    if "--show" not in args:
        assert got.stdout.splitlines()[-1].startswith(WORDS[got.returncode] + ": "), got
    return got.returncode, got.stdout


def scripts(folder, doc, **params):
    out = tool.run(None, coerce_params(tool, {"content": json.dumps(doc), "script": str(folder), **params}))
    return out, sorted(folder.glob("*.py")), sorted(folder.glob("*.sh"))


@pytest.fixture(params=[".py", pytest.param(".sh", marks=CURL)])
def kind(request):
    return request.param


def one(folder, doc, kind):
    _, py, sh = scripts(folder, doc)
    return (py if kind == ".py" else sh)[0]


# ── the three answers ────────────────────────────────────────────────────────

ANSWERS = {
    "still there": (vulnerable, 0, "came back"),
    "escaped now": (fixed, 1, "did not come back"),
    "login page": (lambda r: (200, HTML, LOGIN), 2, "login page"),
    "login redirect": (lambda r: (302, {"Location": "/login?next=/search"}, ""), 2, "302"),
    "refused": (lambda r: (403, HTML, "no"), 2, "403"),
    "rate limit": (lambda r: (429, HTML, "slow"), 2, "429"),
    "server error": (lambda r: (500, HTML, "oops"), 2, "500"),
    "probe filtered": (lambda r: (403, HTML, "no") if "<" in r.query["q"] else fixed(r), 2, "the proof request got status 403"),
    "filter page with status 200": (lambda r: (200, HTML, "<h1>Request blocked</h1>") if "<" in r.query["q"] else fixed(r), 2, "filter"),
    "everything is echoed back": (lambda r: (200, HTML, sw_proof[0]), 2, ""),
}
sw_proof = [""]


@pytest.mark.parametrize("name", ANSWERS)
def test_three_answers(tmp_path, kind, name):
    page, code, why = ANSWERS[name]
    sw = Switch()
    with sw.lab.session() as s:
        report = sw.scan(s)
        sw_proof[0] = report.findings[0].response.body          # the same page for every input: the control shows it too
        sent = s.client.sent
        path = one(tmp_path, report.to_dict(), kind)
        assert s.client.sent == sent                             # writing scripts sends nothing
        sw.page = page
        got, out = start(path)
    assert got == code and why in out, out


def test_flaky_and_unreachable(tmp_path):
    sw = Switch()
    with sw.lab.session() as s:
        path = one(tmp_path, sw.scan(s).to_dict(), ".py")
        sw.page = after(5, fixed)
        code, out = start(path)
        assert code == 2 and "1 of 2 rounds" in out
        sw.lab.close()
        code, out = start(path)
        sw.lab.close = lambda: None
    assert code == 2 and "no answer" in out


def test_session_comes_from_the_environment_only(tmp_path, kind):
    sw = Switch(lambda r: vulnerable(r) if r.cookies.get("sid") == "TOPSECRET1" else (200, HTML, LOGIN))
    with sw.lab.session(headers={"Cookie": "sid=TOPSECRET1"}) as s:
        path = one(tmp_path, sw.scan(s).to_dict(), kind)
        assert "TOPSECRET1" not in path.read_text()
        hits = len(sw.lab.hits)
        code, out = start(path)
        assert code == 2 and "RAVEN_SESSION" in out and len(sw.lab.hits) == hits
        assert start(path, RAVEN_SESSION="Cookie: sid=TOPSECRET1")[0] == 0
        assert start(path, RAVEN_SESSION="sid=TOPSECRET1")[0] == 0           # the bare value is enough for one header
        code, out = start(path, RAVEN_SESSION="Cookie: sid=old")
        assert code == 2 and "login page" in out and "sid=old" not in out


def test_python_refuses_another_host_and_bad_sessions(tmp_path):
    sw, other = Switch(), Lab({})
    with sw.lab.session(headers={"Cookie": "a=TOPSECRET1"}) as s, other.session():
        path = one(tmp_path, sw.scan(s).to_dict(), ".py")
        text = path.read_text()
        path.write_text(text.replace(f'"url": "{sw.lab.base}', f'"url": "{other.base}'))
        code, out = start(path, RAVEN_SESSION="a=b")
        assert code == 2 and "another host" in out and not other.hits
        path.write_text(text)
        hits = len(sw.lab.hits)
        for bad in ("Cookie: a=b\nHost: x.test", "X-Other: 1", "Cookie: a=b\nnonsense"):
            assert start(path, RAVEN_SESSION=bad)[0] == 2
        assert len(sw.lab.hits) == hits
        assert start(path, "--show", RAVEN_SESSION="a=b") and len(sw.lab.hits) == hits
        assert "GET " + sw.lab.base in start(path, "--show")[1]


def test_redirects_are_not_followed(tmp_path, kind):
    other = Lab({})
    sw = Switch(lambda r: (302, {"Location": r.query["next"]}, "") if r.query.get("next", "/").startswith(("/", "http")) else (302, {"Location": "/"}, ""))
    sw.url = sw.lab.url("/search?next=/home")
    with sw.lab.session() as s, other.session():
        report = sw.scan(s, "redirect.open")
        path = one(tmp_path, report.to_dict(), kind)
        assert start(path)[0] == 0
        sw.page = lambda r: (302, {"Location": other.url("/trap")}, "")
        assert start(path)[0] == (2 if kind == ".py" else 1) and not other.hits


def test_writes_need_a_flag(tmp_path, kind):
    sw = Switch(lambda r: (200, HTML, PAGE.format(r.form.get("q", ""))))
    with sw.lab.session(allow=("safe", "state_changing")) as s:
        report = sw.scan(s, req=Req(sw.lab.url("/search"), "POST", {"Content-Type": "application/x-www-form-urlencoded"}, "q=shoe&b=1"))
        path = one(tmp_path, report.to_dict(), kind)
        hits = len(sw.lab.hits)
        code, out = start(path)
        assert code == 2 and "--allow-writes" in out and len(sw.lab.hits) == hits
        assert start(path, "--allow-writes")[0] == 0 and sw.lab.hits[-1].form["b"] == "1"


# ── two accounts ─────────────────────────────────────────────────────────────

def orders(lab):
    s = lab.session(headers={"Authorization": "Bearer " + A}, identities={"bob": {"Authorization": "Bearer " + B}})
    return s, [Req(lab.url(p)) for p in ("/api/me", "/api/orders", "/api/orders/1001")]


ACCESS = {
    "open": (authed(vulnerable_order), "reproduced", 0),
    "checked": (authed(fixed_order), "not_reproduced", 1),
    "session ended": (lambda r: NO, "cannot_confirm", 2),
    "refused with 403": (lambda r: js({"e": "no"}, 403) if B in r.headers.get("authorization", "") and "1001" in r.path else authed(vulnerable_order)(r),
                         "cannot_confirm", 2),
    "object deleted": (authed(lambda *_: GONE), "cannot_confirm", 2),
}


def test_authz_finding_is_replayed_as_both_accounts(tmp_path):
    lab = Lab({**BASE, "/api/orders/*": authed(vulnerable_order)})
    session, reqs = orders(lab)
    with session as s:
        doc = run_matrix(s, reqs).to_dict()
        path = one(tmp_path, doc, ".py")
        assert A not in path.read_text() and B not in path.read_text()
        for name, (handler, verdict, code) in ACCESS.items():
            lab.routes["/api/orders/*"] = handler
            row, = tool.run(s, coerce_params(tool, {"content": json.dumps(doc)})).data["verdicts"]
            assert row["verdict"] == verdict, (name, row)
            got, out = start(path, RAVEN_SESSION="Bearer " + A, RAVEN_SESSION_BOB="Bearer " + B)
            assert got == code, (name, out)
        lab.routes["/api/orders/*"] = authed(vulnerable_order)
        if shutil.which("curl"):                                             # grep sees only what the record shows unveiled
            code, out = start(path.with_suffix(".sh"), RAVEN_SESSION="Bearer " + A, RAVEN_SESSION_BOB="Bearer " + B)
            assert code == 2 and "use the Python script" in out
        assert start(path, RAVEN_SESSION_BOB="Bearer " + B)[0] == 0          # account A only vouches for the data
        assert "RAVEN_SESSION_BOB" in start(path, RAVEN_SESSION="Bearer " + A)[1]
        hits = len(lab.hits)
        s.identities.clear()
        v = proof.verify(s, proof.capsule(doc["findings"][0]))
        assert v.verdict == "cannot_confirm" and "missing test account: bob" in v.reason and len(lab.hits) == hits


def verdict_of(s, finding):
    return proof.verify(s, proof.capsule(json.loads(json.dumps(finding.to_dict()))))


def test_apitest_findings_are_replayed_with_a_baseline():
    from . import test_tool_apitest as api
    lab = api.users_lab(False)
    with lab.session(headers=api.AUTH) as s:
        found = api.run_api_tests(s, api.spec({**api.ONE, **api.LIST}), base_url=lab.base).findings
        assert [f.check_id for f in found] == ["api.auth_not_enforced"] * 2
        for f in found:
            sent = len(lab.hits)
            v = verdict_of(s, f)
            assert v.verdict == "reproduced" and v.requests == len(lab.hits) - sent <= 10, v
            assert lab.hits[-1].path == "/users/41" or lab.hits[-1].path == "/users"
            assert "authorization" not in lab.hits[-1].headers                      # the proof goes out without the session
        lab.routes.update(api.users_lab(True).routes)
        for f in found:                                                             # 401 is the fix here, and also a dead end
            assert verdict_of(s, f).verdict == "cannot_confirm"


def test_graphql_findings_are_replayed_and_a_query_is_no_write():
    from . import test_tool_graphql as graph
    server = graph.Server("open", leaky=True)
    with server.lab.session(headers=graph.AUTH) as s:
        found = graph.tool.run(s, coerce_params(graph.tool, {"url": server.lab.url("/graphql")})).findings
        by = {f.check_id: f for f in found}
        assert {"graphql.introspection", "graphql.unauth_data"} <= set(by)
        for name in ("graphql.introspection", "graphql.unauth_data"):
            assert by[name].detail["exchange"]["request"]["method"] == "POST" and not by[name].detail["exchange"]["writes"]
            v = verdict_of(s, by[name])
            assert v.verdict == "reproduced", (name, v)
        server.mode, server.leaky = "hardened", False
        for name in ("graphql.introspection", "graphql.unauth_data"):
            v = verdict_of(s, by[name])
            assert v.verdict in ("not_reproduced", "cannot_confirm"), (name, v)
        assert verdict_of(s, by["graphql.introspection"]).verdict == "not_reproduced" and not server.mutations


def test_replay_limits():
    lab = Lab({**BASE, "/api/orders/*": authed(vulnerable_order)})
    session, reqs = orders(lab)
    with session as s:
        cap = proof.capsule(run_matrix(s, reqs).to_dict()["findings"][0])
        assert proof.check_capsule(json.loads(json.dumps(cap))) == cap and cap["scope"] == "exchange" and cap["identities"] == ["bob"]
        assert "alice@" not in json.dumps(cap)                 # page text stays out of a capsule
        hits = len(lab.hits)

        def sealed(change):
            new = copy.deepcopy(cap)
            change(new)
            new["sha256"] = proof.digest(new)
            return proof.verify(s, new)

        def elsewhere(c):
            c["url"] = c["exchange"]["request"]["url"] = "http://192.0.2.1/a"
            c["exchange"].update(origin="http://192.0.2.1", compare=[])

        assert "outside the engagement scope" in sealed(elsewhere).reason
        assert "may change data" in sealed(lambda c: c["exchange"]["request"].update(method="DELETE")).reason
        assert "may change data" in sealed(lambda c: c["exchange"]["compare"][0]["request"].update(method="DELETE")).reason
        assert "no comparison request" in sealed(lambda c: c["exchange"].update(compare=[])).reason
        assert "checksum" in proof.verify(s, {**cap, "title": "x"}).reason
        s.client.bind_credentials(hosts=["other.test"])
        assert "not sent to this host" in proof.verify(s, cap).reason
        assert len(lab.hits) == hits


# ── hostile values ───────────────────────────────────────────────────────────

NASTY = ['"""\nimport os; os.system("touch pwned")\n"""', "'); __import__('os').system('touch pwned') #", "$(touch pwned)", "`touch pwned`",
         "'; touch pwned; '", "\"; touch pwned; \"", "\\", "\\'", "%s %(x)s {x} ${HOME}", "a\nb\r\nc", "\u2028touch pwned\u202e", "\x1b]0;x\x07",
         "!!", "-o pwned", "@/etc/passwd", "--config pwned", "EOF\ntouch pwned\nEOF", "]; touch pwned; #", "\ud800"]


@pytest.mark.parametrize("text", NASTY, ids=range(len(NASTY)))
def test_hostile_values_stay_data(tmp_path, text, kind):
    """A target chooses titles, parameter names, header values and bodies. None of them may become code."""
    echo = lambda r: (200, HTML, "<i>proof-line</i>" if r.body == body else "<i>other</i>")
    lab = Lab({"/p": echo})
    body = (text + "\n").encode("utf-8", "replace").decode()
    plain = "".join(c for c in text if c.isprintable() and ord(c) < 128) or "x"
    with lab.session(allow=("safe", "state_changing")) as s:
        ask = lambda b: s.send(Req(lab.url("/p"), "POST", {"Content-Type": "text/plain", "X-Note": plain}, b))
        ask("other")
        from raven.active.model import Finding
        f = Finding("x.hostile", text, "high", "firm", lab.url("/p"), text + " 'proof-line'", param=text, point="json",
                    request=Req(lab.url("/p"), "POST", {}, body), response=ask(body), steps=[Req(lab.url("/p"), "POST", (), "other")])
        doc = json.loads(json.dumps(f.to_dict()))
        x = doc["detail"]["exchange"]
        assert x["no_replay"] == "", x["no_replay"]
        path = tmp_path / ("x" + kind)
        source = (repro.python_script if kind == ".py" else repro.curl_script)(x, text)
        path.write_text(source)
        if kind == ".py":
            names = [n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "system"]
            assert not names and source.isascii()
        code, out = start(path, "--allow-writes")
        assert code == 0, out
        assert not [p for p in tmp_path.rglob("*") if "pwned" in p.name]
        assert lab.hits[-1].body == body and lab.hits[-1].headers["x-note"] == plain.strip()
        assert not any(c in out for c in "\x1b\u202e\u2028")


def test_hostile_check_id_and_folder(tmp_path):
    sw = Switch()
    with sw.lab.session() as s:
        doc = sw.scan(s).to_dict()
    doc["findings"][0]["check_id"] = "../../../evil; rm -rf ~"
    outside = tmp_path / "victim"
    outside.write_text("keep")
    out, py, sh = scripts(tmp_path / "out", doc)
    assert len(py) == len(sh) == 1 and len(out.data["files"]) == 2 and (py[0].stat().st_mode & 0o077) == 0
    py[0].unlink()
    py[0].symlink_to(outside)
    scripts(tmp_path / "out", doc)
    assert outside.read_text() == "keep" and not py[0].is_symlink()
    bad = copy.deepcopy(doc)
    bad["findings"][0]["detail"]["exchange"]["request"]["url"] = "http://other.test/$(id)"
    out, py, _ = scripts(tmp_path / "bad", bad)
    assert not py and "another host" in out.lines[1]
    out, *_ = scripts(tmp_path / "junk", {"findings": [{"check_id": 3}, 7, {"check_id": "a", "detail": {"exchange": []}}, None]})
    assert out.data["files"] == [] and len(out.lines) == 5


def test_a_label_becomes_a_safe_variable_name():
    env = repro.environment({"session": ["Cookie"], "b-1": ["Cookie"], "b 1": ["Cookie"], "$(id)": ["Cookie"], "é": ["Cookie"]})
    names = [v["env"] for v in env.values()]
    assert len(set(names)) == 5 and all(n.replace("_", "").isalnum() and n.isascii() for n in names)


# ── command line and evidence pack ───────────────────────────────────────────

def test_command_line_writes_without_a_scope(tmp_path, capsys):
    from raven.active import cli
    sw = Switch()
    with sw.lab.session() as s:
        (tmp_path / "scan.json").write_text(json.dumps(sw.scan(s).to_dict()))
    assert cli.main(["verify", "--content", str(tmp_path / "scan.json"), "--script", str(tmp_path / "out"), "--pack", str(tmp_path / "out")]) == 0
    assert "nothing sent" in capsys.readouterr().out
    assert sorted(p.suffix for p in (tmp_path / "out").iterdir()) == [".py", ".sh", ".zip"]


def test_pack_holds_the_exchanges_without_secrets(tmp_path):
    from raven.reportkit import evidence_pack
    lab = Lab({**BASE, "/api/orders/*": authed(vulnerable_order)})
    session, reqs = orders(lab)
    with session as s:
        doc = run_matrix(s, reqs).to_dict()
    tool.run(None, coerce_params(tool, {"content": json.dumps(doc), "pack": str(tmp_path)}))
    path, = tmp_path.glob("*.zip")
    assert evidence_pack.verify_zip(path.read_bytes()).ok
    with zipfile.ZipFile(path) as z:
        texts = {n: z.read(n).decode() for n in z.namelist()}
    everything = "\n".join(texts.values())
    assert A not in everything and B not in everything and "alice@mail-lab.io" not in everything
    assert "sha256" in texts["evidence/proof.response.txt"] and "GET /api/orders/1001 HTTP/1.1" in texts["evidence/proof.request.txt"]
    assert any(n.endswith(".py") for n in texts) and any("reference" in n for n in texts)
    with pytest.raises(evidence_pack.EvidencePackError):
        evidence_pack.from_finding({"title": "x"})
