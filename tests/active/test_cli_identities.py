"""``--identity-login`` and ``--identity-file`` on the command line."""
import json

from raven.active import cli

from .test_authz_two_accounts import SA, SB, Site, recipe, state


def run(site, tmp_path, capsys, *args):
    out = tmp_path / "out.json"
    (tmp_path / "urls.txt").write_text("\n".join(site.lab.url(p) for p in ("/api/me", "/api/projects")))
    code = cli.main(["authz", "--requests", str(tmp_path / "urls.txt"), "--scope", f"127.0.0.1:{site.lab.port}", "--allow-private", "--rate", "1000",
                     "-H", "Cookie: sid=" + SA, "--json", str(out), *args])
    said = capsys.readouterr()
    return code, json.loads(out.read_text()) if out.exists() else {}, said.out + said.err


def test_recipe_and_state_file(tmp_path, capsys, monkeypatch):
    site = Site()
    site.lab.routes["/login"] = lambda r: (302, {"Location": "/", "Set-Cookie": f"sid={SB}"}, "") if r.form.get("password") == "pw-of-bob-1" else (401, {}, "")
    (tmp_path / "bob.json").write_text(recipe(site))
    (tmp_path / "state.json").write_text(state(("sid", SB, "127.0.0.1", "/", False, -1)))
    monkeypatch.setenv("T_BOB", "pw-of-bob-1")
    for flag in (["--identity-login", f"bob={tmp_path / 'bob.json'}"], ["--identity-file", f"bob={tmp_path / 'state.json'}"]):
        code, data, said = run(site, tmp_path, capsys, *flag)
        assert code == 1 and [f["check_id"] for f in data["findings"]] == ["authz.bola"]
        assert SB not in said + json.dumps(data) and "pw-of-bob-1" not in said + json.dumps(data)


def test_unusable_sessions_stop_before_the_tests(tmp_path, capsys, monkeypatch):
    site = Site()
    site.lab.routes["/login"] = lambda r: (401, {}, "")
    (tmp_path / "bob.json").write_text(recipe(site))
    monkeypatch.setenv("T_BOB", "wrong")
    code, _, said = run(site, tmp_path, capsys, "--identity-login", f"bob={tmp_path / 'bob.json'}")
    assert code == 2 and "identity bob: login step 1" in said and sum(h.path == "/login" for h in site.lab.hits) == 1
    (tmp_path / "state.json").write_text(state(("sid", "x", "else.test", "/", False, -1)))
    code, _, said = run(site, tmp_path, capsys, "--identity-file", f"bob={tmp_path / 'state.json'}")
    assert code == 2 and "no cookie or session header for a host you named" in said


def test_scan_reports_a_dead_session(tmp_path, capsys):
    site = Site()
    har = {"log": {"version": "1.2", "entries": [{"request": {"method": "GET", "url": site.lab.url("/api/me"), "headers": []}, "response": {"status": 200}}]}}
    (tmp_path / "a.har").write_text(json.dumps(har))
    cli.main(["scan", "--import", str(tmp_path / "a.har"), "--scope", f"127.0.0.1:{site.lab.port}", "--allow-private", "--rate", "1000",
              "-H", "Cookie: sid=expired", "--check", "cors.misconfig", "--no-passive"])
    assert "not tested: account A is not signed in" in capsys.readouterr().out
