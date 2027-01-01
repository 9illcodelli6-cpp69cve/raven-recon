import json

import pytest

from raven.active.http import StopScan
from raven.active.nuclei import loader, runner
from raven.active.oob import Interaction, Oob
from raven.active.session import coerce_params
from raven.active.tools import templates as tool

from .lab import Lab

HTML = {"Content-Type": "text/html"}


def tpl(tid, http, severity="high", tags="test", extra="", info=""):
    return f"id: {tid}\ninfo:\n  name: Sample {tid}\n  severity: {severity}\n  tags: {tags}\n{info}{extra}http:\n{http}"


CONFIG = tpl("backup-config", """  - method: GET
    path:
      - "{{BaseURL}}/old/config.bak"
      - "{{BaseURL}}/config.bak"
    stop-at-first-match: true
    matchers-condition: and
    matchers:
      - type: word
        words: ["db_host=", "db_user="]
        condition: and
      - type: word
        part: header
        words: ["text/html"]
        negative: true
      - type: status
        status: [200]
    extractors:
      - type: regex
        name: host
        group: 1
        regex: ['db_host=(\\S+)']
""", info="  classification:\n    cwe-id: CWE-530\n    cve-id: CVE-2020-12345\n  reference:\n    - https://example.test/advisory\n")


def go(lab, text=None, allow=("safe",), budget=500, oob=None, **params):
    if text:
        params["templates"] = text
    kw = {"oob": oob} if oob else {}
    with lab.session(allow=allow, budget=budget, **kw) as s:
        return tool.run(s, coerce_params(tool, {"url": [lab.base], "tech_aware": False, **params}))


def config_lab(**more):
    return Lab({"/config.bak": lambda r: (200, {"Content-Type": "text/plain"}, "db_host=db1.local\ndb_user=app\n"), **more})


@pytest.mark.parametrize("pyyaml", [True, False])
def test_match_with_all_fields(pyyaml, monkeypatch):
    if not pyyaml:
        monkeypatch.setattr(loader, "_yaml", None)
    lab = config_lab()
    res = go(lab, CONFIG)
    f, = res.findings
    assert (f.check_id, f.severity, f.confidence, f.cwe) == ("template.backup-config", "high", "firm", "CWE-530")
    assert f.url == lab.url("/config.bak") and "db1.local" in f.evidence and f.references == ("https://example.test/advisory",)
    assert f.detail["cve"] == "CVE-2020-12345" and f.detail["extracted"] == {"host": ["db1.local"]}
    assert len(lab.hits) == 3, "two paths and one control"
    json.dumps(res.to_dict())
    assert "1 runnable" in res.lines[0] and res.data["ran"] == 1


@pytest.mark.parametrize("fallback", [
    lambda r: (404, HTML, "<h1>nope</h1>"),
    lambda r: (200, HTML, "db_host= db_user= docs"),                                     # negative header matcher
    lambda r: (200, {"Content-Type": "text/plain"}, "db_host=a\ndb_user=b"),             # same answer everywhere
    lambda r: (200, {"Content-Type": "text/plain"}, "you asked for " + r.raw_path),
    lambda r: (500, {"Content-Type": "text/plain"}, "db_host=a\ndb_user=b"),
])
def test_no_match_on_other_pages(fallback):
    lab = Lab({}, fallback=fallback)
    res = go(lab, CONFIG)
    assert res.findings == [] and len(lab.hits) <= 4


def test_dropped_generic_matches_are_counted():
    lab = Lab({}, fallback=lambda r: (200, HTML, "admin"))
    res = go(lab, tpl("adm", "  - path: ['{{BaseURL}}/admin/']\n    matchers:\n      - type: word\n        words: [admin]\n"))
    assert not res.findings and len(res.data["generic_matches"]) == 1 and any("random path" in x for x in res.lines)
    assert lab.hits[1].path.count("/") == 2 and lab.hits[1].path.endswith("/")


def test_one_control_serves_all_payloads():
    lab = Lab({}, fallback=lambda r: (200, HTML, "admin"))
    go(lab, tpl("adm", "  - path: ['{{BaseURL}}/{{x}}']\n    payloads:\n      x: [a, b, c, d]\n    matchers:\n"
                       "      - {type: word, words: [admin]}\n"))
    assert len(lab.hits) == 5


def test_status_only_match_is_tentative():
    lab = Lab({"/server-status": lambda r: "x"})
    text = tpl("st", "  - path: ['{{BaseURL}}/server-status']\n    matchers:\n      - type: status\n        status: [200]\n")
    assert [f.confidence for f in go(lab, text).findings] == ["tentative"]


LOGIN = tpl("two-step", """  - raw:
      - |
        GET /form HTTP/1.1
        Host: {{Hostname}}
      - |
        POST /submit?u={{url_encode("a b")}} HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/x-www-form-urlencoded
        Content-Length: 999

        csrf={{token}}&v={{marker}}
    extractors:
      - type: regex
        name: token
        group: 1
        internal: true
        regex: ['name="csrf" value="([a-f0-9]+)"']
    matchers:
      - type: dsl
        condition: and
        dsl:
          - status_code_1 == 200 && status_code_2 == 200
          - contains(body_2, concat("saved:", marker))
          - 'contains(content_type_2, "html") && !contains(body_1, "saved")'
""", extra='variables:\n  raw: "{{randstr}}"\n  marker: "{{to_upper(raw)}}"\n')


def test_multi_step_raw_with_extractor_cookie_and_state_changing_gate():
    def routes():
        return {"/form": lambda r: (200, {**HTML, "Set-Cookie": "sid=abc; Path=/"}, '<input name="csrf" value="c0ffee">'),
                "/submit": lambda r: (200, HTML, "saved:" + r.form["v"]) if r.method == "POST" and r.query["u"] == "a b" and (
                    r.form["csrf"], r.cookies.get("sid")) == ("c0ffee", "abc") else (403, HTML, "no")}
    lab = Lab(routes())
    res = go(lab, LOGIN)
    assert not lab.hits and res.data["skipped"] == {"needs the state_changing opt-in (POST)": 1}
    lab = Lab(routes())
    with lab.session(allow=("safe", "state_changing"), headers={"Cookie": "mine=1"}) as s:
        res = tool.run(s, coerce_params(tool, {"url": [lab.base], "templates": LOGIN, "tech_aware": False}))
    assert len(res.findings) == 1 and res.findings[0].method == "POST" and len(lab.hits) == 2
    assert lab.hits[1].cookies == {"mine": "1", "sid": "abc"}, "the operator's session stays"


def test_hostile_response_cannot_expand_or_replace_variables():
    lab = Lab({"/a": lambda r: (200, {**HTML, "Secret": "evil", "X-Next": "{{secret}}"}, "t={{secret}};"), "/b": lambda r: r.query["q"]})
    text = tpl("h", """  - raw:
      - "GET /a HTTP/1.1"
      - "GET /b?q={{t}}-{{secret}} HTTP/1.1"
    extractors:
      - {type: regex, name: t, internal: true, group: 1, regex: ['t=(.*?);']}
    matchers:
      - {type: word, words: [never]}
""", extra="variables:\n  secret: mine\n")
    go(lab, text)
    assert lab.hits[1].query["q"] == "{{secret}}-mine"


def test_unresolved_variable_sends_nothing():
    lab = Lab({}, fallback=lambda r: "x")
    res = go(lab, tpl("u", "  - path: ['{{BaseURL}}/{{token}}']\n    matchers:\n      - {type: word, words: [x]}\n"))
    assert not lab.hits and res.data["skipped"] == {"token has no value": 1}


@pytest.mark.parametrize("attack,want", [("pitchfork", ["a1", "b2"]), ("clusterbomb", ["a1", "a2", "b1", "b2"])])
def test_payload_attacks(attack, want):
    lab = Lab({}, fallback=lambda r: "x")
    go(lab, tpl("p", "  - path: ['{{BaseURL}}/?q={{x}}{{y}}']\n    attack: " + attack + "\n    payloads:\n      x: [a, b]\n"
                "      y: [1, 2]\n    matchers:\n      - {type: word, words: [never]}\n"))
    assert [h.query["q"] for h in lab.hits] == want


def test_payload_sets_are_capped():
    lab = Lab({}, fallback=lambda r: "x")
    many = ", ".join(map(str, range(40)))
    go(lab, tpl("p", f"  - path: ['{{{{BaseURL}}}}/?q={{{{x}}}}{{{{y}}}}']\n    attack: clusterbomb\n    payloads:\n"
                     f"      x: [{many}]\n      y: [{many}]\n    matchers:\n      - {{type: word, words: [never]}}\n"))
    assert len(lab.hits) == loader.MAX_COMBINATIONS


@pytest.mark.parametrize("body,hit", [
    ("- {type: regex, part: body, regex: ['(?i)VERSION [0-9.]+']}", True),
    ("- {type: word, words: ['VERSION'], case-insensitive: true}", True), ("- {type: word, words: ['VERSION']}", False),
    ("- {type: word, part: x_engine, words: ['acme']}", True), ("- {type: word, part: header, words: ['X-Engine: acme']}", True),
    ("- {type: word, part: response, words: ['HTTP/1.1 200 OK']}", True),
    ("- {type: word, part: x_absent, words: ['a'], negative: true}", False),      # nothing to look at proves nothing
    ("- {type: size, size: [22]}", True), ("- {type: binary, binary: ['6162 6162']}", True),
    ("- {type: dsl, dsl: ['contains(header, \"acme\") && compare_versions(\"1.2\", \"< 2\")']}", True),
    ("- {type: dsl, dsl: ['!contains(body_9, \"x\")']}", False), ("- {type: dsl, dsl: ['len(body)']}", False),
    ("- {type: word, words: ['version'], internal: true}", False),
    ("- {type: word, words: ['{{concat(\"ver\", \"sion\")}}']}", True),
])
def test_matchers(body, hit):
    lab = Lab({"/p": lambda r: (200, {**HTML, "X-Engine": "acme"}, "abab version 1.2 {}<>!")})
    res = go(lab, tpl("m", "  - path: ['{{BaseURL}}/p']\n    matchers:\n      " + body + "\n"))
    assert bool(res.findings) is hit


def test_extractors_alone_report_and_json_kval_work():
    lab = Lab({"/v": lambda r: (200, {"Content-Type": "application/json", "X-Build": "77"},
                                '{"app": {"v-no": "3.1"}, "rows": [{"id": 5}, {"id": 6}]}')})
    f, = go(lab, tpl("e", """  - path: ["{{BaseURL}}/v"]
    extractors:
      - {type: json, name: v, json: ['.app."v-no"']}
      - {type: json, name: ids, json: ['.rows[].id']}
      - {type: kval, name: build, kval: [x_build]}
      - {type: dsl, name: d, dsl: ['len(body) > 5']}
      - {type: xpath, name: x, xpath: ['/a']}
""", severity="odd")).findings
    assert f.detail["extracted"] == {"v": ["3.1"], "ids": ["5", "6"], "build": ["77"], "d": ["true"]} and f.severity == "info"


def test_redirects_stay_in_scope_and_are_opt_in():
    routes = {"/go": lambda r: (302, {"Location": "/end"}, ""), "/end": lambda r: "final page",
              "/out": lambda r: (302, {"Location": "http://elsewhere.test/"}, "")}
    body = "  - path: ['{{BaseURL}}%s']\n%s    matchers:\n      - {type: word, words: [final]}\n"
    assert not go(Lab(routes), tpl("r", body % ("/go", ""))).findings
    f, = go(Lab(routes), tpl("r", body % ("/go", "    redirects: true\n    max-redirects: 2\n"))).findings
    assert f.url.endswith("/end")
    lab = Lab(routes)
    assert not go(lab, tpl("r", body % ("/out", "    redirects: true\n"))).findings and len(lab.hits) == 1
    loop = Lab({}, fallback=lambda r: (302, {"Location": r.path + "a"}, ""))
    go(loop, tpl("r", body % ("/go", "    redirects: true\n")))
    assert len(loop.hits) == 1 + loader.MAX_REDIRECTS


def test_other_hosts_and_host_headers_are_refused():
    lab = Lab({}, fallback=lambda r: "x")
    http = "    matchers:\n      - {type: word, words: [x]}\n"
    res = go(lab, tpl("o", "  - path: ['http://elsewhere.test/']\n" + http))
    assert res.data["skipped"] == {"request outside the scope": 1}
    lab2 = Lab({}, fallback=lambda r: "x")
    res = go(lab2, tpl("o", "  - raw: [\"GET / HTTP/1.1\\nHost: other.test\\n\\n\"]\n" + http))
    assert res.data["skipped"] == {"needs a custom Host header": 1} and not lab.hits + lab2.hits


@pytest.mark.parametrize("tags", ["fuzz", "intrusive", "default-login"])
def test_intrusive_tags_need_the_opt_in(tags):
    text = tpl("i", "  - path: ['{{BaseURL}}/']\n    matchers:\n      - {type: word, words: [hello]}\n", tags=f"a,{tags}")
    lab = Lab({"/": lambda r: "hello"})
    res = go(lab, text)
    assert not lab.hits and f"(tag {tags})" in next(iter(res.data["skipped"]))
    assert go(Lab({"/": lambda r: "hello"}), text, allow=("safe", "intrusive")).findings
    dos = Lab({"/": lambda r: "hello"})
    go(dos, text.replace(f"a,{tags}", f"dos,{tags}"), allow=("safe", "intrusive", "state_changing"))
    assert not dos.hits


@pytest.mark.parametrize("tags", ["brute-force", "token-spray", "credential-stuffing"])
def test_password_guessing_never_runs(tags):
    text = tpl("i", "  - path: ['{{BaseURL}}/']\n    matchers:\n      - {type: word, words: [hello]}\n", tags=f"a,{tags}")
    lab = Lab({"/": lambda r: "hello"})
    go(lab, text, allow=("safe", "intrusive", "state_changing"))
    assert not lab.hits


def folder(tmp_path, **files):
    for name, text in files.items():
        (tmp_path / f"{name}.yaml").write_text(text)
    return str(tmp_path)


def page(tid, word, path="/", **kw):
    return tpl(tid, f"  - path: ['{{{{BaseURL}}}}{path}']\n    matchers:\n      - {{type: word, words: ['{word}']}}\n", **kw)


def test_folder_filters_clustering_and_counts(tmp_path):
    files = {f"t{i}": page(f"t{i}", "hello", severity="low") for i in range(10)}
    files |= {"crit": page("crit", "nothing", "/x", severity="critical", tags="cve"), "broken": "a: [", "dns": "id: d\ninfo: {name: d}\ndns: [1]\n"}
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "x.yaml").write_text(files["t0"])
    where = folder(tmp_path, **files)
    lab = Lab({"/": lambda r: "hello"})
    res = go(lab, dir=where)
    assert len(res.findings) == 10 and len(lab.hits) == 2 and res.data["cache_hits"] == 9
    assert lab.hits[0].path == "/x", "most severe first"
    assert res.data["files"] == 13 and res.data["skipped"] == {"invalid YAML": 1, "dns protocol": 1}
    for params, ids in (({"severity": "critical"}, 1), ({"tags": "cve"}, 1), ({"exclude_tags": "cve"}, 10),
                        ({"ids": "T1,t2*"}, 2), ({"max_templates": 3}, 3)):
        res = go(Lab({"/": lambda r: "hello"}), dir=where, **params)
        assert res.data["ran"] == ids, params
    assert res.data["left_out"] == 8
    for bad in ({"severity": "huge"}, {"max_templates": 0}, {"templates": "x"}, {"dir": str(tmp_path / "none")}):
        with pytest.raises(ValueError):
            go(Lab({}), **{"dir": where, **bad})


def test_detected_technology_goes_first(tmp_path):
    where = folder(tmp_path, a=page("a", "x", "/1", severity="critical"), b=page("b", "x", "/2", severity="low", tags="wordpress"))
    lab = Lab({"/": lambda r: '<meta name="generator" content="WordPress 6.4">'})
    go(lab, dir=where, tech_aware=True)
    assert [h.path for h in lab.hits] == ["/", "/2", "/1"]


def test_budget_end_keeps_results_and_stop_scan_is_not_swallowed(tmp_path, monkeypatch):
    where = folder(tmp_path, a=page("a", "hello", severity="critical"), **{f"n{i}": page(f"n{i}", "x", f"/{i}") for i in range(9)})
    lab = Lab({"/": lambda r: "hello"})
    res = go(lab, dir=where, budget=4)
    assert len(res.findings) == 1 and len(lab.hits) == 4 and "budget" in res.data["ended"]
    lab = Lab({})
    with lab.session() as s:
        monkeypatch.setattr(s.client, "send", lambda *a, **k: (_ for _ in ()).throw(StopScan("emergency")))
        with pytest.raises(StopScan):
            tool.run(s, coerce_params(tool, {"url": [lab.base], "dir": where}))


def test_dead_target_is_given_up(tmp_path):
    where = folder(tmp_path, **{f"n{i}": page(f"n{i}", "x", f"/{i}") for i in range(30)})
    lab = Lab({})
    with lab.session() as s:
        lab.server.server_close()
        res = tool.run(s, coerce_params(tool, {"url": [lab.base], "dir": where}))
    assert res.data["requests"] == runner.MAX_FAILURES and any("stopped answering" in x for x in res.lines)


class FakeOob(Oob):
    """Reports an interaction for every token the lab "resolved"."""
    seen: list = []

    def poll(self):
        return [Interaction(t, p) for t in self.handles if t in "".join(self.seen) for p in ("dns", "http")]


def test_out_of_band(monkeypatch):
    monkeypatch.setattr(runner, "OOB_WAIT", 0.2)
    text = tpl("blind", """  - path: ["{{BaseURL}}/fetch?u=http://{{interactsh-url}}/"]
    matchers-condition: and
    matchers:
      - {type: word, part: interactsh_protocol, words: [http]}
      - {type: status, status: [200]}
""")
    assert "out-of-band" in next(iter(go(Lab({}), text).data["skipped"]))
    FakeOob.seen = []
    vulnerable = Lab({"/fetch": lambda r: FakeOob.seen.append(r.query["u"]) or "ok"})
    f, = go(vulnerable, text, oob=FakeOob("oob.test")).findings
    assert f.confidence == "confirmed" and "http interaction" in f.evidence
    FakeOob.seen = []
    assert not go(Lab({"/fetch": lambda r: "fetched " + r.query["u"]}), text, oob=FakeOob("oob.test")).findings


def test_base_path_and_url_encoding():
    lab = Lab({}, fallback=lambda r: "x")
    http = "    matchers:\n      - {type: word, words: [never]}\n"
    with lab.session() as s:
        for path in ("  - path: ['{{BaseURL}}/a b\\c?q=\"é']\n", "  - raw: ['GET /r HTTP/1.1']\n", "  - path: ['{{RootURL}}/top']\n"):
            tool.run(s, coerce_params(tool, {"url": [lab.url("/app/?x=1")], "templates": tpl("b", path + http), "tech_aware": False}))
    assert [h.raw_path for h in lab.hits] == ["/app/a%20b%5Cc?q=%22%C3%A9", "/app/r", "/top"]


def test_command_line_shape():
    assert tool.NAME == "templates" and {p.name for p in tool.PARAMS} >= {"url", "dir", "templates", "severity", "tags", "ids"}
