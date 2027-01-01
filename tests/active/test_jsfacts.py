"""Scripts become requests: what crawl and jsrecon send, hold back, verify and report. Loopback labs only."""
import json

import pytest

from raven.active.engine import ScanOptions, Scanner
from raven.active.http import Client, Req, Resp
from raven.active.jsfacts import (Ids, ScriptFacts, app_roots, is_cut, manifest_scripts, parameter_names, read_whole, to_request, windows)
from raven.active.session import coerce_params
from raven.active.tools import jsrecon
from raven.active.tools.crawl import crawl, destroys, summary
from raven.analyzers.js_calls import extract_calls

from .lab import Lab

HTML, JS, JSON_ = ({"Content-Type": t} for t in ("text/html", "application/javascript", "application/json"))
SHELL = '<div id="root"></div><script src="/static/js/main.a1.js"></script>'
MAP = json.dumps({"version": 3, "sources": ["src/hidden.ts"], "sourcesContent": ["fetch('/gw/from-map')"], "mappings": "AAAA"})


def js(text):
    return lambda r: (200, JS, text)


def ok(text="{}"):
    return lambda r: (200, JSON_, text)


def go(lab, path="/", **kw):
    with lab.session() as s:
        return crawl(s, [lab.url(path)], **kw)


def asked(lab):
    return [f"{h.method} {h.raw_path}" for h in lab.hits]


def seeds(lab, res):
    return {f"{r.method} {r.url.removeprefix(lab.base)}" + (f" {r.body}" if r.body else "") for r in res.requests}


# ── complete requests ────────────────────────────────────────────────────────

APP = """import axios from"axios";const http=axios.create({baseURL:"/gw/v2"});
http.get("/reports",{params:{from:a,tpl:"x"}});http.post("/orders/search",{query:q,warehouseId:w,limit:20});
http.delete("/orders/"+id);http.post("/jobs",{action:"delete",id:3});axios.post("https://api.other.test/v1/track",{e:1});
fetch("/gw/v2/upload",{method:"POST",headers:{"X-Tenant-Id":t},body:new URLSearchParams({note:n})})"""


def test_calls_arrive_complete_and_writes_are_only_listed():
    lab = Lab({"/": lambda r: (200, HTML, SHELL), "/static/js/main.a1.js": js(APP), "/gw/v2/reports": ok()})
    res = go(lab, known_files=False)
    assert seeds(lab, res) == {"GET /", "GET /static/js/main.a1.js", "GET /gw/v2/reports?from=1&tpl=x",
                               'POST /gw/v2/orders/search {"query":"test","warehouseId":1,"limit":20}', "POST /gw/v2/upload note=test"}
    assert all(h.method == "GET" for h in lab.hits) and "GET /gw/v2/orders/1" in asked(lab)      # read, never deleted
    assert {"DELETE " + lab.url("/gw/v2/orders/1"), "POST " + lab.url("/gw/v2/jobs")} <= set(res.skipped_dangerous)
    assert res.external_hosts == ["api.other.test"]
    call = next(c for c in res.calls if c["path"] == "/gw/v2/upload")
    assert call["headers"] == ["X-Tenant-Id"] and call["body_type"] == "form" and call["in_scope"]
    assert "requests read out of scripts" in "\n".join(summary(res))


def test_a_write_from_a_script_waits_for_state_changing():
    for risk, sent in ((("safe",), 0), (("safe", "state_changing"), 1)):
        lab = Lab({"/": lambda r: (200, HTML, SHELL), "/static/js/main.a1.js": js(APP)}, fallback=ok())
        with lab.session(allow=risk) as s:
            found = crawl(s, [lab.url("/")], known_files=False).requests
            report = Scanner(s, ScanOptions(checks=("sqli.error",), passive=False)).run(found)
        posts = [h for h in lab.hits if h.method == "POST" and h.path == "/gw/v2/orders/search"]
        assert bool(posts) == bool(sent) and not any(h.method == "DELETE" for h in lab.hits)
        assert sent or any("may change data" in line and "orders/search" in line for line in report.skipped)
    assert json.loads(posts[0].body)["limit"] == 20 and posts[0].headers["content-type"] == "application/json"


def test_jsrecon_returns_the_same_requests():
    lab = Lab({"/": lambda r: (200, HTML, SHELL), "/static/js/main.a1.js": js(APP)})
    with lab.session() as s:
        out = jsrecon.run(s, coerce_params(jsrecon, {"url": lab.url("/"), "unlinked": False}))
    assert {(r.method, r.url.removeprefix(lab.base)) for r in out.requests} == {("POST", "/gw/v2/orders/search"), ("POST", "/gw/v2/upload")}
    assert lab.url("/gw/v2/reports?from=1&tpl=x") in out.urls and lab.url("/gw/v2/orders/search") not in out.urls
    assert any("DELETE" in x for x in out.data["skipped_dangerous"]) and asked(lab) == ["GET /", "GET /static/js/main.a1.js"]
    row = next(e for e in out.data["endpoints"] if e["path"] == "/gw/v2/orders/search")
    assert row["body"]["POST"]["value"]["limit"] == 20 and row["base"] == "/gw/v2"
    json.dumps(out.to_dict())


def test_ids_of_the_account_replace_made_up_ones():
    code = 'const b="/api";fetch(b+"/me");fetch(b+"/orders");fetch(b+"/users/"+u);fetch(`${b}/orders/${o}`);fetch(b+"/orders/"+o,{method:"PUT",body:JSON.stringify({userId:u})})'
    lab = Lab({"/": lambda r: (200, HTML, f"<script>{code}</script>"), "/api/me": ok('{"id":71,"email":"a@b.test"}'),
               "/api/orders": ok('{"items":[{"id":"ord_301","total":4}]}'), "/api/users/71": ok('{"id":71}'), "/api/orders/ord_301": ok()})
    res = go(lab, known_files=False)
    got = seeds(lab, res)
    assert {"GET /api/users/71", "GET /api/orders/ord_301", 'PUT /api/orders/ord_301 {"userId":71}'} <= got
    assert "GET /api/users/1" not in got and not any(h.method == "PUT" for h in lab.hits)


def test_ids_helper():
    ids = Ids()
    ids.learn("http://h/api/v1/categories", '[{"id":5,"ownerId":"u-9","ok_id":true}]')
    ids.learn("http://h/x", "not json")
    assert ids.fill("http://h/api/v2/categories/{c}/x/{owner_id}?q={id}") == "http://h/api/v2/categories/5/x/u-9?q={id}"
    assert ids.fill("http://h/teams/{id}") == "" and ids.fill_body({"categoryId": 1, "n": [{"owner_id": 1}]}) == {"categoryId": 5, "n": [{"owner_id": "u-9"}]}
    assert destroys({"action": "delete"}) and not destroys({"note": "delete"}) and not destroys(["x"])


# ── guessed bases ────────────────────────────────────────────────────────────

GUESS = 'const http=axios.create({baseURL:"/gw"});http.get("/known");function f(c){c.client.get("/audit/log");c.client.get("/nothing/here")}'


def test_a_guessed_base_counts_only_when_the_answer_differs_from_a_random_name():
    lab = Lab({"/": lambda r: (200, HTML, f"<script>{GUESS}</script>"), "/gw/known": ok(), "/gw/audit/log": ok('{"rows":[]}'),
               "/gw/*": lambda r: (401, JSON_, '{"error":"login"}')})
    res = go(lab, known_files=False)
    got = seeds(lab, res)
    assert "GET /gw/audit/log" in got and "GET /gw/nothing/here" not in got
    assert sum("rvn" in h.path for h in lab.hits) == 1
    assert {c["url"].removeprefix(lab.base): c.get("base_guessed") for c in res.calls} == {
        "/gw/known": None, "/audit/log": None, "/nothing/here": None, "/gw/audit/log": True, "/gw/nothing/here": True}


def test_no_base_no_guess():
    lab = Lab({"/": lambda r: (200, HTML, '<script>c.client.get("/audit/log")</script>')})
    res = go(lab, known_files=False)
    assert "GET /audit/log" in asked(lab) and not any("base_guessed" in c for c in res.calls)


# ── files that nobody links ──────────────────────────────────────────────────

def _unlinked(**routes):
    return Lab({"/": lambda r: (200, HTML, SHELL), "/static/js/main.a1.js": js('fetch("/gw/main")'),
                "/static/js/admin.5f.chunk.js": js('fetch("/gw/admin-only")'), **routes})


@pytest.mark.parametrize("name,doc", [
    ("/asset-manifest.json", {"files": {"admin.js": "/static/js/admin.5f.chunk.js", "a.css": "/a.css"}, "entrypoints": ["static/js/main.a1.js"]}),
    ("/.vite/manifest.json", {"src/a.tsx": {"file": "static/js/admin.5f.chunk.js", "imports": ["_x"]}}),
    ("/ngsw.json", {"assetGroups": [{"urls": ["/static/js/admin.5f.chunk.js"]}]}),
])
def test_manifests_and_unlinked_maps_are_read(name, doc):
    lab = _unlinked(**{name: ok(json.dumps(doc)), "/static/js/main.a1.js.map": ok(MAP)})
    with lab.session() as s:
        res = crawl(s, [lab.url("/")])
        assert {"GET /gw/main", "GET /gw/admin-only", "GET /gw/from-map"} <= set(asked(lab))
        assert [m.get("unlinked") for m in res.sourcemaps] == [True]
        out = jsrecon.run(s, coerce_params(jsrecon, {"url": lab.url("/")}))
    assert {lab.url(p) for p in ("/gw/main", "/gw/admin-only", "/gw/from-map")} <= set(out.urls)
    assert out.data["source_maps"][0]["unlinked"] and out.data["failed"] == []


def test_a_server_that_answers_everything_has_no_unlinked_files():
    for body in ((200, HTML, SHELL), (200, JSON_, '{"error":"not found"}')):
        lab = Lab({"/static/js/main.a1.js": js('fetch("/gw/main")'), "/": lambda r: (200, HTML, SHELL)}, fallback=lambda r, b=body: b)
        res = go(lab)
        assert res.sourcemaps == [] and res.js_files == [lab.url("/static/js/main.a1.js")]
        assert sum(h.path.endswith(".map") for h in lab.hits) == 1 and not res.not_read[1:]


def test_manifest_and_root_helpers():
    assert app_roots(["http://h/app/static/js/m.js", "http://h/app/assets/x.js", "http://h/lib.js"]) == ["http://h/app/", "http://h/"]
    assert set(manifest_scripts('{"a":{"file":"assets/x.js"},"m":"assets/x.js.map","t":"see x.js now"}', "http://h/b/.vite/manifest.json")) == {
        "http://h/b/assets/x.js", "http://h/b/assets/x.js.map"}
    assert manifest_scripts("[" * 100_000, "http://h/m.json") == [] == manifest_scripts('{"name":"PWA","start_url":"/"}', "http://h/manifest.json")
    flight = 'self.__next_f.push([1,"5:I[1,[\\"/_next/static/chunks/app/(admin)/settings/[id]/page-1a2b3c4d5e.js\\"]]"])'
    assert jsrecon.app_routes(flight) == ["/settings/[id]"]
    assert jsrecon.chunk_urls(flight, "http://h/", "http://h/") == ["http://h/_next/static/chunks/app/(admin)/settings/[id]/page-1a2b3c4d5e.js"]


# ── limits are said ──────────────────────────────────────────────────────────

BIG = 'fetch("/gw/first");' + "var pad='" + "x" * 900 + "';\n" * 1 + "".join(f"var p{i}='{'y' * 900}';\n" for i in range(1400)) + 'fetch("/gw/last")'


def _cut_client(lab, limit, ranges):
    """A sender that hands over at most ``limit`` bytes, as the app's does; the server may know ``Range``."""
    def send(d):
        name = d["url"].removeprefix(lab)
        if name != "/big.js":
            return {"ok": True, "status": 200, "headers": dict(HTML), "body": '<script src="/big.js"></script>' if name == "/" else name}
        data, head = BIG.encode(), {**JS, "ETag": '"v1"'}
        want = d["headers"].get("Range")
        seen.append(want)
        if want and ranges:
            start = int(want[6:].split("-")[0])
            head["Content-Range"] = f"bytes {start}-{len(data) - 1}/{len(data)}"
            return {"ok": True, "status": 206, "headers": head, "body": data[start:start + limit].decode(), "truncated": len(data) - start > limit}
        return {"ok": True, "status": 200, "headers": head, "body": data[:limit].decode(), "truncated": len(data) > limit}
    seen: list = []
    return Client(send, allows_url=lambda u: u.startswith(lab), rate=1e6), seen


@pytest.mark.parametrize("ranges", [True, False])
def test_a_cut_bundle_is_continued_or_reported(ranges):
    from raven.active.session import Session
    from raven.scope import Scope
    client, seen = _cut_client("http://in.test", 512 * 1024, ranges)
    session = Session(client, Scope(include=["in.test"], exclude=[], ports=[80]))
    res = crawl(session, ["http://in.test/"], known_files=False)
    assert ("http://in.test/gw/last" in res.urls) is ranges and "http://in.test/gw/first" in res.urls
    assert any("big.js" in n and "cut" in n for n in res.not_read) is not ranges
    assert len(seen) == (3 if ranges else 2)
    out = jsrecon.run(session, coerce_params(jsrecon, {"url": "http://in.test/", "unlinked": False}))
    assert ("http://in.test/gw/last" in out.urls) is ranges and out.data["truncated"] == ([] if ranges else ["http://in.test/big.js"])
    assert ranges or "read in part: http://in.test/big.js" in "\n".join(out.lines)


def test_read_whole_edges():
    def client(*answers):
        queue = list(answers)
        return type("C", (), {"send": lambda self, req: queue.pop(0)})()
    cut = Resp(ok=True, status=200, body="abé�", truncated=True)
    part = Resp(ok=True, status=206, headers={"content-range": "bytes 4-6/7"}, body="xyz")
    assert read_whole(client(part), "u", cut) == ("abéxyz", True)
    wrong = Resp(ok=True, status=206, headers={"content-range": "bytes 0-6/7"}, body="abé")
    assert read_whole(client(wrong), "u", cut) == ("abé", False)
    assert read_whole(client(Resp(ok=True, status=416)), "u", cut) == ("abé", True)
    assert read_whole(client(part), "u", cut, limit=4)[1] is False
    assert read_whole(client(), "u", Resp(ok=True, status=200, body="�a", truncated=True))[1] is False      # offsets are unknown
    assert is_cut(Resp(ok=True, headers={"content-length": "900"}, body="x")) and not is_cut(Resp(ok=True, body="x" * 99))
    assert is_cut(Resp(ok=True, body="x" * 524_288)) and not is_cut(Resp(ok=True, headers={"content-length": "1"}, body="x"))


def test_scripts_beyond_the_limit_are_named():
    facts = ScriptFacts()
    facts.program.max_script = 1000
    facts.add('fetch("/gw/a");' + " " * 2000 + 'fetch("/gw/b")', "http://h/x.js", "http://h/")
    calls, _ = facts.take()
    assert [c.path for c in calls] == ["/gw/a"] and "analyzed up to 1000" in facts.notes[0]
    text = "a;" * 1_500_000
    parts = windows(text, "x.js")
    assert "".join(p for p, _ in parts) == text and len(parts) == 2 and "from character" in parts[1][1]


def test_look_alikes_are_counted_and_different_pages_are_fetched():
    alike = Lab({"/": lambda r: (200, HTML, "".join(f'<a href="/item/{i}">i</a>' for i in range(40)))},
                fallback=lambda r: (200, HTML, f"<h1>{r.path}</h1><p>text</p>"))
    res = go(alike, known_files=False)
    assert len(alike.hits) == 4 and any(n.startswith("37 more addresses like") and "built alike" in n for n in res.not_read)
    assert any("left out: 37 more" in line for line in summary(res))
    other = Lab({"/": lambda r: (200, HTML, "".join(f'<a href="/s{i}">i</a>' for i in range(12)))},
                fallback=lambda r: (200, HTML, f"<h1>x</h1><input name=f{'abcdefghijklmn'[int(r.path[2:])]}>"))
    res = go(other, known_files=False)
    assert len(other.hits) == 13 and not res.not_read


def test_same_html_at_another_address_stays_a_request():
    page = lambda r: (200, HTML, "<p>same</p>")
    lab = Lab({"/": lambda r: (200, HTML, '<a href="/list">a</a><a href="/files/report.txt">b</a><a href="/catalog/3/view">c</a>'),
               "/list": page, "/files/report.txt": page, "/catalog/*": page})
    lab.routes["/catalog/*"] = lambda r: page(r) if "/3/" in r.path else (404, HTML, "no")
    res = go(lab, known_files=False)
    assert {"GET /list", "GET /files/report.txt", "GET /catalog/3/view"} <= seeds(lab, res) and not res.not_read


def test_catch_all_pages_are_counted():
    lab = Lab({}, fallback=lambda r: (200, HTML, '<div id=app></div><a href="/a/one">1</a><a href="/two">2</a>'))
    res = go(lab, known_files=False)
    assert seeds(lab, res) == {"GET /"} and any(n.startswith("2 addresses gave the page") for n in res.not_read)


# ── names and values ─────────────────────────────────────────────────────────

def test_parameter_names():
    code = ('const P=new URLSearchParams(location.search);P.get("activeTab");m.get("other");searchParams.get("next_hop");this.$route.query.returnPath;'
            'z.object({couponCode:z.string(),seats:z.number()})')
    assert set(parameter_names(code)) == {"activeTab", "next_hop", "returnPath", "couponCode", "seats"}


def test_to_request():
    def one(code):
        return to_request(extract_calls(code, base_url="http://h/app/")[0])
    assert one('fetch("/a/"+userEmail+"?q="+q)') == Req("http://h/a/user@example.com?q=1")
    assert one('new WebSocket("wss://h/live?room="+r)') == Req("https://h/live?room=1")
    got = one('fetch("/a",{method:"PATCH",body:JSON.stringify({password:"hunter2hunter2",when:new Date().toISOString()})})')
    assert json.loads(got.body) == {"password": "test", "when": "2024-01-15"} and got.method == "PATCH"
