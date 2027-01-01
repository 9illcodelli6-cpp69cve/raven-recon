import base64
import json
import time

import pytest

from raven.active.http import Client, Req, StopScan
from raven.active.session import Session, coerce_params
from raven.active.tools import crawl as mod
from raven.active.tools.crawl import crawl, dangerous, fill_placeholders, json_urls, sample_value, shape

from .lab import Lab

HTML = {"Content-Type": "text/html"}
JS = {"Content-Type": "application/javascript"}
JSON_ = {"Content-Type": "application/json"}


def page(body, **headers):
    return lambda r: (200, {**HTML, **headers}, body)


def paths(lab):
    return [h.raw_path for h in lab.hits]


def req_paths(lab, res, method="GET"):
    return {r.url.removeprefix(lab.base) for r in res.requests if r.method == method}


SITE = {
    "/": page("""<title>Home</title><base href="/"><a href="about">About</a> <a href='/item?id=7&amp;x=1'>I</a>
        <a href="/go">R</a> <a href="/x?u=1">Log out</a> <a href="/account/logout">Bye</a> <a href="mailto:a@b.c">m</a>
        <a href="https://other.example/p">ext</a> <img src="/logo.png" srcset="/thumb?w=1 1x, /thumb?w=2&h=3 2x">
        <div data-url="/widget/data" data-cfg='{"endpoint":"/cfg/api"}' onclick="location.href='/clicked/page'"></div>
        <button hx-post="/hx/save" hx-target="#a">s</button><iframe srcdoc="<a href='/in-srcdoc'>x</a>"></iframe>
        <!-- <a href="/old-admin/">old</a> --><script src="/static/app.js?v=3"></script>
        <script>fetch("/inline/api?k=1")</script>
        <script type="application/json">{"next":"/from/island"}</script>""",
              Link="</linked>; rel=preload", ),
    "/about": page('<meta http-equiv="refresh" content="3; url=/refreshed"><p>about</p>'),
    "/go": lambda r: (302, {"Location": "/landing?from=go"}, ""),
    "/landing": page("landed"),
    "/item": page("item"),
    "/static/app.js": lambda r: (200, {**JS, "X": "1"}, """
        fetch("/api/users/"+id+"/orders");axios.post("/api/login",{u:1});fetch("/api/users/"+id,{method:"DELETE"});
        axios.get("/api/list",{params:{page:1,sort:"a"}});import("./chunk.js");
        //# sourceMappingURL=app.js.map"""),
    "/static/chunk.js": lambda r: (200, JS, 'fetch("/from/chunk")'),
    "/static/app.js.map": lambda r: (200, JSON_, json.dumps({
        "version": 3, "sources": ["webpack://app/src/admin.ts", "webpack://app/node_modules/lib/i.js"], "names": [],
        "mappings": "", "sourcesContent": ['fetch("/only/in/source")', 'fetch("/third/party")']})),
    "/api/list": lambda r: (200, JSON_, '{"items":[{"href":"/api/list/5"}],"next":"/api/list?page=2&sort=a","t":"a b /no"}'),
    "/robots.txt": lambda r: (200, {"Content-Type": "text/plain"},
                              "User-agent: *\nDisallow: /secret-area/\nDisallow: /tmp/*.bak\nSitemap: /sm-index.xml\n"),
    "/sm-index.xml": lambda r: (200, {"Content-Type": "application/xml"},
                                "<sitemapindex><sitemap><loc>/sm-1.xml</loc></sitemap></sitemapindex>"),
    "/sm-1.xml": lambda r: (200, {"Content-Type": "application/xml"}, "<urlset><url><loc>/from/sitemap</loc></url></urlset>"),
    "/.well-known/openid-configuration": lambda r: (200, JSON_, json.dumps({
        "authorization_endpoint": r.headers["host"] and f"http://{r.headers['host']}/oauth/authorize",
        "end_session_endpoint": f"http://{r.headers['host']}/oauth/endsession"})),
}


def test_finds_every_source_and_never_sends_what_it_must_not():
    lab = Lab(SITE)
    with lab.session() as s:
        res = crawl(s, [lab.url("/")])
    got = {u.removeprefix(lab.base) for u in [p["url"] for p in res.pages]}
    assert got >= {
        "/", "/about", "/item?id=7&x=1", "/go", "/landing?from=go", "/thumb?w=1", "/widget/data", "/cfg/api",
        "/clicked/page", "/in-srcdoc", "/old-admin/", "/inline/api?k=1", "/from/island", "/linked", "/refreshed",
        "/api/users/1/orders", "/api/list?page=1&sort=a", "/api/list/5", "/from/chunk", "/only/in/source",
        "/secret-area/", "/tmp/", "/from/sitemap", "/oauth/authorize"}
    sent = paths(lab)
    assert not any(w in p for p in sent for w in ("logout", "x?u=1", "endsession", "third/party", "logo.png", "/no"))
    assert all(h.method == "GET" for h in lab.hits) and len(sent) == len(set(sent)) == s.client.sent
    assert {lab.url("/account/logout"), lab.url("/x?u=1"), "DELETE " + lab.url("/api/users/1")} <= set(res.skipped_dangerous)
    assert req_paths(lab, res, "POST") == {"/hx/save", "/api/login"}
    assert not req_paths(lab, res, "DELETE")
    # 404 pages are no seeds, live ones are
    seeds = req_paths(lab, res)
    assert {"/", "/about", "/go", "/item?id=7&x=1", "/api/list?page=1&sort=a"} <= seeds and "/linked" not in seeds
    assert res.external_hosts == ["other.example"] and {"id", "x", "k", "page", "sort", "from"} <= set(res.params)
    assert [m["sources"] for m in res.sourcemaps] == [2] and res.sourcemaps[0]["paths"] == ["webpack://app/src/admin.ts"]
    assert lab.url("/api/users/1/orders") in res.sampled and res.comments == 1 and not res.stopped
    assert res.pages[0]["title"] == "Home"


def test_js_and_known_files_can_be_switched_off():
    lab = Lab(SITE)
    with lab.session() as s:
        res = crawl(s, [lab.url("/about"), lab.url("/")], js=False, known_files=False)
    assert res.js_files and not any("static" in p or "robots" in p or "well-known" in p or "inline" in p for p in paths(lab))


FORMS = """<form action="/search"><input name=q><input type=hidden name=lang value=en><input type=submit name=go value=Go></form>
<form action="/signup" method=post><input name=mail type=email><input name=contact_email><input name=age type=number>
 <input type=hidden name=csrf value=tok123><select name=plan><option value="">-</option><option value=pro>P</option></select>
 <input type=radio name=r value=a><input type=radio name=r value=b><input type=checkbox name=delete_all value=1>
 <input type=checkbox name=tos><input type=file name=avatar><textarea name=bio></textarea></form>
<form action="/items" method=post><input name=n><button name=op value=save>Save</button><button name=op value=delete>Del</button></form>
<form action="/old" method=post><input type=hidden name=_method value=delete><button>x</button></form>
<form action="/session/destroy" method=post></form><form method=dialog></form>
<form action="https://pay.example/x" method=post><input name=zz></form>"""


def test_forms_become_requests_but_are_not_sent():
    lab = Lab({"/": page(FORMS)}, fallback=page("other"))
    with lab.session() as s:
        res = crawl(s, [lab.url("/")], known_files=False)
    assert paths(lab) == ["/"]
    posts = {r.url.removeprefix(lab.base): r for r in res.requests if r.method == "POST"}
    assert set(posts) == {"/signup", "/items"}
    assert posts["/signup"].body == ("mail=user%40example.com&contact_email=user%40example.com&age=1&csrf=tok123&plan=pro"
                                     "&r=a&tos=on&bio=test")
    assert posts["/signup"].content_type == "application/x-www-form-urlencoded"
    assert posts["/items"].body == "n=test&op=save"
    assert "/search?q=test&lang=en&go=Go" in req_paths(lab, res)
    assert {"POST " + lab.url(p) for p in ("/items", "/old", "/session/destroy")} <= set(res.skipped_dangerous)
    assert len(res.forms) == 7 and "tok123" not in json.dumps(res.forms) and {"avatar", "q"} <= set(res.params)
    assert res.external_hosts == ["pay.example"]


def test_get_forms_are_sent_only_on_request():
    lab = Lab({"/": page(FORMS)}, fallback=page("other"))
    with lab.session() as s:
        crawl(s, [lab.url("/")], known_files=False, submit_forms=True)
    assert paths(lab) == ["/", "/search?q=test&lang=en&go=Go"]


def _calendar(r):
    m = int(r.query.get("m", 0))
    return 200, HTML, f'<a href="/cal?m={m + 1}">n</a> day {m} <a href="/real/page">r</a>'


def _days(r):
    n = int(r.path.rsplit("-", 1)[1])
    return 200, HTML, f'{n} <a href="/day/2026-01-{n + 1}">next</a>'


@pytest.mark.parametrize("routes,start,cap", [
    ({"/cal": _calendar, "/real/page": page("x")}, "/cal?m=1", 5),
    ({"/day/*": _days}, "/day/2026-01-1", 4),
    ({"/p*": lambda r: (200, HTML, f'{r.path}<a href="{r.path}/p">deeper</a>')}, "/p", 5),
    ({"/blog/*": lambda r: (200, HTML, r.path + "".join(
        f'<a href="/blog/a-nice-{chr(97 + i)}{chr(97 + len(r.path) % 26)}">p</a>' for i in range(26)))}, "/blog/x", 14),
    ({"/f": lambda r: (200, HTML, r.raw_path + "".join(
        f'<a href="{r.raw_path}&{c}=1">f</a>' for c in "abcdefgh"))}, "/f?z=1", 22),
])
def test_traps_end(routes, start, cap):
    lab = Lab(routes)
    with lab.session() as s:
        res = crawl(s, [lab.url(start)], known_files=False, max_depth=20)
    assert 2 <= len(lab.hits) <= cap and not res.stopped
    assert "/cal" not in start or "/real/page" in paths(lab)


def test_catch_all_page_is_read_once_and_gives_no_seeds():
    spa = page('<div id=app></div><script>r=[{path:"/users/:id"},{path:"/settings"}]</script><a href="rel/x">x</a>')
    lab = Lab({}, fallback=spa)
    with lab.session() as s:
        res = crawl(s, [lab.url("/")])
    assert req_paths(lab, res) == {"/"} and len(res.pages) == 4


def test_scope_redirects_and_external_urls():
    lab = Lab({"/": lambda r: (302, {"Location": "https://evil.example/login?next=/"}, ""),
               "/a": page('<a href="//evil.example/x">e</a><a href="http://127.0.0.1:1/">port</a>')})
    with lab.session() as s:
        res = crawl(s, ["http://out.example/", lab.url("/"), lab.url("/a")], known_files=False)
    assert sorted(paths(lab)) == ["/", "/a"] and res.external_hosts == ["127.0.0.1", "evil.example", "out.example"]


def test_limits_depth_pages_budget_and_stop():
    chain = {f"/d{i}": page(f'{i}<a href="/d{i + 1}">n</a><a href="/s{i}x">m</a>') for i in range(6)}
    lab = Lab({f"/{w}": page(f'{w}<a href="/{n}">n</a>') for w, n in zip("abcdef", "bcdefg")})
    with lab.session() as s:
        res = crawl(s, [lab.url("/a")], known_files=False, max_depth=2)
    assert paths(lab) == ["/a", "/b", "/c"] and lab.url("/d") in res.urls
    lab = Lab({f"/{w}": page(f'{w}<a href="/{n}">n</a>') for w, n in zip("abcdef", "bcdefg")})
    with lab.session() as s:
        res = crawl(s, [lab.url("/a")], known_files=False, max_pages=2)
    assert len(lab.hits) == 2 and "page limit" in res.stopped and lab.url("/c") in {r.url for r in res.requests}
    lab = Lab(chain)
    with lab.session(budget=2) as s:
        res = crawl(s, [lab.url("/d0")], known_files=False)
        assert len(lab.hits) == 2 and "budget" in res.stopped and res.requests
        with pytest.raises(StopScan):
            s.client.get(lab.url("/d0"))


def test_dead_host_is_given_up_after_three_failures():
    sent = []

    def send(d):
        sent.append(d["url"])
        return {"error": "timeout"}
    s = Session(Client(send, allows_url=lambda u: "in.test" in u, rate=1e6), None)
    res = crawl(s, [f"http://in.test/{w}" for w in "abcdefgh"])
    assert len(sent) == 3 and not res.requests


def test_http_links_are_upgraded_after_an_https_redirect():
    sent = []

    def send(d):
        sent.append(d["url"])
        if d["url"].startswith("http:"):
            return {"ok": True, "status": 301, "headers": {"Location": "https" + d["url"][4:]}, "body": ""}
        return {"ok": True, "status": 200, "headers": {"Content-Type": "text/html"},
                "body": d["url"] + '<a href="http://in.test/b">b</a>'}
    s = Session(Client(send, allows_url=lambda u: "in.test" in u, rate=1e6), None)
    crawl(s, ["http://in.test/"], known_files=False)
    assert sent == ["http://in.test/", "https://in.test/", "https://in.test/b"]


def test_openapi_document_gives_requests():
    doc = {"openapi": "3.0.0", "info": {"title": "x", "version": "1"}, "servers": [{"url": "/v2"}], "paths": {
        "/pets/{petId}": {"get": {"parameters": [{"name": "petId", "in": "path", "required": True, "schema": {"type": "integer"}},
                                                 {"name": "q", "in": "query", "schema": {"type": "string"}}]},
                          "delete": {}, "put": {"requestBody": {"content": {"application/json": {
                              "schema": {"type": "object", "properties": {"n": {"type": "string"}}}}}}}}}}
    lab = Lab({"/openapi.json": lambda r: (200, JSON_, json.dumps(doc)), "/v2/pets/1": page("pet")})
    with lab.session() as s:
        res = crawl(s, [lab.url("/openapi.json")], known_files=False)
    assert paths(lab) == ["/openapi.json", "/v2/pets/1?q=string"]
    put = [r for r in res.requests if r.method == "PUT"]
    assert len(put) == 1 and json.loads(put[0].body) == {"n": "string"}
    assert any(x.startswith("DELETE ") for x in res.skipped_dangerous)


def test_inline_source_map_and_broken_documents():
    sm = base64.b64encode(json.dumps({"version": 3, "sources": ["a.ts"], "names": [], "mappings": "",
                                      "sourcesContent": ['fetch("/mapped/one")']}).encode()).decode()
    lab = Lab({"/": page('<script src=a.js></script><script src=b.js></script><a href="/j">j</a><a href="/s.xml">s</a>'
                         "<![foo <a href='http://[bad'>b</a>"),
               "/a.js": lambda r: (200, JS, f"1//# sourceMappingURL=data:application/json;base64,{sm}"),
               "/b.js": lambda r: (200, JS, "1//# sourceMappingURL=b.map"), "/b.map": lambda r: (200, JSON_, '{"version":3,'),
               "/j": lambda r: (200, JSON_, "[" * 5000),
               "/s.xml": lambda r: (200, {"Content-Type": "text/xml"}, '<!DOCTYPE x [<!ENTITY a "b">]><urlset>&a;</urlset>')})
    with lab.session() as s:
        res = crawl(s, [lab.url("/")], known_files=False)
    assert "/mapped/one" in paths(lab)
    assert [m["url"] for m in res.sourcemaps if "error" not in m] == ["inline"] and len(res.sourcemaps) == 2


def test_hostile_page_is_bounded():
    big = "".join(f'<a href="/l{i:x}/{chr(97 + i % 26) * (i % 9 + 1)}?p{i}=1">' for i in range(30_000)) + "<!--" * 5000
    lab = Lab({"/": page(big)})
    started = time.monotonic()
    with lab.session() as s:
        res = crawl(s, [lab.url("/")], known_files=False, max_depth=0)
    assert time.monotonic() - started < 5 and len(lab.hits) == 1 and len(res.requests) <= mod.MAX_REQUESTS


@pytest.mark.parametrize("path,bad", [
    ("/logout", 1), ("/user/signOut", 1), ("/log-out?x=1", 1), ("/a?action=delete&id=1", 1), ("/a?deleteUser=1", 1),
    ("/%64elete/3", 1), ("/%2564elete/3", 1), ("/newsletter/unsubscribe/abc", 1), ("/cart/clear", 1), ("/api/keys/1/revoke", 1),
    ("/oidc/end_session", 1), ("/a;do=remove", 1), ("/items/reset", 1), ("/blog-outdoor", 0), ("/reset-password", 0),
    ("/password/reset", 0), ("/login", 0), ("/catalog/output", 0), ("/dropdown", 0), ("/urban/bank", 0), ("/signing/office", 0),
])
def test_dangerous_words(path, bad):
    assert dangerous("http://h" + path) is bool(bad)


def test_helpers():
    assert fill_placeholders("/u/{id}/{userEmail}?q={q}") == "/u/1/user@example.com?q=1"
    assert fill_placeholders("/l{?page,lang}") == "/l?page=1&lang=en" and fill_placeholders("/f/*") == "/f/"
    assert fill_placeholders("/a?token=abcd%E2%80%A6%5Bredacted%209%20chars%5D&b=2") == "/a?token=1&b=2"
    assert fill_placeholders("/a/{b{c}") == ""
    assert shape("http://h/d/2026-01-02?a=5") == shape("http://h/d/2025-11-22?a=6")
    assert shape("http://h/i?page=about") != shape("http://h/i?page=contact")
    assert sample_value("x", "date") == "2024-01-15" and sample_value("work_email") == "user@example.com"
    assert json_urls('{"a":"/x y","b":"/ok","c":"text/html","link":"rel/p.php","d":"https://h/z"}') == ["/ok", "rel/p.php", "https://h/z"]


def test_tool_contract():
    lab = Lab(SITE)
    params = coerce_params(mod, {"url": [lab.url("/")], "max_pages": "10"})
    assert params == {"url": [lab.url("/")], "max_pages": 10, "max_depth": 4, "js": True, "known_files": True}
    with lab.session() as s:
        out = mod.run(s, params)
    json.dumps(out.to_dict())
    assert lab.url("/about") in out.urls and len(out.data["pages"]) == 10
    text = "\n".join(out.lines)
    assert lab.base in text and "page limit reached (10)" in text and "other.example" in text and len(out.lines) < 40
    assert all(isinstance(r, dict) for r in out.data["requests"]) and isinstance(Req(lab.url("/")), Req)


def test_a_value_of_the_site_stands_for_a_made_up_one():
    """/items/1 is a guess from the script and answers too; the request that gets tested is the one the site links."""
    lab = Lab({"/": lambda r: (200, {"Content-Type": "text/html"}, "<script>fetch('/items/' + id)</script><a href=/list>l</a>"),
               "/list": lambda r: (200, {"Content-Type": "text/html"}, "<a href=/items/7731>mine</a>"),
               "/items/*": lambda r: (200, {"Content-Type": "text/html"}, f"<p>{r.path}</p>")})
    with lab.session() as s:
        res = crawl(s, [lab.url("/")])
    assert lab.url("/items/1") in res.sampled
    assert [p for p in req_paths(lab, res) if p.startswith("/items/")] == ["/items/7731"]


def test_scripts_are_requests_to_test_and_come_last():
    lab = Lab({"/": lambda r: (200, {"Content-Type": "text/html"}, "<script src=/js/app.js></script><script src=/gone.js></script><script src='/me.js?callback=show'></script>"
                               + "".join(f"<script src=/js/v{i}.js></script>" for i in range(20))),
               "/js/*": lambda r: (200, {"Content-Type": "text/javascript"}, "let a=1"), "/me.js": lambda r: (200, {"Content-Type": "text/javascript"}, "show({})"),
               "/gone.js": lambda r: (200, {"Content-Type": "text/html"}, "<h1>Welcome</h1>")})
    with lab.session() as s:
        got = [r.url.removeprefix(lab.base) for r in crawl(s, [lab.url("/")]).requests]
    assert got[0] == "/" and got[1:3] == ["/me.js?callback=show", "/js/app.js"] and len(got) <= 2 + 10 and "/gone.js" not in got
