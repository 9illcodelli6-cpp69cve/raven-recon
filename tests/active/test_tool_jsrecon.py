import base64
import json

import pytest

from raven.active.session import coerce_params
from raven.active.tools import jsrecon
from raven.active.tools.jsrecon import chunk_urls, intel, manifest_routes, map_sources, webpack_chunks

from .lab import Lab

JS = {"Content-Type": "application/javascript"}
# Built at run time so that no key-shaped literal is stored in the repository.
GITHUB = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
STRIPE_PUBLIC = "pk_" + "live_" + "51HxYzAbCdEfGhIjKlMnOpQrStUv"
GOOGLE = "AIza" + "SyD3x8fQ2mN7pR5tV1wX9zB4cF6hJ0kL2nM"


def js(text, **headers):
    return lambda r: (200, {**JS, **headers}, text)


def _run(lab, path="/", budget=5000, **params):
    with lab.session(budget=budget) as s:
        result = jsrecon.run(s, coerce_params(jsrecon, {"url": lab.url(path), **params}))
    json.dumps(result.to_dict())
    return result


# ── bundler formats ──────────────────────────────────────────────────────────

def test_webpack5_runtime():
    t = 'r.p="/app/";r.u=e=>"static/js/"+({7:"admin",9:"billing"}[e]||e)+"."+{7:"aa11",9:"bb22",12:"cc33",1e3:"dd44"}[e]+".chunk.js",r.x=1'
    assert set(webpack_chunks(t)) == {"static/js/admin.aa11.chunk.js", "static/js/billing.bb22.chunk.js",
                                      "static/js/12.cc33.chunk.js", "static/js/1000.dd44.chunk.js"}
    assert "https://a.test/app/static/js/admin.aa11.chunk.js" in chunk_urls(t, "https://a.test/app/static/js/rt.js",
                                                                           "https://a.test/app/x")


def test_webpack4_runtime_without_public_path():
    t = ('l.src=function(e){return i.p+"static/js/"+({1:"users"}[e]||e)+"."+{1:"a1",2:"b2"}[e]+".chunk.js"}(c);'
         'i.p=""')
    assert chunk_urls(t, "https://a.test/sub/static/js/main.js", "https://a.test/") == [
        "https://a.test/sub/static/js/users.a1.chunk.js", "https://a.test/sub/static/js/2.b2.chunk.js"]


def test_next_runtime_with_conditions():
    t = ('d.u=function(e){return 123===e?"static/chunks/123-abc.js":e===45?"static/chunks/45-def.js":'
         '"static/chunks/"+({8:"pages-x"}[e]||e)+"."+({8:"h8",9:"h9"})[e]+".js"},d.p="/_next/"')
    assert set(chunk_urls(t, "https://a.test/_next/static/chunks/webpack-1.js", "https://a.test/")) == {
        "https://a.test/_next/static/chunks/" + n for n in ("123-abc.js", "45-def.js", "pages-x.h8.js", "9.h9.js")}


def test_vite_deps_and_imports():
    t = ('const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/Admin-x1.js","assets/a.css"])))=>i.map(i=>d[i]);'
         'const r=()=>import("./Users-y2.js");import{a}from"./vendor-z3.js";import"react"')
    assert chunk_urls(t, "https://a.test/v/assets/index.js", "https://a.test/v/") == [
        "https://a.test/v/assets/Users-y2.js", "https://a.test/v/assets/vendor-z3.js",
        "https://a.test/v/assets/Admin-x1.js"]


def test_next_build_manifest():
    t = ('self.__BUILD_MANIFEST=(function(a){return{"/":[a],"/admin/users":["static\\u002Fchunks\\u002Fpages\\u002Fadmin-1.js"],'
         'sortedPages:["\\u002F","\\u002F_app","\\u002Fadmin\\u002Fusers","\\u002Fp\\u002F[id]"]}}("static\\u002Fchunks\\u002F7-a.js"));')
    assert manifest_routes(t) == ["/", "/admin/users", "/p/[id]"]
    assert set(chunk_urls(t, "https://a.test/_next/static/B1/_buildManifest.js", "https://a.test/")) == {
        "https://a.test/_next/static/chunks/pages/admin-1.js", "https://a.test/_next/static/chunks/7-a.js"}


@pytest.mark.parametrize("text", [
    "r.u=" + "(" * 5000, 'r.u=e=>"a"+{' + '1:"a",' * 50000, "a.src=x;" * 50000, "r.u=e=>" + 'e===1?"a":' * 3000,
    '{"sourcesContent":[' * 20000, "import(" * 100000])
def test_hostile_text_is_harmless(text):
    assert webpack_chunks(text) == [] and isinstance(chunk_urls(text, "https://a.test/a.js", "https://a.test/"), list)


def test_intel():
    got = intel('if(hasRole("BILLING_ADMIN")||e.role==="owner"){}var s="ROLE_AUDITOR";x={roles:["ops","support"]};'
                'useFeatureFlag("new-checkout");c={featureFlags:{betaExport:!0,darkMode:!1}};can("invoice:refund");'
                'r=[{path:"settings/team",component:T}];go("/admin/impersonate");process.env.REACT_APP_API_KEY;'
                '/*! jQuery v1.12.4 */ /*! Bootstrap v5.3.1 */ u="https://api.stg.a.test:8443/x"')
    assert set(got["roles"]) == {"BILLING_ADMIN", "owner", "ROLE_AUDITOR", "ops", "support"}
    assert got["flags"] == ["new-checkout", "betaExport", "darkMode"] and got["permissions"] == ["invoice:refund"]
    assert got["routes"] == ["/settings/team", "/admin/impersonate"] and got["env_names"] == ["REACT_APP_API_KEY"]
    assert got["hosts"] == [("api.stg.a.test", ":8443")]
    assert [(n, bool(w)) for n, _, w in got["libraries"]] == [("jQuery", True), ("Bootstrap", False)]


@pytest.mark.parametrize("text,version,issue", [
    ("/*! jQuery v3.4.1 | (c) JS Foundation */", "3.4.1", "CVE-2020-11023"), ("/*!\n * jQuery JavaScript Library v3.5.0\n", "3.5.0", ""),
    ("/*! jQuery UI - v1.13.1 - 2022-01-20", "1.13.1", "CVE-2022-31160"), ("/*! jQuery UI - v1.12.1 - 2016", "1.12.1", "CVE-2021-41184"),
    ("/*!\n  * Bootstrap v4.3.0 (https://getbootstrap.com/)", "4.3.0", "CVE-2019-8331"), ("/*!\n  * Bootstrap v4.3.1 (", "4.3.1", ""),
    ("/*\n AngularJS v1.8.3\n", "1.8.3", "end of life"), ("//! moment.js\n//! version : 2.24.0\n", "2.24.0", "CVE-2022-31129"),
    ("//! moment.js\n//! version : 2.10.6\n", "2.10.6", ""), ("/**!\n\n @license\n handlebars v4.7.9\n", "4.7.9", "CVE-2026-106446"),
    ("/**\n * @license\n * lodash 4.17.21 (Custom Build)", "4.17.21", "CVE-2026-4800"), ("/* lodash 4.18.0 */", "4.18.0", ""),
])
def test_old_libraries(text, version, issue):
    (_, got, why), = intel(text)["libraries"]
    assert got == version and (issue in why if issue else why == "")


def test_requirements_aria_roles_and_regex_flags_are_not_facts():
    got = intel('throw new Error("Bootstrap\'s JavaScript requires at least jQuery v1.9.1 but less than v4.0.0");'
                'if(e.role==="listbox"||t.role==="owner"){}x={flags:{ignoreCase:!0,sticky:!1}}')
    assert got["libraries"] == [] and got["roles"] == ["owner"] and got["flags"] == []


def test_cut_source_map_is_still_read():
    full = json.dumps({"version": 3, "sources": ["src/a.ts", "node_modules/x/i.js", "src/b.ts"],
                       "sourcesContent": ["const a=1", "lib", "const b=2"], "mappings": "AAAA"})
    own, paths, cut = map_sources(full)
    assert [c for _, c in own] == ["const a=1", "const b=2"] and len(paths) == 2 and not cut
    own, _, cut = map_sources(full[:full.index("const b=2") + 4])
    assert [c for _, c in own] == ["const a=1"] and cut
    assert map_sources('{"sources":["a"],"sourcesContent":[' + "[" * 200_000)[0] == []
    assert map_sources("<html>not a map") == ([], [], False)


# ── the whole tool against a lab application ─────────────────────────────────

def _app():
    sm = {"version": 3, "sources": ["webpack://app/src/api/users.ts"], "mappings": "AAAA",
          "sourcesContent": ['export const del=(id)=>axios.delete(`/api/v2/users/${id}`)']}
    page = ('<a href="/help">h</a><script src="/static/js/runtime.js"></script>'
            '<script src="https://cdn.other.test/lib.js"></script><script>fetch("/api/boot?lang=en")</script>')
    return Lab({
        "/": lambda r: page,
        "/static/js/runtime.js": js('r.p="/";r.u=e=>"static/js/"+({1:"admin",2:"gone"}[e]||e)+"."+{1:"a1",2:"b2"}[e]+".js"'),
        "/static/js/admin.a1.js": js('fetch("/api/admin/export",{method:"POST"});x=[{path:"/admin/users",component:U}];'
                                     'w="https://uat.other.test/z";\n//# sourceMappingURL=admin.a1.js.map'),
        "/static/js/admin.a1.js.map": lambda r: (200, {"Content-Type": "application/json"}, json.dumps(sm)),
    })


def test_end_to_end():
    lab = _app()
    r = _run(lab, unlinked=False)
    d = r.data
    found = {e["url"].removeprefix(lab.base): e for e in d["endpoints"]}
    assert found["/api/admin/export"]["methods"] == ["POST"]
    assert found["/api/v2/users/{id}"]["methods"] == ["DELETE"] and "users.ts" in found["/api/v2/users/{id}"]["found_in"][0]
    assert any("lang" in e["params"] for e in d["endpoints"])
    assert [a["path"] for a in d["admin_routes"]] == ["/admin/users"]
    assert d["external_scripts"][0]["url"] == "https://cdn.other.test/lib.js"
    assert [h["host"] for h in d["environment_hosts"]] == ["uat.other.test"]
    assert lab.url("/api/v2/users/1") in r.urls and lab.url("/admin/users") in r.urls
    assert not any("other.test" in u for u in r.urls) and r.findings == []
    assert d["source_maps"][0]["with_source"] == 1 and len(d["failed"]) == 1
    assert len(lab.hits) == 5       # page, runtime, admin chunk, missing chunk, map


def test_secret_is_reported_redacted_and_repeated():
    lab = Lab({"/": lambda r: '<script src="/a.js"></script>', "/a.js": js(f'const t="{GITHUB}";')})
    r = _run(lab, unlinked=False)
    [f] = r.findings
    assert (f.check_id, f.severity, f.confidence, f.url) == ("js.secret", "high", "firm", lab.url("/a.js"))
    assert GITHUB not in json.dumps(r.to_dict()) and "not tried" in f.evidence
    assert all(h.path in ("/", "/a.js") for h in lab.hits) and len(lab.hits) == 3


def test_secret_in_inline_source_map():
    sm = base64.b64encode(json.dumps({"version": 3, "sources": ["src/k.ts"], "mappings": "AAAA",
                                      "sourcesContent": [f'// old: {GITHUB}']}).encode()).decode()
    lab = Lab({"/": lambda r: '<script src="/a.js"></script>',
               "/a.js": js(f"var a=1\n//# sourceMappingURL=data:application/json;base64,{sm}")})
    [f] = _run(lab).findings
    assert f.confidence == "firm" and f.detail["source"] == "src/k.ts" and f.url == lab.url("/a.js")


def test_value_that_changes_is_only_tentative():
    n = iter(range(10, 99))
    lab = Lab({"/": lambda r: '<script src="/a.js"></script>',
               "/a.js": lambda r: (200, JS, f'const t="{GITHUB[:-2]}{next(n)}";')})
    assert [f.confidence for f in _run(lab).findings] == ["tentative"]


@pytest.mark.parametrize("code", [
    f'k="{STRIPE_PUBLIC}"', f'k="{GOOGLE}"', 'dsn="https://' + "0a1b2c3d4e5f60718293a4b5c6d7e8f9" + '@o1.ingest.sentry.io/42"',
    'token="ghp_' + "x" * 36 + '"', 'blob="AAAAB3Nz/' + GITHUB + '/zz"', 'password="hunter2hunter2"',
    'apiKey="9f8e7d6c5b4a39281706f5e4d3c2b1a0"'])
def test_public_keys_and_noise_are_not_findings(code):
    lab = Lab({"/": lambda r: '<script src="/a.js"></script>', "/a.js": js(code)})
    assert _run(lab, unlinked=False).findings == [] and len(lab.hits) == 2


def test_single_page_app_fallback_and_limits():
    runtime = 'r.p="/";r.u=e=>"js/"+e+"."+{' + ",".join(f'{i}:"h{i}"' for i in range(500)) + '}[e]+".js"'
    lab = Lab({"/js/rt.js": js(runtime)}, fallback=lambda r: '<html><script src="/js/rt.js"></script></html>')
    r = _run(lab, max_files=10, unlinked=False)
    assert len(r.data["files"]) == 1 and len(r.data["failed"]) == 9 and len(lab.hits) == 11


def test_script_as_start_and_redirect():
    lab = Lab({"/old": lambda r: (302, {"Location": "/app/main.js"}, ""), "/app/main.js": js('fetch("api/me")')})
    r = _run(lab, "/old")
    assert r.data["url"] == lab.url("/app/main.js") and [e["path"] for e in r.data["endpoints"]] == ["api/me"]


def test_out_of_scope_start():
    lab = Lab({})
    with lab.session() as s, pytest.raises(ValueError, match="outside the scope"):
        jsrecon.run(s, {"url": "https://other.test/", "max_files": 5})
