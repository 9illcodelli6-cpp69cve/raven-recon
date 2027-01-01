"""Requests read out of JavaScript: a corpus of idioms with the request each one sends, and of code that sends none."""
import time

import pytest

from raven.analyzers import js_calls
from raven.analyzers.js_calls import Call, Program, extract_calls, sample

PAGE = "https://app.test/shop/"
JS = "https://app.test/static/js/"


def program(files, page=PAGE):
    p = Program()
    for name, text in (files.items() if isinstance(files, dict) else [("main.js", files)]):
        p.add(text, name if name.startswith("src/") else JS + name, page)
    p.analyze()
    return p


def shown(call: Call) -> str:
    """``POST /api/x?page&q {"sku": ..}``: what the corpus compares."""
    names = "&".join(k if v is None else f"{k}={v}" for k, v in call.query)
    return f"{call.method} {call.url.removeprefix('https://app.test')}" + (f"?{names}" if names else "") + (
        f" {call.body_type}:{call.body}" if call.body_type else "") + (f" [{','.join(call.headers)}]" if call.headers else "")


# name, script (or several), what it sends
CORPUS = [
    ("fetch with a constant base", 'const API="/api/v3";fetch(`${API}/users?team=${x}`)', ["GET /api/v3/users?team"]),
    ("absolute constant, concatenation", 'const H="https://app.test/gw";fetch(H+"/teams/"+id,{method:"PUT",body:JSON.stringify({name:n,seats:4})})',
     ["PUT /gw/teams/{id} json:{'name': 'test', 'seats': 4}"]),
    ("constants built from constants", 'const ROOT="/api",V=ROOT+"/v2",U=`${V}/users`;fetch(U);fetch(`${U}/${u.id}/roles`)',
     ["GET /api/v2/users", "GET /api/v2/users/{id}/roles"]),
    ("object of constants", 'const URLS={base:"/api",orders:{list:"/orders/all"}};fetch(URLS.base+URLS.orders.list)', ["GET /api/orders/all"]),
    ("axios.create", 'import axios from"axios";const http=axios.create({baseURL:"/gw/v2",timeout:3e4});http.post("/orders/search",{query:q.text,sortBy:q.sort});'
     'http.get("/reports",{params:{from:a,tpl:b}})', ["POST /gw/v2/orders/search json:{'query': 'test', 'sortBy': 'test'}", "GET /gw/v2/reports?from&tpl"]),
    ("axios.create, minified in webpack", '(self.webpackChunk=self.webpackChunk||[]).push([[179],{5121:(e,t,n)=>{"use strict";n.d(t,{Z:()=>s});var r=n(9669),'
     'o=n.n(r);const s=o().create({baseURL:"/api/v1"})},7:(e,t,n)=>{var r=n(5121);const a=e=>r.Z.patch("/users/"+e,{nick:1})}}])',
     ["PATCH /api/v1/users/{e} json:{'nick': 1}"]),
    ("webpack 4 exports and a wrapper", 'webpackJsonp([1],{12:function(e,t,n){"use strict";n.d(t,"a",(function(){return r}));function r(e,t){return fetch("/rest"+e,'
     '{method:"POST",body:JSON.stringify(t)})}},13:function(e,t,n){var r=n(12);Object(r.a)("/cart/add",{sku:x,qty:1})}})',
     ["POST /rest/cart/add json:{'sku': 'test', 'qty': 1}"]),
    ("webpack modules in two chunks", {
        "main.js": 'x.push([[1],{100:(e,t,n)=>{n.d(t,{get:()=>o});const r="/api/v9",o=(e,t)=>fetch(r+e,t)}}])',
        "2.chunk.js": 'x.push([[2],{200:(e,t,n)=>{var i=n(100);(0,i.get)("/admin/export?fmt=csv")}}])'}, ["GET /api/v9/admin/export?fmt=csv"]),
    ("ES module wrapper in another chunk", {
        "index-a1.js": 'const s="/api/v2";async function a(e,t={}){const r=await fetch(s+e,{...t,headers:{"X-Tenant":z(),...t.headers}});return r.json()}export{a as api};',
        "Admin-b2.js": 'import{api as a}from"./index-a1.js";const t=i=>a("/admin/users/"+i+"/lock",{method:"POST"});a("/admin/flags")'},
     ["POST /api/v2/admin/users/{i}/lock [X-Tenant]", "GET /api/v2/admin/flags [X-Tenant]"]),
    ("axios.defaults", 'axios.defaults.baseURL="/backend";axios.get("/me");axios.delete("/keys/"+k.id)', ["GET /backend/me", "DELETE /backend/keys/{id}"]),
    ("axios config object", 'axios({method:"post",url:"/api/a",data:{email:e,role:"viewer"},headers:{"X-App-Version":v}})',
     ["POST /api/a json:{'email': 'user@example.com', 'role': 'viewer'} [X-App-Version]"]),
    ("client on the instance", 'class S{constructor(e){this.http=e,this.baseUrl="/gw/v2/admin"}audit(){return this.http.get(this.baseUrl+"/audit",{params:{actor:a}})}}',
     ["GET /gw/v2/admin/audit?actor"]),
    ("Angular environment and HttpParams", {
        "src/environments/environment.ts": "export const environment = { production: true, apiUrl: '/api/v4' };",
        "src/app/audit.service.ts": """import { environment } from '../environments/environment';
@Injectable({ providedIn: 'root' })
export class AuditService {
  private readonly url = `${environment.apiUrl}/audit`;
  constructor(private http: HttpClient) {}
  list(actor: string, from: Date): Observable<Entry[]> {
    const params = new HttpParams().set('actor', actor).set('from', from.toISOString());
    return this.http.get<Entry[]>(this.url, { params });
  }
  purge(id: number) { return this.http.delete<void>(`${this.url}/${id}`) }
}"""}, ["GET /api/v4/audit?actor&from", "DELETE /api/v4/audit/{id}"]),
    ("TypeScript without semicolons", {"src/api.ts": """const BASE: string = '/api/v5'
export const getTeam = async (id: number): Promise<Team> => {
  const res = await fetch(`${BASE}/teams/${id}`)
  return res.json()
}
export function rename(id: number, name: string) {
  return fetch(`${BASE}/teams/${id}`, { method: 'PATCH', body: JSON.stringify({ name, updatedAt: new Date() }) })
}"""}, ["GET /api/v5/teams/{id}", "PATCH /api/v5/teams/{id} json:{'name': 'test', 'updatedAt': '2024-01-15'}"]),
    ("RTK Query", 'const api=createApi({reducerPath:"a",baseQuery:fetchBaseQuery({baseUrl:"/api/rtk"}),endpoints:e=>({m:e.mutation({query:({id:t,...n})=>'
     '({url:`members/${t}`,method:"PATCH",body:{title:n.title}})}),l:e.query({query:()=>"/invoices/open"})})})',
     ["PATCH /api/rtk/members/{t} json:{'title': 'test'}", "GET /api/rtk/invoices/open"]),
    ("URLSearchParams from an object", 'const q=new URLSearchParams({city:c,unit:"c"});fetch("/api/weather?"+q)', ["GET /api/weather?city&unit=c"]),
    ("URLSearchParams in a template", 'const p=new URLSearchParams;p.set("page",n),p.append("sort","name");fetch(`/api/list?${p.toString()}`)',
     ["GET /api/list?page&sort=name"]),
    ("URL and searchParams", 'const u=new URL("/api/search",location.origin);u.searchParams.set("sortKey",s);if(d)u.searchParams.append("dir",d);fetch(u)',
     ["GET /api/search?sortKey&dir"]),
    ("URL with a base", 'const u=new URL("v1/items?all=1","https://app.test/api/");fetch(u.href)', ["GET /api/v1/items?all=1"]),
    ("URL in pieces", 'function f(a){let u="/api/find?limit=20";if(a)u+="&tag="+encodeURIComponent(a);return fetch(u)}', ["GET /api/find?limit=20&tag"]),
    ("two addresses", 'fetch(e?"/api/drafts":"/api/posts",{method:e?"PUT":"POST"})',
     ["PUT /api/drafts", "POST /api/drafts", "PUT /api/posts", "POST /api/posts"]),
    ("branches", 'let u;if(a){u="/api/one"}else{u="/api/two"}fetch(u)', ["GET /api/one", "GET /api/two"]),
    ("FormData", 'const f=new FormData;f.append("avatar",x);f.append("caption",y);fetch("/api/up",{method:"POST",body:f})',
     ["POST /api/up multipart:{'avatar': 'test', 'caption': 'test'}"]),
    ("urlencoded body", 'fetch("/oauth/step",{method:"POST",body:new URLSearchParams({grant:"x",scope:s})})', ["POST /oauth/step form:{'grant': 'x', 'scope': 'test'}"]),
    ("nested body", 'axios.post("/api/o",{items:[{sku:s,qty:2}],ship:{zip:z,express:!0},userId:u,isGift:g,total:Number(t)})',
     ["POST /api/o json:{'items': [{'sku': 'test', 'qty': 2}], 'ship': {'zip': '10001', 'express': True}, 'userId': 1, 'isGift': True, 'total': 1}"]),
    ("body put together in steps", 'const b={type:"csv"};b.columns=c;b["tz"]=z;fetch("/api/export",{method:"POST",body:JSON.stringify(b)})',
     ["POST /api/export json:{'type': 'csv', 'columns': 'test', 'tz': 'test'}"]),
    ("spread body", 'const d={page:1};axios.post("/api/s",{...d,...(x&&{status:x}),q:y})', ["POST /api/s json:{'page': 1, 'status': 'test', 'q': 'test'}"]),
    ("body named by the caller", 'const create=e=>axios.post("/api/users",e);create({name:n,email:m,admin:!1})',
     ["POST /api/users json:{'name': 'test', 'email': 'user@example.com', 'admin': False}"]),
    ("wrapper with method and data", 'function req(m,p,d){return fetch("/api/v1"+p,{method:m,headers:{"X-CSRF":t},body:JSON.stringify(d)})}req("PUT","/me",{bio:b});req("GET","/ping")',
     ["PUT /api/v1/me json:{'bio': 'test'} [X-CSRF]", "GET /api/v1/ping [X-CSRF]"]),
    ("wrapper with a default method", 'const call=(p,{method:m="POST",data:d}={})=>fetch(`/svc/${p}`,{method:m,body:JSON.stringify(d)});call("orders/close",{data:{id:i}})',
     ["POST /svc/orders/close json:{'id': 1}"]),
    ("wrapper around a wrapper", 'const B="/api";const r=(p,o)=>fetch(B+p,o);const post=(p,b)=>r(p,{method:"POST",body:JSON.stringify(b)});post("/coupons",{code:c})',
     ["POST /api/coupons json:{'code': 'test'}"]),
    ("factory", 'function client(base){return{get:p=>fetch(base+p),post:(p,b)=>fetch(base+p,{method:"POST",body:JSON.stringify(b)})}}const api=client("/api/f");'
     'api.get("/a");api.post("/b",{k:1})', ["GET /api/f/a", "POST /api/f/b json:{'k': 1}"]),
    ("API class with a base class", 'class Base{constructor(e){this.root="/api/"+e}get(e){return fetch(this.root+e)}}class Users extends Base{constructor(){super("users")}'
     'active(){return this.get("/active?since="+s)}}', ["GET /api/users/active?since"]),
    ("object with methods", 'const Api={base:"/api/v7",load(i){return fetch(this.base+"/doc/"+i)}}', ["GET /api/v7/doc/{i}"]),
    ("ES5 prototype", 'var A=function(){function t(e){this.h=e,this.b="/api/es5"}return t.prototype.l=function(){return this.h.get(this.b+"/list")},t}();',
     ["GET /api/es5/list"]),
    ("Vue.prototype", 'Vue.prototype.$http=axios.create({baseURL:"/vue"});new Vue({methods:{go(){this.$http.post("/save",{draft:d})}}})',
     ["POST /vue/save json:{'draft': 'test'}"]),
    ("XMLHttpRequest", 'var x=new XMLHttpRequest;x.open("POST","/legacy/save.php");x.setRequestHeader("X-Requested-By","web");x.send(JSON.stringify({note:n}))',
     ["POST /legacy/save.php json:{'note': 'test'} [X-Requested-By]"]),
    ("jQuery", '$.ajax({url:"/ajax/do",type:"POST",data:{act:"go",id:i}});$.get("/ajax/find",{term:t},cb);$.post("/ajax/vote",{up:1})',
     ["POST /ajax/do form:{'act': 'go', 'id': 1}", "GET /ajax/find?term", "POST /ajax/vote form:{'up': 1}"]),
    ("ky and ofetch", 'import ky from"ky";const k=ky.create({prefixUrl:"/k"});k.post("cart",{json:{sku:s},searchParams:{dry:1}});$fetch("/o/x",{method:"POST",body:{qty:1}})',
     ["POST /k/cart?dry=1 json:{'sku': 'test'}", "POST /o/x json:{'qty': 1}"]),
    ("superagent", 'superagent.post("/sa/save").set("X-Key-Id",k).query({v:2}).send({a:1})', ["POST /sa/save?v=2 json:{'a': 1} [X-Key-Id]"]),
    ("generated OpenAPI client", 'const O={BASE:"/gen",VERSION:"1"};class T{static list(a){return __request(O,{method:"GET",url:"/orgs/{org_id}/keys",path:{org_id:a},query:{limit:l}})}}',
     ["GET /gen/orgs/{org_id}/keys?limit"]),
    ("page configuration", {"inline.js": 'window.__CONF__={apiBase:"/cfg/api"}', "main.js": 'const c=window.__CONF__;fetch(c.apiBase+"/boot")'}, ["GET /cfg/api/boot"]),
    ("fallback of an unknown value", 'const b=import.meta.env.VITE_API||"/api/dev";fetch(b+"/x-ray")', ["GET /api/dev/x-ray"]),
    ("query builder", 'fetch("/api/q?"+qs.stringify({a:1,sort:s}));const t=o=>Object.keys(o).join();fetch("/api/r?"+t({deep:d}))',
     ["GET /api/q?a=1&sort", "GET /api/r?deep"]),
    ("GraphQL text", 'fetch("/graphql",{method:"POST",body:JSON.stringify({query:"query Me{me{id}}",variables:{id:v}})})',
     ["POST /graphql json:{'query': 'query Me{me{id}}', 'variables': {'id': 1}}"]),
    ("path pieces", 'const p=["/files",i,"raw"].join("/");fetch("/api"+p);fetch("/api/x/:id/y".replace(":id",i))', ["GET /api/files/{i}/raw", "GET /api/x/{id}/y"]),
    ("navigation", 'location.href="/export/csv?month="+m;window.open("/print/"+i)', ["GET /export/csv?month", "GET /print/{i}"]),
    ("headers object", 'const h=new Headers({"X-Org":o});h.append("X-Trace",t);fetch("/api/h",{headers:h})', ["GET /api/h [X-Org,X-Trace]"]),
    ("other host", 'axios.create({baseURL:"https://api.other.test/v1"}).get("/ext")', ["GET https://api.other.test/v1/ext"]),
    ("same short name in two functions", 'function a(){const e="/api/a";return fetch(e+"/1st")}function b(){const e="/api/b";return fetch(e+"/2nd")}',
     ["GET /api/a/1st", "GET /api/b/2nd"]),
]


@pytest.mark.parametrize("files,expected", [c[1:] for c in CORPUS], ids=[c[0] for c in CORPUS])
def test_corpus(files, expected):
    assert sorted(map(shown, program(files).calls.values())) == sorted(expected)


# Code that reads like a request and is none, or whose address cannot be known: no call may come out.
SILENT = [
    ("map", 'const m=new Map;m.get("/api/x");m.set("/api/y",1)'),
    ("cache and storage", 'cache.get("/api/x");localStorage.get("/api/y");headers.get("/api/z")'),
    ("query parameter", 'new URLSearchParams(location.search).get("/next")'),
    ("server route", 'app.get("/api/users",(q,s)=>s.send(1));router.post("/api/x",h)'),
    ("key that is no address", 'i18n.get("user.name");store.get("token");api.get("user")'),
    ("template text", 'console.log(`/api/${x} failed`);throw new Error("GET /api/x failed")'),
    ("mime type and date", 'fetch.type="application/json";format("DD/MM/YYYY")'),
    ("nothing but a base", 'const B="/api/v2";const f=e=>fetch(B+e)'),
    ("unknown address", 'fetch(u);fetch(a.b(c));axios.get(e)'),
    ("value from two places", 'let b="/a1";function s(){b="/a2"}function f(){b="/a3"}function g(){return fetch(b+x)}'),
    ("script schemes", 'fetch("javascript:alert(1)");fetch("data:text/plain,x");fetch("blob:"+x)'),
    ("method of their own", 'class Q{get(k){return this.m[k]}run(){return this.get("/api/x")}}'),
    ("comment and regex", '/* fetch("/api/x") */ var r=/fetch\\("\\/api\\/y"\\)/;// fetch("/api/z")'),
    ("request is no URL", 'request("please");open("GET");x.open("menu","/api/x")'),
]


@pytest.mark.parametrize("code", [c[1] for c in SILENT], ids=[c[0] for c in SILENT])
def test_silent(code):
    assert [shown(c) for c in program(code).calls.values()] == []


def test_corpus_is_large_enough():
    assert len(CORPUS) >= 45 and len(SILENT) >= 12


# ── behaviour around the corpus ──────────────────────────────────────────────

def test_scripts_that_arrive_later_complete_earlier_ones():
    p = Program()
    p.add('import{api as a}from"./core.js";a("/late")', JS + "page.js", PAGE)
    assert p.analyze() == [] and p.calls == {}
    p.add('const b="/gw";export const api=e=>fetch(b+e)', JS + "core.js", PAGE)
    assert [shown(c) for c in p.analyze()] == ["GET /gw/late"]
    p.add('import{api as z}from"./core.js";z("/later")', JS + "third.js", PAGE)
    assert [shown(c) for c in p.analyze()] == ["GET /gw/later"] and len(p.calls) == 2
    assert p.analyze() == []


def test_an_address_with_an_unknown_base_is_kept_apart():
    p = program('class A{go(){return this.http.post(this.cfg.base+"/audit/run",{from:f,limit:5})}}')
    assert p.calls == {}
    [call] = p.unresolved.values()
    assert (call.url, call.path, call.body) == ("", "/audit/run", {"from": "test", "limit": 5})


def test_explained_text_is_not_listed_again():
    p = program('const A="/api/v2";fetch(A+"/users");const other="/api/v3/left"')
    assert [(e.url_or_path, e.method) for e in p.endpoints] == [("/api/v3/left", "")] and p.bases == {"/api/v2": 1}


def test_position_and_dict():
    [call] = program('const A="/api";\n  fetch(A + "/users", {method: "POST"});').calls.values()
    assert (call.line, call.column, call.source) == (2, 13, JS + "main.js")
    assert call.to_dict()["query"] == [] and call.names() == []


def test_credentials_in_the_code_are_not_copied():
    code = ('fetch("/api/x?api_key=9f8e7d6c5b4a39281706f5e4d3c2b1a0",{method:"POST",headers:{Authorization:"Bearer abcdef0123456789"},'
            'body:JSON.stringify({password:"hunter2hunter2",client:"ghp_' + "aB3dE5fG7h" * 4 + '",plan:"pro"})})')
    [call] = program(code).calls.values()
    text = repr(call)
    assert not any(s in text for s in ("9f8e7d6c", "abcdef01", "hunter2", "aB3dE5")) and call.body["plan"] == "pro"
    assert call.query == (("api_key", None),) and call.headers == ("Authorization",)


@pytest.mark.parametrize("name,value", [
    ("user_id", 1), ("userIds", ["1"]), ("email", "user@example.com"), ("isAdmin", True), ("pageSize", 1), ("created_at", "2024-01-15"),
    ("callbackUrl", "https://example.com/"), ("title", "test"), ("grid", "test"), ("paid", "test"), ("format", "test")])
def test_sample_types(name, value):
    assert sample(name) == value


def test_limits_are_named():
    p = Program(max_script=100, max_total=150)
    p.add('fetch("/api/a");' + " " * 200, JS + "a.js", PAGE)
    p.add('fetch("/api/b");' + " " * 200, JS + "b.js", PAGE)
    p.add('fetch("/api/c");', JS + "c.js", PAGE)
    p.analyze()
    assert [shown(c) for c in p.calls.values()] == ["GET /api/a", "GET /api/b"] and len(p.notes) == 3 and "not resolved" in p.notes[2]
    assert [e.url_or_path for e in p.endpoints] == ["/api/c"]


@pytest.mark.parametrize("unit,count", [
    ("(", 60_000), ("a=>", 30_000), ("(a)=>(", 15_000), ("fetch(a+", 15_000), ("a?b:", 30_000), ("`${a}`+", 20_000), ("{a:", 30_000),
    ("function a(){", 10_000), ("class A extends B{", 8_000), ('.then(fetch("/a"))', 8_000), ("const a=b,b=a;fetch(a);", 1_500), ("...", 30_000),
    ('const f=(p)=>f(p+"/x");f("/a");', 1_500), ('const f=(p)=>g(p),g=(p)=>{fetch("/a"+p);return f(p)};f("/x");', 800), ("import{a as", 10_000),
    ('a.b="/x";this.c=a.b+c;', 8_000), ('x+="&a="+b;fetch(x);', 3_000), ("\\", 50_000), ("<", 50_000)])
@pytest.mark.parametrize("source", ["main.js", "src/main.ts"])
def test_hostile_text_is_bounded(unit, count, source):
    started = time.process_time()
    program({source: unit * count})
    assert time.process_time() - started < 12


def test_every_prefix_of_a_script_is_survived():
    code = "".join(c[1] for c in CORPUS[:12] if isinstance(c[1], str)) + CORPUS[12][1]["src/app/audit.service.ts"]
    for n in range(0, len(code), 7):
        extract_calls(code[:n], base_url=PAGE, source="a.ts")
        extract_calls(code[n:], base_url=PAGE)
    assert js_calls.MAX_SCRIPT_CHARS >= 5_000_000
