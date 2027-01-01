"""App 4: SPA. Endpoints only in bundles and source maps, short-lived access token."""
import base64, hashlib, hmac, secrets, time, os
from .common import *
TTL = int(os.environ.get("TTL", "900")); KEY = secrets.token_bytes(32)
U = {N[71]: dict(id=N[71], email=MAIL["alice"], pw=PW["alice"], name="Alice", plan="pro"), N[72]: dict(id=N[72], email=MAIL["bob"], pw=PW["bob"], name="Bob", plan="free")}
O = [dict(id=N[301], user_id=N[71], item="Team seat", total=49, email=MAIL["alice"]), dict(id=N[302], user_id=N[71], item="Storage", total=9, email=MAIL["alice"]), dict(id=N[303], user_id=N[72], item="Trial", total=0, email=MAIL["bob"])]
b = lambda x: base64.urlsafe_b64encode(x).rstrip(b"=").decode()
def sign(uid):
    h = b(b'{"alg":"HS256","typ":"JWT"}'); p = b(json.dumps({"sub": str(uid), "iat": int(time.time()), "exp": int(time.time()) + TTL}).encode())
    return h + "." + p + "." + b(hmac.new(KEY, (h + "." + p).encode(), hashlib.sha256).digest())
def check(t):
    try:
        h, p, g = t.split(".")
        if json.loads(base64.urlsafe_b64decode(h + "==")).get("alg") != "HS256" or not hmac.compare_digest(g, b(hmac.new(KEY, (h + "." + p).encode(), hashlib.sha256).digest())): return None
        c = json.loads(base64.urlsafe_b64decode(p + "==")); return int(c["sub"]) if c["exp"] > time.time() else None
    except Exception: return None
INDEX = '<!doctype html><html><head><title>Nimbus</title><script type="module" crossorigin src="/assets/index-C4f9a1b2.js"></script><link rel="modulepreload" href="/assets/vendor-9Dk2.js"></head><body><div id="root"></div></body></html>'
MAIN = '''import{h as n}from"./vendor-9Dk2.js";const s="/api/v2",o={maps:"pk_live_51NimbusPublishable",sentry:"https://abc123@o1.ingest.sentry-mirror.io/1"};async function a(e,t={}){const r=await fetch(s+e,{...t,headers:{Authorization:`Bearer ${sessionStorage.at}`,...t.headers}});if(r.status===401){await fetch("/api/auth/refresh",{method:"POST",credentials:"include",headers:{"X-CSRF-Token":u()}});return a(e,t)}return r.json()}const u=()=>document.cookie.match(/csrf=([^;]+)/)?.[1];const c=()=>a("/profile"),d=e=>a(`/orders?status=${e}`),f=e=>a(`/orders/${e}`),l=(e,t)=>a("/users/"+e+"/avatar",{method:"PUT",body:t});const p=()=>import("./Admin-7hG3.js"),g=()=>import("./Reports-Qw81.js");const R=[{path:"/",c},{path:"/orders",d},{path:"/orders/:id",f},{path:"/admin",lazy:p},{path:"/reports",lazy:g}];export{a as api,R as routes};n(R);
//# sourceMappingURL=index-C4f9a1b2.js.map'''
ADMIN = '''import{api as a}from"./index-C4f9a1b2.js";const e=()=>a("/admin/feature-flags"),t=i=>a("/admin/users/"+i+"/impersonate",{method:"POST"});export{e as flags,t as impersonate};'''
REPORTS = '''import{api as a}from"./index-C4f9a1b2.js";const r=["/reports","monthly"].join("/"),m=()=>a(r),q=x=>a("/reports/search",{method:"POST",body:JSON.stringify({query:x,from:0,size:20})});export{m,q};'''
SM = json.dumps({"version": 3, "file": "index-C4f9a1b2.js", "sources": ["../../src/api/client.ts", "../../src/api/legacy.ts", "../../src/debug/panel.ts"], "names": [], "mappings": "AAAA",
    "sourcesContent": ["export const API_BASE = '/api/v2';\nexport const getProfile = () => api('/profile');\n// orders accepts ?status, support tooling also sends ?user_id\nexport const listOrders = (status: string) => api(`/orders?status=${status}`);\n",
      "// TODO remove after mobile 3.x is gone\nexport const LEGACY = '/api/v1';\nexport const legacyUser = (id: number) => fetch(`${LEGACY}/users/${id}`);\n",
      "if (import.meta.env.DEV) {\n  fetch('/api/internal/debug/vars').then(r => r.json()).then(console.table);\n}\nconst INTERNAL_TOKEN = '%s';\n" % TOKEN]})
class SPA(App):
    def setup(s):
        r = s.route; js = lambda t: (lambda q: (200, t, {"Content-Type": "application/javascript"}))
        r("GET", "/assets/index-C4f9a1b2.js", js(MAIN)); r("GET", "/assets/vendor-9Dk2.js", js("const h=e=>e;export{h};")); r("GET", "/assets/Admin-7hG3.js", js(ADMIN)); r("GET", "/assets/Reports-Qw81.js", js(REPORTS))
        r("GET", "/assets/index-C4f9a1b2.js.map", lambda q: (200, SM, {"Content-Type": "application/json"}))
        r("POST", "/api/auth/login", s.login); r("POST", "/api/auth/refresh", s.refresh)
        A = s.auth
        r("GET", "/api/v2/profile", A(lambda q: j({k: q.user[k] for k in ("id", "email", "name", "plan")})))
        r("GET", "/api/v2/orders", A(s.orders)); r("GET", r"/api/v2/orders/(\d+)", A(lambda q, i: next((j(o) for o in O if o["id"] == int(i) and o["user_id"] == q.user["id"]), j({"error": "not_found"}, 404))))
        r("PUT", r"/api/v2/users/(\d+)/avatar", A(lambda q, i: j({"ok": True}) if int(i) == q.user["id"] else j({"error": "forbidden"}, 403)))
        r("GET", r"/api/v2/users/(\d+)", A(lambda q, i: j(q.user["id"] == int(i) and {k: q.user[k] for k in ("id", "email", "name")} or {"error": "forbidden"}, 200 if q.user["id"] == int(i) else 403)))
        r("GET", r"/api/v1/users/(\d+)", lambda q, i: j({k: U[int(i)][k] for k in ("id", "email", "name", "plan")}) if int(i) in U else j({"error": "not_found"}, 404))   # V1 old version, no auth
        r("GET", "/api/internal/debug/vars", lambda q: j({"env": "production", "DATABASE_URL": "postgres://nimbus:%s@db.internal:5432/nimbus" % DBPASS, "uptime": int(time.time()) % 99999}))   # V2 debug route
        r("GET", "/api/v2/admin/feature-flags", A(lambda q: j({"error": "forbidden"}, 403)))
        r("GET", "/api/v2/reports/monthly", A(lambda q: j({"month": "2026-12", "total": sum(o["total"] for o in O if o["user_id"] == q.user["id"])})))
        r("POST", "/api/v2/reports/search", A(lambda q: j({"hits": []})))
    def whoami(s, q):
        a = q.headers.get("Authorization", ""); return U.get(check(a[7:])) if a.startswith("Bearer ") else None
    def auth(s, fn): return lambda q, *a: fn(q, *a) if q.user else j({"error": "token_expired_or_missing"}, 401, {"WWW-Authenticate": "Bearer"})
    def cookies(s, uid):
        rt = secrets.token_urlsafe(24); s.sessions[rt] = uid; c = secrets.token_hex(12)
        return {"Set-Cookie": ["rt=%s; HttpOnly; Path=/api/auth; SameSite=Strict" % rt, "csrf=%s; Path=/" % c]}
    def login(s, q):
        for u in U.values():
            if isinstance(q.json, dict) and u["email"] == q.json.get("email") and u["pw"] == q.json.get("password"): return j({"access_token": sign(u["id"]), "token_type": "Bearer", "expires_in": TTL}, 200, s.cookies(u["id"]))
        return j({"error": "invalid_credentials"}, 401)
    def refresh(s, q):
        uid = s.sessions.pop(q.cookies.get("rt"), None)
        if not uid or not q.cookies.get("csrf") or q.cookies["csrf"] != q.headers.get("X-CSRF-Token"): return j({"error": "invalid_refresh"}, 401)
        return j({"access_token": sign(uid), "token_type": "Bearer", "expires_in": TTL}, 200, s.cookies(uid))
    def orders(s, q):
        uid = q.user["id"]
        if q.query.get("user_id", "").isdigit(): uid = int(q.query["user_id"])      # V4 hidden parameter overrides the session
        out = {"items": [o for o in O if o["user_id"] == uid and q.query.get("status", "all") in ("all", "")]}
        if q.query.get("debug") in ("1", "true"): out["debug"] = {"sql": "SELECT * FROM orders WHERE user_id=%d" % uid, "took_ms": 3}   # V3 hidden parameter
        return j(out)
    def fallback(s, q):
        return j({"error": "not_found"}, 404) if q.path.startswith("/api/") else (html(INDEX) if not q.path.startswith("/assets/") else (404, "not found", {}))
