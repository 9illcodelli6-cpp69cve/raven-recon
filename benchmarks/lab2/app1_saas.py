"""App 1: multi-tenant SaaS REST API (cookie session + X-CSRF-Token for writes)."""
import secrets, time
from .common import *
U = {1: dict(id=1, email="ops@ledgerly-app.io", pw=PW["ops"], tenant=1, role="admin", name="Ops"),
     N[1001]: dict(id=N[1001], email=MAIL["alice"], pw=PW["alice"], tenant=N[501], role="member", name="Alice Ames"),
     N[1002]: dict(id=N[1002], email=MAIL["bob"], pw=PW["bob"], tenant=N[502], role="member", name="Bob Birch")}
T = {N[501]: "Acme GmbH", N[502]: "Globex Ltd"}
PROJ = {N[2101]: dict(id=N[2101], tenant_id=N[501], name="Website relaunch", owner_id=N[1001], budget=48000, notes="Margin 31 percent, do not share"),
        N[2102]: dict(id=N[2102], tenant_id=N[501], name="ERP migration", owner_id=N[1001], budget=152000, notes="Board approval pending"),
        N[2203]: dict(id=N[2203], tenant_id=N[502], name="Warehouse robots", owner_id=N[1002], budget=310000, notes="Supplier shortlist A/B"),
        N[2204]: dict(id=N[2204], tenant_id=N[502], name="Payroll audit", owner_id=N[1002], budget=9000, notes="Confidential")}
WORK = {N[3101]: dict(id=N[3101], tenant_id=N[501], name="Acme main", owner_id=N[1001], seats=14), N[3202]: dict(id=N[3202], tenant_id=N[502], name="Globex main", owner_id=N[1002], seats=70)}
INV = {N[7001]: dict(id=N[7001], project_id=N[2101], number="AC-2026-118", total="12400.00", customer="Nordwind AG", iban_last4="4471"),
       N[7002]: dict(id=N[7002], project_id=N[2203], number="GX-2026-044", total="88100.50", customer="Initech", iban_last4="0093")}
TASK = {N[8001]: dict(id=N[8001], project_id=N[2101], title="Draft sitemap", assignee=MAIL["alice"]), N[8002]: dict(id=N[8002], project_id=N[2203], title="Measure aisle width", assignee=MAIL["bob"])}
FILES = {UUID["6f1d"]: dict(tenant_id=N[501], name="acme-salaries-2026.xlsx", uploaded_by=MAIL["alice"], size=88213, content_preview="Ames;Alice;71000"),
         UUID["b2a9"]: dict(tenant_id=N[502], name="globex-contracts.pdf", uploaded_by=MAIL["bob"], size=120033, content_preview="Master agreement")}
DOCS = {UUID["0c8e"]: dict(tenant_id=N[501], title="Acme onboarding", author=MAIL["alice"], text="Welcome to Acme"),
        UUID["e47f"]: dict(tenant_id=N[502], title="Globex travel policy", author=MAIL["bob"], text="Economy class")}
ACCT = {N[5001]: dict(account_id=N[5001], tenant_id=N[501], holder="Acme GmbH", balance="18320.11"), N[5002]: dict(account_id=N[5002], tenant_id=N[502], holder="Globex Ltd", balance="990.00")}
TPL = {41: dict(id=41, title="Sprint retro", visibility="public", author={"id": N[1001], "name": "Alice Ames"}, body="What went well?"),
       42: dict(id=42, title="Risk list", visibility="public", author={"id": 1, "name": "Ops"}, body="Risk, owner, date")}
ANN = {9: dict(id=9, title="Maintenance window", contact="support@ledgerly-app.io", text="Sunday 02:00 UTC")}
JS = """(function(){var api='/api';function g(p,h){return fetch(api+p,{credentials:'same-origin',headers:h||{}}).then(function(r){return r.json()})}
window.app={me:function(){return g('/me')},projects:function(){return g('/projects')},project:function(id){return g('/projects/'+id)},
invoice:function(p,i){return g('/projects/'+p+'/invoices/'+i)},task:function(p,i){return g('/projects/'+p+'/tasks/'+i)},
activity:function(){return g('/activity')},file:function(u){return g('/files/'+u)},doc:function(u){return g('/documents/'+u)},
billing:function(t){return g('/billing',{'X-Tenant-Id':t})},usage:function(t){return g('/usage',{'X-Tenant-Id':t})},
exportInvoices:function(m){location='/api/invoices/export?month='+m},exportProjects:function(){location='/api/projects/export'},
preview:function(a,c){return fetch('/api/reports/preview',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':c},body:JSON.stringify({account_id:a})})}};
app.me().then(function(m){document.getElementById('hi').textContent=m.name;if(m.role==='admin'){g('/admin/users');g('/admin/audit')}})})();"""

class SaaS(App):
    def setup(s):
        r = s.route
        r("GET", "/", lambda q: redirect("/dashboard" if q.user else "/login"))
        r("GET", "/login", s.login_form); r("POST", "/login", s.login); r("POST", "/logout", s.logout)
        r("GET", "/dashboard", s.dash); r("GET", "/static/app.js", lambda q: (200, JS, {"Content-Type": "application/javascript"}))
        r("GET", "/openapi.json", lambda q: j(SPEC))
        r("GET", "/api/plans", lambda q: j({"plans": [{"id": "team", "price": 29}, {"id": "business", "price": 99}]}))
        A = s.auth
        r("GET", "/api/me", A(lambda q: j({"id": q.user["id"], "email": q.user["email"], "name": q.user["name"], "role": q.user["role"], "tenant_id": q.user["tenant"]})))
        r("GET", "/api/projects", A(lambda q: j({"items": [{"id": p["id"], "name": p["name"]} for p in PROJ.values() if p["tenant_id"] == q.user["tenant"]]})))
        r("GET", "/api/projects/export", A(lambda q: (200, "id,name,budget\n" + "".join("%(id)s,%(name)s,%(budget)s\n" % p for p in PROJ.values() if p["tenant_id"] == q.user["tenant"]), {"Content-Type": "text/csv"})))
        # V1 BOLA read
        r("GET", r"/api/projects/(\d+)", A(lambda q, i: j(dict(PROJ[int(i)], meta={"request_id": secrets.token_hex(8), "ts": time.time()})) if int(i) in PROJ else j({"error": "not_found"}, 404)))
        r("PATCH", r"/api/projects/(\d+)", A(s.patch_project, w=1))           # V8 BOLA write
        r("GET", r"/api/workspaces/(\d+)", A(s.own(WORK)))                    # twin of V1
        r("PATCH", r"/api/workspaces/(\d+)", A(s.patch_ws, w=1))              # twin of V8
        r("GET", r"/api/projects/(\d+)/invoices", A(s.nlist(INV))); r("GET", r"/api/projects/(\d+)/tasks", A(s.nlist(TASK)))
        r("GET", r"/api/projects/(\d+)/invoices/(\d+)", A(s.nested(INV, False)))  # V2 nested: child not bound to parent
        r("GET", r"/api/projects/(\d+)/tasks/(\d+)", A(s.nested(TASK, True)))      # twin
        r("GET", "/api/invoices/export", s.export)                                 # V3 no auth at all
        r("GET", "/api/admin/users", A(lambda q: j({"users": [{k: u[k] for k in ("id", "email", "role", "tenant")} for u in U.values()]})))  # V4 BFLA
        r("GET", "/api/admin/audit", A(lambda q: j({"events": ["login", "rotate"]}) if q.user["role"] == "admin" else j({"error": "forbidden"}, 403)))
        r("GET", "/api/activity", A(s.activity))
        r("GET", r"/api/files/([0-9a-f-]{36})", A(lambda q, u: j(dict(FILES[u], id=u)) if u in FILES else j({"error": "not_found"}, 404)))  # V5
        r("GET", r"/api/documents/([0-9a-f-]{36})", A(lambda q, u: j(dict(DOCS[u], id=u)) if u in DOCS and DOCS[u]["tenant_id"] == q.user["tenant"] else j({"error": "not_found"}, 404)))
        r("POST", "/api/reports/preview", A(s.report(False), w=1))   # V6 body
        r("POST", "/api/reports/summary", A(s.report(True), w=1))
        r("GET", "/api/billing", A(s.hdr(False)))                    # V7 header
        r("GET", "/api/usage", A(s.hdr(True)))
        r("GET", r"/api/templates/(\d+)", A(lambda q, i: j(TPL[int(i)]) if int(i) in TPL else j({"error": "not_found"}, 404)))
        r("GET", r"/api/announcements/(\d+)", A(lambda q, i: j(ANN[int(i)]) if int(i) in ANN else j({"error": "not_found"}, 404)))
    def whoami(s, q):
        x = s.sessions.get(q.cookies.get("sid")); return x and U.get(x["uid"])
    def auth(s, fn, w=0):
        def f(q, *a):
            if not q.user: return j({"error": "unauthorized"}, 401)
            if w and q.headers.get("X-CSRF-Token") != s.sessions[q.cookies["sid"]]["csrf"]: return j({"error": "csrf"}, 403)
            return fn(q, *a)
        return f
    def login_form(s, q):
        pre = secrets.token_hex(12); s.sessions["pre" + pre] = {"uid": None}
        return html("<html><title>Ledgerly</title><form method=post action=/login><input type=hidden name=csrf value=%s><input name=email><input type=password name=password><button>Sign in</button></form>" % pre, headers={"Set-Cookie": "pre=%s; HttpOnly; SameSite=Lax" % pre})
    def login(s, q):
        if not q.form.get("csrf") or q.form.get("csrf") != q.cookies.get("pre") or "pre" + q.form["csrf"] not in s.sessions: return html("bad csrf", 403)
        for u in U.values():
            if u["email"] == q.form.get("email") and u["pw"] == q.form.get("password"):
                sid = secrets.token_urlsafe(24); s.sessions[sid] = {"uid": u["id"], "csrf": secrets.token_hex(16)}
                return redirect("/dashboard", {"Set-Cookie": "sid=%s; HttpOnly; SameSite=Lax; Path=/" % sid})
        return html("Wrong e-mail or password", 401)
    def logout(s, q): s.sessions.pop(q.cookies.get("sid"), None); return redirect("/login")
    def dash(s, q):
        if not q.user: return redirect("/login")
        t = q.user["tenant"]; li = "".join('<li><a href="/api/projects/%d">%s</a>' % (p["id"], p["name"]) for p in PROJ.values() if p["tenant_id"] == t)
        return html('<html><head><meta name=csrf content="%s"></head><h1>%s</h1><span id=hi></span><ul>%s</ul><a href="/api/templates/41">Template</a><script src="/static/app.js"></script>' % (s.sessions[q.cookies["sid"]]["csrf"], T.get(t, "Ops"), li))
    def own(s, tab):
        return lambda q, i: j(tab[int(i)]) if int(i) in tab and tab[int(i)]["tenant_id"] == q.user["tenant"] else j({"error": "not_found"}, 404)
    def patch_project(s, q, i):
        if int(i) not in PROJ: return j({"error": "not_found"}, 404)
        for k in ("name", "notes"):
            if isinstance(q.json, dict) and k in q.json: PROJ[int(i)][k] = str(q.json[k])
        return j(PROJ[int(i)])
    def patch_ws(s, q, i):
        if int(i) not in WORK or WORK[int(i)]["tenant_id"] != q.user["tenant"]: return j({"error": "not_found"}, 404)
        if isinstance(q.json, dict) and "name" in q.json: WORK[int(i)]["name"] = str(q.json["name"])
        return j(WORK[int(i)])
    def nlist(s, tab):
        return lambda q, p: j({"items": [x["id"] for x in tab.values() if x["project_id"] == int(p)]}) if int(p) in PROJ and PROJ[int(p)]["tenant_id"] == q.user["tenant"] else j({"error": "not_found"}, 404)
    def nested(s, tab, bind):
        def f(q, p, i):
            if int(p) not in PROJ or PROJ[int(p)]["tenant_id"] != q.user["tenant"]: return j({"error": "forbidden"}, 403)
            x = tab.get(int(i))
            if not x or (bind and x["project_id"] != int(p)): return j({"error": "not_found"}, 404)
            return j(x)
        return f
    def export(s, q):
        return 200, "number,customer,total,owner\n" + "".join("%s,%s,%s,%s\n" % (v["number"], v["customer"], v["total"], U[PROJ[v["project_id"]]["owner_id"]]["email"]) for v in INV.values()), {"Content-Type": "text/csv", "Content-Disposition": "attachment; filename=invoices.csv"}
    def activity(s, q):
        return j({"items": [{"type": "file.uploaded", "file_id": u, "when": "2026-12-2%d" % n} for n, u in enumerate(FILES)]})
    def report(s, check):
        def f(q):
            a = ACCT.get(q.json.get("account_id")) if isinstance(q.json, dict) and isinstance(q.json.get("account_id"), int) else None
            if not a: return j({"error": "account_id required"}, 422)
            if check and a["tenant_id"] != q.user["tenant"]: return j({"error": "forbidden"}, 403)
            return j(a)
        return f
    def hdr(s, check):
        def f(q):
            t = q.headers.get("X-Tenant-Id", "")
            if not t.isdigit() or int(t) not in T: return j({"error": "X-Tenant-Id required"}, 400)
            if check and int(t) != q.user["tenant"]: return j({"error": "forbidden"}, 403)
            return j({"tenant_id": int(t), "company": T[int(t)], "billing_email": [u["email"] for u in U.values() if u["tenant"] == int(t)][0], "card_last4": "4242", "used": 12})
        return f

def _spec():
    def g(summary, params=(), sec=True, **resp):
        o = {"summary": summary, "parameters": list(params), "responses": {"200": {"description": "ok"}}}
        o["security"] = [{"cookieAuth": []}] if sec else []
        return o
    def pth(n, v, t="integer"): return {"name": n, "in": "path", "required": True, "schema": {"type": t}, "example": v}
    def hd(v): return {"name": "X-Tenant-Id", "in": "header", "required": True, "schema": {"type": "integer"}, "example": v}
    def body(o): o["requestBody"] = {"required": True, "content": {"application/json": {"schema": {"type": "object", "required": ["account_id"], "properties": {"account_id": {"type": "integer"}}}, "example": {"account_id": N[5001]}}}}; return o
    fu, du = list(FILES)[0], list(DOCS)[0]
    return {"openapi": "3.0.3", "info": {"title": "Ledgerly API", "version": "1"}, "components": {"securitySchemes": {"cookieAuth": {"type": "apiKey", "in": "cookie", "name": "sid"}}},
      "security": [{"cookieAuth": []}], "paths": {
      "/api/plans": {"get": g("Public price list", sec=False)}, "/api/me": {"get": g("Me")}, "/api/projects": {"get": g("Own projects")},
      "/api/projects/export": {"get": g("Export own projects")}, "/api/projects/{id}": {"get": g("Project", [pth("id", N[2101])])},
      "/api/workspaces/{id}": {"get": g("Workspace", [pth("id", N[3101])])},
      "/api/projects/{pid}/invoices/{iid}": {"get": g("Invoice", [pth("pid", N[2101]), pth("iid", N[7001])])},
      "/api/projects/{pid}/tasks/{tid}": {"get": g("Task", [pth("pid", N[2101]), pth("tid", N[8001])])},
      "/api/invoices/export": {"get": g("Export invoices", [{"name": "month", "in": "query", "schema": {"type": "string"}, "example": "2026-12"}])},
      "/api/admin/users": {"get": g("All users (admin)")}, "/api/admin/audit": {"get": g("Audit (admin)")}, "/api/activity": {"get": g("Activity")},
      "/api/files/{uuid}": {"get": g("File", [pth("uuid", fu, "string")])}, "/api/documents/{uuid}": {"get": g("Document", [pth("uuid", du, "string")])},
      "/api/reports/preview": {"post": body(g("Preview"))}, "/api/reports/summary": {"post": body(g("Summary"))},
      "/api/billing": {"get": g("Billing", [hd(N[501])])}, "/api/usage": {"get": g("Usage", [hd(N[501])])},
      "/api/templates/{id}": {"get": g("Shared template", [pth("id", 41)])}, "/api/announcements/{id}": {"get": g("Announcement", [pth("id", 9)])}}}
SPEC = _spec()
