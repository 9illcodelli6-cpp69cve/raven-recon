"""Guards judged by their body, registrations through helpers, and the frameworks WordPress, Odoo, JAX-RS, servlets,
aiohttp, Tornado and plain PHP. Every project here is written for this test, each with a correct twin."""
import json
import random
import time

import pytest

from raven.active import cli, registry, seeds
from raven.active.routes import audit, extract, openapi, schemas
from raven.active.routes.behaviour import Body, Judge
from raven.active.routes.lex import Src
from raven.active.routes.sources import SourceMap, line
from raven.active.routes.tree import Tree
from raven.active.session import coerce_params
from raven.active.tools import routes as tool

from .lab import Lab


def read(files):
    res = extract(Tree(files))
    assert not [n for n in res.notes if "stopped" in n], res.notes
    return res


def rows(res):
    return {f"{r.method} {r.path}": r for r in res.routes}


def states(res):
    return {k: r.state for k, r in rows(res).items()}


def leads(res, *kinds):
    return [(x.kind, x.label) for x in audit.leads(res) if not kinds or x.kind in kinds]


# ── what a body does ─────────────────────────────────────────────────────────

NEXT = ("req", "res", "next")
BODIES = [
    ("js", NEXT, "next", "if(!req.session.uid) return res.status(401).end(); next();", "auth"),
    ("js", NEXT, "next", "if(!req.body.name) return res.status(400).end(); next();", "input"),
    ("js", NEXT, "next", "next();", "open"),
    ("js", NEXT, "next", "if (req.isAuthenticated()) { return next(); } res.redirect('/home');", "auth"),
    ("js", NEXT, "next", "const t = req.headers['authorization']; if (t == null) return res.sendStatus(401); jwt.verify(t, S, (err, user) => { if (err) return res.sendStatus(403); req.user = user; next(); });", "auth"),
    ("js", NEXT, "next", "if (!req.user || req.user.role !== 'admin') { return res.status(403).end(); } next();", "role"),
    ("js", NEXT, "next", "return (req,res,next) => { if (!roles.includes(req.user.role)) return next(new ForbiddenError()); next(); };", "role"),
    ("js", NEXT, "next", "try { req.user = jwt.verify(req.cookies.t, K); next(); } catch (e) { res.status(401).send(); }", "auth"),
    ("js", NEXT, "next", "req.user ? next() : res.status(401).end()", "auth"),
    ("js", NEXT, "next", "if (!req.user) throw new Error('not logged in'); await next();", "auth"),
    ("js", NEXT, "next", "if (req.get('x-csrf-token') !== req.session.csrf) return res.status(403).end(); next();", "csrf"),
    ("js", NEXT, "next", "if (++hits[req.ip] > 10) return res.status(429).end(); next();", "input"),
    # who gets past: a request without a token does
    ("js", NEXT, "next", "const h = req.get('Authorization'); if (h) { try { req.user = jwt.verify(h, S); } catch (e) { return res.status(401).end(); } } next();", "open"),
    ("js", NEXT, "next", "try { req.user = jwt.verify(req.cookies.t, K); } catch (e) { } next();", "open"),
    ("js", NEXT, "next", "if (req.user && req.user.role !== 'admin') return res.status(403).end(); next();", "open"),
    # not resolved: never a guess
    ("js", NEXT, "next", "doThings(req, res, next);", "unknown"),
    ("js", NEXT, "next", "if (!allowed(req)) return res.status(403).end(); next();", "unknown"),
    ("js", NEXT, "next", "if (isBanned(req.user)) return res.status(403).end(); next();", "unknown"),
    ("go", ("next",), "next", 'return func(w http.ResponseWriter, r *http.Request) {\n u, err := parse(r.Header.Get("Authorization"))\n if err != nil {\n http.Error(w, "no", http.StatusUnauthorized)\n return\n }\n next.ServeHTTP(w, r)\n}', "auth"),
    ("go", ("next",), "next", "return func(w http.ResponseWriter, r *http.Request) {\n log.Println(r.URL)\n next.ServeHTTP(w, r)\n}", "open"),
    ("go", ("c",), "gin", 'if c.GetString("uid") == "" {\n c.AbortWithStatus(401)\n return\n}\nc.Next()', "auth"),
    ("go", ("c",), "gin", 'uid := session.Get("user")\nif uid == nil {\n c.JSON(401, gin.H{"e":1})\n c.Abort()\n return\n}\nc.Next()', "auth"),
    ("py", ("f",), "next", "    def w(*a, **k):\n        if 'user' not in session:\n            return redirect(url_for('auth.login'))\n        return f(*a, **k)\n    return w\n", "auth"),
    ("py", ("role",), "next", "    def deco(f):\n        def w(*a, **k):\n            if not current_user.has_role(role): abort(403)\n            return f(*a, **k)\n        return w\n    return deco\n", "role"),
    ("py", ("f",), "next", "    def w(*a, **k):\n        app.logger.info('x')\n        return f(*a, **k)\n    return w\n", "open"),
    ("py", ("x_key",), "falls", "    if x_key != KEY: raise HTTPException(status_code=403)\n", "auth"),
    ("py", (), "falls", "    db = Session()\n    try:\n        yield db\n    finally:\n        db.close()\n", "open"),
    ("py", ("self", "request", "view"), "bool", "    if request.method in SAFE: return True\n    return request.user.is_staff\n", "role"),
    ("py", ("self", "request", "view"), "bool", "    return True\n", "open"),
    ("rb", (), "falls", "redirect_to login_path unless current_user", "auth"),
    ("rb", (), "falls", "head :forbidden unless current_user.admin?", "role"),
    ("rb", (), "falls", "head :bad_request if params[:q].blank?", "input"),
    ("rb", (), "falls", "@post = Post.find(params[:id])", "open"),
    ("php", ("$request", "$next"), "next", "<?php if (Auth::guest()) { return redirect()->route('login'); } return $next($request);", "auth"),
    ("php", ("$request", "$next"), "next", "<?php abort_unless(auth()->user()->isAdmin(), 403); return $next($request);", "role"),
    ("php", ("$request", "$next"), "next", "<?php if (Auth::check()) { return redirect('/home'); } return $next($request);", "open"),
    ("php", ("$r",), "bool", "<?php return wp_verify_nonce($r['n'], 'x');", "csrf"),
    ("java", ("req", "res", "chain"), "next", 'if (req.getSession().getAttribute("user") == null) { res.sendRedirect("/login"); return; } chain.doFilter(req, res);', "auth"),
]


@pytest.mark.parametrize("lang,params,mode,body,want", BODIES, ids=lambda v: str(v)[:45] if isinstance(v, str) else None)
def test_body_decides(lang, params, mode, body, want):
    s = Src("x", body, lang)
    assert Judge().judge(Body(s, 0, s.n, params, mode)).kind == want


@pytest.mark.parametrize("lang,params,mode,body", [
    ("js", NEXT, "next", "if (!req.user) { res.status(401).json({}); } next();"),
    ("go", ("next",), "next", 'return func(w http.ResponseWriter, r *http.Request) {\n if r.Header.Get("Authorization") == "" {\n http.Error(w, "no", 401)\n }\n next.ServeHTTP(w, r)\n}'),
    ("go", ("c",), "gin", 'if c.GetHeader("Authorization") == "" {\n c.JSON(401, gin.H{"e":1})\n return\n}\nc.Next()'),
    ("php", (), "page", "<?php if (!isset($_SESSION['user'])) { header('Location: login.php'); } echo 1;")])
def test_a_refusal_that_does_not_end_the_request(lang, params, mode, body):
    s = Src("x", body, lang)
    v = Judge().judge(Body(s, 0, s.n, params, mode))
    assert (v.kind, v.flaw) == ("open", "goes on after refusing")


# ── the inverted lead, per framework ─────────────────────────────────────────

def express(check):
    routes = "\n".join(f"app.{v}('/o{p}', hydrate, h);" for v, p in (("get", ""), ("post", ""), ("put", "/:id"), ("patch", "/:id")))
    return {"app.js": f"const express = require('express'); const app = express();\nconst {{ hydrate, checkUserInput }} = require('./mw');\n{routes}\napp.delete('/o/:id', {check}, h);\n",
            "mw.js": "exports.hydrate = (req, res, next) => { if (!req.session.uid) return res.status(401).end(); next(); };\n"
                     "exports.checkUserInput = (req, res, next) => { if (!req.body.name) return res.status(400).end(); next(); };\n"}


def flask(check):
    views = "\n".join(f"@app.{v}('/o/<int:i>')\n@members\ndef {v}_(i): return ''" for v in ("get", "post", "put", "patch"))
    wrap = "def {0}(f):\n    @wraps(f)\n    def inner(*a, **k):\n        {1}\n        return f(*a, **k)\n    return inner\n"
    return {"app.py": "from flask import Flask\nfrom mw import members, validate_user\napp = Flask(__name__)\n" + views + f"\n@app.delete('/o/<int:i>')\n@{check}\ndef d(i): return ''\n",
            "mw.py": "from functools import wraps\n" + wrap.format("members", "if not session.get('uid'): return redirect('/login')") + wrap.format("validate_user", "if not request.json.get('name'): abort(400)")}


def gin(check):
    calls = "\n".join(f' r.{v}("/o/:id", Hydrate(), h)' for v in ("GET", "POST", "PUT", "PATCH"))
    return {"m.go": f'package m\nimport "github.com/gin-gonic/gin"\nfunc routes(r *gin.Engine) {{\n{calls}\n r.DELETE("/o/:id", {check}, h)\n}}\n',
            "mw.go": 'package m\nimport "github.com/gin-gonic/gin"\nfunc Hydrate() gin.HandlerFunc { return func(c *gin.Context) { if c.GetString("uid") == "" { c.AbortWithStatus(401); return }; c.Next() } }\n'
                     'func CheckUserInput(c *gin.Context) { if c.Query("name") == "" { c.AbortWithStatus(400); return }; c.Next() }\n'}


def laravel(check):
    calls = " ".join(f"Route::{v}('/o/{{id}}', [C::class, '{v}'])->middleware('hydrate');" for v in ("get", "post", "put", "patch"))
    mw = "<?php class {0} {{ public function handle($request, Closure $next) {{ {1} return $next($request); }} }}"
    return {"routes/web.php": f"<?php {calls} Route::delete('/o/{{id}}', [C::class, 'delete'])->middleware('{check}');",
            "app/Http/Kernel.php": "<?php class Kernel { protected $middlewareAliases = ['hydrate' => Hydrate::class, 'checkUser' => CheckUser::class]; }",
            "app/Http/Middleware/Hydrate.php": mw.format("Hydrate", "if (!$request->session()->has('uid')) { return redirect('/login'); }"),
            "app/Http/Middleware/CheckUser.php": mw.format("CheckUser", "if (!$request->input('user')) { abort(422); }"),
            "app/Http/Controllers/C.php": "<?php class C { function get(){} function post(){} function put(){} function patch(){} function delete(){} }"}


def rails(check):
    extra = "" if check == "hydrate" else "  skip_before_action :hydrate, only: :destroy\n  before_action :validate_user, only: :destroy\n"
    return {"config/routes.rb": "Rails.application.routes.draw do\n  resources :o, only: [:index, :show, :create, :update, :destroy]\nend",
            "app/controllers/o_controller.rb": "class OController < ActionController::Base\n  before_action :hydrate\n" + extra + "  def index; end\n  def show; end\n  def create; end\n  def update; end\n  def destroy; end\n"
                                               "  private\n  def hydrate\n    redirect_to login_path unless current_user\n  end\n  def validate_user\n    head :bad_request if params[:user].blank?\n  end\nend\n"}


def nest(check):
    made = " ".join(f"@UseGuards(HydrateGuard) @{v}(':id') {v.lower()}() {{}}" for v in ("Get", "Post", "Put", "Patch"))
    return {"o.controller.ts": f"import {{ HydrateGuard, UserCheckGuard }} from './g';\n@Controller('o') export class O {{ {made} @UseGuards({check}) @Delete(':id') del() {{}} }}",
            "g.ts": "@Injectable() export class HydrateGuard implements CanActivate { canActivate(c: ExecutionContext) { const q = c.switchToHttp().getRequest(); if (!q.user) throw new UnauthorizedException(); return true; } }\n"
                    "@Injectable() export class UserCheckGuard implements CanActivate { canActivate(c: ExecutionContext) { const q = c.switchToHttp().getRequest(); if (!q.body.name) throw new BadRequestException(); return true; } }\n"}


@pytest.mark.parametrize("make,wrong,right", [(express, "checkUserInput", "hydrate"), (flask, "validate_user", "members"), (gin, "CheckUserInput", "Hydrate()"),
                                              (laravel, "checkUser", "hydrate"), (rails, "validate_user", "hydrate"), (nest, "UserCheckGuard", "HydrateGuard")], ids=lambda v: getattr(v, "__name__", None))
def test_the_hole_is_reported_and_not_the_guarded_routes(make, wrong, right):
    """A guard with a plain name on all routes but one, and there a check of the input whose name sounds like a guard."""
    res = read(make(wrong))
    open_ones = [k for k, v in states(res).items() if v != "guarded"]
    assert open_ones and all(k.startswith("DELETE ") for k in open_ones)
    assert leads(res) == [("guard_outlier", open_ones[0])]
    fixed = read(make(right))
    assert set(states(fixed).values()) == {"guarded"} and not leads(fixed)


def test_vague_names_without_a_body_are_unknown_not_guarded():
    res = read({"a.js": "const app = require('express')(); app.post('/a', requireAuth, h); app.post('/b', validateUser, h); app.post('/c', checkUserInput, h);"})
    assert states(res) == {"POST /a": "guarded", "POST /b": "unknown", "POST /c": "open"}
    assert rows(res)["POST /a"].to_dict()["guards"][0]["by"] == "name"
    assert ("unjudged_guard", "POST /b") in leads(res) and ("unguarded_sibling", "POST /b") not in leads(res)


def test_guards_that_stop_nobody():
    app = "const app = require('express')();\nfunction requireAuth(req, res, next) { %s }\napp.post('/a', requireAuth, h); app.get('/b', isAdmin, h);"
    for body in ("next();", "if (!req.user) { res.status(401).end(); } next();"):
        res = read({"a.js": app % body})
        assert states(res)["POST /a"] == "open" and leads(res)[0] == ("guard_ineffective", "POST /a")
    fine = read({"a.js": app % "if (!req.user) { return res.status(401).end(); } next();"})
    assert states(fine)["POST /a"] == "guarded" and not leads(fine, "guard_ineffective")


def test_nest_metadata_and_composed_decorators():
    res = read({"a.ts": '''
@Injectable() export class RolesGuard implements CanActivate { constructor(private reflector: Reflector) {}
 canActivate(c: ExecutionContext): boolean { const roles = this.reflector.get<string[]>("roles", c.getHandler()); if (!roles) { return true; } const { user } = c.switchToHttp().getRequest(); return roles.some(r => user.roles.includes(r)); } }
@Injectable() export class Jwt extends AuthGuard("jwt") {}
export const Roles = (...roles: string[]) => SetMetadata("roles", roles);
export function Auth(...r: string[]) { return applyDecorators(SetMetadata("roles", r), UseGuards(Jwt, RolesGuard)); }
@Controller("x") export class X {
 @UseGuards(Jwt, RolesGuard) @Roles("admin") @Post("a") a() {}
 @Roles("admin") @Post("b") b() {}
 @Auth("admin") @Post("c") c() {}
}'''})
    assert states(res) == {"POST /x/a": "guarded", "POST /x/b": "open", "POST /x/c": "guarded"}
    assert "stores metadata" in next(x for x in audit.leads(res) if x.label == "POST /x/b").evidence


def test_python_dependencies_permissions_and_mixins():
    res = read({"m.py": '''
from fastapi import FastAPI, Depends, HTTPException, Request
app = FastAPI()
def who(request: Request):
    if not request.headers.get("authorization"): raise HTTPException(status_code=401)
def verify_user(name: str):
    if len(name) < 3: raise HTTPException(status_code=422)
def service(u=Depends(who)): return Service(u)
@app.post("/a")
def a(u=Depends(service)): ...
@app.post("/b")
def b(u=Depends(verify_user)): ...
''', "s/urls.py": '''
from django.urls import path
from . import views
urlpatterns = [path("x/", views.X.as_view()), path("y/", views.Y.as_view()), path("m/", views.M.as_view())]
''', "s/views.py": '''
class Everyone(BasePermission):
    def has_permission(self, request, view): return True
class Known(BasePermission):
    def has_permission(self, request, view): return bool(request.user and request.user.is_authenticated)
class X(APIView):
    permission_classes = [Everyone]
    def post(self, request): return 1
class Y(APIView):
    permission_classes = [Known]
    def post(self, request): return 1
class Own(View):
    def dispatch(self, request, *a, **k):
        if not request.user.is_authenticated: return redirect("login")
        return super().dispatch(request, *a, **k)
class M(Own):
    def post(self, request): return 1
'''})
    assert states(res) == {"POST /a": "guarded", "POST /b": "open", "POST /x/": "open", "POST /y/": "guarded", "POST /m/": "guarded"}


def test_outliers_come_before_other_leads():
    many = "".join(f"a.post('/x{i}', requireAuth, h);" for i in range(8))
    res = read({"a.js": "const express = require('express'); const a = express.Router(), b = express.Router();\n"
                        "b.post('/one', requireAuth, h);\nb.post('/two', h);\n" + many + "a.get('/odd', h);\nconst app = express(); app.use('/a', a); app.use('/b', b);"})
    assert leads(res) == [("guard_outlier", "GET /a/odd"), ("unguarded_sibling", "POST /b/two")]
    found = tool.analyse(Tree({"a.js": "const app = require('express')();" + many.replace("a.post", "app.post") + "app.get('/odd', h);"}))
    assert found.findings[0].check_id == "routes.guard_outlier" and found.findings[0].detail["share_of_siblings"] == 0.89


def test_tenant_scope_outlier():
    calls = "".join(f"app.get('/t{i}', requireAuth, withTenant, h);" for i in range(4))
    res = read({"a.js": "const app = require('express')();" + calls + "app.get('/t9', requireAuth, h);"})
    assert leads(res) == [("tenant_outlier", "GET /t9")]


# ── registrations ────────────────────────────────────────────────────────────

def test_go_helper_with_an_embedded_mux_and_a_wrapped_server():
    res = read({"srv/routes.go": '''package srv
import "net/http"
type apiMux struct {
	*http.ServeMux
	perms map[string]int
}
func newMux() *apiMux { return &apiMux{ServeMux: http.NewServeMux(), perms: map[string]int{}} }
func (s *Server) handle(mux *apiMux, pattern string, p perm.Perm, h http.HandlerFunc) {
	mux.perms[pattern] = p
	mux.HandleFunc(pattern, h)
}
func (s *Server) plain(mux *http.ServeMux, p string, h http.HandlerFunc) { mux.Handle("GET /v1"+p, s.requireLogin(h)) }
func (s *Server) requireLogin(next http.Handler) http.Handler { return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { if r.Header.Get("Authorization") == "" { w.WriteHeader(401); return }; next.ServeHTTP(w, r) }) }
''', "srv/list.go": '''package srv
func (s *Server) api() *apiMux {
	mux := newMux()
	s.handle(mux, "GET /a/{id}", perm.Authenticated, s.a)
	s.handle(mux, "POST /b", perm.Admin, s.b)
	s.handle(mux, "POST /login", perm.Public, s.b)
	s.handle(mux, prefix()+"/c", perm.Admin, s.b)
	return mux
}
func (s *Server) a(w http.ResponseWriter, r *http.Request) { r.FormValue("q") }
''', "srv/main.go": '''package srv
import "net/http"
func main() {
	m := http.NewServeMux()
	s.plain(m, "/w", s.a)
	m.HandleFunc("POST /x", x)
	http.ListenAndServe(":1", s.requireLogin(m))
}
'''})
    assert states(res) == {"GET /a/{id}": "guarded", "POST /b": "guarded", "POST /login": "public", "GET /v1/w": "guarded", "POST /x": "guarded"}
    assert rows(res)["POST /b"].line == 5 and rows(res)["POST /b"].file == "srv/list.go" and [p["name"] for p in rows(res)["GET /a/{id}"].params] == ["id", "q"]
    assert len(res.unresolved) == 1 and not res.missed


def test_js_and_python_helpers_and_tables():
    res = read({"a.js": '''
const app = require("express")();
function reg(path, h) { app.post("/api" + path, requireAuth, h); }
const add = (method, path, h) => app[method](path, h);
reg("/x", (req, res) => res.json(req.body.q));
add("delete", "/z", hz);
const rows = [{ method: "get", path: "/t1", handler: h1 }, { method: "PUT", path: "/t2", handler: h2 }];
rows.forEach((r) => app[r.method.toLowerCase()](r.path, r.handler));
for (const { path, handler } of [{ path: "/u1", handler: h1 }]) { app.patch(`/v1${path}`, handler); }
for (const r of other) { app.put(r.path, r.h); }
''', "b.py": '''
from flask import Flask
app = Flask(__name__)
def reg(path, view, methods=None):
    app.add_url_rule("/py" + path, view_func=login_required(view), methods=methods)
def v(): return request.args.get("q")
reg("/a", v)
reg("/b", view=v, methods=["POST"])
for p, w in [("/c", v)]:
    app.add_url_rule(p, view_func=w, methods=["PUT"])
'''})
    assert states(res) == {"POST /api/x": "guarded", "DELETE /z": "open", "GET /t1": "open", "PUT /t2": "open", "PATCH /v1/u1": "open", "GET /py/a": "guarded", "POST /py/b": "guarded", "PUT /c": "open"}
    assert [u["text"] for u in res.unresolved] == ["PUT r.path"]


def test_what_was_not_understood_is_counted_and_listed(tmp_path):
    (tmp_path / "a.go").write_text('package a\nfunc r(x *Strange) {\n\tx.handle("GET /a/{id}", list)\n\tx.register("/b", save)\n\tlog.Printf("GET /nope %s", x)\n\tclient.Get("/c", opts)\n}\n')
    (tmp_path / "b.js").write_text('weird.post("/w", (req, res) => 1); axios.get("/no", cb); fetch("/no2", o); router2.get("/file.css", h);\nimport { Hono } from "hono";\n')
    (tmp_path / "c.py").write_text('page.get("/Parent", Null())\nRoute("/known", endpoint=cors(h))\n')
    r = tool.run(None, coerce_params(tool, {"path": str(tmp_path)}))
    assert [(m["file"], m["line"]) for m in r.data["not_understood"]] == [("a.go", 3), ("a.go", 4), ("b.js", 1), ("c.py", 2)]
    assert "4 calls look like a route registration" in " ".join(r.lines) and any("hono is used" in n for n in r.data["notes"])


# ── WordPress ────────────────────────────────────────────────────────────────

WORDPRESS = {"plug/plug.php": '''<?php
/* Plugin Name: X */
class P {
  const NS = 'x/v1';
  protected $base = 'items';
  public function __construct() {
    add_action('wp_ajax_x_save', array($this, 'save'));
    add_action('wp_ajax_x_reset', [$this, 'reset']);
    add_action('wp_ajax_x_admin', [$this, 'admin']);
    add_action('wp_ajax_x_list', [$this, 'listing']);
    add_action('wp_ajax_x_track', [$this, 'track']);
    add_action('wp_ajax_nopriv_x_track', [$this, 'track']);
    add_action('admin_post_x_import', 'x_import');
    add_action('admin_init', [$this, 'early']);
    add_shortcode('x_box', [$this, 'box']);
    foreach (array('one', 'two') as $ev) { add_action('wp_ajax_x_' . $ev, array($this, $ev)); }
    add_action('wp_ajax_' . $dyn, 'zz');
  }
  function routes() {
    register_rest_route(self::NS, '/' . $this->base . '/(?P<id>[\\\\d]+)', array(
      array('methods' => WP_REST_Server::READABLE, 'callback' => array($this,'get'), 'permission_callback' => '__return_true', 'args' => array('ctx' => array())),
      array('methods' => 'DELETE', 'callback' => array($this,'del'), 'permission_callback' => array($this,'can')),
      array('methods' => 'POST', 'callback' => array($this,'upd'), 'permission_callback' => array($this,'nonce_ok')),
    ));
    register_rest_route('x/v1', '/open', ['methods' => 'POST', 'callback' => [$this,'upd']]);
    register_rest_route('x/v1', '/stub', ['methods' => 'POST', 'callback' => [$this,'upd'], 'permission_callback' => function() { return true; }]);
    register_rest_route('x/v1', '/gone', ['methods' => 'POST', 'callback' => [$this,'upd'], 'permission_callback' => 'not_in_tree']);
  }
  function can($r) { return current_user_can('delete_posts'); }
  function nonce_ok($r) { return wp_verify_nonce($r->get_header('X-WP-Nonce'), 'wp_rest'); }
  function get($r) { return $r['id']; }
  function del($r) { wp_delete_post($r['id']); }
  function upd($request) { update_option('x', $request->get_param('value')); }
  function save() { check_ajax_referer('x', 'nonce'); update_option('x', $_POST['v']); wp_send_json_success(); }
  function reset() { delete_option('x'); wp_die(); }
  function admin() { check_ajax_referer('x'); if (!current_user_can('manage_options')) { wp_send_json_error('no', 403); } update_option('x', $_POST['v']); wp_send_json_success(); }
  function listing() { echo json_encode(get_posts()); wp_die(); }
  function track() { global $wpdb; $wpdb->insert('t', ['a' => $_POST['a']]); wp_die(); }
  function early() { if (isset($_GET['x_drop'])) { $this->drop(); } }
  function drop() { delete_option('x'); }
  function box($atts) { $a = shortcode_atts(array('title' => '', 'url' => ''), $atts); return $a['title']; }
  function one() { $this->gate(); update_option('a', 1); }
  function two() { update_option('a', $_REQUEST['b']); }
  function gate() { if (!current_user_can('edit_posts')) wp_die('no'); }
}
function x_import() { if ( ! current_user_can( 'import' ) || ! wp_verify_nonce( $_POST['_n'], 'i' ) ) { wp_die( 'x' ); } move_uploaded_file($_FILES['f']['tmp_name'], 'x'); }
'''}
AJAX, REST = "POST /wp-admin/admin-ajax.php?action=", "/wp-json/x/v1/"


def test_wordpress():
    res = read(WORDPRESS)
    t = rows(res)
    assert set(t) == {*(AJAX + "x_" + n for n in ("save", "reset", "admin", "list", "track", "one", "two")), "POST /wp-admin/admin-post.php?action=x_import", "GET " + REST + "items/{id}", "DELETE " + REST + "items/{id}",
                      "POST " + REST + "items/{id}", "POST " + REST + "open", "POST " + REST + "stub", "POST " + REST + "gone", "GET (shortcode x_box)", "GET (hook admin_init: P::early)"}
    role = {k for k, r in t.items() if any(g.kind == "role" for g in r.guards)}
    assert role == {AJAX + "x_admin", AJAX + "x_one", "POST /wp-admin/admin-post.php?action=x_import", "DELETE " + REST + "items/{id}"}
    assert t[AJAX + "x_track"].state == "public" and t["GET " + REST + "items/{id}"].state == "public" and t["POST " + REST + "gone"].state == "unknown"
    assert [p["name"] for p in t["GET (shortcode x_box)"].params] == ["title", "url"] and [p["name"] for p in t["POST " + REST + "open"].params] == ["value"]
    got = {label: kind for kind, label in leads(res, "nonce_only", "login_only", "public_write", "permission_missing")}
    # a nonce is not authorisation; the two with current_user_can(), the read-only one and the unknown one are not reported
    assert got == {AJAX + "x_save": "nonce_only", "POST " + REST + "items/{id}": "nonce_only", AJAX + "x_reset": "login_only", AJAX + "x_two": "login_only", AJAX + "x_track": "public_write",
                   "POST " + REST + "stub": "public_write", "POST " + REST + "open": "permission_missing", "GET (hook admin_init: P::early)": "public_write"}
    assert len(res.unresolved) == 1 and "wp_ajax_" in res.unresolved[0]["text"]


def test_wordpress_actions_become_requests():
    doc, _ = openapi.document(read(WORDPRESS), "https://h.test")
    urls = {f"{q.method} {q.url}" for q in seeds.parse(json.dumps(doc))}
    assert "POST https://h.test/wp-admin/admin-ajax.php?action=x_save" in urls and "DELETE https://h.test/wp-json/x/v1/items/1" in urls
    doc["paths"]["/wp-admin/admin-ajax.php?action=x_save"]["get"] = {"parameters": [{"name": "a", "in": "query", "schema": {"type": "string", "example": "b"}}]}
    assert "https://h.test/wp-admin/admin-ajax.php?action=x_save&a=b" in {q.url for q in seeds.parse(json.dumps(doc))}


def test_wordpress_fixed_twin_is_quiet():
    text = WORDPRESS["plug/plug.php"]
    for name in ("save", "reset", "track", "two", "drop"):
        text = text.replace(f"function {name}() {{", f"function {name}() {{ $this->gate();")
    text = text.replace("'permission_callback' => function() { return true; }", "'permission_callback' => array($this,'can')").replace("array($this,'nonce_ok')", "array($this,'can')")
    text = text.replace("'callback' => [$this,'upd']]);", "'callback' => [$this,'upd'], 'permission_callback' => [$this,'can']]);")
    res = read({"plug/plug.php": text})
    assert not leads(res, "nonce_only", "login_only", "public_write", "permission_missing")


# ── Odoo ─────────────────────────────────────────────────────────────────────

def test_odoo():
    res = read({"m/controllers/main.py": '''
from odoo import http
from odoo.http import request, route
class Portal(http.Controller):
    @http.route(['/my/orders', '/my/orders/page/<int:page>'], type='http', auth='user', website=True)
    def orders(self, page=1, **kw): return request.render('x', {'o': request.env['sale.order'].search([])})
    @http.route('/my/order/<int:order_id>', type='http', auth='user')
    def order(self, order_id, **kw):
        order = request.env['sale.order'].sudo().browse(order_id)
        return request.render('x', {'o': order})
    @http.route('/my/safe/<int:order_id>', type='http', auth='public')
    def safe(self, order_id, access_token=None, **kw):
        order = self._document_check_access('sale.order', order_id, access_token)
        return request.render('x', {'o': order.sudo()})
    @http.route('/count', type='http', auth='public')
    def count(self): return str(request.env['sale.order'].sudo().search_count([]))
    @route('/api/hook', type='json', auth='public', csrf=False, methods=['POST'])
    def hook(self, **post):
        rid = post.get('rid')
        request.env['res.partner'].sudo().browse(rid).write({'x': 1})
    @http.route('/set', type='http', auth='user', csrf=False, methods=['POST'])
    def set(self, **post): request.env.user.write({'name': post['name']})
    @http.route('/adm', type='http', auth='user')
    def adm(self):
        if not request.env.user.has_group('base.group_system'): raise AccessError('no')
    @http.route()
    def over(self): return super().over()
'''})
    t = rows(res)
    assert t["ANY /my/orders"].state == "guarded" and t["POST /api/hook"].state == "public" and t["ANY /my/orders/page/{page}"].params[0]["type"] == "integer"
    assert any(g.kind == "role" for g in t["ANY /adm"].guards) and [p["name"] for p in t["POST /set"].params] == ["name"]
    assert sorted(leads(res, "sudo_by_id", "csrf_off")) == [("csrf_off", "POST /set"), ("sudo_by_id", "ANY /my/order/{order_id}"), ("sudo_by_id", "POST /api/hook")]
    assert [u["text"] for u in res.unresolved] == ["Portal.over @route()"]


# ── JAX-RS and servlets ──────────────────────────────────────────────────────

JAVA = {
    "App.java": 'import jakarta.ws.rs.*;\n@ApplicationPath("/api") public class App extends Application {}',
    "U.java": '''import jakarta.ws.rs.*;
@Path("/users") public class UserResource {
  @GET public List<User> all(@QueryParam("q") String q) { return null; }
  @GET @Path("{id: [0-9]+}") @RolesAllowed("admin") public User one(@PathParam("id") long id) { return null; }
  @POST @Secured public Response add(UserDto dto) { return null; }
  @PUT @Path("{id}") @Secured public Response upd(@PathParam("id") long id, UserDto dto) { return null; }
  @PATCH @Path("{id}") @Secured public Response pat(@PathParam("id") long id) { return null; }
  @DELETE @Path("{id}") public void del(@PathParam("id") long id) { repo.delete(id); }
  @Path("{id}/posts") public PostResource posts() { return null; }
}''',
    "UserDto.java": "public class UserDto { private String name; private int age; }",
    "F.java": '''@Provider @Secured public class F implements ContainerRequestFilter { @Override public void filter(ContainerRequestContext ctx) {
   String h = ctx.getHeaderString(HttpHeaders.AUTHORIZATION);
   if (h == null || !h.startsWith("Bearer ")) { ctx.abortWith(Response.status(Response.Status.UNAUTHORIZED).build()); return; } } }''',
    "S.java": '''@WebServlet(name = "x", urlPatterns = {"/x", "/y/*"}) public class XServlet extends HttpServlet {
 protected void doGet(HttpServletRequest req, HttpServletResponse resp) { String a = req.getParameter("a"); } }
public class OldServlet extends HttpServlet { public void doPost(HttpServletRequest q, HttpServletResponse r) { } public void doDelete(HttpServletRequest q, HttpServletResponse r) { } }
@WebFilter("/y/*") public class HydrateFilter implements Filter { public void doFilter(ServletRequest r, ServletResponse s, FilterChain chain) {
  HttpServletRequest q = (HttpServletRequest) r; if (q.getSession().getAttribute("user") == null) { ((HttpServletResponse) s).sendRedirect("/login"); return; } chain.doFilter(r, s); } }
''',
    "WEB-INF/web.xml": '''<web-app><!-- <servlet-mapping><servlet-name>old</servlet-name><url-pattern>/commented</url-pattern></servlet-mapping> -->
<servlet><servlet-name>old</servlet-name><servlet-class>a.OldServlet</servlet-class></servlet>
<servlet-mapping><servlet-name>old</servlet-name><url-pattern>/admin/old</url-pattern></servlet-mapping>
<security-constraint><web-resource-collection><url-pattern>/admin/*</url-pattern><http-method>POST</http-method></web-resource-collection><auth-constraint><role-name>boss</role-name></auth-constraint></security-constraint></web-app>'''}


def test_jaxrs_and_servlets():
    res = read(JAVA)
    assert states(res) == {
        "GET /api/users": "open", "GET /api/users/{id}": "guarded", "POST /api/users": "guarded", "PUT /api/users/{id}": "guarded", "PATCH /api/users/{id}": "guarded", "DELETE /api/users/{id}": "open",
        "GET /x": "open", "GET /y/{wildcard}": "guarded", "POST /admin/old": "guarded", "DELETE /admin/old": "open"}
    t = rows(res)
    assert [(p["name"], p["type"]) for p in t["PUT /api/users/{id}"].params] == [("id", "integer"), ("name", "string"), ("age", "integer")]
    assert next(g for g in t["POST /api/users"].guards if g.name == "@Secured").by == "body"
    assert ("unguarded_sibling", "DELETE /api/users/{id}") in leads(res) and leads(res, "verb_tampering") == [("verb_tampering", "POST /admin/*")]
    fixed = read({**JAVA, "U.java": JAVA["U.java"].replace('@DELETE @Path("{id}")', '@DELETE @Path("{id}") @Secured'), "WEB-INF/web.xml": JAVA["WEB-INF/web.xml"].replace("<http-method>POST</http-method>", "")})
    assert states(fixed)["DELETE /api/users/{id}"] == states(fixed)["DELETE /admin/old"] == "guarded" and not [x for x in audit.leads(fixed) if "DELETE" in x.label]


# ── aiohttp, Tornado, plain PHP ──────────────────────────────────────────────

def test_aiohttp():
    res = read({"app/main.py": '''
from aiohttp import web
from .routes import setup_routes, routes
from .mw import session_mw
admin = web.Application(middlewares=[session_mw])
def make():
    app = web.Application()
    setup_routes(app)
    app.add_routes(routes)
    app.add_routes([web.get('/l', lst), web.post('/l', create), web.view('/v', V)])
    app.add_subapp('/admin', admin)
    return app
async def lst(request): return web.json_response(request.query.get('q'))
async def create(request):
    data = await request.json()
    return data['name']
class V(web.View):
    async def get(self): return 1
    async def delete(self): raise web.HTTPUnauthorized()
async def wipe(request): return 1
admin.router.add_post('/wipe', wipe)
''', "app/routes.py": '''
from aiohttp import web
from . import views
routes = web.RouteTableDef()
@routes.put('/t/{id}')
async def t(request): return 1
def setup_routes(app): app.router.add_route('DELETE', '/a', views.a)
''', "app/views.py": "async def a(request): return 1\n", "app/mw.py": '''
from aiohttp import web
@web.middleware
async def session_mw(request, handler):
    if request.get('user') is None: raise web.HTTPForbidden()
    return await handler(request)
'''})
    assert states(res) == {"DELETE /a": "open", "POST /admin/wipe": "guarded", "GET /l": "open", "POST /l": "open", "PUT /t/{id}": "open", "GET /v": "open", "DELETE /v": "guarded"}
    assert [p["name"] for p in rows(res)["POST /l"].params] == ["name"] and [p["name"] for p in rows(res)["GET /l"].params] == ["q"]


def test_tornado():
    res = read({"t.py": '''
import tornado.web
class Base(tornado.web.RequestHandler):
    def prepare(self):
        if not self.get_secure_cookie("user"): self.redirect("/login")
class A(Base):
    def get(self, id): self.write(self.get_argument("q"))
class B(tornado.web.RequestHandler):
    @tornado.web.authenticated
    def post(self): self.write(self.get_body_argument("z"))
    def delete(self): pass
app = tornado.web.Application([(r"/a/(\\d+)", A), tornado.web.url(r"/b", B), (r"/c", GoneHandler)])
'''})
    assert states(res) == {"GET /a/{arg1}": "guarded", "POST /b": "guarded", "DELETE /b": "open"}
    assert res.unresolved[0]["reason"] == "the handler class was not found in the tree" and leads(res) == [("unguarded_sibling", "DELETE /b")]


def test_plain_php_pages():
    res = read({
        "site/index.php": "<?php echo 1;", "site/inc/auth.php": "<?php session_start(); if (!isset($_SESSION['uid'])) { header('Location: /login.php'); exit; }",
        "site/inc/bad.php": "<?php session_start(); if (!isset($_SESSION['uid'])) { header('Location: /login.php'); }", "site/inc/db.php": "<?php $pdo = new PDO('x'); function q($x) { die('no'); }",
        "site/del.php": "<?php require 'inc/db.php'; $pdo->query(\"DELETE FROM t WHERE id=\" . $_GET['id']);",
        "site/adm/del.php": "<?php require_once __DIR__ . '/../inc/auth.php'; $pdo->query(\"DELETE FROM t WHERE id=\" . $_POST['id']); echo 'x'; exit;",
        "site/adm/bad.php": "<?php require '../inc/bad.php'; unlink($_POST['f']);", "site/view.php": "<html><?php $id = $_GET['id']; ?><b><?= $id ?></b>",
        "site/lib.php": "<?php function f() { return $_GET['x']; }"})
    assert states(res) == {"GET /del.php": "open", "POST /adm/del.php": "guarded", "POST /adm/bad.php": "open", "GET /view.php": "open"}
    assert leads(res, "redirect_without_exit", "public_write") == [("redirect_without_exit", "POST /adm/bad.php"), ("public_write", "GET /del.php")]


def test_plugin_file_called_directly():
    files = {"my-plug/my-plug.php": "<?php\n/*\n * Plugin Name: My\n */\nif (!defined('ABSPATH')) exit;\n$x = $_GET['a'];", "my-plug/ajax.php": "<?php require '../../../wp-load.php'; update_option('a', $_POST['a']);"}
    assert leads(read(files)) == [("public_write", "POST /wp-content/plugins/my-plug/ajax.php")]
    files["my-plug/ajax.php"] = "<?php defined('ABSPATH') || exit; update_option('a', $_POST['a']);"
    assert not read(files).routes


# ── mass assignment ──────────────────────────────────────────────────────────

def binds(files):
    return {f"{r.method} {r.path}": (r.binds["fields"], bool(r.binds.get("note"))) for r in read(files).routes if r.binds}


def test_mass_assignment_in_source():
    js = binds({"a.js": '''const app = require("express")();
app.post("/u", async (req,res) => { res.json(await User.create(req.body)); });
app.put("/u/:id", async (req,res) => { await User.findByIdAndUpdate(req.params.id, { $set: req.body }); });
app.patch("/u/:id", async (req,res) => { const data = req.body; Object.assign(user, { ...data }); });
app.post("/ok", async (req,res) => { const { name } = req.body; await User.create({ name }); });
app.post("/ok2", async (req,res) => { log(req.body); cache.set("x", req.body); });
app.post("/ok3", async (req,res) => { Object.assign(req.body); });
app.post("/tag", async (req,res) => { await Tag.create(req.body); });''',
                "user.js": 'const s = new mongoose.Schema({ name: String, role: { type: String }, isAdmin: Boolean }); module.exports = mongoose.model("User", s);',
                "tag.js": 'module.exports = mongoose.model("Tag", new mongoose.Schema({ label: String }));'})
    assert js == {k: (["role", "isAdmin"], False) for k in ("POST /u", "PUT /u/{id}", "PATCH /u/{id}")}
    php = binds({"routes/web.php": "<?php Route::post('/u',[C::class,'u']); Route::post('/g',[C::class,'g']); Route::post('/s',[C::class,'s']);",
                 "app/C.php": "<?php class C { function u(Request $request){ User::create($request->all()); } function g(Request $request) { Open::create($request->all()); } function s(Request $request){ Safe::create($request->all()); } }",
                 "app/User.php": "<?php class User extends Model { protected $fillable = ['name','is_admin']; }", "app/Open.php": "<?php class Open extends Model { protected $guarded = []; }",
                 "app/Safe.php": "<?php class Safe extends Model { protected $fillable = ['name']; }"})
    assert php == {"POST /u": (["is_admin"], True), "POST /g": ([], True)}
    py = binds({"a.py": "from flask import Flask, request\napp = Flask(__name__)\nclass User(db.Model):\n    role = db.Column(db.String)\n@app.post('/u')\ndef u():\n    data = request.get_json()\n    return User(**data)\n"
                        "@app.put('/u')\ndef p():\n    for k, v in request.json.items():\n        setattr(user, k, v)\n@app.post('/ok')\ndef ok():\n    data = request.get_json()\n    return User(name=data['name'])\n",
                "v.py": "class Acc(models.Model):\n    is_staff = models.BooleanField()\nclass AccSer(serializers.ModelSerializer):\n    class Meta:\n        model = Acc\n        fields = '__all__'\n"
                        "class AccView(viewsets.ModelViewSet):\n    serializer_class = AccSer\nrouter = routers.DefaultRouter()\nrouter.register('acc', AccView)\nurlpatterns = [path('api/', include(router.urls))]\n"})
    assert py == {"POST /u": (["role"], False), "PUT /u": (["role"], False), **{k: (["is_staff"], False) for k in ("POST /api/acc/", "PUT /api/acc/{id}/", "PATCH /api/acc/{id}/")}}
    go = binds({"a.go": 'package a\nimport "github.com/gin-gonic/gin"\ntype User struct {\n\tRole string `json:"role"`\n\tHash string `json:"-"`\n}\nfunc r(r *gin.Engine) { r.POST("/u", add); r.POST("/w", ok) }\n'
                        'func add(c *gin.Context) {\n\tvar u User\n\tc.ShouldBindJSON(&u)\n\tdb.Create(&u)\n}\nfunc ok(c *gin.Context) {\n\tvar in Input\n\tc.ShouldBindJSON(&in)\n\tdb.Create(&User{Role: "x"})\n}\n'})
    assert go == {"POST /u": (["role"], False)}


SPEC = {"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "servers": [{"url": "https://h.test/api"}], "paths": {
    "/users/{id}": {"get": {"responses": {"200": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/User"}}}}}},
                    "patch": {"requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"name": {"type": "string"}}}}}}, "responses": {"200": {}}}},
    "/tags": {"get": {"responses": {"200": {"content": {"application/json": {"schema": {"type": "array", "items": {"type": "object", "properties": {"label": {"type": "string"}}}}}}}}},
              "post": {"requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"label": {"type": "string"}}}}}}, "responses": {"201": {}}}}},
    "components": {"schemas": {"User": {"type": "object", "properties": {"name": {"type": "string"}, "role": {"type": "string"}, "ownerId": {"type": "integer"}, "bio": {"type": "string"}}}}}}


def test_fields_a_description_shows_but_does_not_offer(tmp_path):
    assert schemas.spec_gaps(json.dumps(SPEC)) == {"PATCH /users/{id}": ["role", "ownerId"]}
    (tmp_path / "s.json").write_text(json.dumps(SPEC))
    (tmp_path / "app").mkdir()
    (tmp_path / "app/a.js").write_text('const app = require("express")(); app.get("/api/users/:uid", h); app.patch("/api/users/:uid", h); app.post("/api/internal/sync", h);')
    r = tool.run(None, coerce_params(tool, {"path": str(tmp_path / "app"), "spec": str(tmp_path / "s.json")}))
    assert [u["route"] for u in r.data["spec"]["undocumented"]] == ["POST /api/internal/sync"] and "does not offer: role, ownerId" in " ".join(r.lines)
    (tmp_path / "s.json").write_text("{")
    with pytest.raises(ValueError):
        tool.run(None, coerce_params(tool, {"path": str(tmp_path / "app"), "spec": str(tmp_path / "s.json")}))


# ── a live finding names its source line ─────────────────────────────────────

def test_live_finding_shows_its_source_line(tmp_path, monkeypatch, capsys):
    (tmp_path / "app.js").write_text('''const app = require("express")();
app.get("/go/:id", requireLogin, (req, res) => res.redirect(req.query.next));
app.get("/safe/:id", (req, res) => { const n = req.query.next; res.redirect("/home"); });
''')
    monkeypatch.setattr(registry, "TOOL_MODULES", ("routes",))
    lab = Lab({"/go/*": lambda r: (302, {"Location": r.query.get("next", "/")}, ""), "/safe/*": lambda r: (302, {"Location": "/home"}, "")})
    with lab.session():
        base, spec, out = lab.url("").rstrip("/"), tmp_path / "s.json", tmp_path / "r.json"
        assert cli.main(["routes", str(tmp_path), "--base-url", base, "--openapi-out", str(spec)]) == 0
        cli.main(["scan", "--scope", base.split("//")[1], "--allow-private", "--import", str(spec), "--check", "redirect.open", "--rate", "200", "--no-passive", "--json", str(out)])
        seen = {h.path for h in lab.hits}
    rows_ = json.loads(out.read_text())["findings"]
    assert {"/go/1", "/safe/1"} <= seen and rows_ and all("/go/" in f["url"] for f in rows_)
    assert rows_[0]["detail"]["source"] == {"at": "app.js:2", "route": "GET /go/{id}", "handler": "inline", "guards": ["requireLogin"]}
    assert "source: app.js:2 inline [requireLogin]" in capsys.readouterr().out


def test_scan_in_the_app_shows_the_source_line_too(tmp_path, monkeypatch):
    from raven.active import app

    from .app_env import finished, running_app
    with running_app(tmp_path, monkeypatch) as env:
        base = env.url.split("?")[0].rsplit("/", 1)[0]
        doc, _ = openapi.document(read({"a.js": 'const app = require("express")(); app.get("/say", (req, res) => res.send(req.query.q));'}), base)
        job = finished(app.submit_scan({"import_text": json.dumps(doc), "checks": ["t.echo"]})["job_id"])
    finding, = job["result"]["findings"]
    assert finding["detail"]["source"]["at"] == "a.js:1" and finding["param"] == "q"


def test_source_marks_are_checked_text():
    m = SourceMap()
    assert m.learn('{"paths": {"/a": {"get": {"x-raven-source": "a.js:1\\u001b[31m"}}}}') == 0 and not m.learn("not json \"x-raven-source\"") and not m.learn("x" * 10)
    doc = {"servers": [{"url": "https://h.test/v1"}], "paths": {
        "/u/{id}": {"get": {"x-raven-source": "a.js:1", "summary": "one"}, "delete": {"x-raven-source": "a.js:2", "summary": ["x"], "x-raven-guards": ["g", 5]}}, "/u/me": {"get": {"x-raven-source": "a.js:3"}},
        "/wp-admin/admin-ajax.php?action=x": {"post": {"x-raven-source": "p.php:4"}}, 7: 1, "/bad": [1], "/bad2": {"get": {"x-raven-source": 5}}}}
    assert m.learn(json.dumps(doc)) == 4
    assert m.find("GET", "https://h.test/v1/u/7?x=1")["at"] == "a.js:1" and m.find("GET", "https://h.test/v1/u/me")["at"] == "a.js:3"
    assert m.find("DELETE", "https://h.test/v1/u/7")["guards"] == ["g"] and "another method" in m.find("PUT", "https://h.test/v1/u/7")["note"]
    assert m.find("POST", "https://h.test/v1/wp-admin/admin-ajax.php?action=x&b=1")["at"] == "p.php:4" and m.find("POST", "https://h.test/v1/wp-admin/admin-ajax.php?action=y") is None
    assert m.find("GET", "https://other.test/v1/u/7") is None and m.find("GET", "http://[bad") is None and line({"at": "a.js:1"}) == "a.js:1 [no guard seen]" and line("x") == ""


# ── damaged and large input ──────────────────────────────────────────────────

def test_damaged_code_never_stops_an_extractor():
    pool = [WORDPRESS, JAVA, express("hydrate"), flask("members"), gin("Hydrate()"), laravel("hydrate"), rails("hydrate"), nest("HydrateGuard")]
    rnd, end = random.Random(7), time.monotonic() + 6
    for _ in range(600):
        files = dict(rnd.choice(pool))
        name = rnd.choice(sorted(files))
        text = files[name]
        for _ in range(rnd.randint(1, 4)):
            i = rnd.randrange(len(text) + 1)
            j = min(len(text), i + rnd.choice((1, 2, 5, 40, 400)))
            text = text[:i] + text[j:] if rnd.random() < .5 else text[:i] + rnd.choice("(){}[];:,.'\"`<>=@#$\n\\/*") + text[i:]
        res = read({**files, name: text})
        audit.leads(res)
        openapi.document(res, "https://h.test")
        if time.monotonic() > end:
            break


@pytest.mark.parametrize("name,text", [
    ("p.php", "<?php class P { function r() {" + "".join(f"add_action('wp_ajax_a{i}', [$this,'m{i}']);\n" for i in range(1500)) + "}"
     + "".join(f"function m{i}() {{ check_ajax_referer('x'); $this->m{(i + 1) % 1500}(); update_option('a', $_POST['b']); }}\n" for i in range(1500)) + "}"),
    ("A.java", 'import jakarta.ws.rs.*;\n@Path("/a") public class A {\n' + "".join(f'@GET @Path("/m{i}") public String m{i}(String q) {{ return m{(i + 1) % 2000}(q); }}\n' for i in range(2000)) + "}"),
    ("a.js", 'const app = require("express")();\n' + "".join(f"function g{i}(req,res,next){{ if(!req.user) return res.status(401).end(); g{(i + 1) % 1500}(req,res,next); }}\napp.post('/a{i}', g{i}, h);\n" for i in range(1500))),
    ("a.js", 'const app = require("express")();\nfunction f(p){\n' + "app.get(p, h);\n" * 9000 + "}\nf('/a');\n"),
    ("a.js", 'x.get("/a", h);\n' * 20000),
    ("a.js", "x.get('/" + "a.b-" * 20000 + "!', h);\n"),
    ("a.go", 'package a\nimport "net/http"\nfunc reg(m *http.ServeMux, p string, h http.HandlerFunc) { m.HandleFunc(p, auth(h)) }\nfunc main() { m := http.NewServeMux()\n' + "".join(f'reg(m, "GET /a{i}", h)\n' for i in range(5000)) + "}"),
    ("m.py", "from odoo import http\nclass A(http.Controller):\n" + "".join(f"    @http.route('/a{i}/<int:x>', auth='public')\n    def m{i}(self, x):\n        return request.env['a'].sudo().browse(x)\n" for i in range(2000)))],
    ids=("wordpress", "jaxrs", "guard chain", "helper", "missed", "long path", "go helper", "odoo"))
def test_large_inputs_stay_fast(name, text):
    started = time.process_time()
    audit.leads(read({name: text}))
    assert time.process_time() - started < 6


@pytest.mark.parametrize("body", ["if (a) { " * 3000 + "next();" + "}" * 3000, "if (a) { x(); } else " * 3000 + " next();", "if (" + "!req.user || " * 3000 + "x) return res.status(401).end(); next();"], ids=("nested", "else if", "condition"))
def test_deep_bodies_are_unknown(body):
    res = read({"a.js": "const app = require('express')(); function g(req, res, next) { " + body + " }\napp.get('/a', g, h);"})
    assert states(res) == {"GET /a": "unknown"}
