"""Small apps per framework for the offline ``routes`` tool (all written for this test)."""
import json
import os
import time

import pytest

from raven.active import seeds
from raven.active.engine import merge_findings
from raven.active.routes.lex import LANGS, Src
from raven.active.routes.model import body_guards, kind_of, template
from raven.active.routes.tree import TreeError
from raven.active.session import coerce_params
from raven.active.tools import routes as tool


def scan(tmp_path, files, **params):
    top = tmp_path / "app"
    for name, text in files.items():
        f = top / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text, encoding="utf-8")
    result = tool.run(None, coerce_params(tool, {"path": str(top), **params}))
    json.dumps(result.to_dict())
    assert not [n for n in result.data["notes"] if "extractor stopped" in n], result.data["notes"]
    return result


def table(result):
    return {f"{r['method']} {r['path']}": r for r in result.data["routes"]}


def guards(row):
    return [g["name"] for g in row["guards"]]


def leads(result, kind=""):
    return {x["route"]: x["severity"] for x in result.data["leads"] if x["kind"].startswith(kind)}


# ── JavaScript ───────────────────────────────────────────────────────────────

EXPRESS = {
    "src/app.ts": '''
import express, { Express } from "express";
import users from "./routes/users";
import { admin as adminRouter } from "./routes";
import { requireAuth } from "./middleware/auth";
const api = require("./routes/api");
const PREFIX = "/v1";
const app: Express = express();
app.set("x", 1);
app.get("env");
app.use(express.json());
app.get("/health", (req, res) => res.send("ok"));
// app.get("/commented", h);
/* app.post("/commented2", h); */
const doc = "app.get('/in-string', h)";
const tpl = `app.get("/in-template", ${h})`;
app.use(`${PREFIX}/users`, users);
app.use("/admin", requireAuth, adminRouter);
app.use("/api", api);
require("./routes/legacy")(app);
axios.get("/not-a-route", { a: 1 });
const cache = new Map(); cache.get("/nope", x);
for (const name of names) app.get(`/dyn/${name}`, handler);
app.listen(3000);
''',
    "src/routes/index.ts": '''export { default as admin } from "./admin";\nexport * from "./users";\n''',
    "src/routes/users.ts": '''
import { Router } from "express";
import { requireAuth, loginLimiter } from "../middleware/auth";
import * as ctrl from "../controllers/users";
const router = Router();
router.get("/", ctrl.list);
router.post("/login", loginLimiter, ctrl.login);
router.get("/:id(\\\\d+)", requireAuth, ctrl.show);
router.put(
  "/:id", // the id
  requireAuth,
  asyncHandler(ctrl.update),
);
router.delete("/:id", ctrl.remove);
router.route("/:id/avatar").get(requireAuth, ctrl.avatar).post(requireAuth, ctrl.setAvatar);
export default router;
''',
    "src/controllers/users.ts": '''
export const list = async (req, res) => { const { page, size } = req.query; res.json([]); };
export function login(req, res) { const { email, password } = req.body; res.json({}); }
export const show = (req, res) => res.json({});
export const update = async (req: Request, res: Response): Promise<void> => { res.json(req.body.name); };
export const remove = async (req, res) => { await db.delete(req.params.id); res.end(); };
''',
    "src/routes/admin.ts": '''
import express from "express";
const router = express.Router();
router.use(audit);
router.get("/stats", stats);
router.post("/purge", purge);
export default router;
''',
    "src/routes/api.js": '''
const { Router } = require("express");
const r = Router();
r.all("/echo", (req, res) => res.json(req.body.msg));
r.post("/keys", (req, res) => { if (!req.user) return res.status(401).end(); res.json({}); });
module.exports = r;
''',
    "src/routes/legacy.js": '''
module.exports = function (app) {
  app.get("/old/:name", function (req, res) { res.send(req.params.name); });
};
''',
    "src/middleware/auth.ts": "export function requireAuth(req, res, next) { if (!req.user) return res.status(401).end(); next(); }\nexport const loginLimiter = rateLimit({});\n",
    "src/app.test.ts": 'import app from "./app"; app.get("/only-in-test", h);',
    "node_modules/x/index.js": 'const app = require("express")(); app.get("/dependency", h);',
}


def test_express(tmp_path):
    r = scan(tmp_path, EXPRESS)
    t = table(r)
    assert set(t) == {
        "GET /health", "GET /v1/users", "POST /v1/users/login", "GET /v1/users/{id}", "PUT /v1/users/{id}", "DELETE /v1/users/{id}",
        "GET /v1/users/{id}/avatar", "POST /v1/users/{id}/avatar", "GET /admin/stats", "POST /admin/purge", "ANY /api/echo", "POST /api/keys", "GET /old/{name}"}
    assert guards(t["GET /admin/stats"]) == ["requireAuth"] and t["GET /admin/stats"]["guards"][0]["level"] == "app"
    assert guards(t["PUT /v1/users/{id}"]) == ["requireAuth"] and not t["POST /v1/users/login"]["guarded"]
    assert t["GET /v1/users/{id}"]["params"] == [{"name": "id", "in": "path", "type": "integer", "required": True}]
    assert [p["name"] for p in t["GET /v1/users"]["params"]] == ["page", "size"]
    assert {(p["name"], p["in"]) for p in t["POST /v1/users/login"]["params"]} == {("email", "body"), ("password", "body")}
    assert t["PUT /v1/users/{id}"]["handler"] == "ctrl.update" and t["PUT /v1/users/{id}"]["file"] == "src/routes/users.ts"
    assert t["PUT /v1/users/{id}"]["line"] == 9 and t["DELETE /v1/users/{id}"]["line"] == 14
    assert t["POST /api/keys"]["guarded"] and t["POST /api/keys"]["guards"][0]["level"] == "handler"
    assert [u["text"] for u in r.data["unresolved"]] == ["GET `/dyn/${name}`"]
    assert leads(r, "unguarded_sibling") == {"DELETE /v1/users/{id}": "low", "GET /v1/users": "info"}
    assert leads(r, "unguarded_write") == {"ANY /api/echo": "info"}
    assert "test files" in " ".join(r.data["notes"])


def test_findings_are_worded_as_leads(tmp_path):
    r = scan(tmp_path, EXPRESS)
    f = next(f for f in r.findings if f.param == "DELETE /v1/users/{id}")
    assert (f.check_id, f.severity, f.confidence) == ("routes.unguarded_sibling", "low", "tentative")
    assert f.url == "file://src/routes/users.ts#L14" and "not a finding" in f.description and "requireAuth" in f.evidence
    assert all(x.confidence == "tentative" and x.severity in ("info", "low") for x in r.findings)
    assert len(merge_findings(r.findings)) == len(r.findings)


def test_express_order_classes_and_unknown_mounts(tmp_path):
    r = scan(tmp_path, {
        "server.js": '''
const express = require("express"), app = express();
const mw = passport.authenticate("jwt", { session: false });
app.post("/before", h);
app.use("/area", ensureLoggedIn());
app.use(mw);
app.post("/after", h);
app.get("/area/x", [check1, isAdmin], h);
app.get(["/a", "/b"], h);
app.use("/c", new UserRoutes(db).router);
app.use(config.base, sub);
app.get(/^\\/re(x)?$/, h);
app[method]("/computed", h);
class UserRoutes {
  constructor(db) { this.router = express.Router(); this.init(); }
  init() { this.router.get("/me", this.me.bind(this)); }
}
const sub = express.Router(); sub.get("/s", h);
const orphan = express.Router(); orphan.get("/o", h);
''',
        "factory.ts": '''
import { Router } from "express";
export function makeRouter(deps: Deps): Router {
  const router = Router();
  router.patch<{ id: string }, Foo>("/made/:id?", (req, res) => { res.end(); });
  return router;
}
''',
        "main.ts": '''
import express from "express";
import { makeRouter } from "./factory.js";
const server = express();
server.use("/f", makeRouter({ a: 1 }));
''',
    })
    t = table(r)
    assert not t["POST /before"]["guarded"] and guards(t["POST /after"]) == ["mw = passport.authenticate(jwt)"]
    assert guards(t["GET /area/x"]) == ["ensureLoggedIn()", "mw = passport.authenticate(jwt)", "isAdmin"]
    assert {"GET /a", "GET /b", "GET /c/me", "PATCH /f/made/{id}"} <= set(t)
    assert t["GET /o"]["mounted"] is False and "GET /s" not in t
    assert {u["reason"] for u in r.data["unresolved"]} == {"the path is computed at run time", "a prefix is computed at run time", "the method is computed at run time"}
    assert leads(r)["POST /before"] == "low"


def test_koa_and_fastify(tmp_path):
    r = scan(tmp_path, {
        "koa.js": '''
const Koa = require("koa"); const Router = require("@koa/router");
const app = new Koa(); const router = new Router({ prefix: "/k" });
router.get("list", "/items", listItems).post("/items", requireUser(), create);
app.use(router.routes()).use(router.allowedMethods());
''',
        "fastify/index.js": '''
import Fastify from "fastify";
import items from "./items.js";
const fastify = Fastify({ logger: true });
fastify.register(items, { prefix: "/items" });
fastify.register(async function (instance) {
  instance.addHook("preHandler", instance.authenticate);
  instance.get("/me", async (request) => request.user);
}, { prefix: "/private" });
fastify.route({ method: ["GET", "POST"], url: "/r", preHandler: [verifyJwt], handler: h });
''',
        "fastify/items.js": '''
export default async function routes(fastify, options) {
  fastify.get("/", { schema: {} }, async (request) => { return request.query.q; });
  fastify.put("/:id", { onRequest: [fastify.authenticate], handler: update });
  fastify.delete("/:id", remove);
}
''',
    })
    t = table(r)
    assert set(t) == {"GET /k/items", "POST /k/items", "GET /items", "PUT /items/{id}", "DELETE /items/{id}", "GET /private/me", "GET /r", "POST /r"}
    assert guards(t["POST /k/items"]) == ["requireUser()"] and guards(t["GET /private/me"]) == ["instance.authenticate"]
    assert guards(t["POST /r"]) == ["verifyJwt"] and [p["name"] for p in t["GET /items"]["params"]] == ["q"]
    assert leads(r, "unguarded_sibling") == {"DELETE /items/{id}": "low"}


NEST = {
    "src/main.ts": 'const app = await NestFactory.create(AppModule);\napp.setGlobalPrefix("api");\n',
    "src/cats/cats.controller.ts": '''
// @Controller("nope")
@ApiTags("cats")
@Controller("cats")
@UseGuards(AuthGuard("jwt"), RolesGuard)
export class CatsController {
  constructor(private readonly cats: CatsService) {}
  @Get()
  @ApiOperation({ summary: "@Get('fake')" })
  findAll(@Query("limit") limit: number, @Query("q") q?: string): Promise<Cat[]> { return this.cats.all(); }
  @Public()
  @Get(":id")
  async one(@Param("id", ParseIntPipe) id: number) { return 1; }
  @Post()
  @Roles("admin")
  create(@Body() dto: CreateCatDto) { return this.cats.create(dto); }
}
@Controller({ path: "dogs" })
export class DogsController {
  @UseGuards(JwtAuthGuard)
  @Post() add() {}
  @Delete(":id") remove(@Param("id") id: string) {}
}
''',
    "src/cats/dto/create-cat.dto.ts": "export class CreateCatDto { @IsString() name: string; @IsInt() @Min(0) age: number; tag?: string; }",
}


def test_nest(tmp_path):
    r = scan(tmp_path, NEST)
    t = table(r)
    assert set(t) == {"GET /api/cats", "GET /api/cats/{id}", "POST /api/cats", "POST /api/dogs", "DELETE /api/dogs/{id}"}
    assert guards(t["GET /api/cats"]) == ["AuthGuard(\"jwt\")", "RolesGuard"] and t["GET /api/cats"]["guarded"]
    assert not t["GET /api/cats/{id}"]["guarded"] and "@Public()" in guards(t["GET /api/cats/{id}"])
    assert t["GET /api/cats/{id}"]["params"][0]["type"] == "integer"
    assert [(p["name"], p["type"], p["required"]) for p in t["POST /api/cats"]["params"]] == [("name", "string", True), ("age", "integer", True), ("tag", "string", False)]
    assert leads(r) == {"DELETE /api/dogs/{id}": "low"}
    glob = scan(tmp_path, {"src/app.module.ts": "@Module({ providers: [{ provide: APP_GUARD, useClass: JwtAuthGuard }] })\nexport class AppModule {}"})
    assert table(glob)["DELETE /api/dogs/{id}"]["guarded"] and not table(glob)["GET /api/cats/{id}"]["guarded"] and not glob.findings


def test_next(tmp_path):
    files = {
        "web/next.config.js": "module.exports = {\n  basePath: '/shop',\n}",
        "web/app/api/orders/route.ts": '''
import { auth } from "@/auth";
export async function GET(req: Request) { const session = await auth(); if (!session) return new Response(null, { status: 401 }); return Response.json(1); }
export const POST = withAuth(async (req) => { const { sku, qty } = await req.json(); return Response.json(sku); });
''',
        "web/app/api/orders/[id]/route.ts": "// export async function GET() {}\nexport async function DELETE(req, { params }) { await db.remove(params.id); }",
        "web/app/(shop)/files/[...path]/route.js": "const handler = () => {};\nexport { handler as GET, handler as POST };",
        "web/app/_private/route.ts": "export function GET() {}",
        "web/app/page.tsx": "export default function Page() { return <a href='/x'>don't</a>; }",
        "web/pages/api/hello/index.ts": '''
export default function handler(req, res) { if (req.method === "POST") { save(req.body.note); } else if (req.method !== "GET") { return res.status(405).end(); } res.end(); }''',
        "web/app/actions.ts": '''"use server";
export async function removeItem(id: string) { await db.item.delete({ where: { id } }); }
export const addItem = async (data) => { await requireUser(); return db.item.create({ data }); };
async function helper() {}
''',
    }
    r = scan(tmp_path, files)
    t = table(r)
    assert set(t) == {"GET /shop/api/orders", "POST /shop/api/orders", "DELETE /shop/api/orders/{id}", "GET /shop/files/{path}", "POST /shop/files/{path}",
                      "GET /shop/api/hello", "POST /shop/api/hello"}
    assert guards(t["GET /shop/api/orders"])[0] == "auth()" and guards(t["POST /shop/api/orders"]) == ["withAuth"]
    assert [p["name"] for p in t["POST /shop/api/orders"]["params"]] == ["sku", "qty"]
    assert leads(r, "unguarded_sibling") == {"DELETE /shop/api/orders/{id}": "low", "POST (server action removeItem)": "low"}
    assert {a["handler"]: a["guarded"] for a in r.data["server_actions"]} == {"removeItem": False, "addItem": True}
    guarded = scan(tmp_path, {"web/middleware.ts": '''
import { getToken } from "next-auth/jwt";
export async function middleware(req) { const t = await getToken({ req }); if (!t) return NextResponse.redirect("/login"); }
export const config = { matcher: ["/api/:path*"] };'''})
    t = table(guarded)
    assert t["DELETE /shop/api/orders/{id}"]["guarded"] and not t["POST /shop/files/{path}"]["guarded"]


# ── Python ───────────────────────────────────────────────────────────────────

FLASK = {
    "proj/__init__.py": '''
from flask import Flask
from .users.views import bp as users_bp
from proj.admin import admin
from . import extra

def create_app(config=None):
    """@app.route("/docstring")"""
    app = Flask(__name__)
    app.register_blueprint(users_bp, url_prefix="/api/users")
    app.register_blueprint(admin)
    extra.init(app)

    @app.route("/ping")
    def ping():
        return "pong"
    return app
''',
    "proj/extra.py": '''
def init(app):
    app.add_url_rule("/extra/<path:rest>", "extra", view_func=extra_view, methods=["GET", "DELETE"])

def extra_view(rest):
    abort(403)
''',
    "proj/users/views.py": '''
from flask import Blueprint, request
from flask_login import login_required
bp = Blueprint("users", __name__, url_prefix="/overridden")
BASE = "/<int:user_id>"

@bp.route("/", methods=["GET", "POST"])
@login_required
def index():
    return request.args.get("q")

@bp.route(
    BASE + "/email",   # a comment with "quotes
    methods=[
        "PUT",
    ],
)
def email(user_id):
    data = request.get_json()
    return data["email"]

@login_required
@bp.delete(f"{BASE}")
def drop(user_id):
    return ""

# @bp.route("/commented")
class ItemAPI(MethodView):
    decorators = [login_required]
    def get(self, item_id): return ""
    def post(self, item_id): return ""
bp.add_url_rule("/items/<uuid:item_id>", view_func=ItemAPI.as_view("item"))
''',
    "proj/admin.py": '''
from flask import Blueprint
admin = Blueprint("admin", __name__, url_prefix="/admin")
@admin.before_request
def check():
    if not current_user.is_admin: abort(403)
@admin.post("/wipe")
def wipe(): return ""
''',
}


def test_flask(tmp_path):
    r = scan(tmp_path, FLASK)
    t = table(r)
    assert set(t) == {"GET /ping", "GET /extra/{rest}", "DELETE /extra/{rest}", "GET /api/users/", "POST /api/users/", "PUT /api/users/{user_id}/email",
                      "DELETE /api/users/{user_id}", "GET /api/users/items/{item_id}", "POST /api/users/items/{item_id}", "POST /admin/wipe"}
    assert guards(t["POST /api/users/"]) == ["@login_required"] and guards(t["POST /admin/wipe"]) == ["before_request check"]
    assert t["GET /extra/{rest}"]["guards"][0]["kind"] == "denial"
    assert t["PUT /api/users/{user_id}/email"]["params"][:1] == [{"name": "user_id", "in": "path", "type": "integer", "required": True}]
    assert ("email", "body") in {(p["name"], p["in"]) for p in t["PUT /api/users/{user_id}/email"]["params"]}
    assert guards(t["POST /api/users/items/{item_id}"]) == ["login_required"]
    assert leads(r, "unguarded_sibling") == {"PUT /api/users/{user_id}/email": "low", "DELETE /api/users/{user_id}": "low"}
    assert leads(r, "guard_not_applied") == {"DELETE /<int:user_id>": "low"}


FASTAPI = {
    "app/main.py": '''
from fastapi import FastAPI, Depends
from app.routers import items, admin
from app.deps import check_key
app = FastAPI()
app.include_router(items.router, prefix="/api")
app.include_router(admin.router, prefix="/admin", dependencies=[Depends(check_key)])

@app.get("/")
async def root(): return {}
''',
    "app/deps.py": '''
from typing import Annotated
def get_db(): yield 1
def check_key(x_key: str = Header()):
    if x_key != KEY: raise HTTPException(status_code=403)
def get_current_user(token: str = Depends(oauth2_scheme)): ...
CurrentUser = Annotated[User, Depends(get_current_user)]
''',
    "app/routers/__init__.py": "",
    "app/routers/items.py": '''
from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from ..deps import get_db, CurrentUser, get_current_user
router = APIRouter(prefix="/items", tags=["items"])

class Item(BaseModel):
    name: str
    price: float = 1.0

@router.get("")
def many(q: str | None = None, limit: int = Query(10), db = Depends(get_db)): ...

@router.post("/")
def create(item: Item, user: CurrentUser, db = Depends(get_db)): ...

@router.put("/{item_id}")
def update(item_id: int, item: Item, user = Depends(get_current_user)): ...

@router.delete("/{item_id:int}")
async def remove(item_id: int, db = Depends(get_db)): ...
''',
    "app/routers/admin.py": '''
from fastapi import APIRouter
router = APIRouter()
@router.api_route("/reset-all", methods=["POST"])
def reset_all(): ...
''',
}


def test_fastapi(tmp_path):
    r = scan(tmp_path, FASTAPI)
    t = table(r)
    assert set(t) == {"GET /", "GET /api/items", "POST /api/items/", "PUT /api/items/{item_id}", "DELETE /api/items/{item_id}", "POST /admin/reset-all"}
    assert guards(t["POST /api/items/"]) == ["get_current_user"] and guards(t["POST /admin/reset-all"]) == ["check_key"]
    assert [(p["name"], p["in"], p["type"]) for p in t["GET /api/items"]["params"]] == [("q", "query", "string"), ("limit", "query", "integer")]
    assert [(p["name"], p["in"], p["required"]) for p in t["POST /api/items/"]["params"]] == [("name", "body", True), ("price", "body", False)]
    assert leads(r) == {"DELETE /api/items/{item_id}": "low"}


DJANGO = {
    "site1/settings.py": '''ROOT_URLCONF = "site1.urls"\nREST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"]}\n''',
    "site1/urls.py": '''
from django.urls import path, include, re_path
from django.contrib import admin
from shop import views as v
from shop.api import router
extra = [path("one/", v.one)]
urlpatterns = [
    path("admin/", admin.site.urls),
    path("shop/", include("shop.urls")),
    path("api/", include(router.urls)),
    path("x/", include(extra)),
    # path("commented/", v.one),
    re_path(r"^legacy/(?P<pk>\\d+)/$", v.legacy),
    re_path(r"^weird/(?:a|b)+/$", v.legacy),
]
''',
    "shop/urls.py": '''
from django.urls import path
from django.contrib.auth.decorators import login_required
from . import views
urlpatterns = [
    path("orders/<int:pk>/", views.OrderView.as_view(), name="order"),
    path("orders/<int:pk>/cancel/", views.cancel),
    path("export/", login_required(views.export)),
]
urlpatterns += [path("list/", views.Listing.as_view())]
''',
    "shop/views.py": '''
from django.contrib.auth.mixins import LoginRequiredMixin
class OrderView(LoginRequiredMixin, View):
    def get(self, request, pk): ...
    def post(self, request, pk): return request.POST.get("note")
class Listing(ListView): ...
@require_POST
def cancel(request, pk): ...
def export(request): ...
def one(request):
    if request.method == "POST": ...
@api_view(["GET", "PUT"])
@permission_classes([AllowAny])
def legacy(request, pk): ...
''',
    "shop/api.py": '''
from rest_framework import viewsets, routers
class Base(viewsets.ModelViewSet):
    permission_classes = [IsAdminUser]
class ProductViewSet(Base):
    lookup_field = "slug"
    @action(detail=True, methods=["post"], permission_classes=[AllowAny])
    def rate(self, request, slug=None): ...
class NoteViewSet(viewsets.ReadOnlyModelViewSet): ...
class OpenViewSet(viewsets.ViewSet):
    permission_classes = []
    def list(self, request): ...
    def create(self, request): ...
router = routers.DefaultRouter()
router.register(r"products", ProductViewSet)
router.register("notes", NoteViewSet, basename="note")
router.register("open", OpenViewSet, basename="open")
''',
}


def test_django(tmp_path):
    r = scan(tmp_path, DJANGO)
    t = table(r)
    assert set(t) == {
        "GET /shop/orders/{pk}/", "POST /shop/orders/{pk}/", "POST /shop/orders/{pk}/cancel/", "ANY /shop/export/", "GET /shop/list/", "GET /x/one/", "POST /x/one/",
        "GET /legacy/{pk}/", "PUT /legacy/{pk}/", "GET /api/products/", "POST /api/products/", "GET /api/products/{slug}/", "PUT /api/products/{slug}/",
        "PATCH /api/products/{slug}/", "DELETE /api/products/{slug}/", "POST /api/products/{slug}/rate/", "GET /api/notes/", "GET /api/notes/{id}/",
        "GET /api/open/", "POST /api/open/"}
    assert guards(t["POST /shop/orders/{pk}/"]) == ["LoginRequiredMixin"] and guards(t["ANY /shop/export/"]) == ["login_required()"]
    assert guards(t["DELETE /api/products/{slug}/"]) == ["IsAdminUser"] and guards(t["GET /api/notes/"]) == ["IsAuthenticated"]
    assert not t["POST /api/products/{slug}/rate/"]["guarded"] and not t["POST /api/open/"]["guarded"] and not t["PUT /legacy/{pk}/"]["guarded"]
    assert t["GET /legacy/{pk}/"]["params"][0]["type"] == "integer"
    assert [u["reason"] for u in r.data["unresolved"]] == ["the path is computed at run time"]
    assert any("django admin is mounted at admin/" in n for n in r.data["notes"])
    low = {k for k, v in leads(r).items() if v == "low"}
    assert low == {"POST /shop/orders/{pk}/cancel/"}           # AllowAny is a decision, an empty list is only an "info" lead
    assert leads(r)["POST /api/open/"] == "info"


# ── Ruby and PHP ─────────────────────────────────────────────────────────────

RAILS = {
    "config/routes.rb": '''
Rails.application.routes.draw do
  # resources :commented
  root "home#index"
  devise_for :users
  concern :commentable do
    resources :comments, only: [:index, :create]
  end
  resources :posts, only: %i[index show update], concerns: :commentable do
    member do
      post :publish
    end
    get :preview, on: :member
    collection { get "search" }
  end
  namespace :admin do
    resources :users, except: [:new, :edit, :show] do
      resources :roles, only: :destroy, param: :name
    end
    get "stats", to: "dashboard#stats" if Rails.env.development?
  end
  scope "/api", module: "api" do
    scope "v1" do
      match "ping" => "status#ping", via: [:get, :post]
      resource :profile, only: [:show, :update]
    end
  end
  authenticate :user do
    mount Sidekiq::Web => "/sidekiq"
  end
  get "/files/*path", to: "files#show", constraints: { path: /.+/ }
  %w[a b].each do |name|
    get "/dyn/#{name}", to: "x#y"
  end
  if true
    get "/inif", to: redirect("/")
  end
  draw :extra
  text = <<~TXT
    get "/heredoc", to: "no#no"
  TXT
end
''',
    "config/routes/extra.rb": 'get "/extra/:id(.:format)", to: "files#extra"\n',
    "app/controllers/application_controller.rb": '''
class ApplicationController < ActionController::Base
  before_action :authenticate_user!
end
''',
    "app/controllers/posts_controller.rb": '''
class PostsController < ApplicationController
  skip_before_action :authenticate_user!, only: [:index, :show, :publish]
  before_action :set_post, except: :index
  def index; end
  def show; render json: @post if @post; end
  def update
    unless @post.update(params.require(:post).permit(:title, :body))
      render :edit
    end
  end
  def publish
    @post.publish!
  end
  private
  def set_post = (@post = Post.find(params[:id]))
end
''',
    "app/controllers/admin/users_controller.rb": '''
module Admin
  class UsersController < ApplicationController
    before_action :require_admin!, except: %i[create]
    def create; end
  end
end
''',
    "app/controllers/files_controller.rb": "class FilesController < ActionController::Base\n  def show\n    send_file params[:path]\n  end\nend\n",
}


def test_rails(tmp_path):
    r = scan(tmp_path, RAILS)
    t = table(r)
    assert set(t) == {
        "GET /", "GET /posts", "GET /posts/{id}", "PATCH /posts/{id}", "PUT /posts/{id}", "GET /posts/{post_id}/comments", "POST /posts/{post_id}/comments",
        "POST /posts/{id}/publish", "GET /posts/{id}/preview", "GET /posts/search", "GET /admin/users", "POST /admin/users", "PATCH /admin/users/{id}",
        "PUT /admin/users/{id}", "DELETE /admin/users/{id}", "DELETE /admin/users/{user_id}/roles/{name}", "GET /admin/stats", "GET /api/v1/ping",
        "POST /api/v1/ping", "GET /api/v1/profile", "PATCH /api/v1/profile", "PUT /api/v1/profile", "ANY /sidekiq", "GET /files/{path}", "GET /inif", "GET /extra/{id}"}
    assert t["POST /posts/{id}/publish"]["handler"] == "posts#publish" and not t["POST /posts/{id}/publish"]["guarded"]
    assert guards(t["PATCH /posts/{id}"]) == ["before_action authenticate_user!"] and t["DELETE /admin/users/{user_id}/roles/{name}"]["handler"] == "admin/roles#destroy"
    assert guards(t["DELETE /admin/users/{id}"]) == ["before_action authenticate_user!", "before_action require_admin!"]
    assert guards(t["ANY /sidekiq"]) == ["authenticate :user"] and t["GET /api/v1/ping"]["handler"] == "api/status#ping"
    assert [p["name"] for p in t["PATCH /posts/{id}"]["params"]] == ["id", "title", "body"]
    assert t["GET /admin/stats"]["handler"] == "admin/dashboard#stats" and "not found" in t["POST /posts/{post_id}/comments"]["guards_unknown"]
    assert {k: v for k, v in leads(r, "unguarded").items() if v == "low"} == {"POST /posts/{id}/publish": "low"} and leads(r, "weaker_guard") == {"POST /admin/users": "info"}
    assert [u["text"] for u in r.data["unresolved"]] == ['GET "/dyn/#{name}"'] and any("devise_for" in n for n in r.data["notes"])


LARAVEL = {
    "routes/web.php": '''<?php
use App\\Http\\Controllers\\PostController;
use App\\Http\\Controllers\\Admin\\UserController;
// Route::get('/commented', fn () => 1);
# Route::get('/commented2', fn () => 1);
Route::get('/', function () { return view('welcome'); });
Route::get('/posts/{post:slug}', [PostController::class, 'show'])->name('x');
Route::middleware(['auth', 'verified'])->group(function () {
    Route::resource('posts', PostController::class)->only(['store', 'destroy']);
    Route::match(['get', 'post'], '/export', 'ExportController@run');
});
Route::prefix('admin')->middleware('can:admin')->controller(UserController::class)->group(function () {
    Route::get('/users', 'index');
    Route::delete('/users/{user}', 'destroy')->withoutMiddleware('can:admin');
});
Route::group(['prefix' => 'old', 'middleware' => 'auth:web'], function () {
    Route::any('thing/{id?}', function ($id) { return 1; });
});
require __DIR__.'/auth.php';
''',
    "routes/auth.php": "<?php\nRoute::post('/login', [LoginController::class, 'store'])->middleware('guest');\n",
    "routes/api.php": '''<?php
Route::apiResource('photos.comments', CommentController::class)->except('update');
Route::post('/upload', UploadController::class)->middleware('auth:sanctum');
''',
    "app/Http/Controllers/PostController.php": '''<?php
class PostController extends Controller {
    public function __construct() { $this->middleware('auth')->except(['show', 'index']); }
    public function show(Post $post) { return $post; }
    public function store(Request $request) {
        $data = $request->validate(['title' => 'required', 'tags.*' => 'string']);
        return $request->input('note');
    }
}
''',
    "app/Http/Controllers/Admin/UserController.php": "<?php class UserController { public function index() {} public function destroy($u) {} }",
    "app/Http/Controllers/CommentController.php": '''<?php
class CommentController extends Controller {
    public function destroy($a, $b) { $this->authorize('delete', $b); }
    public function store(Request $r) { return 1; }
}
''',
}


def test_laravel(tmp_path):
    r = scan(tmp_path, LARAVEL)
    t = table(r)
    assert set(t) == {
        "GET /", "GET /posts/{post}", "POST /posts", "DELETE /posts/{post}", "GET /export", "POST /export", "GET /admin/users", "DELETE /admin/users/{user}",
        "ANY /old/thing/{id}", "POST /login", "GET /api/photos/{photo}/comments", "POST /api/photos/{photo}/comments",
        "GET /api/photos/{photo}/comments/{comment}", "DELETE /api/photos/{photo}/comments/{comment}", "POST /api/upload"}
    assert guards(t["POST /posts"]) == ["auth"]
    assert [p["name"] for p in t["POST /posts"]["params"]] == ["title", "tags", "note"]
    assert guards(t["GET /admin/users"]) == ["can:admin"] and t["DELETE /admin/users/{user}"]["handler"] == "UserController@destroy"
    assert guards(t["ANY /old/thing/{id}"]) == ["auth:web"] and not t["GET /posts/{post}"]["guarded"] and not t["POST /login"]["guarded"]
    assert leads(r, "unguarded_sibling") == {"DELETE /admin/users/{user}": "low", "POST /api/photos/{photo}/comments": "low", "GET /posts/{post}": "info"}


def test_symfony(tmp_path):
    r = scan(tmp_path, {
        "src/Controller/BlogController.php": '''<?php
namespace App\\Controller;
use Symfony\\Component\\Routing\\Attribute\\Route;
#[Route('/blog', name: 'blog_')]
class BlogController extends AbstractController
{
    // #[Route('/commented')]
    #[Route('/{id<\\d+>}', name: 'show', methods: ['GET'])]
    public function show(int $id): Response { return new Response("#[Route('/string')]"); }

    #[Route(
        path: '/{slug}/edit',
        methods: ['POST', 'PUT'],
    )]
    #[IsGranted('ROLE_EDITOR')]
    public function edit(string $slug): Response { }

    #[Route('/{slug}', methods: 'DELETE')]
    public function delete(string $slug): Response { }

    #[Route('/mine')]
    public function mine() { $this->denyAccessUnlessGranted('ROLE_USER'); }
}
class Plain { #[Route('/admin/x')] public function x() {} }
''',
        "config/packages/security.yaml": "security:\n    access_control:\n        - { path: ^/admin, roles: ROLE_ADMIN }\n        - { path: '^/(a|b)', roles: ROLE_USER }\n",
    })
    t = table(r)
    assert set(t) == {"GET /blog/{id}", "POST /blog/{slug}/edit", "PUT /blog/{slug}/edit", "DELETE /blog/{slug}", "ANY /blog/mine", "ANY /admin/x"}
    assert t["GET /blog/{id}"]["params"][0]["type"] == "integer" and t["ANY /blog/mine"]["guarded"]
    assert guards(t["ANY /admin/x"]) == ["access_control ^/admin ROLE_ADMIN"] and any("not evaluated" in n for n in r.data["notes"])
    assert leads(r, "unguarded_sibling") == {"DELETE /blog/{slug}": "low"}


# ── JVM, .NET, Go, Rust ──────────────────────────────────────────────────────

SPRING = {
    "src/main/resources/application.properties": "server.port=8080\nserver.servlet.context-path=/shop\n",
    "src/main/java/a/Paths.java": 'package a;\npublic final class Paths { public static final String ORDERS = "/orders"; }\n',
    "src/main/java/a/OrderController.java": '''
package a;
// @RestController @GetMapping("/commented")
@RestController
@RequestMapping(value = Paths.ORDERS)
@RequiredArgsConstructor
public class OrderController {
    private final String s = "@GetMapping(\\"/string\\")";
    @GetMapping
    public List<Order> all(@RequestParam(required = false) String q, @RequestParam(value = "p", defaultValue = "1") int page) { return null; }

    /* @PostMapping("/commented") */
    @PreAuthorize("hasRole('ADMIN')")
    @PostMapping(
        path = {"/new", "/create"},
        consumes = "application/json")
    public ResponseEntity<Map<String, Object>> create(@Valid @RequestBody OrderRequest body) { return null; }

    @DeleteMapping("/{id:\\\\d+}")
    public void remove(@PathVariable("id") Long id) { service.remove(id); }

    @RequestMapping(value = "/{id}/pay", method = {RequestMethod.POST, RequestMethod.PUT})
    @Secured("ROLE_USER")
    Mono<Void> pay(@PathVariable Long id) { return null; }

    @GetMapping(prefix() + "/x") public void dyn() {}
}
@FeignClient("other") interface Other { @GetMapping("/remote") String get(); }
''',
    "src/main/java/a/OrderRequest.java": "package a;\npublic class OrderRequest {\n  private static final long X = 1;\n  @NotNull private String sku;\n  private int amount = 1;\n}\n",
    "src/main/kotlin/a/UserApi.kt": '''
package a
interface UserApi {
    @PutMapping("/users/{id}")
    fun update(@PathVariable id: Int, @RequestBody body: UserBody): String
}
data class UserBody(val name: String, var admin: Boolean)
@RestController
class UserController(private val repo: Repo) : UserApi {
    override fun update(id: Int, body: UserBody) = "x"
    @GetMapping("/users")
    suspend fun list(): List<User> = repo.all()
}
''',
}


def test_spring(tmp_path):
    r = scan(tmp_path, SPRING)
    t = table(r)
    assert set(t) == {"GET /shop/orders", "POST /shop/orders/new", "POST /shop/orders/create", "DELETE /shop/orders/{id}", "POST /shop/orders/{id}/pay",
                      "PUT /shop/orders/{id}/pay", "PUT /shop/users/{id}", "GET /shop/users"}
    assert t["POST /shop/orders/new"]["guards"][0]["kind"] == "role" and t["DELETE /shop/orders/{id}"]["params"][0]["type"] == "integer"
    assert [(p["name"], p["type"]) for p in t["POST /shop/orders/new"]["params"]] == [("sku", "string"), ("amount", "integer")]
    assert [(p["name"], p["in"]) for p in t["GET /shop/orders"]["params"]] == [("q", "query"), ("p", "query")]
    assert {p["name"] for p in t["PUT /shop/users/{id}"]["params"]} == {"id", "name", "admin"} and t["PUT /shop/users/{id}"]["handler"] == "UserController.update"
    assert leads(r) == {"DELETE /shop/orders/{id}": "low", "GET /shop/orders": "info", "PUT /shop/users/{id}": "info"}
    assert len(r.data["unresolved"]) == 1


def test_spring_security_rules(tmp_path):
    rules = '''
class Sec { private static final String[] OPEN = {"/users", "/docs/**"};
  SecurityFilterChain chain(HttpSecurity http) { return http.authorizeHttpRequests(a -> a
      .requestMatchers(OPEN).permitAll()
      .requestMatchers(HttpMethod.DELETE, "/orders/*").hasRole("ADMIN")
      .anyRequest().authenticated()).build(); } }
'''
    r = scan(tmp_path, {**SPRING, "src/main/java/a/Sec.java": rules})
    t = table(r)
    assert not t["GET /shop/users"]["guarded"] and t["PUT /shop/users/{id}"]["guarded"] and set(leads(r)) == set(leads(r, "mass_assignment"))
    assert "hasRole" in guards(t["DELETE /shop/orders/{id}"])[0]
    two = scan(tmp_path, {**SPRING, "src/main/java/a/Sec2.java": rules})
    assert leads(two)["DELETE /shop/orders/{id}"] == "low" and any("several security filter chains" in n for n in two.data["notes"])


ASPNET = {
    "Program.cs": '''
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
#region app.MapGet("/region", () => 1);
app.MapGet("/", () => "hi");
app.MapControllers();
var todos = app.MapGroup("/todos").RequireAuthorization();
todos.MapGet("/{id:int}", (int id, string? q) => id);
todos.MapDelete("/{id:int}", Remove).AllowAnonymous();
app.MapPost($"/up", Upload)
   .RequireAuthorization("Admin");
app.MapUsers();
// app.MapGet("/commented", () => 1);
var s = @"app.MapGet(""/string"", x)";
''',
    "Users.cs": '''
public static class UserEndpoints {
    public static void MapUsers(this IEndpointRouteBuilder routes) {
        var g = routes.MapGroup("/users");
        g.MapPut("/{id:guid}", (Guid id, UserDto dto) => Results.Ok());
    }
}
public class UserDto { public string Name { get; set; } public int? Age { get; init; } }
''',
    "Controllers/OrdersController.cs": '''
namespace X;
[ApiController]
[Route("api/[controller]")]
[Authorize]
public class OrdersController : BaseController
{
    public OrdersController(IRepo r) { }
    [HttpGet]
    public async Task<ActionResult<IEnumerable<Order>>> Get([FromQuery] string q) { return Ok(); }
    [HttpPost("{id}/items"), Authorize(Roles = "admin")]
    public IActionResult Add(int id, [FromBody] UserDto dto) => Ok();
    [AllowAnonymous]
    [HttpDelete("{id}")]
    public IActionResult Drop(int id) { return Ok(); }
    [HttpPut("~/raw/[action]")]
    public IActionResult Touch() { return Ok(); }
    private void Helper() { }
}
public abstract class BaseController : ControllerBase { }
[Route("open")]
public class OpenController : ControllerBase {
    [HttpPost] public IActionResult Make() { return Ok(); }
    [HttpPost("safe"), Authorize] public IActionResult Safe() { return Ok(); }
}
''',
}


def test_aspnet(tmp_path):
    r = scan(tmp_path, ASPNET)
    t = table(r)
    assert set(t) == {"GET /", "GET /todos/{id}", "DELETE /todos/{id}", "POST /up", "PUT /users/{id}", "GET /api/Orders", "POST /api/Orders/{id}/items",
                      "DELETE /api/Orders/{id}", "PUT /raw/Touch", "POST /open", "POST /open/safe"}
    assert t["GET /todos/{id}"]["guarded"] and not t["DELETE /todos/{id}"]["guarded"] and guards(t["POST /up"]) == ["RequireAuthorization(\"Admin\")"]
    assert t["PUT /raw/Touch"]["guarded"] and not t["DELETE /api/Orders/{id}"]["guarded"]
    assert [(p["name"], p["in"], p["type"]) for p in t["PUT /users/{id}"]["params"]] == [("id", "path", "uuid"), ("name", "body", "string"), ("age", "body", "integer")]
    assert leads(r, "unguarded") == {"POST /open": "low", "PUT /users/{id}": "info"}
    conv = scan(tmp_path, {"Conv.cs": '''
class S { void C() { app.MapControllerRoute(name: "default", pattern: "{controller=Home}/{action=Index}/{id?}"); } }
public class ShopController : Controller {
    public IActionResult List() { return View(); }
    [HttpPost] public IActionResult Buy(int id) { return View(); }
}'''})
    assert {"GET /Shop/List", "POST /Shop/Buy/{id}"} <= set(table(conv))


GO = {
    "go.mod": "module example.com/shop\n",
    "cmd/main.go": '''
package main

import (
	"net/http"
	"github.com/gin-gonic/gin"
	"example.com/shop/internal/users"
	mw "example.com/shop/internal/middleware"
)

const base = "/api"

func main() {
	r := gin.Default()
	r.GET("/ping", func(c *gin.Context) { c.JSON(200, c.Query("q")) })
	// r.GET("/commented", h)
	s := `r.GET("/string", h)`
	v1 := r.Group(base + "/v1")
	v1.Use(mw.Logger())
	users.Register(v1)
	admin := r.Group("/admin", mw.RequireAdmin())
	{
		admin.POST("/reset", reset)
		admin.Handle("DELETE", "/all/*rest", reset)
	}
	r.GET(path(), h)
	http.HandleFunc("/plain", plain)
}
func plain(w http.ResponseWriter, r *http.Request) { if !ok { w.WriteHeader(http.StatusUnauthorized) } }
''',
    "internal/users/users.go": '''
package users

import "github.com/gin-gonic/gin"

func Register(rg *gin.RouterGroup) {
	g := rg.Group("/users")
	g.GET("/:id", AuthRequired(), show)
	g.PUT("/:id",
		AuthRequired(), // multi line
		update)
	g.DELETE("/:id", remove)
}
func update(c *gin.Context) { _ = c.PostForm("name") }
''',
    "chi/main.go": '''
package main

import (
	"github.com/go-chi/chi/v5"
	"net/http"
)

type Server struct { router *chi.Mux }

func (s *Server) routes() {
	s.router = chi.NewRouter()
	s.router.Use(logger)
	s.router.Route("/articles", func(r chi.Router) {
		r.With(paginate).Get("/", list)
		r.Group(func(r chi.Router) {
			r.Use(jwtauth.Authenticator)
			r.Post("/", create)
			r.Route("/{id:[0-9]+}", func(r chi.Router) { r.Delete("/", del) })
		})
		r.Put("/{id}", edit)
	})
	s.router.Mount("/debug", debugRouter())
}
func debugRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/vars", vars)
	return r
}
''',
    "mux/main.go": '''
package main

import (
	"net/http"
	"github.com/gorilla/mux"
)

func main() {
	r := mux.NewRouter().StrictSlash(true)
	api := r.PathPrefix("/api").Subrouter()
	api.HandleFunc("/things/{id:[0-9]+}", requireLogin(thing)).Methods("GET", http.MethodPost)
	api.HandleFunc("/things", add).Methods("POST")
	r.Path("/one").Methods("PATCH").HandlerFunc(one)
	m := http.NewServeMux()
	m.HandleFunc("POST /new/{id}", h)
	m.Handle("/files/{path...}", auth(http.HandlerFunc(files)))
	m.Handle("/sub/", http.StripPrefix("/sub", inner()))
}
func inner() http.Handler { m := http.NewServeMux(); m.HandleFunc("/leaf", h); return m }
''',
    "echo/main.go": '''
package main

import "github.com/labstack/echo/v4"

func main() {
	e := echo.New()
	e.POST("/e/login", login)
	g := e.Group("/e/admin", middleware.JWTWithConfig(cfg))
	g.PATCH("/u/:id", patch, requireRole("x"))
	e.PUT("/e/open", put)
}
''',
}


def test_go(tmp_path):
    r = scan(tmp_path, GO)
    t = table(r)
    assert set(t) == {
        "GET /ping", "GET /api/v1/users/{id}", "PUT /api/v1/users/{id}", "DELETE /api/v1/users/{id}", "POST /admin/reset", "DELETE /admin/all/{rest}", "ANY /plain",
        "GET /articles", "POST /articles", "DELETE /articles/{id}", "PUT /articles/{id}", "GET /debug/vars", "GET /api/things/{id}", "POST /api/things/{id}",
        "POST /api/things", "PATCH /one", "POST /new/{id}", "ANY /files/{path}", "ANY /sub/leaf", "POST /e/login", "PATCH /e/admin/u/{id}", "PUT /e/open"}
    assert guards(t["POST /admin/reset"]) == ["mw.RequireAdmin()"] and guards(t["PUT /api/v1/users/{id}"]) == ["AuthRequired()"]
    assert guards(t["DELETE /articles/{id}"]) == ["jwtauth.Authenticator"] and not t["PUT /articles/{id}"]["guarded"] and not t["GET /articles"]["guarded"]
    assert guards(t["GET /api/things/{id}"]) == ["requireLogin()"] and guards(t["ANY /files/{path}"]) == ["auth()"] and t["ANY /plain"]["guarded"]
    assert t["GET /articles"]["middleware"] == ["logger", "paginate"] and [p["name"] for p in t["PUT /api/v1/users/{id}"]["params"]] == ["id", "name"]
    low = {k for k, v in leads(r, "unguarded_sibling").items() if v == "low"}
    assert {"DELETE /api/v1/users/{id}", "POST /api/things", "PUT /articles/{id}"} <= low
    assert [u["text"] for u in r.data["unresolved"]] == ["GET path()"] and all(x["mounted"] is not False for x in t.values() if "mounted" in x)


RUST = {
    "ax/src/main.rs": '''
use axum::{routing::{get, post}, Router, middleware};
mod users;
#[tokio::main]
async fn main() {
    let app = Router::new()
        .route("/", get(|| async { "x" }))
        // .route("/commented", get(root))
        .nest("/api", api())
        .merge(Router::new().route("/merged", post(merged)));
    let app = app.layer(TraceLayer::new_for_http());
}
fn api() -> Router<AppState> {
    Router::new()
        .route("/secret", get(secret).post(secret))
        .route_layer(middleware::from_fn(require_auth))
        .route("/open/:id", post(open))
        .nest("/users", users::router())
}
async fn open(Path(id): Path<u32>, Json(body): Json<NewUser>) {}
async fn merged() -> Result<(), StatusCode> { Err(StatusCode::UNAUTHORIZED) }
#[derive(Deserialize)]
struct NewUser { pub name: String, pub tags: Option<Vec<String>>, age: u8 }
''',
    "ax/src/users.rs": '''
use axum::{routing::{get, delete}, Router};
pub fn router() -> Router<AppState> {
    let r = Router::new().route("/", get(list)).route("/{id}", delete(remove).put(update));
    r
}
async fn list(Query(q): Query<Filter>) {}
async fn remove(user: AuthUser, Path(id): Path<Uuid>) {}
async fn update(Path(id): Path<Uuid>) {}
''',
    "act/src/main.rs": '''
use actix_web::{web, App, HttpServer, get, post};
#[get("/hello/{name}")]
async fn hello(p: web::Path<String>) -> impl Responder { "" }
/* #[post("/commented")] async fn c() {} */
#[post("/save")]
async fn save(claims: Claims, web::Json(b): web::Json<X>) -> HttpResponse { HttpResponse::Ok() }
async fn run() {
    HttpServer::new(|| App::new()
        .service(hello)
        .service(web::scope("/adm").wrap(HttpAuthentication::bearer(validator))
            .service(save)
            .route("/r", web::delete().to(del))
            .service(web::resource("/res/{id}").route(web::get().to(a)).route(web::put().to(b))))
        .configure(conf))
}
fn conf(cfg: &mut web::ServiceConfig) { cfg.service(web::scope("/cfg").route("/x", web::post().to(x))); }
''',
    "roc/src/main.rs": '''
#[macro_use] extern crate rocket;
#[get("/<id>?<verbose>&<page>")]
fn one(id: u64, verbose: bool, page: Option<u8>) -> String { "".into() }
#[delete("/<id>")]
fn gone(admin: AdminUser, id: u64) {}
#[post("/<id>", data = "<body>")]
fn edit(id: u64, body: Json<X>) {}
#[put("/lost")]
fn lost() {}
#[launch]
fn rocket() -> _ { rocket::build().mount("/things", routes![one, gone, edit]) }
''',
}


def test_rust(tmp_path):
    r = scan(tmp_path, RUST)
    t = table(r)
    assert set(t) == {
        "GET /", "POST /merged", "GET /api/secret", "POST /api/secret", "POST /api/open/{id}", "GET /api/users", "DELETE /api/users/{id}", "PUT /api/users/{id}",
        "GET /hello/{name}", "POST /adm/save", "DELETE /adm/r", "GET /adm/res/{id}", "PUT /adm/res/{id}", "POST /cfg/x",
        "GET /things/{id}", "DELETE /things/{id}", "POST /things/{id}", "PUT /lost"}
    assert guards(t["POST /api/secret"]) == ["require_auth"] and not t["POST /api/open/{id}"]["guarded"] and not t["GET /api/users"]["guarded"]
    assert [(p["name"], p["in"], p["type"]) for p in t["POST /api/open/{id}"]["params"]] == [("id", "path", "integer"), ("name", "body", "string"), ("tags", "body", "string"), ("age", "body", "integer")]
    assert guards(t["DELETE /api/users/{id}"]) == ["user: AuthUser"] and t["DELETE /api/users/{id}"]["params"][0]["type"] == "uuid"
    assert t["DELETE /adm/r"]["guarded"] and "claims: Claims" in guards(t["POST /adm/save"]) and t["PUT /lost"]["mounted"] is False
    assert guards(t["DELETE /things/{id}"]) == ["admin: AdminUser"] and [p["name"] for p in t["GET /things/{id}"]["params"]] == ["id", "verbose", "page"]
    low = {k for k, v in leads(r, "unguarded_sibling").items() if v == "low"}
    assert low == {"POST /api/open/{id}", "PUT /api/users/{id}", "POST /things/{id}"}


def test_routers_found_through_other_files(tmp_path):
    r = scan(tmp_path, {
        "ts/app.ts": '''
import express, { Application } from "express";
class App { public app: Application;
  constructor(routes: Routes[]) { this.app = express(); this.init(routes); }
  private init(routes: Routes[]) { this.app.get("/direct", h); routes.forEach(route => { this.app.use("/", route.router); }); } }''',
        "ts/auth.route.ts": '''
import { Router } from "express";
class AuthRoute { public path = "/"; public router = Router();
  private init() { this.router.post(`${this.path}out`, authMiddleware, this.c.out); } }''',
        "go/cmd/api.go": '''package api
import ("github.com/gorilla/mux"; "x.test/m/service/user"; "x.test/m/service/cart")
func (s *APIServer) Run() {
	sub := mux.NewRouter().PathPrefix("/api/v1").Subrouter()
	userHandler := user.NewHandler(st)
	userHandler.RegisterRoutes(sub)
	cartHandler := cart.NewHandler(st)
	cartHandler.RegisterRoutes(sub)
}''',
        "go/service/user/r.go": '''package user
import "github.com/gorilla/mux"
func (h *Handler) RegisterRoutes(r *mux.Router) { r.HandleFunc("/users/{userID}", auth.WithJWTAuth(h.handleGet, h.store)).Methods(http.MethodGet) }''',
        "go/service/cart/r.go": '''package cart
import "github.com/gorilla/mux"
func (h *Handler) RegisterRoutes(r *mux.Router) { r.HandleFunc("/cart", h.add).Methods(http.MethodPost) }''',
        "restx.py": '''
from flask import Flask, Blueprint
from flask_restx import Api, Resource, Namespace
app = Flask(__name__)
bp = Blueprint("api", __name__, url_prefix="/rx")
api = Api(bp)
ns = api.namespace("todos")
cats = Namespace("cats")
api.add_namespace(cats, path="/kitties")
app.register_blueprint(bp)
@ns.route("/", "/list")
class Todos(Resource):
    @jwt_required()
    def post(self): ...
@cats.route("/<id>")
class Cat(Resource):
    def delete(self, id): ...
''',
        "bootstrap/app.php": '''<?php
return Application::configure()->withRouting(web: __DIR__."/../routes/web.php", apiPrefix: "rest",
  then: function () { Route::middleware("auth")->prefix("boss")->group(base_path("routes/boss.php")); })->create();''',
        "routes/boss.php": "<?php Route::delete('/purge', fn () => 1);", "routes/orphan.php": "<?php Route::group(['prefix' => 'o'], fn () => Route::post('/x', fn () => 1));",
        "routes/api.php": "<?php Route::get('/u', fn () => 1);",
    })
    t = table(r)
    assert {"GET /direct", "POST /out", "GET /api/v1/users/{userID}", "POST /api/v1/cart", "DELETE /rx/kitties/{id}", "DELETE /boss/purge", "POST /o/x", "GET /rest/u"} <= set(t)
    assert {k for k, v in t.items() if v.get("mounted") is False} == {"POST /out", "POST /o/x"}
    assert t["GET /api/v1/users/{userID}"]["handler"] == "h.handleGet" and guards(t["POST /rx/todos/"]) == ["@jwt_required()"] and guards(t["DELETE /boss/purge"]) == ["auth"]
    assert "mount of route.router" in [u["text"] for u in r.data["unresolved"]]


# ── seeds, limits and hostile trees ──────────────────────────────────────────

def test_openapi_round_trip(tmp_path):
    out = tmp_path / "spec.json"
    r = scan(tmp_path, FASTAPI, base_url="https://api.example.test/root/", openapi_out=str(out))
    doc = json.loads(out.read_text())
    assert doc == r.data["openapi"] and doc["servers"] == [{"url": "https://api.example.test/root"}]
    reqs = {f"{q.method} {q.url}": q for q in seeds.parse(out.read_text())}
    assert set(reqs) == {
        "GET https://api.example.test/root/", "GET https://api.example.test/root/api/items?q=test&limit=1", "POST https://api.example.test/root/api/items/",
        "PUT https://api.example.test/root/api/items/1", "DELETE https://api.example.test/root/api/items/1", "POST https://api.example.test/root/admin/reset-all"}
    assert json.loads(reqs["PUT https://api.example.test/root/api/items/1"].body) == {"name": "test", "price": 1}
    assert doc["paths"]["/api/items/{item_id}"]["put"]["security"] and "security" not in doc["paths"]["/api/items/{item_id}"]["delete"]


def test_openapi_works_with_apitest(tmp_path):
    from raven.active.tools import apitest
    r = scan(tmp_path, EXPRESS, base_url="http://127.0.0.1:9")
    api = apitest.Api(json.dumps(r.data["openapi"]))
    secured = {op.label for op in api.operations if op.authenticated}
    assert "PUT /v1/users/{id}" in secured and "DELETE /v1/users/{id}" not in secured and len(api.operations) == len(table(r))


def test_openapi_leaves_out_what_has_no_address(tmp_path):
    files = {"a.js": 'const r = require("express").Router(); r.get("/x/:orderId/:slug/:uuid", h); module.exports = r;'}
    out = tmp_path / "o.json"
    r = scan(tmp_path, files, openapi_out=str(out))
    assert r.data["openapi"]["paths"] == {} and "1 routes left out" in " ".join(r.lines) and "servers" not in r.data["openapi"]
    r = scan(tmp_path, files, openapi_out=str(out), unmounted=True)
    assert [q.url for q in seeds.parse(out.read_text(), base_url="https://h.test")] == ["https://h.test/x/1/test/00000000-0000-4000-8000-000000000001"]


@pytest.mark.parametrize("url", ["ftp://x", "https://u:p@h/", "https://h/?a=1", "h.test", "https://h/<x>"])
def test_bad_base_url(tmp_path, url):
    with pytest.raises(ValueError):
        scan(tmp_path, {"a.js": "1"}, base_url=url)


def test_only_filters_and_no_guard_means_no_leads(tmp_path):
    r = scan(tmp_path, EXPRESS, only=["/admin"])
    assert set(table(r)) == {"GET /admin/stats", "POST /admin/purge"} and not r.findings
    (tmp_path / "b").mkdir()
    r = scan(tmp_path / "b", {"a.js": 'const app = require("express")(); app.post("/x", h); app.get("/y", h);'})
    assert not r.findings and any("no guard was recognised in any express route" in line for line in r.lines)
    assert r.data["unguarded_writes"] == ["POST /x a.js:1"]


def test_tree_limits(tmp_path, monkeypatch):
    from raven.active.routes import tree
    outside = tmp_path / "secret.js"
    outside.write_text('const app = require("express")(); app.get("/outside", h);')
    top = tmp_path / "app"
    top.mkdir()
    os.symlink(outside, top / "link.js")
    os.symlink(tmp_path, top / "loop")
    (top / "big.js").write_text("//" + "x" * (tree.MAX_FILE_BYTES + 1))
    r = scan(tmp_path, {"a.js": 'const app = require("express")(); app.get("/in", h);'})
    assert set(table(r)) == {"GET /in"} and "1 files over" in " ".join(r.data["notes"])
    monkeypatch.setattr(tree, "MAX_FILES", 1)
    r = scan(tmp_path, {"b.js": 'const app = require("express")(); app.get("/second", h);'})
    assert set(table(r)) == {"GET /in"} and any("files not read" in n for n in r.data["notes"])
    monkeypatch.setattr(tree, "MAX_FILES", 10)
    monkeypatch.setattr(tree, "MAX_LEXED", 10)
    assert any("files not analysed" in n for n in scan(tmp_path, {}).data["notes"])


def test_bad_paths(tmp_path):
    for path in (str(tmp_path / "none"), str(tmp_path)):
        with pytest.raises(TreeError):
            tool.run(None, coerce_params(tool, {"path": path}))
    with pytest.raises(ValueError):
        coerce_params(tool, {})


def test_everything_reads_tests(tmp_path):
    files = {"tests/app.js": 'const app = require("express")(); app.get("/t", h);', "main.js": "1;"}
    assert not table(scan(tmp_path, files)) and set(table(scan(tmp_path, files, everything=True))) == {"GET /t"}


BROKEN = ['const app = express(); app.get("/x", (', "app.use(`${", "class {", "@Controller(", "@app.route(", "def f(:\n  @", "resources :x do\n resources", "Route::get(", "#[Route(", "r.GET(",
          "Router::new().route(", "[Route(", "urlpatterns = [path(", "}}}})))]]]", "\x00\ufeff\ud7ff", "", "'", "a.b.c.d(" * 50, "{" * 3000, "Router().use(" * 400, "app.use(a, b => " * 300]


@pytest.mark.parametrize("ext", ["js", "ts", "py", "rb", "php", "java", "kt", "cs", "go", "rs"])
def test_broken_code_does_not_crash(tmp_path, ext):
    heads = {"js": 'import express from "express"; const app = express();\n', "py": "from flask import Flask\napp = Flask(1)\nurlpatterns = []\n", "rb": "Rails.application.routes.draw do\n",
             "php": "<?php\nRoute::get('/a', 1);\n", "java": "@RestController class A {\n", "cs": "var app = WebApplication.CreateBuilder().Build();\n[ApiController] class A : ControllerBase {\n",
             "go": 'package a\nimport "github.com/gin-gonic/gin"\nfunc f(r *gin.Engine) {\n', "rs": "use axum::Router; use actix_web::web;\n"}
    head = heads.get({"ts": "js", "kt": "java"}.get(ext, ext))
    scan(tmp_path, {f"routes/web{i}.{ext}": head + text for i, text in enumerate(BROKEN)} | {f"routes/x{i}.{ext}": text for i, text in enumerate(BROKEN)})


@pytest.mark.parametrize("name,text", [
    ("a.js", 'const app = require("express")();\n' + 'app.get("/r/:id", auth, (req, res) => { res.json(req.query.q); });\n' * 9000),
    ("a.js", 'import express from "express";\n' + "const app = express();\n" * 20000),
    ("a.js", 'const app = require("express")(); app.use(' + "(" * 200000),
    ("a.ts", "@Controller('x') class A {" + "@Get(':id') m(@Param('id') id: number) { return 1; }\n" * 9000 + "}"),
    ("a.py", "from flask import Flask\napp = Flask(__name__)\n" + '@app.route("/x/<int:a>")\n@login_required\ndef f(a):\n    return request.args.get("q")\n' * 7000),
    ("a.py", "from fastapi import FastAPI\n" + "app = FastAPI()\n" * 20000),
    ("urls.py", "urlpatterns = [" + 'path("x/", v.a),\n' * 20000 + "]"),
    ("config/routes.rb", "Rails.application.routes.draw do\n" + "resources :a do\n" * 10000),
    ("config/routes.rb", "Rails.application.routes.draw do\n" + "get '/x', to: 'a#b'\n" * 15000 + "end"),
    ("routes/web.php", "<?php\n" + "Route::get('/x', [A::class, 'b'])->middleware('auth');\n" * 8000),
    ("A.java", "@RestController class A {" + '@GetMapping("/x") public String a(@RequestParam String q) { return ""; }\n' * 7000 + "}"),
    ("A.cs", "[ApiController][Route(\"x\")] class A : ControllerBase {" + '[HttpGet("{id}")] public int A1(int id) { return 1; }\n' * 7000 + "}"),
    ("a.go", 'package a\nimport "github.com/gin-gonic/gin"\nfunc f(r *gin.Engine) {\n' + 'r.GET("/x/:id", Auth(), h)\n' * 15000 + "}"),
    ("a.rs", "use axum::Router;\nfn a() -> Router { Router::new()" + '.route("/x", get(h))\n' * 15000 + "}"),
], ids=lambda v: v[:40].split("\n")[0] if len(v) < 40 else str(len(v)))
def test_large_files_are_linear(tmp_path, name, text):
    started = time.process_time()
    scan(tmp_path, {name: text})
    assert time.process_time() - started < 6, name


def test_mount_bomb_is_bounded(tmp_path):
    rows = ['const express = require("express"); const r0 = express();']
    rows += [f"const r{i} = express.Router(); r{i - 1}.use('/a', r{i}); r{i - 1}.use('/b', r{i});" for i in range(1, 40)]
    rows += ["r39.get('/x', h); r39.use(r1);"]
    r = scan(tmp_path, {"a.js": "\n".join(rows)})
    assert any("mount each other too often" in n for n in r.data["notes"])


def test_lexer_strings_comments_and_lines():
    s = Src("a", "a /* x\n */ 'b\\'c' // d\n`t${ f(`}`) }u`; /re\\/[/]x/g", "js")
    assert [(s.t[i], s.k[i], s.line(i)) for i in range(s.n)] == [("a", "i", 1), ("b'c", "s", 2), ("", "d", 3), (";", "p", 3), ("re\\/[/]x", "r", 3)]
    assert s.parts[2] == [("s", "t"), ("e", "f(`}`)"), ("s", "u")]
    for lang in LANGS:
        for bad in ("\\", '"', "'''", "/*", "${", "<<~A", "r#\"", "$\"{", "<?php <<<A", "%w["):
            assert Src("a", bad, lang).n >= 0
    rb = Src("a", "x do |a|\n y if z\n while q do w end\n def e = 1\nend", "rb")
    assert rb.t[rb.m[1]] == "end" and rb.m[1] == rb.n - 1


@pytest.mark.parametrize("name,kind", [
    ("requireAuth", "auth"), ("isAdmin", "role"), ("JWTMiddleware", "auth"), ("passport.authenticate", "auth"), ("get_current_user", "auth"), ("ensureLoggedIn", "auth"),
    ("login_required", "auth"), ("check_permissions", "role"), ("verifyToken", "auth"), ("apiKeyAuth", "auth"), ("authenticate_user!", "auth"), ("AllowAny", "public"),
    ("PermitAll", "public"), ("csrfProtection", "csrf"), ("authLimiter", "other"), ("validateBody", "other"), ("optionalAuth", "other"), ("verifyCsrfToken", "csrf"),
    ("get_db", "other"), ("author", "other"), ("loadUser", "other"), ("bodyParser.json", "other"), ("AuthorsController", "other"), ("redirectIfAuthenticated", "other")])
def test_guard_names(name, kind):
    assert kind_of(name) == kind


@pytest.mark.parametrize("path,style,want", [
    ("/a/:id(\\d+)/:b?", "colon", "/a/{id}/{b}"), ("/f/*", "colon", "/f/{wildcard}"), ("/f/*rest", "colon", "/f/{rest}"), ("/x{/:opt}", "colon", "/x/{opt}"),
    ("/<int:a>/<path:b>", "angle", "/{a}/{b}"), ("/<id>/<rest..>", "angle", "/{id}/{rest}"), ("/{id:[0-9]{3}}/{s?}", "brace", "/{id}/{s}"),
    ("/{*all}", "brace", "/{all}"), ("/{p...}", "brace", "/{p}"), ("/x/{$}", "brace", "/x/"), ("/{a}/{a}", "brace", "/{a}/{a2}"), ("/{a", "brace", "/{a}")])
def test_templates(path, style, want):
    assert template(path, style)[0] == want


@pytest.mark.parametrize("lang,body,want", [
    ("js", "if (!req.user) return res.status(401).end()", True), ("js", "await supabase.auth.getUser()", True), ("js", "const s = await getSession()", True),
    ("js", "await this.authService.register(dto)", False), ("js", "auth.createUser(x); jwt.sign(a)", False), ("js", "res.status(404)", False),
    ("py", "signals.oauth2_authorized.send(x)", False), ("py", "abort(403)", True), ("py", "raise PermissionDenied()", True), ("py", "user = get_user(id)", False),
    ("php", "<?php Gate::authorize('x');", True), ("php", "<?php $u = Auth::user();", True), ("java", "request.getSession(); list.add(1)", False),
    ("rb", "authorize @post", True), ("rb", "@author = 1", False), ("go", "w.WriteHeader(http.StatusForbidden)", True), ("go", "c.Query(a)", False)])
def test_checks_inside_a_handler(lang, body, want):
    s = Src("a", body, lang)
    assert bool(body_guards(s, 0, s.n)) is want


def test_command_line(tmp_path, monkeypatch, capsys):
    from raven.active import cli, registry
    monkeypatch.setattr(registry, "TOOL_MODULES", ("routes",))
    scan(tmp_path, FLASK)
    spec, report = tmp_path / "spec.json", tmp_path / "r.json"
    code = cli.main(["routes", str(tmp_path / "app"), "--base-url", "https://h.test", "--openapi-out", str(spec), "--json", str(report), "--only", "/api", "--only", "/admin"])
    out = capsys.readouterr().out
    assert code == 0 and "PUT    /api/users/{user_id}/email" in out and "tentative" in out and "/ping" not in out
    assert len(json.loads(report.read_text())["data"]["routes"]) == 7 and len(seeds.parse(spec.read_text())) == 7
    assert cli.main(["routes", str(tmp_path / "missing")]) == 2
