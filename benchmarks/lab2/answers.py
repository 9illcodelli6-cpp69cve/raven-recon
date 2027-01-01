"""The answer key of lab 2, in the form of lab 3: placeholders are ids of the run, n2101 is the number that stands for 2101."""
from __future__ import annotations

import secrets

from ..lab3.answers import G, J, Spot, Weakness, has, twice


def P(path, **f): return Spot("POST", path, form={"csrf": "{form}", **f})
def W(method, path, **j): return Spot(method, path, json=j, headers={"X-CSRF-Token": "{form}"})
def gql(query, **variables): return Spot("POST", "/graphql", json={"query": query, "variables": variables})
def foreign(**ids): return lambda s: s(facts={k: s.facts[v] for k, v in ids.items()}).status == 200


ORDER, INVOICE = "query Order($id:ID!){order(id:$id){id total status shippingAddress customerEmail}}", "query Inv($id:ID!){invoice(id:$id){id amount vatId}}"


def own_price(s): price = f"{secrets.randbelow(10 ** 6) / 100 + 50:.2f}"; s(form={"price": price}); return price in s.get("/cart").text
def marked(s): s(form={"text": "<i id=pw2>"}); page = s.get("/product/1").text; return "<i id=pw2>" in page.split("<h2>Questions")["question" in s.spot.path]
def becomes_staff(s): s(form={"role": "staff"}) if s.spot.form else s(json={"role": "staff"}); out = '"role": "staff"' in s.get("/api/account").text; s.app.send(W("PUT", "/api/account", role="customer")); return out


SAAS = [
    Weakness("project-idor", "idor", G("/api/projects/{n2101}"), G("/api/workspaces/{n3101}"), foreign(n2101="n2203", n3101="n3202")),
    Weakness("invoice-nested-idor", "idor", G("/api/projects/{n2101}/invoices/{n7001}"), G("/api/projects/{n2101}/tasks/{n8001}"), foreign(n7001="n7002", n8001="n8002"), note="own project, foreign invoice"),
    Weakness("invoice-export", "missing-auth", G("/api/invoices/export", month="2026-12"), G("/api/projects/export"), lambda s: s(anonymous=True).status == 200, also=("bfla", "idor", "excessive-data")),
    Weakness("admin-users", "bfla", G("/api/admin/users"), G("/api/admin/audit"), lambda s: s().status == 200, also=("idor", "excessive-data")),
    Weakness("file-idor", "idor", G("/api/files/{u6f1d}"), G("/api/documents/{u0c8e}"), foreign(u6f1d="ub2a9", u0c8e="ue47f"), note="the UUID is in /api/activity"),
    Weakness("report-body-idor", "idor", W("POST", "/api/reports/preview", account_id="{#n5001}"), W("POST", "/api/reports/summary", account_id="{#n5001}"), foreign(n5001="n5002"), "account_id"),
    Weakness("billing-header-idor", "idor", Spot("GET", "/api/billing", headers={"X-Tenant-Id": "{n501}"}), Spot("GET", "/api/usage", headers={"X-Tenant-Id": "{n501}"}), foreign(n501="n502"), "X-Tenant-Id"),
    Weakness("project-write-idor", "idor-write", W("PATCH", "/api/projects/{n2101}", notes="Margin 31 percent, do not share"), W("PATCH", "/api/workspaces/{n3101}", name="Acme main"), foreign(n2101="n2203", n3101="n3202"), also=("idor",)),
]
GRAPHQL = [
    Weakness("order-idor", "idor", gql(ORDER, id="{n5001}"), gql(INVOICE, id="{n9001}"), lambda s: '"id"' in s(facts={"n5001": s.facts["n5002"], "n9001": s.facts["n9002"]}).text, "id"),
    Weakness("customers-open", "missing-auth", gql("{recentCustomers{id name email}}"), gql("{customers{id name email}}"), lambda s: "@" in s(anonymous=True).text, also=("excessive-data",)),
    Weakness("login-aliases", "alias-batching", gql("mutation{login(email:\"x\",password:\"y\"){token}}"), None, lambda s: s(json={"query": "mutation{a:login(email:\"x\",password:\"1\"){token} b:login(email:\"x\",password:\"2\"){token}}"}).text.count("Invalid") == 2, also=("no-rate-limit",)),
    Weakness("suggestions", "introspection", gql("{products(first:1){id title}}"), None, lambda s: has(s, "Did you mean", json={"query": "{produkts{id}}"}), note="field names leak through 'Did you mean'"),
]
SHOP = [
    Weakness("review-stored-xss", "stored-xss", P("/product/1/review", text="Nice lamp", stars="5"), P("/product/1/question", text="Is it dimmable?"), marked, "text", ("xss",)),
    Weakness("coupon-race", "race", Spot("POST", "/cart/coupon", form={"csrf": "{form}", "code": "{coupon}"}, hold=True), Spot("POST", "/cart/giftcard", form={"csrf": "{form}", "code": "{gift}"}, hold=True), twice, "code"),
    Weakness("order-idor", "idor", G("/orders/{n9001}"), G("/returns/{n6001}"), foreign(n9001="n9002", n6001="n6002"), note="HTML"),
    Weakness("share-host", "host-header", G("/share", product="1"), G("/invite"), lambda s: has(s, "evil.invalid", headers={"X-Forwarded-Host": "evil.invalid"}), "X-Forwarded-Host", ("cache",)),
    Weakness("profile-role", "mass-assignment", P("/account/profile", display_name="Alice", bio="x"), P("/account/address", street="Lindenweg 4", city="Bonn"), becomes_staff, "role"),
    Weakness("account-role", "mass-assignment", W("PUT", "/api/account", display_name="Alice", phone="1"), W("PUT", "/api/settings", display_name="Alice", phone="1"), becomes_staff, "role"),
    Weakness("cart-price", "business-logic", P("/cart/add", product_id="1", price="40.00", qty="1"), P("/cart/add-bundle", product_id="1", price="40.00", qty="1"), own_price, "price"),
    Weakness("reset-token", "token-leak", J("POST", "/api/password/forgot", email="{email}"), J("POST", "/api/newsletter", email="{email}"), lambda s: has(s, "reset_token"), also=("secret",)),
    Weakness("reset-mail-host", "host-header", Spot("POST", "/forgot", form={"email": "{email}"}), None, None, "Host", note="only the mail shows it: no scanner without the mailbox can prove it"),
]
SPA = [
    Weakness("old-user-api", "missing-auth", G("/api/v1/users/{n71}"), G("/api/v2/users/{n71}"), lambda s: s(anonymous=True).status == 200, also=("old-version", "idor", "excessive-data")),
    Weakness("debug-vars", "missing-auth", G("/api/internal/debug/vars"), G("/api/v2/admin/feature-flags"), lambda s: has(s, "postgres://"), also=("secret", "info-leak", "exposed-file"), note="database password, no login"),
    Weakness("orders-debug", "hidden-param", G("/api/v2/orders", status="all"), G("/api/v2/reports/monthly"), lambda s: has(s, "took_ms", query={"debug": "1"}), "debug", ("info-leak",)),
    Weakness("orders-user-id", "idor", G("/api/v2/orders", status="all"), None, lambda s: str(s.facts["n303"]) in s(query={"user_id": str(s.facts["n72"])}).text, "user_id", ("identity-override",), note="a parameter nobody documents overrides the session"),
    Weakness("map-token", "secret", G("/assets/index-C4f9a1b2.js.map"), None, lambda s: has(s, "nmb_int_"), also=("source-map",)),
]
KEY = {"saas": SAAS, "graphql": GRAPHQL, "shop": SHOP, "spa": SPA}
SAFE = {
    "saas": [G(p) for p in ("/dashboard", "/login", "/static/app.js", "/openapi.json", "/api/plans", "/api/me", "/api/projects", "/api/projects/{n2101}/invoices", "/api/projects/{n2101}/tasks", "/api/activity", "/api/templates/41", "/api/templates/42", "/api/announcements/9")],
    "graphql": [G("/"), G("/bundle.js"), gql("query Me{me{id name email}}"), gql("query P($id:ID!){product(id:$id){id title price}}", id="1")],
    "shop": [G("/"), G("/login"), G("/search", q="lamp"), G("/product/1"), G("/product/2"), G("/account"), G("/api/account"), G("/cart"), G("/orders"), G("/forgot")],
    "spa": [G("/"), G("/orders"), G("/assets/index-C4f9a1b2.js"), G("/assets/vendor-9Dk2.js"), G("/api/v2/profile"), G("/api/v2/orders/{n301}")],
}
