import base64
import json
import re
import time

import pytest

from raven.active.http import Req, StopScan
from raven.active.session import coerce_params
from raven.active.tools import authz
from raven.active.tools.authz import (look, object_ids, random_id, run_matrix, strip_credentials, substitute)

from .lab import Lab

A, B = "tok-alice-9f8e7d6c5b4a", "tok-bobby-1a2b3c4d5e6f"
DOC_A, DOC_B = "3f2504e0-4f89-41d3-9a0c-0305e82c3301", "7c9e6679-7425-40de-944b-e07fc1f90ae7"
USERS = {
    A: {"id": 101, "email": "alice@mail-lab.io", "name": "Alice Cohen", "phone": "+972501234567"},
    B: {"id": 202, "email": "bob@mail-lab.io", "name": "Bob Levi", "phone": "+972527654321"},
}
ORDERS = {"1001": (101, 1200.5), "1002": (101, 310.25), "2002": (202, 75.9)}
DOCS = {DOC_A: (101, "Q3 draft budget plan"), DOC_B: (202, "Holiday list 2026")}


def js(doc, status=200, **headers):
    return status, {"Content-Type": "application/json", **headers}, json.dumps(doc)


NO, GONE = js({"error": "unauthorized"}, 401), js({"error": "not found"}, 404)


def user(r):
    return USERS.get(r.headers.get("authorization", "").removeprefix("Bearer "))


def authed(fn):
    """Route that needs a session: ``fn(request, user, last path segment)``."""
    return lambda r: fn(r, user(r), r.path.rstrip("/").rsplit("/", 1)[-1]) if user(r) else NO


def order(oid):
    uid, total = ORDERS[oid]
    return {"id": int(oid), "customer_id": uid, "total": total, "email": next(u["email"] for u in USERS.values() if u["id"] == uid),
            "generated_at": time.time_ns()}


def me(r, u, _):
    return js({"user": {**u, "plan": "free", "city": "New Haifa"}, "request_id": str(time.time_ns())})


def own_orders(r, u, _):
    return js({"items": [order(o) for o, (uid, _) in ORDERS.items() if uid == u["id"]], "total": 2})


def vulnerable_order(r, u, oid):
    return js(order(oid)) if oid in ORDERS else GONE


def fixed_order(r, u, oid):
    return js(order(oid)) if oid in ORDERS and ORDERS[oid][0] == u["id"] else GONE


def soft_denied(r, u, oid):
    if oid in ORDERS and ORDERS[oid][0] == u["id"]:
        return js(order(oid))
    return js({"success": False, "message": "You are not allowed to see this order", "data": None, "request_id": "zz91-22"})


BASE = {"/api/me": authed(me), "/api/orders": authed(own_orders)}


def go(routes, paths, *, allow=("safe",), identities=None, budget=5000, headers=None, **kw):
    lab = Lab({**BASE, **routes})
    reqs = [p if isinstance(p, Req) else Req(lab.url(p)) for p in paths]
    reqs = [r.with_(url=lab.base + r.url) if r.url.startswith("/") else r for r in reqs]
    ids = {"bob": {"Authorization": "Bearer " + B}} if identities is None else identities
    with lab.session(headers=headers or {"Authorization": "Bearer " + A}, identities=ids, allow=allow, budget=budget) as s:
        return run_matrix(s, reqs, **kw), lab


def verdicts(result, path):
    row = next(r for r in result.data["matrix"] if path in r["url"])
    return {k: v["verdict"] for k, v in row["cells"].items()}


def ids(result):
    return [(f.check_id, f.confidence) for f in result.findings]


# ── BOLA by identity swap ────────────────────────────────────────────────────

def test_bola_numeric_id_confirmed_from_capture_alone():
    res, lab = go({"/api/orders/*": authed(vulnerable_order)}, ["/api/me", "/api/orders", "/api/orders/1001", "/api/orders/1002"])
    assert ids(res) == [("authz.bola", "confirmed")]
    f = res.findings[0]
    assert f.url.endswith("/api/orders/1001") and f.severity == "high" and f.cwe == "CWE-639"
    assert {"collection", "marker"} <= set(f.detail["links"]) and "status 404" in f.evidence
    assert verdicts(res, "/api/orders/1001") == {"owner": "content", "anonymous": "denied", "bob": "exposed"}
    assert len(lab.hits) == 4 * 3 + 2            # 1002 is the same family, never replayed
    assert "1 finding(s)" in res.lines[-1]
    json.dumps(res.to_dict())


def test_only_known_ids_are_requested():
    res, lab = go({"/api/orders/*": authed(vulnerable_order)}, ["/api/me", "/api/orders/1001"], other_ids=["2002"])
    asked = {h.path.rsplit("/", 1)[-1] for h in lab.hits if h.path.startswith("/api/orders/")}
    controls = asked - {"1001", "2002"}
    assert len(controls) == 1 and int(controls.pop()) >= 2_000_000_000


@pytest.mark.parametrize("handler,verdict", [(fixed_order, "denied"), (soft_denied, "soft-denied")])
def test_enforced_endpoints_are_not_findings(handler, verdict):
    res, _ = go({"/api/orders/*": authed(handler)}, ["/api/me", "/api/orders", "/api/orders/1001"],
                owner_ids=["101", "1001"], other_ids=["202", "2002"])
    assert not res.findings
    assert verdicts(res, "/orders/1001") == {"owner": "content", "anonymous": "denied", "bob": verdict, "swap": verdict}


def test_guid_needs_an_owner_link():
    def doc(r, u, did):
        return js({"id": did, "title": DOCS[did][1], "body": "line one of it", "owner_id": DOCS[did][0]}) if did in DOCS else GONE
    path = f"/api/docs/{DOC_A}"
    res, _ = go({"/api/docs/*": authed(doc)}, ["/api/me", path])
    assert ids(res) == [("authz.bola", "tentative")] and res.findings[0].severity == "low"   # no private field recognised
    assert "not guessable" in res.findings[0].description

    def bare(r, u, did):
        return js({"id": did, "title": DOCS[did][1], "amount": 4410.75}) if did in DOCS else GONE
    res, _ = go({"/api/docs/*": authed(bare)}, ["/api/me", path])
    assert not res.findings and verdicts(res, "/docs/")["bob"] == "same-content" and res.data["review"]
    res, _ = go({"/api/docs/*": authed(bare)}, ["/api/me", path], owner_ids=[DOC_A])
    assert ids(res) == [("authz.bola", "confirmed")]


def test_id_in_query_json_body_graphql_and_header():
    def find(oid):
        return js(order(oid)) if oid in ORDERS else GONE
    gql = {"query": 'query O { order(id: "1001") { id total } }'}
    routes = {
        "/q": authed(lambda r, u, _: find(r.query.get("order_id"))),
        "/h": authed(lambda r, u, _: find(r.headers.get("x-order-id"))),
        "/graphql": authed(lambda r, u, _: js({"data": {"order": order("1001")}}) if '"1001"' in r.json["query"]
                           else js({"data": {"order": None}, "errors": [{"message": "no such order"}]})),
    }
    res, lab = go(routes, ["/api/me", "/q?order_id=1001&tab=2", Req("/h", headers={"X-Order-Id": "1001"}),
                           Req("/graphql", "POST", {"Content-Type": "application/json"}, json.dumps(gql))], owner_ids=["1001"])
    assert ids(res) == [("authz.bola", "confirmed")] * 3
    assert [f.param for f in res.findings] == ["query:order_id", "header:X-Order-Id", "graphql:id"]


def test_html_page():
    def page(r, u, oid):
        nav = f"<nav>Signed in as {u['email']}</nav><p>Contact help@shop-lab.io for any help</p>"
        if oid not in ORDERS:
            return 200, {"Content-Type": "text/html"}, nav + "<h1>No such order here</h1>"
        o = order(oid)
        return 200, {"Content-Type": "text/html"}, nav + f"<h1>Order number {oid}</h1><td>{o['email']}</td><td>{o['total']} USD</td>"
    res, _ = go({"/orders/*": authed(page)}, ["/api/me", "/orders/1001"])
    assert ids(res) == [("authz.bola", "confirmed")]

    def fixed(r, u, oid):
        return page(r, u, oid if oid in ORDERS and ORDERS[oid][0] == u["id"] else "0")
    res, _ = go({"/orders/*": authed(fixed)}, ["/api/me", "/orders/1001"], owner_ids=["1001"])
    assert not res.findings


# ── what must not be reported ────────────────────────────────────────────────

def test_self_list_shared_and_ignored_id_endpoints():
    product = {"id": 553, "title": "Red shoes size 42", "price": 199.95, "seller": {"id": 101, "email": "alice@mail-lab.io"}}
    routes = {
        "/api/products/*": lambda r: js(product) if r.path.endswith("/553") else GONE,          # public
        "/api/help/*": authed(lambda r, u, _: js({"text": "Opening hours are 9 to 17", "phone": "+97231112222"})),
        "/api/users/*": authed(lambda r, u, _: me(r, u, _)),                                     # ignores the id
        "/api/empty": authed(lambda r, u, _: js({"items": [order("1001")] if u["id"] == 101 else [], "total": 0})),
    }
    res, _ = go(routes, ["/api/me", "/api/orders", "/api/products/553", "/api/help/77", "/api/users/101", "/api/empty"],
                owner_ids=["101"], other_ids=["202"])
    assert not res.findings, [f.evidence for f in res.findings]
    assert verdicts(res, "/api/me")["bob"] == verdicts(res, "/api/orders")["bob"] == "own-data"
    assert verdicts(res, "/products/") == {"owner": "content", "anonymous": "public", "bob": "public"}
    assert verdicts(res, "/help/")["bob"] == "same-content"
    assert verdicts(res, "/api/empty")["bob"] == "empty"


def test_reduced_profile_is_enforcement_and_author_is_not_owner():
    def profile(r, u, uid):
        who = next((x for x in USERS.values() if str(x["id"]) == uid), None)
        return GONE if not who else js(who if who["id"] == u["id"] else {"id": who["id"], "name": who["name"], "public": True})

    def post(r, u, pid):
        return js({"id": 9, "text": "A long public post number 9", "author": {"id": 101, "username": "alice_c77"}}) if pid == "9" else GONE
    res, _ = go({"/api/users/*": authed(profile), "/api/posts/*": authed(post)},
                ["/api/me", "/api/users/101", "/api/posts/9"], owner_ids=["101"])
    assert not res.findings, [f.evidence for f in res.findings]
    assert verdicts(res, "/users/")["bob"] == "reduced-view" and verdicts(res, "/posts/")["bob"] == "same-content"


def test_control_that_returns_the_same_object_kills_the_finding():
    res, _ = go({"/api/orders/*": authed(lambda r, u, oid: js(order("1001")))}, ["/api/me", "/api/orders/1001"])
    assert not res.findings and verdicts(res, "/orders/1001")["bob"] == "not-specific"


def test_cached_copy_during_id_swap_is_not_bola():
    cache = {}

    def cached(r):
        """Only answers for Bob's order are cached, as after his own visit."""
        if r.raw_path in cache:
            return js(cache[r.raw_path], **{"CF-Cache-Status": "HIT"})
        out = authed(fixed_order)(r)
        if out[0] == 200 and r.path.endswith("/2002"):
            cache[r.raw_path] = json.loads(out[2])
        return out
    res, _ = go({"/api/orders/*": cached}, ["/api/me", "/api/orders/1001"], other_ids=["2002"])
    assert not res.findings


def test_object_listed_for_both_accounts_is_shared_on_purpose():
    lists = {101: ("1001", "1002"), 202: ("1001", "2002")}
    team = authed(lambda r, u, _: js({"items": [order(o) for o in lists[u["id"]]]}))
    members = authed(lambda r, u, oid: js(order(oid)) if oid in lists[u["id"]] else GONE)
    res, _ = go({"/api/orders": team, "/api/orders/*": members}, ["/api/me", "/api/orders", "/api/orders/1001"])
    assert verdicts(res, "/orders/1001")["bob"] == "shared" and verdicts(res, "/orders/1001")["swap"] == "denied"
    assert all(f.confidence == "tentative" for f in res.findings)          # only the list itself is worth a look
    # Without any check A also gets order 2002, which only Bob's list shows: that is a finding, the shared one is not.
    res, _ = go({"/api/orders": team, "/api/orders/*": authed(vulnerable_order)}, ["/api/me", "/api/orders", "/api/orders/1001"])
    assert verdicts(res, "/orders/1001")["bob"] == "shared"
    assert [f.url.rsplit("/", 1)[-1] for f in res.findings if f.confidence != "tentative"] == ["2002"]


def test_personal_recommendations_and_coincidental_ids():
    def feed(r, u, _):
        mine = [553, 554] if u["id"] == 101 else [881, 882]
        return js({"items": [{"id": i, "title": f"Running shoes model {i}"} for i in mine]})
    routes = {
        "/api/feed": authed(feed),
        "/api/goods/*": authed(lambda r, u, i: js({"id": int(i), "title": f"Running shoes model {i}", "price": 1999.95}) if i in "553 101" else GONE),
        "/api/places/*": lambda r: js({"id": 101, "name": "Harbour Cafe 101", "phone": "+97231112222", "address": "5 Port Street"})
        if r.path.endswith("/101") else GONE,
        "/api/comments/*": lambda r: js({"id": 31, "user_id": 101, "text": "Great shoes, ran 42 km"}) if r.path.endswith("/31") else GONE,
    }
    res, _ = go(routes, ["/api/me", "/api/feed", "/api/goods/553", "/api/places/101", "/api/comments/31"], owner_ids=["101"])
    assert not res.findings, [f.evidence for f in res.findings]
    assert verdicts(res, "/places/")["anonymous"] == verdicts(res, "/comments/")["anonymous"] == "public"


def test_list_that_leaks_every_order():
    everything = authed(lambda r, u, _: js({"items": [order(o) for o in ORDERS]}))
    res, _ = go({"/api/export": everything}, ["/api/me", "/api/export"])
    assert ids(res) == [("authz.bola", "tentative")] and "shared directory" in res.findings[0].description


def test_unstable_answer_is_not_reported():
    seen = []

    def once(r, u, oid):
        if u["id"] == 202:
            seen.append(oid)
            if len(seen) > 1:
                return GONE
        return vulnerable_order(r, u, oid)
    res, _ = go({"/api/orders/*": authed(once)}, ["/api/me", "/api/orders/1001"])
    assert not res.findings and verdicts(res, "/orders/1001")["bob"] == "unstable"


def test_shared_cache_copy_is_not_bola():
    cache = {}

    def cached(r):
        if r.raw_path in cache:
            return js(cache[r.raw_path], **{"X-Cache": "HIT", "Age": "3"})
        out = authed(fixed_order)(r)
        if out[0] == 200:
            cache[r.raw_path] = json.loads(out[2])
        return out
    res, _ = go({"/api/orders/*": cached}, ["/api/me", "/api/orders/1001"])
    assert not res.findings and verdicts(res, "/orders/1001") == {"owner": "content", "anonymous": "cached-copy", "bob": "cached-copy"}
    assert "cache deception" in res.data["review"][0]["why"]


def test_same_account_twice_and_expired_session():
    lab_routes = {"/api/orders/*": authed(vulnerable_order)}
    res, _ = go(lab_routes, ["/api/me", "/api/orders/1001"], identities={"twin": {"Authorization": "Bearer " + A}}, owner_ids=["1001"])
    assert not res.findings and "twin" in res.data["warnings"][0] and "same" in res.data["warnings"][0]
    res, _ = go(lab_routes, ["/api/me", "/api/orders/1001"], identities={"old": {"Authorization": "Bearer dead"}})
    assert not res.findings and any("expired" in w for w in res.data["warnings"])
    res, lab = go(lab_routes, ["/api/me", "/api/orders/1001"], headers={"Authorization": "Bearer dead"})
    assert any("renew its session" in w for w in res.data["warnings"]) and len(lab.hits) == 2


def test_same_account_by_jwt_subject():
    def jwt(sub, n):
        enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
        return f"{enc({'alg': 'HS256'})}.{enc({'sub': sub, 'n': n})}.c2ln{n}"
    res, _ = go({"/x/*": lambda r: js({"id": 5, "email": "alice@mail-lab.io"}) if "authorization" in r.headers else NO}, ["/x/1001"],
                headers={"Authorization": "Bearer " + jwt("u-7781", 1)}, owner_ids=["1001"],
                identities={"twin": {"Authorization": "Bearer " + jwt("u-7781", 2)}})
    assert not res.findings and "token names the same account" in res.data["warnings"][0]


def test_same_workspace_lowers_confidence():
    def team_me(r, u, _):
        return js({**u, "org": {"id": 77, "name": "Lab Works Ltd"}})
    res, _ = go({"/api/me": authed(team_me), "/api/orders/*": authed(vulnerable_order)}, ["/api/me", "/api/orders/1001"])
    assert ids(res) == [("authz.bola", "tentative")] and "same organisation" in res.findings[0].description


# ── missing authentication, BFLA ─────────────────────────────────────────────

def test_unauthenticated_object():
    res, lab = go({"/api/orders/*": lambda r: vulnerable_order(r, None, r.path.rsplit("/", 1)[-1])}, ["/api/me", "/api/orders/1001"])
    assert ids(res) == [("authz.unauthenticated", "confirmed")] and res.findings[0].severity == "high"
    assert verdicts(res, "/orders/1001") == {"owner": "content", "anonymous": "exposed", "bob": "exposed"}


@pytest.mark.parametrize("name", ["pin", "accessCode", "booking-code"])
@pytest.mark.parametrize("checked", [True, False, "unless missing"])
def test_a_secret_in_the_address_is_a_sign_in(name, checked):
    """A booking shown to whoever knows its PIN is no hole; one that is shown with any PIN is."""
    wrong = []

    def ticket(r):
        if checked and r.query.get(name, "" if checked is True else "4821") != "4821":
            wrong.append(r.query.get(name))
            return js({"error": "no such ticket"}, 404)
        return vulnerable_order(r, None, r.query.get("order_id", ""))
    res, _ = go({"/api/ticket": ticket}, ["/api/me", f"/api/ticket?order_id=1001&{name}=4821"])
    found = [f for f in res.findings if f.check_id == "authz.unauthenticated"]
    assert bool(found) == (checked is not True)
    if checked is True:
        assert verdicts(res, "/ticket")["anonymous"] == "capability-url" and len(wrong) == 2 and wrong[1] is None and re.fullmatch(r"[0-9]{4}", wrong[0])


def test_ordinary_codes_are_no_secret():
    from raven.active.tools.authz import _known_secrets
    from raven.active.http import Req
    assert not _known_secrets(Req("http://x.test/a?country_code=de&code=7&key=name&spin=1&pinned=1&tokens=4&sort_key=id"))


def test_admin_function():
    boss = "tok-admin-77aa88bb99cc"
    people = {**USERS, boss: {"id": 1, "email": "root@mail-lab.io", "name": "Root Admin", "phone": "+972500000001"}}
    who = lambda r: people.get(r.headers.get("authorization", "").removeprefix("Bearer "))

    def site(check):
        return lambda r: NO if not who(r) else js({"error": "forbidden"}, 403) if check and who(r)["id"] != 1 \
            else js({"users": list(people.values())})
    opts = dict(headers={"Authorization": "Bearer " + boss}, identities={"user": {"Authorization": "Bearer " + B}})
    paths = ["/api/me", "/api/admin/users"]
    my = {"/api/me": lambda r: js(who(r)) if who(r) else NO}
    res, _ = go({**my, "/api/admin/users": site(False)}, paths, **opts)
    assert ids(res) == [("authz.bfla", "confirmed")] and res.findings[0].severity == "high"
    res, _ = go({**my, "/api/admin/users": site(True)}, paths, **opts)
    assert not res.findings and verdicts(res, "/admin/")["user"] == "denied"
    page = lambda r: (200, {"Content-Type": "text/html"}, "<title>Admin sign in</title><input type='password'><p>Lab Works Ltd 2026</p>")
    res, _ = go({**my, "/admin": page}, ["/api/me", "/admin"], **opts)
    assert not res.findings


# ── credentials ──────────────────────────────────────────────────────────────

def test_every_credential_is_removed_from_replays_and_reports():
    def leaky(r):
        """Fixed endpoint that accepts A's credential from any place: a sloppy replay looks like BOLA."""
        sent = [r.headers.get("authorization"), r.cookies.get("sid"), r.headers.get("x-shop-session"), r.query.get("access_token"),
                r.headers.get("x-device")]
        uid = 101 if any(s and A in s for s in sent) else 202 if any(s and B in s for s in sent) else 0
        return NO if not uid else js(order("1001")) if uid == 101 and r.path.endswith("1001") else GONE
    req = Req(f"/api/orders/1001?access_token={A}&view=full", headers={
        "Authorization": "Bearer " + A, "Cookie": f"sid={A}", "X-Shop-Session": A, "X-CSRF-Token": A, "X-Device": A * 2,
        "Referer": f"http://127.0.0.1/?token={A}", "Accept": "application/json", "If-None-Match": "zz"})
    res, lab = go({"/api/orders/*": leaky}, ["/api/me", req], owner_ids=["1001"])
    assert not res.findings and verdicts(res, "/orders/1001")["bob"] == "denied"
    others = [h for h in lab.hits if h.path.startswith("/api/orders/") and h.headers.get("authorization") != "Bearer " + A]
    assert others and not any(A in json.dumps([h.headers, h.raw_path, h.body]) for h in others)
    assert all(h.headers["accept"] == "application/json" and h.query["view"] == "full" for h in others)
    res, _ = go({"/api/orders/*": lambda r: vulnerable_order(r, 0, r.path.rsplit("/", 1)[-1]) if "x-shop-session" in r.headers else NO},
                [req], owner_ids=["1001"], identities={"bob": {"X-Shop-Session": B}})
    assert ids(res) == [("authz.bola", "firm")]                      # one endpoint: nothing tells A and B apart
    text = json.dumps(res.to_dict()) + "\n".join(res.lines)
    assert A not in text and B not in text and "alice@mail-lab.io" not in text


def test_strip_body_tokens():
    r = strip_credentials(Req("http://x.test/a;jsessionid=AB12?sig=zz&q=1", "POST", {"Content-Type": "application/json"},
                              '{"csrf_token":"x","user":{"password":"p","city":"Haifa"}}'))
    assert r.url == "http://x.test/a?q=1" and json.loads(r.body) == {"user": {"city": "Haifa"}}
    f = strip_credentials(Req("http://x.test/", "POST", {"Content-Type": "application/x-www-form-urlencoded"}, "a=1&_csrf=zz&b=%20"))
    assert f.body == "a=1&b=%20"


# ── object-id swap ───────────────────────────────────────────────────────────

def test_swap_finds_what_identity_replay_cannot():
    def premium(r, u, oid):
        """Bob may read his own only; Alice's role skips the ownership check."""
        if oid not in ORDERS or (u["id"] == 202 and ORDERS[oid][0] != 202):
            return GONE
        return js(order(oid))
    paths = ["/api/me", "/api/orders/1001"]
    res, lab = go({"/api/orders/*": authed(premium)}, paths, other_ids=["202", "2002"])
    assert ids(res) == [("authz.bola", "confirmed")]
    f = res.findings[0]
    assert f.detail["attacker"] == "owner" and f.detail["victim"] == "bob" and f.url.endswith("/2002")
    assert verdicts(res, "/orders/1001")["bob"] == "denied" and len(lab.hits) <= 20


def test_swap_changes_both_ids_of_a_nested_path():
    def nested(r, u, oid):
        uid = r.path.split("/")[3]
        return js(order(oid)) if oid in ORDERS and str(ORDERS[oid][0]) == uid and (u["id"] == 101 or str(u["id"]) == uid) else GONE
    res, _ = go({"/api/users/*": authed(nested)}, ["/api/me", "/api/users/101/orders/1001"], owner_ids=["101"], other_ids=["202", "2002"])
    assert ids(res) == [("authz.bola", "confirmed")] and res.findings[0].url.endswith("/api/users/202/orders/2002")


# ── writes, variants ─────────────────────────────────────────────────────────

def _write_lab(check):
    def put(r, u, oid):
        if oid not in ORDERS or (check and ORDERS[oid][0] != u["id"]):
            return GONE
        return js({"ok": True, "id": int(oid), "note": r.json["note"]})
    return {"/api/orders/*": authed(lambda r, u, oid: put(r, u, oid) if r.method == "PUT" else fixed_order(r, u, oid))}


def test_writes_need_both_switches_and_a_known_object():
    put = Req("/api/orders/1001", "PUT", {"Content-Type": "application/json"}, '{"note":"ring twice"}')
    delete = Req("/api/orders/1002", "DELETE")
    other = Req("/api/me", "POST", {"Content-Type": "application/json"}, '{"name":"Al"}')
    paths = ["/api/me", "/api/orders", put, delete, other, "/logout", "/api/orders/1001/cancel"]
    for kw in ({}, {"include_writes": True}):
        res, lab = go(_write_lab(False), paths, **kw)
        assert not res.findings and {h.method for h in lab.hits} == {"GET"} and not any("logout" in h.path for h in lab.hits)
        assert sum("may change data" in s for s in res.data["skipped"]) == 3
    res, lab = go(_write_lab(False), paths, include_writes=True, allow=("safe", "state_changing"))
    assert ids(res) == [("authz.bola", "firm")] and res.findings[0].method == "PUT" and res.findings[0].severity == "high"
    assert "DELETE" not in {h.method for h in lab.hits} and not any(h.method == "POST" for h in lab.hits)
    res, _ = go(_write_lab(True), paths, include_writes=True, allow=("safe", "state_changing"))
    assert not res.findings


def test_write_is_not_sent_when_a_random_object_is_accepted():
    put = Req("/api/orders/1001", "PUT", {"Content-Type": "application/json"}, '{"note":"ring twice"}')
    res, lab = go({"/api/orders/*": authed(lambda r, u, oid: js({"ok": True, "id": 1}))}, ["/api/me", "/api/orders", put],
                  include_writes=True, allow=("safe", "state_changing"))
    assert not res.findings
    assert not [h for h in lab.hits if h.method == "PUT" and h.path.endswith("/1001") and B in h.headers.get("authorization", "")]


def test_variants_find_the_forgotten_version():
    routes = {"/api/v2/orders/*": authed(fixed_order), "/api/v1/orders/*": authed(vulnerable_order)}
    paths = ["/api/me", "/api/v2/orders/1001"]
    res, _ = go(routes, paths, owner_ids=["1001"])
    assert not res.findings
    res, _ = go(routes, paths, owner_ids=["1001"], variants=True)
    assert ids(res) == [("authz.bola", "confirmed")] and "/api/v1/" in res.findings[0].url


# ── limits and plumbing ──────────────────────────────────────────────────────

def test_limits_scope_and_stop():
    routes = {"/api/orders/*": authed(vulnerable_order)}
    res, lab = go(routes, ["/api/me", "/api/orders", "/api/orders/1001", "http://elsewhere.test/a/1", "/app.js"], max_requests=6)
    assert len(lab.hits) == 6 == res.data["requests_sent"] and any("limit" in w for w in res.data["warnings"])
    assert any("out of scope" in s for s in res.data["skipped"])
    lab = Lab({**BASE, **routes})
    with lab.session(headers={"Authorization": "Bearer " + A}) as s:
        s.client.stop.set()
        with pytest.raises(StopScan):
            run_matrix(s, [Req(lab.url("/api/me"))])


def test_run_reads_a_har_and_needs_no_identity_for_missing_auth():
    lab = Lab({**BASE, "/api/orders/*": lambda r: vulnerable_order(r, None, r.path.rsplit("/", 1)[-1])})
    entry = lambda p: {"request": {"method": "GET", "url": lab.url(p), "headers": [{"name": "Authorization", "value": "Bearer " + A}]},
                       "response": {"status": 200}}
    har = json.dumps({"log": {"version": "1.2", "entries": [entry("/api/orders"), entry("/api/orders/1001")]}})
    with lab.session() as s:
        res = authz.run(s, coerce_params(authz, {"requests": har, "owner_ids": "101\n"}))
    assert ids(res) == [("authz.unauthenticated", "confirmed")] and any("no second account" in w for w in res.data["warnings"])
    with pytest.raises(ValueError):
        authz.run(None, coerce_params(authz, {"requests": "nothing here"}))


def test_ids_are_found_replaced_and_keep_their_type():
    r = Req("http://x.test/v2/users/101/files/77.pdf?page=2&org_id=55&q=a%20b", "POST", {"Content-Type": "application/json"},
            '{"user_id": 101, "tags": ["new"], "count": 3, "ok": true}')
    assert [(s.kind, s.name, s.value) for s in object_ids(r)] == [
        ("path", "users", "101"), ("path", "files", "77"), ("query", "org_id", "55"), ("json", "user_id", "101")]
    new = substitute(r, {"101": "202"})
    assert new.url == "http://x.test/v2/users/202/files/77.pdf?page=2&org_id=55&q=a%20b"
    assert json.loads(new.body) == {"user_id": 202, "tags": ["new"], "count": 3, "ok": True}
    for value in ("7", "3f2504e0-4f89-41d3-9a0c-0305e82c3301", "507f1f77bcf86cd799439011", "ord_12345", "a@b.io", "cus_Nf9Kd72LsP"):
        new = random_id(value)
        assert new != value and authz.id_kind(new) == authz.id_kind(value)


@pytest.mark.parametrize("status,ctype,body,kind", [
    (200, "application/json", '{"items":[],"total":0,"page":1}', "empty"),
    (200, "application/json", "null", "empty"),
    (200, "application/json", '{"status":"error","code":403,"message":"Forbidden"}', "soft-denied"),
    (200, "application/json", '{"data":{"order":null},"errors":[{"message":"x","path":["order"]}]}', "soft-denied"),
    (200, "application/json", '{"error":null,"data":{"email":"a@mail-lab.io"}}', "content"),
    (200, "application/json", '{"error":"partial","data":{"email":"a@mail-lab.io"}}', "content"),
    (200, "text/html", "<h1>Access denied</h1>", "soft-denied"),
    (200, "text/html", "<title>Log in</title><input type=password>", "login"),
    (204, "", "", "empty"), (403, "text/html", "no", "denied"), (500, "", "x", "error"), (429, "", "x", "error"),
])
def test_answers_are_classified_by_what_they_say(status, ctype, body, kind):
    from raven.active.http import Resp
    assert look(Resp(True, status, {"content-type": ctype}, body)).kind == kind


def test_login_redirect():
    from raven.active.http import Resp
    assert look(Resp(True, 302, {"location": "https://x.test/login?next=/a"}, "")).kind == "login"
    assert look(Resp(True, 302, {"location": "/home"}, "")).kind == "redirect"
