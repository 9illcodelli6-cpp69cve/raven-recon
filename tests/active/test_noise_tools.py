"""Realistic, awkward servers that once made a tool report something wrong (or miss something real)."""
import json
import random
import time

import pytest

from raven.active.cli import main
from raven.active.http import Req, StopScan
from raven.active.tools.authz import is_read, run_matrix, strip_credentials

from .lab import Lab

A, B = "tok-alice-9f8e7d6c5b4a", "tok-bobby-1a2b3c4d5e6f"
ALICE = {"id": 4101, "email": "alice@mail-lab.io", "name": "Alice Cohen", "phone": "+972501234567"}
BOB = {"id": 4202, "email": "bob@mail-lab.io", "name": "Bob Levi", "phone": "+972527654321"}
DOC = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
IBAN = "IL620108000000099999999"
OWNER_OF = {"1001": ALICE, "2002": BOB}
JSON = {"Content-Type": "application/json"}


def js(doc, status=200, **headers):
    return status, {**JSON, **headers}, json.dumps(doc)


NO, DENY, GONE = js({"error": "unauthorized"}, 401), js({"error": "forbidden"}, 403), js({"error": "not found"}, 404)


def user(r):
    return {"Bearer " + A: ALICE, "Bearer " + B: BOB}.get(r.headers.get("authorization", ""))


def authed(fn):
    return lambda r: fn(r, user(r)) if user(r) else NO


def last(r):
    return r.path.rstrip("/").rsplit("/", 1)[-1]


def only(oid, doc):
    """Any signed-in user may read object ``oid``; nothing else exists."""
    return authed(lambda r, u: js(doc) if last(r) == str(oid) else GONE)


def order(oid):
    who = OWNER_OF[oid]
    return {"id": int(oid), "customer_id": who["id"], "total": 1200.5, "email": who["email"], "address": "5 Port Street " + oid}


def mine(r, u):
    return OWNER_OF.get(last(r)) is u


open_order = authed(lambda r, u: js(order(last(r))) if last(r) in OWNER_OF else GONE)
fixed_order = authed(lambda r, u: js(order(last(r))) if mine(r, u) else GONE)
own_orders = authed(lambda r, u: js({"items": [order(o) for o, w in OWNER_OF.items() if w is u]}))
me = authed(lambda r, u: js({
    "user": {**u, "plan": "free"}, "flags": {"beta": u is ALICE}, "store": {"id": 300045 if u is ALICE else 300077},
    "account_manager": {"id": 55001 if u is ALICE else 55002, "email": "dana@corp-lab.io" if u is ALICE else "noa@corp-lab.io"}}))


def authz(routes, paths, allow=("safe", "state_changing"), budget=5000, **kw):
    lab = Lab({"/api/me": me, **routes})
    reqs = [Req(lab.url(p)) if isinstance(p, str) else p.with_(url=lab.base + p.url) for p in ["/api/me", *paths]]
    with lab.session(headers={"Authorization": "Bearer " + A}, identities={"bob": {"Authorization": "Bearer " + B}},
                     allow=allow, budget=budget) as s:
        return run_matrix(s, reqs, **kw), lab


def cell(res, path, who="bob"):
    return next(r for r in res.data["matrix"] if path in r["url"])["cells"][who]["verdict"]


# ── authz: intended sharing ──────────────────────────────────────────────────

CAFE = {"phone": "+97231112222", "address": "5 Port Street"}
POST = {"id": 7770, "text": "A public post nr 7770", "user": {"id": 9, "name": "Dana Third"}}


def _ask_owner(r, u):
    if last(r) != DOC:
        return GONE
    if u is ALICE:
        return js({"id": DOC, "title": "Q3 plan 2026", "owner": {"email": ALICE["email"]}, "amount": 4410.75, "body": "1 2 3 long text"})
    return js({"access": "request", "owner": {"email": ALICE["email"]}, "message": "Ask the owner for access"})


def _chats(r, u):
    both = {"id": 90001, "participants": [{"user_id": 4101, "email": ALICE["email"]}, {"user_id": 4202, "email": BOB["email"]}],
            "last_message": "see you at 5 pm 2026"}
    own = [{"id": 80000 + u["id"] + i, "participants": [{"user_id": u["id"]}], "last_message": f"only mine {u['id']}"} for i in range(3)]
    return js({"items": [both, *own]})


def _feed(r, u):
    items = [{"id": i, "title": f"Post number {i}", "user": {"id": 4101 if i % 2 else 9, "name": "Alice Cohen"}} for i in range(8801, 8809)]
    return js({"items": random.sample(items, len(items))})


@pytest.mark.parametrize("routes,paths,kw,verdict", [
    ({"/api/docs/*": only(DOC, {"id": DOC, "owner": ALICE, "amount": 4410.75, "shared_with": [{"id": 4202}]})},
     ["/api/docs/" + DOC], {}, "names-both"),
    ({"/api/accounts/*": only(880011, {"id": 880011, "iban": IBAN, "balance": 1000.55, "holders": [{"user_id": 4101}, {"user_id": 4202}]})},
     ["/api/accounts/880011"], {"owner_ids": ["880011"]}, "names-both"),
    ({"/api/posts/*": only(7770, {**POST, "comments": [{"id": 1, "user": ALICE, "text": "Nice one, thanks 2026"}]})},
     ["/api/posts/7770"], {}, "same-content"),
    ({"/api/stores/*": only(300045, {"id": 300045, "name": "Harbour shop 12", **CAFE})}, ["/api/stores/300045"], {}, "same-content"),
    ({"/api/staff/*": only(55001, {"id": 55001, "email": "dana@corp-lab.io", "phone": "+97231112222"})}, ["/api/staff/55001"], {}, "same-content"),
    ({"/api/orders/*": fixed_order, "/api/products/*": only(1001, {"id": 1001, "title": "Shoes 42x", "price": 4500.5, "tax": 765.15})},
     ["/api/orders/1001", "/api/products/1001"], {"owner_ids": ["1001"]}, "same-content"),
    ({"/api/docs/*": authed(_ask_owner)}, ["/api/docs/" + DOC], {}, "reduced-view"),
    ({"/admin": authed(lambda r, u: (200, {"Content-Type": "text/html"}, "<title>Admin 2026</title><p>Loading console v4.2.1</p>"))},
     ["/admin"], {}, "same-content"),
    ({"/api/feed": authed(_feed)}, ["/api/feed"], {}, "same-content"),
    ({"/api/chats": authed(_chats)}, ["/api/chats"], {}, "own-data"),
    ({"/api/projects/9001/billing": authed(lambda r, u: js({"id": 9001, "iban": IBAN}) if u is ALICE else DENY),
      "/api/projects/9001/info": authed(lambda r, u: js({"id": 9001, "name": "Project 77 x", "started": "2024 spring"}))},
     ["/api/projects/9001/billing", "/api/projects/9001/info"], {}, "same-content"),
], ids=["shared-doc", "joint-account", "comment-by-a", "favourite-store", "account-manager", "same-number-other-thing", "ask-owner",
        "admin-shell", "public-feed", "chat-list", "role-sibling"])
def test_authz_intended_sharing_is_not_a_finding(routes, paths, kw, verdict):
    res, _ = authz(routes, paths, **kw)
    assert not res.findings, [(f.title, f.evidence) for f in res.findings]
    assert cell(res, paths[-1]) == verdict


@pytest.mark.parametrize("path,extra", [("/api/profiles/4101", {"visibility": "public"}), ("/api/public/sellers/4101", {})])
def test_authz_public_profile_is_only_a_review_line(path, extra):
    page = {"id": 4101, "name": "Alice Cohen", "phone": ALICE["phone"], "address": "5 Port Street", **extra}
    res, _ = authz({path: lambda r: js(page)}, [path])
    assert not res.findings and cell(res, path, "anonymous") == "public" and res.data["review"]
    res, _ = authz({path: lambda r: js({**page, "iban": IBAN})}, [path])              # a label does not excuse bank data
    assert res.findings


def test_authz_doubts_are_tentative_and_shown_to_the_user():
    res, _ = authz({"/api/posts/*": only(7770, {**POST, "user": {"id": 4101, "name": "Alice Cohen"}})}, ["/api/posts/7770"])
    assert [(f.severity, f.confidence) for f in res.findings] == [("low", "tentative")]
    assert any(line.startswith("  before you report it: nothing private") for line in res.lines)
    res, _ = authz({"/api/users/*": only(4101, ALICE)}, ["/api/users/4101"])
    assert [f.confidence for f in res.findings] == ["firm"] and "only contact data" in res.findings[0].description


# ── authz: subtle real flaws ─────────────────────────────────────────────────

def _sub(r, u):
    """The order is checked, its invoice and its CSV export are not."""
    oid = r.path.split("/")[3]
    if oid not in OWNER_OF:
        return GONE
    if r.path.endswith("/export.csv"):
        who = OWNER_OF[oid]
        return 200, {"Content-Type": "text/csv"}, f"order,customer,total\n{oid},{who['id']},1200.50\n{who['name']},{who['phone']},5 Port Street\n"
    if r.path.endswith("/invoice"):
        return js({"invoice_no": f"INV-{oid}-77", "amount": 1200.5, "iban": IBAN})
    return fixed_order(r)


@pytest.mark.parametrize("routes,paths,kw,url", [
    ({"/api/v3/orders/*": fixed_order, "/api/v1/orders/*": open_order}, ["/api/v3/orders/1001"], {"variants": True, "owner_ids": ["1001"]}, "/api/v1/orders/1001"),
    ({"/api/orders/*": authed(_sub)}, ["/api/orders/1001", "/api/orders/1001/invoice"], {}, "/invoice"),
    ({"/api/orders": own_orders, "/api/orders/*": authed(_sub)}, ["/api/orders", "/api/orders/1001/export.csv"], {}, "/export.csv"),
    ({"/api/get": authed(lambda r, u: js(order(str(r.json["order_id"]))) if str(r.json["order_id"]) in OWNER_OF else GONE)},
     [Req("/api/get", "POST", JSON, '{"order_id":1001}')], {"include_writes": True, "owner_ids": ["1001"]}, "/api/get"),
], ids=["v1-of-v3", "nested", "csv", "json-body"])
def test_authz_subtle_idor_is_confirmed(routes, paths, kw, url):
    res, _ = authz(routes, paths, **kw)
    assert [(f.check_id, f.confidence) for f in res.findings] == [("authz.bola", "confirmed")] and res.findings[0].url.endswith(url)


@pytest.mark.parametrize("leaks", [True, False])
def test_authz_head_leak_needs_a_control(leaks):
    def handler(r, u):
        if r.method == "HEAD" and (not leaks or last(r) in OWNER_OF):
            return js({})                            # without the leak: a framework that answers HEAD 200 for everything
        return js(order(last(r))) if mine(r, u) else DENY
    res, _ = authz({"/api/orders/*": authed(handler)}, ["/api/orders/1001"], variants=True, owner_ids=["1001"])
    assert not res.findings and any("HEAD" in n["why"] for n in res.data["review"]) is leaks


# ── authz: runs that go wrong half-way, dangerous requests ───────────────────

def test_authz_says_when_a_session_ended_or_the_target_throttled():
    seen = []

    def until(r, u):
        seen.append(u["id"])
        if seen.count(4202) > 1:
            return NO
        return js({"user": u}) if last(r) == "me" else js(order(last(r)))
    res, _ = authz({"/api/me": authed(until), "/api/orders/*": authed(until)}, ["/api/orders/1001"])
    assert not res.findings and any("session of identity 'bob' ended" in line and "NOT tested" in line for line in res.lines)
    res, _ = authz({"/api/orders/*": fixed_order}, ["/api/orders/1001"])
    assert not any("ended" in w for w in res.data["warnings"])
    slow = authed(lambda r, u: js(order("1001")) if u is ALICE else js({"error": "slow down"}, 429, **{"Retry-After": "0"}))
    res, _ = authz({"/api/orders/*": slow}, ["/api/orders/1001"])
    assert any("429" in w and "not tested" in w for w in res.data["warnings"])


DANGEROUS = [
    Req("/api/orders/1001/delete", "POST", JSON, "{}"), Req("/api/orders/1001/pay", "POST", JSON, '{"amount":5}'),
    Req("/api/orders/1001?action=delete"), Req("/graphql?query=mutation%7Bx%7D"), Req("/logout"),
    Req("/api/orders/1001", "POST", {"X-HTTP-Method-Override": "DELETE"}), Req("/api/orders/1001", "DELETE"),
    Req("/api/orders/1001", "POST", {"Content-Type": "application/x-www-form-urlencoded"}, "_method=delete&id=1001"),
]


@pytest.mark.parametrize("kw", [{}, {"include_writes": True}])
def test_authz_never_sends_destructive_requests(kw):
    res, lab = authz({"/*": authed(lambda r, u: js({"ok": True}))}, DANGEROUS, owner_ids=["1001"], **kw)
    assert {h.raw_path for h in lab.hits} == {"/api/me"}
    assert sum(line.startswith("not tested, ") for line in res.lines) >= 2


def test_authz_read_and_userinfo():
    assert is_read(Req("http://x.test/a?action=view&method=list")) and not is_read(Req("http://x.test/a?do=Delete_item"))
    assert strip_credentials(Req("http://al:pw@x.test/a")).url == "http://x.test/a"


def test_authz_budget_stop_keeps_what_was_found():
    lab = Lab({"/api/me": me, "/api/orders": own_orders, "/api/orders/*": open_order, "/api/v1/*": open_order})
    with lab.session(headers={"Authorization": "Bearer " + A}, identities={"bob": {"Authorization": "Bearer " + B}}) as s:
        sent = []

        def stop_after(req, resp):
            sent.append(req)
            if len(sent) == 18:                     # 4 families x 4, then control and repeat of the first suspect
                s.client.stop.set()
        s.client.observers.append(stop_after)
        with pytest.raises(StopScan) as e:
            run_matrix(s, [Req(lab.url(p)) for p in ("/api/me", "/api/orders", "/api/orders/1001", "/api/v1/orders/1001")])
        res = s.stopped_result(e.value)
    assert len(res.findings) == 1 and "partial results kept" in res.lines[-1] and len(lab.hits) == 18
    assert cell(res, "/v1/") == "content" and any("not compared" in line for line in res.lines)


def test_authz_cli_output(tmp_path, capsys):
    lab = Lab({"/api/me": me, "/api/orders": own_orders, "/api/orders/*": authed(_sub)})
    secret = "SECRETKEY99887766aabbccddeeff001122"
    entry = lambda path, method="GET": {"request": {"method": method, "url": lab.url(path), "headers": [
        {"name": "Cookie", "value": "sid=" + secret}, {"name": "X-Acme-Key", "value": secret}]}, "response": {"status": 200}}
    har = tmp_path / "a.har"
    har.write_text(json.dumps({"log": {"version": "1.2", "entries": [
        entry("/api/me"), entry("/api/orders"), entry("/api/orders/1001/invoice"), entry("/api/orders/1001", "PUT")]}}))
    code = main(["authz", "--scope", f"127.0.0.1:{lab.port}", "--allow-private", "--requests", str(har), "--rate", "1000",
                 "-H", "Authorization: Bearer " + A, "--identity", "bob=Authorization: Bearer " + B, "--json", str(tmp_path / "a.json")])
    lab.close()
    out = capsys.readouterr().out
    assert code == 1 and "reproduce authz.bola as bob: curl" in out and "control, same caller" in out
    assert "not tested, may change data" in out and "exposed: received account A's data" in out
    everything = out + (tmp_path / "a.json").read_text()
    assert not [x for x in (A, B, secret, ALICE["email"]) if x in everything]


# ── apitest ──────────────────────────────────────────────────────────────────

def apitest(routes, paths, headers=(("Authorization", "Bearer " + A),), **kw):
    from raven.active.tools.apitest import run_api_tests
    lab = Lab(routes)
    spec = {"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "security": [{"b": []}], "paths": paths,
            "components": {"securitySchemes": {"b": {"type": "http", "scheme": "bearer"}}}}
    with lab.session(headers=headers) as s:
        return run_api_tests(s, json.dumps(spec), base_url=lab.base, **kw), lab


def op(schema=None, *params):
    return {"parameters": list(params), "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": schema or {}}}}}}


CATALOGUE = {"items": [{"id": 1, "name": "Red shoes large"}, {"id": 2, "name": "Blue shoes large"}]}


def test_apitest_open_catalogue_is_low_and_optional_sign_in_is_info():
    paths = {"/products": {"get": op()}}
    rep, _ = apitest({"/products": lambda r: js(CATALOGUE)}, paths)
    assert [(f.severity, f.confidence) for f in rep.findings] == [("low", "confirmed")] and "public on purpose" in rep.findings[0].evidence
    rep, _ = apitest({"/products": lambda r: NO if "authorization" in r.headers and not user(r) else js(CATALOGUE)}, paths)
    assert [(f.severity, f.confidence) for f in rep.findings] == [("info", "firm")]
    rep, _ = apitest({"/products": lambda r: js({"id": 5, "iban": IBAN})}, paths)
    assert [f.severity for f in rep.findings] == ["high"] and any("without credentials: curl" in x for x in rep.lines)


def test_apitest_own_profile_and_usage_text_are_not_findings():
    short = {"type": "object", "properties": {"id": {"type": "integer"}}}
    rep, _ = apitest({"/me": authed(lambda r, u: js(u)), "/users/*": authed(lambda r, u: js(BOB)),
                      "/save": lambda r: js({"usage": "send a POST with a JSON body please"})},
                     {"/me": {"get": op(short)}, "/save": {"post": {"responses": {}}}})
    assert not rep.findings, [f.evidence for f in rep.findings]
    rep, _ = apitest({"/staff": authed(lambda r, u: js(BOB))}, {"/staff": {"get": op(short)}})
    assert [f.check_id for f in rep.findings] == ["api.schema_mismatch"]


def test_apitest_says_why_little_was_tested():
    limit = {"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": 50}}
    rep, lab = apitest({"/*": lambda r: js({"error": "Traceback (most recent call last)"}, 500)}, {"/a": {"get": op(None, limit)}})
    assert not rep.findings and len(lab.hits) <= 3 and any("only partly tested" in x and "HTTP 500" in x for x in rep.lines)
    rep, _ = apitest({}, {"/a": {"get": op()}, "/b": {"get": op()}})
    assert not rep.findings and any("check base_url" in x for x in rep.lines)


# ── graphql ──────────────────────────────────────────────────────────────────

def stop_after(session, n):
    """The operator presses stop once ``n`` answers have come back."""
    session.client.observers.append(lambda req, resp: session.client.sent >= n and session.client.stop.set())


def graphql(routes, path="/graphql", stop=0, **session):
    from raven.active.session import coerce_params
    from raven.active.tools import graphql as tool
    lab = Lab(routes)
    with lab.session(**{"headers": {"Authorization": "Bearer " + A}, **session}) as s:
        if stop:
            stop_after(s, stop)
        try:
            return tool.run(s, coerce_params(tool, {"url": lab.url(path)})), lab
        except StopScan as exc:
            return s.stopped_result(exc), lab


@pytest.mark.parametrize("message", ["PersistedQueryNotSupported", "Operation is not allow-listed"])
def test_graphql_persisted_only_server_is_named_and_left_alone(message):
    res, lab = graphql({"/graphql": lambda r: js({"errors": [{"message": message}]})})
    assert not res.findings and res.data["persisted_only"] and any("only persisted" in x for x in res.lines) and len(lab.hits) <= 12
    assert not any("introspection: off" in x for x in res.lines)          # it was not tested, so it is not "off"


@pytest.mark.parametrize("answer,word", [(NO, "wants a session"), ((403, {"Content-Type": "text/html"}, "<h1>Blocked</h1>"), "firewall"),
                                         (js({"e": 1}, 429, **{"Retry-After": "0"}), "throttling")])
def test_graphql_refusal_is_not_reported_as_absence(answer, word):
    res, _ = graphql({"/graphql": lambda r: answer})
    assert not res.findings and any("not conclusive" in x and word in x for x in res.lines)
    assert not any("not conclusive" in x for x in graphql({})[0].lines)


def test_graphql_custom_credentials_business_contacts_and_stop(monkeypatch):
    from . import test_tool_graphql as g
    monkeypatch.setitem(g.TYPES["Shop"], "email", ("String", {}))

    class Shop(g.Server):
        def root(self, name, args, auth):
            return {"id": "1", "title": "t", "email": "help@shop-lab.io"} if name == "shop" else super().root(name, args, auth)
    secret = "SECRETKEY99887766aabbccddeeff001122"
    identity = {"me": {"Authorization": "Bearer good", "X-Acme-Key": secret}}
    res = g.go(Shop(), headers=None, session_kw={"identities": identity})
    assert "graphql.unauth_data" not in {f.check_id for f in res.findings} and len(res.data["authorization"]) >= 2
    assert any(line.startswith("reproduce graphql.introspection: curl") for line in res.lines)
    assert secret not in json.dumps(res.to_dict()) and "Bearer good" not in json.dumps(res.to_dict())
    res, _ = graphql({"/graphql": g.Server("suggest").handle}, stop=60)
    assert res.data["recovery"]["state"]["types"]["Query"] and "partial results kept" in res.lines[-1]


# ── params ───────────────────────────────────────────────────────────────────

PAGE = "<html><h1>Shop</h1>\n<p>hello guest</p>\n<ul><li>a</li><li>b</li></ul>\n%s</html>"
HTML = {"Content-Type": "text/html"}
WORDS = [f"word{chr(97 + i // 26)}{chr(97 + i % 26)}" for i in range(90)] + ["cmd", "exec", "debug"]


def params(handler, words=WORDS, stop=0, **kw):
    from raven.active.session import coerce_params
    from raven.active.tools import params as tool
    lab = Lab({"/x": handler})
    with lab.session() as s:
        if stop:
            stop_after(s, stop)
        try:
            return tool.run(s, coerce_params(tool, {"url": lab.url("/x"), "wordlist": "\n".join(words), **kw})), lab
        except StopScan as exc:
            return s.stopped_result(exc), lab


@pytest.mark.parametrize("answer", [(403, HTML, "<h1>Request blocked</h1>"), (200, HTML, "<h1>Please verify you are human</h1>")])
def test_params_firewall_words_are_not_parameters(answer):
    def page(r):
        return answer if {"cmd", "exec"} & set(r.query) else PAGE % ("<pre>took 3 ms</pre>" if r.query.get("debug") == "1" else "")
    res, _ = params(page)
    by = {p["name"]: p["blocked"] for p in res.data["params"]}
    assert by == {"cmd": True, "exec": True, "debug": False}
    assert res.lines[0].startswith("1 query names found") and len(res.urls) == 1
    assert any(x.startswith("refused word: cmd") for x in res.lines) and any("check by hand" in x and "curl" in x for x in res.lines)


def test_params_operator_stop_keeps_names():
    res, lab = params(lambda r: PAGE % r.query.get("wordab", ""), [*WORDS, *(w + "x" for w in WORDS), *(w + "y" for w in WORDS)], stop=17)
    assert [p["name"] for p in res.data["params"]] == ["wordab"] and res.data["untested"] > 0 and len(lab.hits) == 17
    assert any("names not tested" in x for x in res.lines)


# ── race ─────────────────────────────────────────────────────────────────────

def race(answer, **headers):
    """``answer(n, code)``: what the n-th request for one coupon gets when all arrive together."""
    from raven.active.http import Resp
    from raven.active.session import coerce_params
    from raven.active.tools import race as tool
    used = set()

    def one(r):
        if r.form["code"] in used:
            return js({"ok": False, "error": "already used"}, 409)
        used.add(r.form["code"])
        return answer(0, r.form["code"])

    class Raw:
        def race(self, reqs):
            return [Resp(True, a[0], {k.lower(): v for k, v in a[1].items()}, a[2]) for a in (answer(i, "B2") for i in range(len(reqs)))]
    lab = Lab({"/apply": one})
    extra = "".join(f"{k}: {v}\n" for k, v in headers.items())
    text = "\n###\n".join(f"POST {lab.base}/apply HTTP/1.1\nHost: x\nContent-Type: application/x-www-form-urlencoded\n{extra}\n"
                          f"code={c}&csrf_token=SECRETCSRF" for c in ("A1", "B2", "C3"))
    with lab.session(allow=("safe", "state_changing")) as s:
        s.raw_send = Raw()
        return tool.run(s, coerce_params(tool, {"request": text, "count": 5}))


@pytest.mark.parametrize("answer,severity,confidence", [
    (lambda n, code: js({"ok": True, "order_id": 9000 + n}), "high", "confirmed"),
    (lambda n, code: js({"ok": True}), "high", "confirmed"),
    (lambda n, code: js({"ok": True, "order_id": 9001}), "medium", "tentative"),              # one order, answered five times
    (lambda n, code: js({"ok": True, "state": "queued"}, 202), "medium", "tentative"),        # decided later
], ids=["new-objects", "no-id", "idempotent", "queued"])
def test_race_idempotent_and_queued_answers_are_tentative(answer, severity, confidence):
    res = race(answer, Cookie="sid=SECRETCOOKIE1", **{"X-Acme-Key": "SECRETKEY99887766aabbccddeeff001122"})
    assert [(f.severity, f.confidence) for f in res.findings] == [(severity, confidence)]
    assert any(x.startswith("careful: ") for x in res.lines) is (confidence == "tentative")
    assert any("curl" in x and "code=" in x for x in res.lines)
    assert "SECRET" not in json.dumps(res.to_dict())


# ── discover ─────────────────────────────────────────────────────────────────

REAL = ("/admin", "/login", "/status")


def discover(handler, words, stop=0, **kw):
    from raven.active.session import coerce_params
    from raven.active.tools import discover as tool
    lab = Lab({}, handler)
    with lab.session() as s:
        if stop:
            stop_after(s, stop)
        try:
            return tool.run(s, coerce_params(tool, {"url": lab.url("/"), "wordlist": "\n".join(words), "use_page_words": False, **kw})), lab
        except StopScan as exc:
            return s.stopped_result(exc), lab


def titled(text, status=200):
    return status, HTML, f"<html><title>{text}</title><p>{text}</p></html>"


@pytest.mark.parametrize("redirects", [False, True])
def test_discover_lists_a_page_once_when_case_does_not_matter(redirects):
    def site(r):
        if redirects and r.path != r.path.lower():
            return 301, {"Location": r.path.lower()}, ""
        return titled("Real " + r.path.lower()) if r.path.lower() in REAL else titled("nope", 404)
    res, _ = discover(site, ["Admin", "admin", "login", "LOGIN", "README.md", "Status"])
    assert sorted(h["path"].lower() for h in res.data["found"]) == list(REAL)
    assert any("upper and lower case" in x for x in res.lines)
    strict, _ = discover(lambda r: titled({"/Admin": "Old console", "/admin": "New console"}[r.path]) if r.path.lower() == "/admin" else titled("nope", 404),
                         ["Admin", "admin"])
    assert len(strict.data["found"]) == 2


def test_discover_firewall_rule_on_a_name_is_marked():
    def site(r):
        return titled("Blocked", 403) if r.path.endswith("/config.php") or r.path == "/admin" else titled("nope", 404)
    res, _ = discover(site, ["config.php", "admin", "other"])
    assert {h["path"]: h["name_rule"] for h in res.data["found"]} == {"/config.php": True, "/admin": False}
    assert any("config.php" in x and "no proof that it exists" in x for x in res.lines)


def test_discover_drifting_size_and_operator_stop():
    def site(r):
        return titled("Real " + r.path) if r.path in REAL else (
            200, HTML, "<html><h1>Not here</h1>" + "<i>x</i>\n" * (len(lab_hits) // 15) + "</html>")
    lab_hits = []
    words = [*WORDS, "admin", "login", "status"]
    res, _ = discover(lambda r: (lab_hits.append(1), site(r))[1], words)
    assert sorted(h["path"] for h in res.data["found"]) == list(REAL)
    res, lab = discover(lambda r: titled("Real") if r.path == "/admin" else titled("nope", 404), ["admin", *WORDS], stop=20)
    assert [h["path"] for h in res.data["found"]] == ["/admin"] and len(lab.hits) == 20


# ── crawl ────────────────────────────────────────────────────────────────────

def crawl(home, fallback=None, path="/", **kw):
    from raven.active.tools.crawl import crawl as go, summary
    utf8 = {"Content-Type": "text/html; charset=utf-8"}
    lab = Lab({"/": lambda r: (200, utf8, home)}, lambda r: (200, utf8, fallback(r) if fallback else r.path))
    with lab.session() as s:
        res = go(s, [lab.url(path)], **{"known_files": False, **kw})
    return res, lab, summary(res)


def test_crawl_never_follows_logout_links_in_other_languages():
    labels = ["تسجيل الخروج", "خروج", "حذف الحساب", "התנתק", "יציאה", "יציאה מהמערכת", "מחק חשבון", "Cerrar sesión", "Se déconnecter",
              "Выйти", "ログアウト", "退出登录", "Çıkış Yap", "Abmelden", "로그아웃", "Wyloguj się", "Log ud"]
    fine = ["المنتجات", "חנות", "יציאה לטיול", "Salir de viaje con niños", "Blog update", "Exit strategies"]
    link = lambda i, text, name: f'<a href="/{name}{"abcdefghijklmnopqrstuvwxyz"[i]}?u=1">{text}</a>'
    home = "".join(link(i, t, "bad") for i, t in enumerate(labels)) + "".join(link(i, t, "fine") for i, t in enumerate(fine))
    home += ('<a href="/badicon" title="Log out"><i></i></a><a href="/badimg"><img alt="יציאה" src="x.png"></a>'
             '<a href="/badaria" aria-label="تسجيل الخروج"></a><a href="/התנתקות">x</a><a href="/cerrar-sesion">x</a>')
    res, lab, _ = crawl(home)
    asked = [h.path for h in lab.hits]
    assert sum(p.startswith("/fine") for p in asked) == len(fine) and len(asked) == len(fine) + 1, asked
    assert len(res.skipped_dangerous) == len(labels) + 5


def test_crawl_session_ids_calendars_and_big_sitemaps():
    secret = lambda: f"{random.getrandbits(128):032x}"

    def links(r):
        return r.path + "".join(f'<a href="/p{c}?PHPSESSID={secret()}&a=b">x</a><a href="/q{c};jsessionid={secret()}">x</a>'
                                f'<a href="/(S({secret()[:24]}))/r{c}?sid={secret()}&id=7">x</a>' for c in "abc")
    res, lab, _ = crawl("<a href='/start'>s</a>", links)
    assert len(lab.hits) == 11 and not any("sess" in (u + json.dumps(res.params)).lower() or "S(" in u for u in res.urls)
    assert "/ra?id=7" in {h.raw_path for h in lab.hits}

    def calendar(r):
        y, m = map(int, r.path.split("/")[2:4])
        return f'{r.path}<a href="/calendar/{y}/{m % 12 + 1}/">next</a><a href="/calendar/{y + 1}/{m}/">year</a>'
    _, lab, _ = crawl("", calendar, "/calendar/2026/1/", max_depth=50)
    assert len(lab.hits) <= 5

    letters = "abcdefghijklmnopqrstuvwxyz"
    lab = Lab({}, lambda r: titled(r.path))
    locs = "".join(f"<url><loc>{lab.base}/{letters[i % 26]}{letters[i // 26 % 26]}{letters[i // 676]}</loc></url>" for i in range(17_000))
    lab.routes["/sitemap.xml"] = lambda r: (200, {"Content-Type": "application/xml"}, f"<urlset>{locs}</urlset>")
    from raven.active.tools.crawl import crawl as go, summary
    started = time.monotonic()
    with lab.session() as s:
        res = go(s, [lab.url("/")], max_pages=10)
    assert len(res.pages) == 10 and len(lab.hits) <= 20 and time.monotonic() - started < 6
    assert any("URLs were found but not read" in x for x in summary(res))
