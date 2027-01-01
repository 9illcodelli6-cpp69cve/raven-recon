import json

from raven.active.http import Req, Resp
from raven.active.idledger import IdLedger, noun, path_ids, route

H = "http://shop.test"


def answer(doc, ctype="application/json", status=200, **headers):
    return Resp(True, status, {"content-type": ctype, **headers}, doc if isinstance(doc, str) else json.dumps(doc))


def learn(ledger, who, path, doc, **kw):
    ledger.learn(who, Req(H + path), answer(doc, **kw))


def ids(ledger, who="owner"):
    return {(k.noun, k.value) for k in ledger.owned_only(who)}


def test_one_noun_for_every_spelling():
    assert {noun(n) for n in ("orders", "order", "orderId", "order_id", "X-Order-Id", "order_ids", "orderUUID")} == {"order"}
    assert (noun("categories"), noun("addresses"), noun("status"), noun("id"), noun("userid")) == ("category", "address", "status", "", "user")
    assert path_ids("/api/v2/projects/21/invoices/7.pdf") == [("project", "21"), ("invoice", "7")]
    assert path_ids("/api/v1/77") == [] and route(H + "/orders/1001/") == route(H + "/orders/9") == H + "/orders/{}"


def test_ids_are_typed_by_field_container_and_path():
    led = IdLedger()
    learn(led, "owner", "/api/projects", {"items": [{"id": 2101, "customer": {"id": 31}, "price": 4400, "tags": ["a1"]}], "total": 12})
    learn(led, "owner", "/api/projects/2101/invoices", {"items": [7001]})
    learn(led, "owner", "/api/me", {"id": 1001, "tenant_id": 501, "request_id": "9f2c1b7a11"})
    learn(led, "owner", "/home", '<a href="/orders/55">x</a> <a href="/view/invoice.php?id=88&amp;tab=1">y</a> <a href="http://else.test/orders/66">z</a>',
          ctype="text/html")
    led.learn("owner", Req(H + "/uploads", "POST"), answer("", status=201, location="/files/7c9e6679-7425-40de-944b-e07fc1f90ae7"))
    assert ids(led) == {("project", "2101"), ("customer", "31"), ("invoice", "7001"), ("user", "1001"), ("tenant", "501"), ("order", "55"),
                        ("invoice", "88"), ("file", "7c9e6679-7425-40de-944b-e07fc1f90ae7")}
    known = led.given("owner", "invoice", "7001")
    assert known.parents == (("project", "2101"),) and known.source == "GET /api/projects/2101/invoices ($.items[])"


def test_shared_ids_and_ids_the_request_named_are_not_owned():
    led = IdLedger()
    for who in ("owner", "bob"):
        learn(led, who, "/products", [{"id": 42}])
    learn(led, "owner", "/orders", [{"id": 42}, {"id": 43}])
    learn(led, "bob", "/orders", [{"id": 90}])
    assert ids(led) == {("order", "42"), ("order", "43")} and ids(led, "bob") == {("order", "90")}      # product 42 is another thing
    led.learn("owner", Req(H + "/report", "POST", body='{"account_id": 5001}'), answer({"account_id": 5001, "tenant_id": 501}))
    assert ("account", "5001") not in ids(led) and ("tenant", "501") in ids(led)
    learn(led, "anonymous", "/orders", [{"id": 43}])
    assert ("order", "43") not in ids(led)
    assert led.learn("owner", Req(H + "/orders"), answer([{"id": 99}], status=403)) == 0


def test_reads_are_built_only_from_ids_the_owner_was_given():
    led = IdLedger()
    learn(led, "owner", "/orders", {"items": [{"id": i} for i in (1001, 1002, 1003)]})
    learn(led, "bob", "/orders", {"items": [{"id": 2002}]})
    learn(led, "owner", "/projects/21/invoices", [{"id": 701}])
    learn(led, "owner", "/home", '<a href="/tickets/5001">t</a><a href="/tickets/5001/delete">d</a>', ctype="text/html")
    worked = [Req(H + "/orders", headers={"Accept": "application/json", "Cookie": "sid=1"})]
    built = led.requests_for("owner", worked)
    assert [b.req.url for b in built] == [H + "/orders/1001", H + "/orders/1002", H + "/projects/21/invoices/701", H + "/tickets/5001"]
    assert built[0].req.headers == (("Accept", "application/json"),) and "GET /orders" in built[0].known.source
    assert not [b for b in led.requests_for("owner", [*worked, Req(H + "/orders/7")]) if "/orders/" in b.req.url]      # captured route
    gone = Req(H + "/v2/projects/9/invoices/8?full=1", headers={"X-App": "3"})        # a captured object that no longer exists
    assert [b.req.url for b in led.requests_for("owner", worked, [gone]) if "invoices" in b.req.url] == [H + "/v2/projects/21/invoices/701?full=1"]


def test_hostile_answers_stay_bounded():
    led = IdLedger()
    deep = "[" * 50_000 + "]" * 50_000
    for body in (deep, '{"id": ' * 3000, "\x00", json.dumps({"id": {"id": {"id": [None, True, 1.5]}}}), json.dumps({"items": list(range(1, 200_000))})):
        learn(led, "owner", "/things", body)
    assert len(led.owned_only("owner")) <= 20_000 and len(led.requests_for("owner", [])) <= 24
