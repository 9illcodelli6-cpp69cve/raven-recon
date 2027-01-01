import contextlib
import itertools
import json
import sqlite3
import threading
import time

import pytest

from raven.active.http import Req, Resp
from raven.active.raw import make_raw_sender
from raven.active.session import coerce_params
from raven.active.statediff import change, describe, facts
from raven.active.tools import race

from .lab import Lab

JSON = {"Content-Type": "application/json"}


@pytest.fixture(autouse=True)
def short_waits(monkeypatch):
    """The labs answer at once and their clocks tick with every read."""
    for name, seconds in (("PAUSE", 0.02), ("IDLE", 0.05), ("LATE", 0.1)):
        monkeypatch.setattr(race, name, seconds)


class Shop:
    """Coupon endpoint on a real database. ``safe`` takes a lock around check and use."""

    def __init__(self, safe=False, limit=1, same_status=False):
        self.db = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
        self.db.execute("create table used (code text, n integer)")
        self.db_lock, self.lock = threading.Lock(), threading.Lock() if safe else contextlib.nullcontext()
        self.limit, self.refuse = limit, 200 if same_status else 409
        self.order = itertools.count(1000)

    def sql(self, *a):
        with self.db_lock:
            return self.db.execute(*a).fetchall()

    def uses(self, code):
        return self.sql("select count(*) from used where code = ?", (code,))[0][0]

    def __call__(self, r):
        code = r.form["code"]
        with self.lock:
            if self.uses(code) >= self.limit:
                return self.refuse, JSON, json.dumps({"ok": False, "error": f"coupon {code} already used"})
            time.sleep(0.05)
            self.sql("insert into used values (?, 1)", (code,))
        return 200, JSON, json.dumps({"ok": True, "coupon": code, "order": next(self.order)})


def request(lab, *codes):
    return "\n###\n".join(
        f"POST {lab.base}/apply HTTP/1.1\nHost: 127.0.0.1:{lab.port}\nContent-Type: application/x-www-form-urlencoded\n"
        f"Content-Length: 99\n\ncode={c}\n" for c in codes)


def go(handler, text=None, codes=("AAAA-first", "BBBB-second", "CCCC-third"), allow=("safe", "state_changing"), raw=True, **params):
    lab = Lab({"/apply": handler})
    with lab.session(allow=allow) as s:
        if raw:
            s.raw_send = make_raw_sender(s.scope, True, 10, s.client)
        raw_params = {"request": text(lab) if text else request(lab, *codes), "count": 5, **params}
        return race.run(s, coerce_params(race, raw_params)), lab


@pytest.mark.parametrize("same_status", [False, True])
def test_toctou_coupon_is_found_and_confirmed(same_status):
    shop = Shop(same_status=same_status)
    result, lab = go(shop)
    (f,) = result.findings
    assert f.check_id == "race.limit_overrun" and f.confidence == "confirmed" and f.cwe == "CWE-362"
    assert shop.uses("AAAA-first") == 1 and shop.uses("BBBB-second") > 1 and shop.uses("CCCC-third") > 1
    assert f.detail["parallel_successes"] == [shop.uses("BBBB-second"), shop.uses("CCCC-third")]
    assert result.data["control"]["allowed"] == 1 and "real state" in f.description
    assert len(lab.hits) <= 4 + 2 * 6
    json.dumps(result.to_dict())


def test_one_fresh_request_gives_firm_only():
    result, lab = go(Shop(), codes=("AAAA-first", "BBBB-second"))
    assert [f.confidence for f in result.findings] == ["firm"]
    assert any("round 2 not sent" in ln for ln in result.lines) and not any("inconclusive" in ln for ln in result.lines)
    assert len(lab.hits) <= 4 + 6                                   # no group is spent on a coupon that is known to be used


def test_limit_above_one_is_learned_from_the_control():
    shop = Shop(limit=3)
    result, _ = go(shop, count=8)
    assert result.data["control"]["allowed"] == 3
    assert result.findings and min(result.findings[0].detail["parallel_successes"]) > 3


@pytest.mark.parametrize("limit", [1, 3])
def test_locked_version_is_not_reported(limit):
    shop = Shop(safe=True, limit=limit)
    result, _ = go(shop)
    assert not result.findings
    assert [r["successes"] for r in result.data["rounds"]] == [limit, limit]


def test_single_request_is_inconclusive_when_the_control_used_the_limit():
    result, lab = go(Shop(), codes=("AAAA-only",))
    assert not result.findings and "inconclusive" in result.lines[-1]
    assert len(result.data["rounds"]) == 1 and len(lab.hits) <= 4 + 6


@pytest.mark.parametrize("handler", [
    lambda r: (200, JSON, '{"ok": true}'),                              # no limit at all
    lambda r: (409, JSON, '{"error": "used"}'),                         # already used up
    lambda r: (500, JSON, "boom"),
    lambda r, n=itertools.count(): (200, JSON, '{"id": "%s"}' % "abcdefghijklmnopqrstuvwxyz"[next(n) % 26]),
])
def test_no_visible_limit_means_no_group(handler):
    result, lab = go(handler, count=6)
    assert not result.findings and not result.data["rounds"] and len(lab.hits) == 6


def test_unknown_answers_in_the_group_are_not_successes():
    seen = {}

    def busy(r):
        code = r.form["code"]
        n = seen[code] = seen.get(code, 0) + 1
        if code.startswith("AAAA"):
            return (200, JSON, '{"ok": true}') if n == 1 else (409, JSON, "used")
        return 200, JSON, '{"queued": true}'
    result, _ = go(busy)
    assert not result.findings and result.data["rounds"][0]["groups"][0]["count"] == 5


def test_refuses_without_permission_raw_sender_or_scope():
    for kw, word in (({"allow": ("safe",)}, "state_changing"), ({"raw": False}, "not available here"),
                     ({"text": lambda lab: "curl -X POST -d a=1 http://127.0.0.2/"}, "scope")):
        result, lab = go(Shop(), **kw)
        assert word in result.lines[0] and not lab.hits and not result.data["ran"]


def test_without_control_only_groups_are_shown():
    result, lab = go(Shop(), codes=("AAAA-first",), baseline=False, rounds=1)
    assert not result.findings and result.data["control"] is None and sum(g["count"] for g in result.data["rounds"][0]["groups"]) == 5


def test_limits_of_the_parameters():
    for bad in ({"count": 31}, {"count": 2}, {"rounds": 6}, {"rounds": 0}):
        with pytest.raises(ValueError):
            go(Shop(), **bad)


def test_request_formats():
    raw = "POST /a HTTP/1.1\r\nHost: in.test\r\nCookie: s=1\r\nContent-Length: 3\r\n\r\na=1"
    assert race.parse_requests(raw) == [Req("https://in.test/a", "POST", (("Cookie", "s=1"),), "a=1")]
    curl = race.parse_requests("curl https://in.test/a -H 'Cookie: s=1' -d a=1\n### next\n" + raw)
    assert [(r.method, r.url, r.body) for r in curl] == [("POST", "https://in.test/a", "a=1")] * 2
    assert [r.url for r in race.parse_requests("https://in.test/1\nhttps://in.test/2")] == ["https://in.test/1", "https://in.test/2"]
    for bad in ("", "hello", "###\n###"):
        with pytest.raises(ValueError):
            race.parse_requests(bad)


def test_outcome_ignores_numbers_and_own_values_but_not_words():
    a, b = (Req("https://in.test/", "POST", {"Content-Type": "application/x-www-form-urlencoded"}, f"code={c}") for c in ("AAAA", "BBBB"))
    page = '{"msg": "%s applied", "left": %d}'
    assert race.outcome(a, Resp(True, 200, {}, page % ("AAAA", 5))) == race.outcome(b, Resp(True, 200, {}, page % ("BBBB", 77)))
    assert race.outcome(a, Resp(True, 200, {}, "applied")) != race.outcome(a, Resp(True, 200, {}, "refused"))


# ── one unused value ─────────────────────────────────────────────────────────

def test_one_single_use_coupon_is_raced_first_when_the_limit_is_given():
    shop = Shop()
    result, lab = go(shop, codes=("AAAA-only",), limit=1)
    (f,) = result.findings
    assert (f.confidence, f.severity) == ("firm", "high") and f.detail["parallel_successes"] == [shop.uses("AAAA-only")]
    assert "as you said" in f.evidence and len(lab.hits) <= 6 + race.REFUSALS
    assert go(Shop(), codes=("AAAA-1", "BBBB-2"), limit=1)[0].findings[0].confidence == "confirmed"


@pytest.mark.parametrize("shop, word", [
    (Shop(safe=True), "no round got more successes"),                       # locked: one success
    (Shop(limit=100), "not a clear refusal"),                               # the limit is not reached at all
    (Shop(limit=0), "not a clear refusal"),                                 # used up before
])
def test_limit_plan_twins(shop, word):
    result, _ = go(shop, codes=("AAAA-only",), limit=1)
    assert not result.findings and any(word in ln for ln in result.lines)


def test_limit_plan_with_several_kinds_of_success_is_only_tentative():
    used = []

    def handler(r):
        used.append(1)
        return (200, JSON, '{"msg": "%s"}' % ("applied" if len(used) < 4 else "thank you")) if len(used) < 6 else (409, JSON, "used")
    result, _ = go(handler, codes=("AAAA-only",), limit=1)
    assert [f.confidence for f in result.findings] == ["tentative"]


def test_one_coupon_without_a_limit_says_why_it_is_inconclusive():
    shop = Shop()
    result, _ = go(shop, codes=("AAAA-only",))
    assert shop.uses("AAAA-only") > 1 and not result.findings            # the coupon was not wasted on a control
    assert "limit=1" in result.lines[-1] and "look at the real state" in result.lines[-1]


def test_reusable_request_is_raced_again():
    """A limit that refills by itself: the same request serves the control and the rounds."""
    state = {"n": 0, "until": 0.0}

    def refill(r):
        if time.monotonic() > state["until"]:
            state.update(n=0, until=time.monotonic() + 0.4)
        state["n"] += 1
        return (200, JSON, "{}") if state["n"] <= 1 else (409, JSON, '{"error": "later"}')
    result, _ = go(refill, codes=("same-value",), reusable=True)
    assert not result.findings and result.data["control"]["allowed"] == 1 and len(result.data["rounds"]) == 1


# ── groups of different requests ─────────────────────────────────────────────

class Cart:
    """Accounts with a cart of one item at 10. ``/add`` puts one more at 100 in it, ``/pay`` orders what is in it, ``/code`` allows
    one discount code. Every group of requests uses an account of its own. ``locked`` is the correct twin."""

    def __init__(self, locked=False, **quirks):
        self.lock = threading.Lock() if locked else contextlib.nullcontext()
        self.users, self.ids, self.quirks, self.guard, self.seen = {}, itertools.count(5000), quirks, threading.Lock(), []

    def user(self, r):
        with self.guard:
            return self.users.setdefault(r.cookies["sid"], {"cart": [10], "orders": [], "codes": []})

    def add(self, r):
        with self.lock:
            time.sleep(0.02)
            self.user(r)["cart"].append(100)
        return 200, JSON, '{"ok": true}'

    def pay(self, r):
        u = self.user(r)
        with self.lock:
            total = sum(u["cart"])
            time.sleep(0.06)
            n = next(self.ids)
            u["orders"].append({"id": n, "items": len(u["cart"]), "paid": total, **({"points": n % 7} if "points" in self.quirks else {})})
            u["cart"] = []
        return 200, JSON, json.dumps({"ok": True, "order": u["orders"][-1]["id"]})

    def code(self, r):
        u, name = self.user(r), r.form["code"]
        with self.lock:
            if u["codes"]:
                return 409, JSON, '{"error": "only one code per cart"}'
            time.sleep(0.05)
            if not ("echo" in self.quirks and u["codes"]):          # says yes, but the second one has no effect
                u["codes"].append(name)
        return 200, JSON, '{"ok": true}'

    def me(self, r):
        self.seen.append(r.cookies.get("sid"))
        u = self.user(r)
        doc = {"cart": u["cart"], "orders": u["orders"], "discount": 5 * len(u["codes"]), "load": time.time() % 977, "served": time.time()}
        if "html" in self.quirks:
            return 200, {"Content-Type": "text/html"}, "<h1>Cart</h1><p>Total: %.2f</p>%s<footer>%s</footer>" % (
                sum(u["cart"]), "".join(f"<li><a href=/o/{o['id']}>Order {o['id']}: {o['items']} items, {o['paid']:.2f}</a>" for o in u["orders"]),
                time.strftime("%H:%M:%S"))
        return 200, JSON, json.dumps(doc)


def group_file(lab, groups, paths=("/add", "/pay")):
    def one(sid, path):
        code = "&code=" + path.partition("?")[2] if "?" in path else ""
        return (f"POST {lab.base}{path.partition('?')[0]} HTTP/1.1\nHost: x\nCookie: sid={sid}\nContent-Type: application/x-www-form-urlencoded\n\n"
                f"a=1{code}\n")
    return "\n### unused\n".join("\n###+\n".join(one(f"user-{g}", p) for p in paths) for g in range(groups))


def together(cart, groups=5, paths=("/add", "/pay"), check="/me", allow=("safe", "state_changing"), **params):
    lab = Lab({"/add": cart.add, "/pay": cart.pay, "/code": cart.code, "/me": cart.me, "/": lambda r: "home"})
    with lab.session(allow=allow) as s:
        s.raw_send = make_raw_sender(s.scope, True, 10, s.client)
        raw = {"request": group_file(lab, groups, paths), **({"check": lab.url(check)} if check else {}), **params}
        result = race.run(s, coerce_params(race, raw))
    json.dumps(result.to_dict())
    return result, lab


def test_add_while_paying_is_found_by_the_state():
    cart = Cart()
    result, lab = together(cart)
    (f,) = result.findings
    assert (f.check_id, f.confidence, f.severity) == ("race.multi_endpoint", "confirmed", "medium")
    assert cart.users["user-2"]["orders"][0]["paid"] == 10 and cart.users["user-2"]["orders"][0]["items"] == 2
    assert "orders.paid [sum] +10" in f.evidence and "orders.paid [sum] +110" in f.evidence and "load" not in f.evidence
    assert [c["order"] for c in result.data["controls"]] == [[1, 2], [2, 1]] and f.detail["judged_by"] == "state"
    assert set(cart.seen) == {f"user-{i}" for i in range(5)}             # each group reads its own state
    writes = [h for h in lab.hits if h.method == "POST"]
    assert len(writes) == 5 * 2 and "sid=" not in json.dumps(result.to_dict())


@pytest.mark.parametrize("quirk", [{}, {"html": 1}, {"points": 1}])
def test_locked_cart_is_not_a_race(quirk):
    """Both sequential orders are normal results, and so are new order ids, a clock and a changing load figure."""
    result, _ = together(Cart(locked=True, **quirk))
    assert not result.findings and result.data["verdict"] in ("no race seen", "inconclusive")
    assert [s for r in result.data["rounds"] for s in r["statuses"]] == [200] * 4


def test_html_state_page():
    (f,) = together(Cart(html=1))[0].findings
    assert f.confidence == "confirmed" and "[amount" in f.evidence


def test_two_codes_that_exclude_each_other():
    paths = ("/code?AAAA", "/code?BBBB")
    (f,) = together(Cart(), paths=paths)[0].findings
    assert (f.confidence, f.severity, f.detail["judged_by"]) == ("confirmed", "high", "state")
    (f,) = together(Cart(), paths=paths, check="")[0].findings                  # answers only
    assert (f.confidence, f.severity) == ("firm", "medium") and any("real state" in t for t in f.detail["not_tested"])
    (f,) = together(Cart(), groups=3, paths=paths, check="")[0].findings        # one round, no repeated control
    assert f.confidence == "tentative"
    assert not together(Cart(locked=True), paths=paths)[0].findings
    assert not together(Cart(locked=True), paths=paths, check="")[0].findings


def test_second_yes_without_effect_is_not_reported_when_the_state_is_known():
    result, _ = together(Cart(echo=1), paths=("/code?AAAA", "/code?BBBB"))
    assert not result.findings and any("answer without effect" in ln for ln in result.lines)


def test_group_limit_plan_needs_one_group():
    paths = ("/code?AAAA", "/code?BBBB")
    result, lab = together(Cart(), groups=1, paths=paths, check="", limit=1)
    assert [f.check_id for f in result.findings] == ["race.limit_overrun"] and len([h for h in lab.hits if h.method == "POST"]) == 6
    assert not together(Cart(locked=True), groups=1, paths=paths, check="", limit=1)[0].findings


def test_too_few_groups_send_nothing_and_say_why():
    result, lab = together(Cart(), groups=2)
    assert not lab.hits and not result.data["ran"] and result.data["verdict"] == "inconclusive"
    assert "needs one for each order" in result.lines[-1] and "limit" in result.lines[-1]


@pytest.mark.parametrize("locked", [False, True])
def test_reusable_group_finds_a_lost_update(locked):
    """Two deposits: +15 in any order, so one group serves every step. Together one of them is overwritten."""
    account, lock = {"balance": 100}, threading.Lock() if locked else contextlib.nullcontext()

    def deposit(amount):
        def handler(r):
            with lock:
                old = account["balance"]
                time.sleep(0.05)
                account["balance"] = old + amount
            return 200, JSON, '{"ok": true}'
        return handler
    lab = Lab({"/ten": deposit(10), "/five": deposit(5), "/": lambda r: "home",
               "/me": lambda r: (200, JSON, json.dumps({"id": 7, "balance": account["balance"]}))})
    with lab.session(allow=("state_changing",)) as s:
        s.raw_send = make_raw_sender(s.scope, True, 10, s.client)
        result = race.run(s, coerce_params(race, {"request": group_file(lab, 1, ("/ten", "/five")), "check": lab.url("/me"), "reusable": True}))
    assert [f.confidence for f in result.findings] == ([] if locked else ["confirmed"])
    assert all(c["state_change"] == "balance [sum] +15" for c in result.data["controls"])


def test_a_group_that_drifts_is_inconclusive():
    """The same order gives another answer at the end: the groups are not equivalent."""
    cart, n = Cart(), itertools.count()
    inner = cart.code
    cart.code = lambda r: inner(r) if next(n) < 8 else (403, JSON, '{"error": "blocked"}')
    result, _ = together(cart, paths=("/code?AAAA", "/code?BBBB"))
    assert not result.findings and result.data["verdict"] == "inconclusive" and "not equivalent" in result.data["reason"]


def test_an_error_in_the_group_is_not_a_new_outcome():
    """The application notices the collision and refuses one request: the state is new, but nothing was raced."""
    cart = Cart()
    add, pay, paying = cart.add, cart.pay, set()

    def guarded_pay(r):
        paying.add(r.cookies["sid"])
        out = pay(r)
        paying.discard(r.cookies["sid"])
        return out

    def guarded_add(r):
        time.sleep(0.03)
        return (409, JSON, '{"error": "payment in progress"}') if r.cookies["sid"] in paying else add(r)
    cart.pay, cart.add = guarded_pay, guarded_add
    result, _ = together(cart)
    assert not result.findings and any("not judged" in ln for ln in result.lines)


def test_three_members_name_the_orders_left_out():
    (f,) = together(Cart(), groups=3, paths=("/add", "/pay", "/code?AAAA"))[0].findings
    assert f.confidence == "tentative" and any("4 other order(s)" in t for t in f.detail["not_tested"])
    (f,) = together(Cart(), groups=9, paths=("/add", "/pay", "/code?AAAA"))[0].findings
    assert f.confidence == "confirmed" and len(f.detail["controls"]) == 6


def test_limits_of_groups():
    assert "state_changing" in together(Cart(), allow=("safe",))[0].lines[0]
    lab = Lab({})
    with lab.session(allow=("state_changing",)) as s:
        s.raw_send = make_raw_sender(s.scope, True, 10, s.client)
        text = group_file(lab, 3)
        out = race.run(s, coerce_params(race, {"request": text, "check": "http://127.0.0.2/me"}))
        assert "scope" in out.lines[0] and not lab.hits
        for bad in (group_file(lab, 1, ("/add",) * 7), text + "\n###\nPOST http://127.0.0.1/x HTTP/1.1\n\n"):
            with pytest.raises(ValueError):
                race.run(s, coerce_params(race, {"request": bad}))
        with pytest.raises(ValueError, match="limit"):
            race.run(s, coerce_params(race, {"request": text, "limit": 2}))


def test_change_of_a_state_page():
    def diff(before, after, own=(), kind="application/json"):
        a, b = (facts(Resp(True, 200, {"content-type": kind}, t if isinstance(t, str) else json.dumps(t)), own) for t in (before, after))
        return describe(change(a, b))
    order = lambda n, paid, code: {"id": n, "orderNumber": n * 3, "paid": paid, "code": code, "createdAt": "2027-01-01T10:00:00Z"}
    assert "orders.paid [sum] +10" in diff({"orders": []}, {"orders": [order(7, 10, "AAAA")]}, ("AAAA",))
    assert diff({"orders": []}, {"orders": [order(7, 10, "AAAA")]}, ("AAAA",)) == diff({"orders": []}, {"orders": [order(9, 10, "BBBB")]}, ("BBBB",))
    assert diff({"served": 1767261600123, "updated_at": 5}, {"served": 1767261600999, "updated_at": 6}) == "no change"
    page = "<p>Total: {}</p>{}"
    assert diff(page.format("1,120.00", ""), page.format("1,110.00", "<li>Order 8812</li>"), kind="text/html") == "Total: 0 [amount 1] -10; Order 0 [lines] +1"


# ── the scheme of a raw request ──────────────────────────────────────────────

def raw_request(host, extra=""):
    return f"POST /a HTTP/1.1\nHost: {host}\n{extra}Content-Type: text/plain\n\nx"


@pytest.mark.parametrize("text, url", [
    (raw_request("in.test"), "https://in.test/a"),
    (raw_request("in.test:80"), "http://in.test:80/a"),
    (raw_request("in.test:8443"), "https://in.test:8443/a"),
    (raw_request("in.test:8080", "Origin: http://in.test:8080\n"), "http://in.test:8080/a"),
    (raw_request("in.test:8080", "Referer: http://in.test:8080/form\n"), "http://in.test:8080/a"),
    (raw_request("in.test:8080", "Referer: http://other.test:8080/form\n"), "https://in.test:8080/a"),
    (raw_request("in.test", "Referer: http://in.test/form\n"), "https://in.test/a"),       # a bare host may serve both
    (raw_request("127.0.0.1:9000"), "http://127.0.0.1:9000/a"),
    (raw_request("in.test:8080") + "\n###\ncurl http://in.test:8080/b", "http://in.test:8080/a"),
])
def test_scheme_of_a_raw_request(text, url):
    assert race.parse_requests(text)[0].url == url
    assert race.parse_requests(text, "http")[0].url.startswith("http://")


def test_nothing_sent_is_said_plainly():
    """https to a plain http server: no request arrives, so there is no verdict about a limit."""
    text = lambda lab: request(lab, "AAAA-1", "BBBB-2").replace(f"POST {lab.base}", "POST ")
    for kw in ({}, {"limit": 1}, {"baseline": False}):
        result, lab = go(Shop(), text=text, scheme="https", **kw)
        assert not lab.hits and "no request reached https://127.0.0.1" in result.lines[0] and "Is it http?" in result.lines[0]
        assert not any("used up" in ln for ln in result.lines)
    result, _ = go(Shop(), text=text)
    assert result.findings                                          # a loopback address is http unless told otherwise
