"""Leads for business-logic tests: the shape of a request decides, and nothing is called a finding."""
import json

import pytest

from raven.analyzers.logic_leads import MIN_ANSWERS, Seen, leads, limited, words


def write(path, *fields, method="POST", **kw):
    return leads(Seen(method, "https://shop.test" + path, tuple(("form", n, v) for n, v in fields), **kw))


def kinds(signals):
    return [s.kind for s in signals]


@pytest.mark.parametrize("path,fields,expected", [
    ("/shop/order", [("sku", "scarf"), ("qty", "1"), ("price", "24.00")], ["logic.client-price", "logic.amount"]),
    ("/api/cart", [("items[0].unitPrice", "9.5")], ["logic.client-price"]),
    ("/wallet/transfer", [("to", "17"), ("cents", "5")], ["logic.amount"]),
    ("/donations", [("amount", "20,00")], ["logic.amount"]),
    ("/shop/order", [("sku", "scarf"), ("note", "total loss")], []),            # words, not a number
    ("/contact", [("points", "3")], []),                                         # no money or goods in sight
    ("/profile", [("priceless", "1"), ("pricelist", "2")], []),
])
def test_amounts_and_prices(path, fields, expected):
    got = write(path, *fields)
    assert kinds(got) == expected
    assert all(s.detail["lead"] and s.detail["try_by_hand"] and s.severity in ("low", "medium") for s in got)
    assert write(path, *fields, method="GET") == []


def test_values_are_never_quoted():
    got = json.dumps([s.to_dict() for s in write("/pay", ("amount", "98765"), ("price", "43210")) + write("/otp/verify", ("code", "772291"))])
    assert not any(v in got for v in ("98765", "43210", "772291"))


@pytest.mark.parametrize("path,name,value,found", [
    ("/auth/otp/verify", "code", "12", True), ("/login", "pin", "0000", True), ("/mfa", "token", "123456", True), ("/verify", "smsCode", "1234", True),
    ("/wallet/redeem", "code", "SPRING", False), ("/search", "code", "12", False), ("/auth/otp/verify", "code", "x" * 40, False),
    ("/shipping", "pin", "see note", False)])
def test_short_codes(path, name, value, found):
    assert ("logic.code-attempts" in kinds(write(path, (name, value)))) is found


def test_what_is_known_of_a_limit_decides():
    ask = lambda **kw: write("/otp/verify", ("code", "12"), **kw)  # noqa: E731
    (unsent,) = ask()
    (few,) = ask(status=401, answers=MIN_ANSWERS - 1)
    assert (unsent.severity, few.severity) == ("low", "low") and "too few to say" in unsent.evidence and "4 answers" in few.evidence
    (seen,) = ask(status=401, answers=40)
    assert seen.severity == "medium" and "40 answers" in seen.evidence
    for kw in ({"status": 429}, {"status": 401, "headers": ("RateLimit-Remaining",)}, {"status": 401, "body": '{"attemptsLeft": 3}'},
               {"status": 200, "body": "Too many wrong codes"}):
        assert ask(answers=40, **kw) == [], kw
    assert limited((), "", 423) and not limited(("content-type",), "<p>Wrong code</p>", 401)


def test_a_graphql_operation_that_checks_a_code():
    seen = Seen("POST", "https://a.test/graphql", (("json", "variables.p", "12"),), "mutation($p:String!){checkPin(pin:$p)}")
    (s,) = leads(seen)
    assert s.kind == "logic.code-attempts" and any("aliases" in t for t in s.detail["try_by_hand"])
    assert leads(Seen("POST", "https://a.test/graphql", (("json", "variables.p", "12"),), "query($p:ID!){campaign(id:$p){title}}")) == []


PARCEL = "<dl><dt>To</dt><dd>Anna Weber</dd><dt>Contact</dt><dd>anna.weber@kranzberg-post.de</dd></dl>"


@pytest.mark.parametrize("url,field,body,signed,found", [
    ("/parcels/80820", ("path", "segment2", "80820"), PARCEL, True, True),
    ("/statements?user=17", ("query", "user", "17"), json.dumps({"email": "anna.weber@kranzberg-post.de"}), True, True),
    ("/parcels/80820", ("path", "segment2", "80820"), PARCEL, False, False),                # open to everybody: nothing to get around
    ("/zones/80820", ("path", "segment2", "80820"), "<p>Delivery in 2 days</p>", True, False),
    ("/news?page=12", ("query", "page", "12"), PARCEL, True, False),
    ("/archive/2026", ("path", "segment2", "2026"), PARCEL, True, False),
    ("/parcels/5f0c-aa", ("path", "segment2", "5f0c-aa"), PARCEL, True, False)])
def test_countable_objects(url, field, body, signed, found):
    got = leads(Seen("GET", "https://a.test" + url, (field,), status=200, body=body, signed_in=signed))
    assert kinds(got) == (["logic.object-id"] if found else [])
    assert "anna" not in json.dumps([s.to_dict() for s in got])


def test_words():
    assert words("unitPrice") == {"unit", "price", "unitprice"} and "otp" in words("user_otp")
