"""Leads in a whole scan: from the requests alone, also the held ones, and with what the answers said about a limit."""
import json

from raven.active.engine import Scanner, ScanOptions
from raven.active.http import Req
from raven.active.report import lead_lines, to_markdown

from .lab import Lab

J = {"Content-Type": "application/json"}
FORM = {"Content-Type": "application/x-www-form-urlencoded"}


def scan(routes, reqs, allow=("safe", "state_changing"), checks=("sqli.error", "sqli.boolean", "xss.reflected"), fuzz=False):
    lab = Lab(routes)
    with lab.session(allow=allow, headers={"Cookie": "sid=a1"}) as s:
        s.client.logins.fuzz, s.client.logins.attempts = fuzz, 60 if fuzz else 2
        s.client.back_off = lambda *a: None
        report = Scanner(s, ScanOptions(checks=checks)).run([Req(lab.url(p), m, h, b) for p, m, h, b in reqs])
    return report, {(s["kind"], s["url"].removeprefix(lab.base)) for s in report.signals if s["kind"].startswith("logic.")}, lab


ORDER = ("/shop/order", "POST", FORM, "sku=scarf&qty=1&price=24.00")


def test_a_held_request_is_a_lead_and_is_not_sent():
    report, got, lab = scan({}, [ORDER], allow=("safe",))
    assert got == {("logic.client-price", "/shop/order"), ("logic.amount", "/shop/order")} and lab.hits == [] and report.findings == []
    told = "\n".join(lead_lines(report.signals))
    assert "price comes from the browser" in told and "24.00" not in told
    assert "## To try by hand" in to_markdown(report)


def test_a_field_that_a_check_added_is_no_lead():
    """The mass-assignment check sends names like price by itself."""
    me = {"name": "x", "role": "user"}

    def route(r):
        if r.method == "PATCH":
            me.update(r.json or {})
        return 200, J, json.dumps(me)
    _, got, lab = scan({"/me": route}, [("/me", "PATCH", J, '{"name": "x"}')], checks=())
    assert got == set() and len({tuple(h.json or ()) for h in lab.hits if h.method == "PATCH"}) > 1      # other names were sent


def verify(limit):
    tries = []

    def route(r):
        tries.append(1)
        if limit and len(tries) > limit:
            return 429, J, '{"error":"slow down"}'
        return 401, J, '{"error":"wrong code"}'
    return route


def test_a_limit_met_by_the_scan_itself_ends_the_lead():
    body = json.dumps({"code": "12"})
    checks = ("sqli.error", "sqli.boolean", "nosqli.operator", "ssti.eval", "cmdi.echo")
    report, got, lab = scan({"/otp/verify": verify(0), "/pin/verify": verify(6)}, [("/otp/verify", "POST", J, body), ("/pin/verify", "POST", J, body)], checks=checks, fuzz=True)
    assert got == {("logic.code-attempts", "/otp/verify")}
    sent = [h.json["code"] for h in lab.hits if h.path == "/otp/verify"]
    assert len(sent) >= 5 and not any(c.isdigit() and c != "12" for c in sent)              # tests for other flaws, no guesses


def test_pages_of_one_kind_are_one_line():
    page = lambda r: (200, {"Content-Type": "text/html"}, "<p>anna.weber@kranzberg-post.de</p>")  # noqa: E731
    report, got, _ = scan({"/parcels/*": page, "/orders/*": page}, [("/parcels/8082", "GET", {}, ""), ("/orders/77", "GET", {}, "")])
    (row,) = [s for s in report.signals if s["kind"] == "logic.object-id"]
    assert row["pages"] == 2 and len(row["urls"]) == 2 and "(1 more addresses)" in lead_lines(report.signals)[0]
