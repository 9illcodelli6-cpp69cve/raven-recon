"""Reads that follow from the answers: own ids in the addresses of scripts, lists above objects, headers, user_id, a visitor's pages."""
import json
import re

import pytest

from raven.active.http import Req, Resp
from raven.active.idledger import IdLedger
from raven.autopilot import follow
from tests.active.lab import Lab

from .helpers import hunt, page, rules
from .test_handover import ALICE, BOB, doc, two_accounts, who
from .test_hunt import SMALL, only, paths, skill  # noqa: F401  (``only`` is a fixture)
from .test_resume import killed, part, whole

H = "https://app.example.com"


def ledger(**answers):
    """What account A was told, by path."""
    out = IdLedger()
    for path, value in answers.items():
        out.learn("owner", Req(H + path.replace("_", "/")), Resp(ok=True, status=200, headers={"content-type": "application/json"}, body=json.dumps(value)))
    return out


MINE = {"_api_projects": {"items": [{"id": 2101, "name": "a"}]}, "_api_projects_2101_invoices": {"items": [7001]}, "_api_me": {"id": 11, "tenant_id": 501}}


def after(url, status=None, thin=(), headers=None, known=MINE):
    req = Req(H + url)
    got = follow.further([req], {} if status is None else {req.url: status}, [H + t for t in thin], {H + k: v for k, v in (headers or {}).items()}, ledger(**known))
    return [(r.url.removeprefix(H), dict(r.headers)) for r in got]


@pytest.mark.parametrize("url, status, want", [
    ("/api/projects/1/invoices/1", 403, "/api/projects/2101/invoices/7001"),                    # both ids, and not each alone
    ("/api/projects/1/invoices/1", None, "/api/projects/2101/invoices/7001"),                   # never asked, but plainly a sample
    ("/api/projects/1/tasks/1", 403, "/api/projects/2101/tasks"),                               # no task known: its list
    ("/api/projects/2101/invoices/7001", 200, "/api/projects/2101/invoices"),                   # the list above an object that exists
    ("/api/report?project_id=1&x=2", 400, "/api/report?project_id=2101&x=2"),
])
def test_what_is_asked_next(url, status, want):
    assert (want, {}) in after(url, status)


def test_what_is_left_alone():
    assert after("/api/projects/2203/invoices/7001", 200)[0][0] == "/api/projects/2203/invoices"        # it works: the id is right, whoever's it is
    assert not [u for u, _ in after("/api/projects/2203", None) if "2101" in u]                 # a real id nobody asked for yet
    assert after("/api/templates/1", 404, known={}) == [("/api/templates", {})] and after("/api/v2/9", 404) == [] and after("/about", 200) == []
    assert all("7001" not in u for u, _ in after("/api/orders/1", 404))                         # an invoice is no order


def test_made_up_query_values_are_dropped():
    assert ("/api/orders", {}) in after("/api/orders?status=1", 200, thin=["/api/orders?status=1"])
    assert ("/api/orders", {}) not in after("/api/orders?status=open", 200)


def test_a_header_that_scripts_send():
    got = after("/api/billing", 400, headers={"/api/billing": ["X-Tenant-Id", "Authorization", "X-CSRF-Token", "X-Trace"]})
    assert ("/api/billing", {"X-Tenant-Id": "501"}) in got and not [h for _, h in got if set(h) - {"X-Tenant-Id"}]


@pytest.mark.parametrize("text, want", [('{"items": [], "total": 0, "page": 1}', True), ("[]", True), ('{"items": [{"id": 1}]}', False), ('{"ok": true}', True),
                                        ('{"name": "x"}', False), ("<p>", None), ("[" * 100_000, None)])
def test_an_answer_without_data(text, want):
    assert follow.empty(text) is want


# ── in a hunt ────────────────────────────────────────────────────────────────

PROJECTS = {"2101": "alice", "2203": "bob"}
INVOICES = {"7001": ("2101", "Nordwind AG", "12400.50"), "7002": ("2203", "Initech GmbH", "88100.25")}
SCRIPT = """const api='/api';const g=(p,h)=>fetch(api+p,{headers:h||{}}).then(r=>r.json());
export const inv=(p,i)=>g('/projects/'+p+'/invoices/'+i), orders=s=>g(`/orders?status=${s}`), bill=t=>g('/billing',{'X-Tenant-Id':t});"""


def saas(bad):
    """Nothing but the script names the nested objects; the twin binds them to their parent, the order list to the session and
    the tenant header to the account."""
    home = {"alice": "501", "bob": "502"}

    def signed(fn):
        return lambda r: fn(r, who(r)) if who(r) else doc({"error": "unauthorized"}, 401)

    def below(r, me):
        parts = r.path.strip("/").split("/")                   # api projects P invoices [I]
        if PROJECTS.get(parts[2]) != me:
            return doc({"error": "forbidden"}, 403)
        if len(parts) == 3:
            return doc({"id": int(parts[2]), "name": f"Project of {me}"})
        if parts[3] != "invoices":
            return doc({"error": "not found"}, 404)
        if len(parts) == 4:
            return doc({"items": [k for k, v in INVOICES.items() if v[0] == parts[2]]})
        row = INVOICES.get(parts[4])
        if row is None or not bad and row[0] != parts[2]:
            return doc({"error": "not found"}, 404)
        return doc({"id": int(parts[4]), "customer": row[1], "amount": row[2], "iban": "DE89370400440532013000"})

    def orders(r, me):
        who_ = {"1005": "alice", "1003": "bob"}.get(r.query.get("user_id", ""), me) if bad else me
        return doc({"items": [{"id": 300 + len(who_), "email": f"{who_}@widgets-{who_}.io", "item": f"Seat of {who_}"}] if r.query.get("status", "all") == "all" else []})

    def billing(r, me):
        tenant = r.headers.get("x-tenant-id", "")
        if tenant not in home.values():
            return doc({"error": "X-Tenant-Id required"}, 400)
        if not bad and tenant != home[me]:
            return doc({"error": "forbidden"}, 403)
        owner = {v: k for k, v in home.items()}[tenant]
        return doc({"tenant_id": int(tenant), "billing_email": f"{owner}@widgets-{owner}.io", "card_last4": "4242", "street": f"{owner} street 5"})
    return Lab({
        "/": lambda r: page('<a href="/api/me">me</a><a href="/api/projects">p</a><script src="/app.js"></script>' + ("" if who(r) else '<a href="/join">join</a>')),
        "/join": lambda r: page('<form method="post" action="/join"><input name="email"></form>'),
        "/app.js": lambda r: (200, {"Content-Type": "text/javascript"}, SCRIPT),
        "/api/me": signed(lambda r, me: doc({"id": 1000 + len(me), "email": f"{me}@widgets-{me}.io", "tenant_id": int(home[me])})),
        "/api/projects": signed(lambda r, me: doc({"items": [{"id": int(k), "name": f"Project of {me}"} for k, v in PROJECTS.items() if v == me]})),
        "/api/projects/*": signed(below), "/api/orders": signed(orders), "/api/billing": signed(billing)})


@pytest.mark.parametrize("bad", [True, False])
def test_objects_that_only_a_script_names(only, bad):  # noqa: F811
    only(skill("js", "has:js", tools="jsrecon"), skill("idor", "has:two-accounts", tools="authz"))
    lab = saas(bad)
    out, _, run = two_accounts(lab, options={"max_rounds": 2})
    where = {re.sub(r"\d+", "N", f["url"].partition("/api")[2].partition("?")[0]) + ("?" + f["param"] if f["check_id"].startswith("params") else "") for f in out["findings"]}
    assert where == ({"/projects/N/invoices/N", "/orders?user_id", "/billing"} if bad else set()), (out["steps"], out["findings"])
    assert {h.method for h in lab.hits} <= {"GET", "HEAD", "OPTIONS"} and out["errors"] == []
    assert {"/api/projects/2101/invoices", "/api/projects/2101/invoices/7001", "/api/orders"} <= set(paths(lab))


def test_ids_come_from_answers_only(only):  # noqa: F811
    """Every id asked for was in an answer, is the sample of the address itself, or is the random control of a comparison."""
    only(skill("js", "has:js", tools="jsrecon"), skill("idor", "has:two-accounts", tools="authz"))
    lab = saas(True)
    two_accounts(lab, options={"max_rounds": 2})
    asked = {v for p in paths(lab) for v in re.findall(r"/(\d+)(?=/|$)", p)}
    assert {v for v in asked if len(v) < 9} <= {"1", "2101", "2203", "7001", "7002", "305"}            # 305: an order in the list


def test_a_visitor_sees_other_pages(only):  # noqa: F811
    only(skill("x", "has:nothing"))
    lab = saas(True)
    out, guard, _ = two_accounts(lab)
    assert any(s["title"].startswith("Look at 1 host(s) as a visitor") for s in out["steps"])
    assert not [h for h in lab.hits if h.path == "/join" and h.headers.get("cookie")] and [h for h in lab.hits if h.path == "/join"]
    assert any(s["title"] == "POST /join" for s in out["next_steps"]) and {h.method for h in lab.hits} <= {"GET", "HEAD"}


def test_without_a_session_nobody_is_looked_at_twice(only):  # noqa: F811
    only(skill("x", "has:nothing"))
    lab = saas(True)
    out, _, _ = hunt(lab, rules(lab), options=SMALL)
    assert not [s for s in out["steps"] if "visitor" in s["title"]]


def test_the_budget_goes_to_what_answers_first(only):  # noqa: F811
    """Endpoints that are gone are tested last, one with a leak first."""
    only(skill("x", "has:params", checks="xss.reflected"))
    lab = Lab({"/": lambda r: page('<a href="/api/gone/a?q=1">a</a><a href="/plain?q=1">b</a><a href="/leak?q=1">c</a>'), "/plain": lambda r: page("<p>fine"),
               "/leak": lambda r: page("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA7bq1\n-----END RSA PRIVATE KEY-----\npostgres://app:Zk3vQ9xT@db.internal/x"),
               "/api/gone/a": lambda r: (404, {"Content-Type": "text/html"}, "<p>gone")})
    _, _, run = hunt(lab, rules(lab), options={"sweep": True, "max_rounds": 1})
    worth = {k[1].rsplit("/", 1)[-1].partition("?")[0]: v for k, v in run._worth(run.surface.requests).items()}
    assert worth["leak"] > worth["plain"] >= 0 and worth.get("a", -1) < 0, worth


def test_one_look_at_each_page_comes_before_the_long_tests():
    """A check that is sent once per request runs on every page before the ones that try each input many times."""
    names = ("news", "about", "team", "jobs", "press", "terms", "contact", "help")
    lab = Lab({"/": lambda r: page("".join(f'<a href="/{n}?a=1&b=2&c=3">x</a>' for n in names)),
               **{f"/{n}": (lambda r, n=n: page(f"page {n} " + (r.headers.get("x-forwarded-host", "") and
                                                 f'<a href="https://{r.headers["x-forwarded-host"]}/reset">reset</a>') * (n == "help"))) for n in names}})
    out, _, run = hunt(lab, rules(lab, max_requests=220), options={"max_rounds": 0, "oob_wait": 0.0})
    titles = [s["title"].partition(":")[0] for s in out["steps"] if s["title"].startswith("Sweep")]
    assert titles == sorted(titles, key=["Sweep, one look at each", "Sweep, the worst first", "Sweep", "Sweep, lesser checks"].index) and titles[0] == "Sweep, one look at each"
    assert "host.reflection" in {f["check_id"] for f in out["findings"]} and "budget" in out["stopped"]


# ── over a kill ──────────────────────────────────────────────────────────────

WHO = dict(headers=dict(ALICE), identities=BOB, accounts={"headers": ["cookie"], "identities": ["bob"], "login": False}, options={**SMALL, "max_rounds": 2})
ONCE = ("Ask for ", "Look at 1 host(s) as a visitor", "Try names such as")


@pytest.mark.parametrize("at", [25, 34, 60, 90, 120])
def test_what_was_followed_is_not_followed_again(only, tmp_path, at):  # noqa: F811
    only(skill("js", "has:js", tools="jsrecon"), skill("idor", "has:two-accounts", tools="authz"))
    lab = saas(True)
    killed(lab, tmp_path, at, **WHO)
    done = [s["title"] for s in json.loads((tmp_path / "resume" / "state.json").read_text())["result"]["steps"] if s["state"] == "done"]
    out, h = whole(lab, tmp_path, **WHO)
    lab.close()
    where = {re.sub(r"\d+", "N", f["url"].partition("/api")[2].partition("?")[0]) for f in out["findings"]}
    assert where == {"/projects/N/invoices/N", "/orders", "/billing"} and out["errors"] == [], out["steps"]
    later = [s["title"] for s in out["steps"]][len(done):]
    assert not [t for t in later if t.startswith(ONCE) and t in done]
    assert {x.method for x in lab.hits} <= {"GET", "HEAD", "OPTIONS"}


def test_what_the_answers_gave_is_kept_over_a_resume(only, tmp_path):  # noqa: F811
    from raven.autopilot import saved
    only(skill("js", "has:js", tools="jsrecon"), skill("idor", "has:two-accounts", tools="authz"))
    lab = saas(True)
    with part(lab, tmp_path, **WHO) as (h, run):
        run()
    with part(lab, tmp_path, **WHO) as (again, _):
        saved.load(again, again.saved, [])
        for name in ("_asked", "_by_script", "_id_words", "_form_at"):
            assert getattr(h, name) and getattr(again, name) == getattr(h, name), name
        assert +again._better == +h._better and again._better
    lab.close()
