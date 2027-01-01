"""The breaks an independent review proved against Auto, each kept closed by a test."""
import threading
import time

import pytest

from raven.active.dns import Resolver
from raven.active.http import Client, Req, Resp, StopScan
from raven.active.session import Session
from raven.active.tools.crawl import dangerous
from raven.autopilot.guard import Audit, Guard
from raven.autopilot.hunt import Hunt, Options
from raven.autopilot.rules import Rules

from .helpers import guarded, rules, site


def client(seen, **kw):
    return Client(lambda r: seen.append(r) or {"ok": True, "status": 200, "body": "", "headers": {}}, allows_url=lambda u: True, rate=1e6, **kw)


def test_the_second_accounts_credential_stays_with_the_named_hosts():
    seen = []
    c = client(seen)
    s = Session(c, None, identities={"bob": {"Cookie": "session=BOB-SECRET", "X-Note": "bob"}})
    c.bind_credentials(["https://app.lab.example/"])
    for host in ("app", "ugc"):
        s.send(Req(f"https://{host}.lab.example/", headers={"Cookie": "session=BOB-SECRET"}), identity=False)
    assert seen[0]["headers"] == {"Cookie": "session=BOB-SECRET"} and seen[1]["headers"] == {}


@pytest.mark.parametrize("url", [
    "/pay", "/transfer?to=1&amount=5", "/approve", "/account/close", "/users/5/block", "/invite/accept?token=a", "/x?_method=PUT",
    "/x?_method=patch", "/x?X-HTTP-Method-Override=DELETE", "/cart?action=purchase", "/a/confirm", "/x%3F_method=PUT", "/users/confirmEmail",
    "/cart/add", "/verify-email?token=ab", "/subscription/end", "/items/5?action=update", "/approve/17",
])
def test_reads_that_act_are_not_followed(url):
    assert dangerous("https://a.example.com" + url)


@pytest.mark.parametrize("url", [
    "/payments", "/search?q=pay", "/blog/how-to-pay-your-bills", "/x?_method=GET", "/products?sort=close", "/closed", "/blocks/5",
    "/transfers/list", "/api/users?action=view", "/accepted-cards", "/reset-password", "/subscribers", "/policies/refund-policy",
    "/buy/phones?id=3", "/js/transfer.js", "/verify-email", "/address", "/help/how-do-i-close-my-account",
])
def test_ordinary_pages_are_still_read(url):
    assert not dangerous("https://a.example.com" + url)


def test_dns_work_ends_with_auto():
    guard = Guard(Rules(include=("*.example.com",), reviewed=True, automation="allowed"), audit=Audit())
    guard.auto()
    guard.started(True)
    c = client([])
    c.ended = guard.ended
    asked = []

    class Slow(Resolver):
        def resolve(self, name):
            asked.append(name)
            time.sleep(0.01)
            return None
    threading.Timer(0.1, guard.manual).start()
    with pytest.raises(StopScan):
        Slow(servers=["127.0.0.1"]).resolve_many([f"n{i}.example.com" for i in range(5000)], stop=c.halted)
    assert len(asked) < 1000


def test_raw_exchanges_are_in_the_audit_log_and_posting_checks_are_held():
    lab = site()
    with guarded(lab, rules(lab, allow=("safe", "intrusive"))) as (guard, session):
        guard.auto()
        assert guard.judge(risk="intrusive", urls=[lab.url("/")], checks=["smuggling.timing"])[0] == "hold"
        session.client.record = guard.after
        from raven.active.raw import make_raw_sender
        raw = make_raw_sender(session.scope, True, 5.0, session.client)
        before = guard.audit.count
        raw.ws_handshake(lab.url("/"))
        assert guard.audit.count == before + 1


def test_intrusive_hunt_sends_reads_only_and_logs_each_one():
    lab = site()
    with guarded(lab, rules(lab, allow=("safe", "intrusive"), headers=(("X-Bug-Bounty", "me"),))) as (guard, session):
        session.client.always = guard.rules.headers
        guard.auto()
        logged, write = [], guard.audit.write
        guard.audit.write = lambda event, **data: (event == "request" and logged.append(data["url"]), write(event, **data))[1]
        Hunt(session, guard, None, Options(browser=False)).run([lab.url("/")])
        assert {r.method for r in lab.hits} <= {"GET", "HEAD", "OPTIONS"}
        assert all(r.headers.get("x-bug-bounty") == "me" for r in lab.hits)
        assert len(logged) >= len(lab.hits) > 100


def test_a_session_header_with_an_unusual_name_is_not_the_programs_header(tmp_path):
    from raven.active.cli import parser
    from raven.autopilot.cli import rules_from
    args = parser().parse_args(["auto", "--scope", "a.example.com", "-H", "X-JWT: eyJhbGciOi", "-H", "X-User: 1001", "-H", "X-Bug-Bounty: me"])
    assert rules_from(args).headers == (("X-Bug-Bounty", "me"),)


@pytest.mark.parametrize("bad", [True, False])
def test_auto_replays_reads_as_the_second_account(bad):
    lab = site(False)
    
    def note(r):
        who = {"session=alice": "alice", "session=bob": "bob"}.get(r.headers.get("cookie", ""))
        if who is None or who == "bob" and not bad:
            return 403, {"Content-Type": "application/json"}, '{"error": "no"}'
        return 200, {"Content-Type": "application/json"}, '{"id": 7, "owner": "alice", "email": "alice@example.com", "note": "ravenA-private-words-of-alice"}'
    lab.routes["/api/notes/7"] = note
    names = {"session=alice": "alice", "session=bob": "bob"}
    lab.routes["/api/me"] = lambda r: (200, {"Content-Type": "application/json"}, '{"email": "%s@example.com"}' % names.get(r.headers.get("cookie"), "no"))
    home = lab.routes["/"]
    lab.routes["/"] = lambda r: (200, {"Content-Type": "text/html"}, home(r)[2] + '<a href="/api/notes/7">n</a><a href="/api/me">me</a>')
    with guarded(lab, rules(lab), identities={"bob": {"Cookie": "session=bob"}}) as (guard, session):
        session.client.headers = (("Cookie", "session=alice"),)
        session.client.bind_credentials([lab.url("/")])
        guard.auto()
        result = Hunt(session, guard, None, Options(browser=False, sweep=False, max_rounds=1)).run([lab.url("/")]).to_dict()
    hits = [f for f in result["findings"] if f["check_id"].startswith("authz") and "/api/notes/7" in f["url"]]
    assert bool(hits) is bad, [(s["title"], s["note"]) for s in result["steps"]]
