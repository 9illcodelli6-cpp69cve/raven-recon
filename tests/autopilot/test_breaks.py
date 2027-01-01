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
])
def test_reads_that_act_are_not_followed(url):
    assert dangerous("https://a.example.com" + url)


@pytest.mark.parametrize("url", [
    "/payments", "/search?q=pay", "/blog/how-to-pay-your-bills", "/x?_method=GET", "/products?sort=close", "/closed", "/blocks/5",
    "/transfers/list", "/api/users?action=view", "/accepted-cards", "/reset-password", "/subscribers",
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
