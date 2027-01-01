"""A loopback application with a front page, robots.txt and a few planted flaws, and a guarded session to it."""
import contextlib

from raven.active.http import Client
from raven.active.session import Session
from raven.autopilot.guard import Audit, Guard
from raven.autopilot.rules import Rules
from raven.sec_ai.cli import make_sender
from tests.active.test_benchmark import app, page

ROBOTS = "User-agent: *\nDisallow: /private\nAllow: /private/help\nCrawl-delay: 0\n"
LINKS = ("/product?id=1", "/search?q=chair", "/hello?name=ann", "/ping?host=a", "/doc?file=guide.txt", "/go?next=/",
         "/private/report?id=3", "/private/help", "/logout", "/account/delete?id=1", "/denied/area?q=1")


def site(bad=True, robots=ROBOTS):
    lab = app(bad)
    lab.routes["/"] = lambda r: page("".join(f'<a href="{u}">{u}</a>' for u in LINKS) + '<form method="post" action="/order"><input name="item"></form>')
    lab.routes["/robots.txt"] = lambda r: (200, {"Content-Type": "text/plain"}, robots)
    for path in ("/private/report", "/private/help", "/logout", "/account/delete", "/denied/area"):
        lab.routes[path] = lambda r: page("ok " + r.query.get("q", ""))
    return lab


def rules(lab, **kw):
    kw = {"rate": 20.0, "reviewed": True, "automation": "allowed", "max_requests": 4000, **kw}
    return Rules(include=("127.0.0.1",), ports=(lab.port,), **kw)


@contextlib.contextmanager
def guarded(lab, the_rules, **session_kw):
    guard = Guard(the_rules, audit=Audit())
    scope = guard.scope
    client = Client(make_sender(scope, allow_private=True, timeout=10), allows_url=scope.allows_url,
                    max_requests=the_rules.max_requests, rate=10_000)
    try:
        yield guard, Session(client, scope, allow_risk=the_rules.allow, allow_private=True, **session_kw)
    finally:
        lab.close()
