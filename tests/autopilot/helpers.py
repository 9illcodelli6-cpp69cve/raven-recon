"""A loopback application with a front page, robots.txt and a few planted flaws, and a guarded session to it."""
import contextlib
import threading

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


class NoWait(threading.Event):
    """A stop event that never sleeps: the client's pacing costs no time."""

    def wait(self, timeout=None):
        return self.is_set()


def hunt(lab, the_rules, ask=None, *, targets=("/",), seeds=(), before=None, options=None, clock=None, **session_kw):
    """``(result dict, guard, Hunt)`` of one run without pacing: Auto when ``ask`` is None. ``before(guard, session)``
    may change things first. The lab stays readable (``lab.hits``) and is closed."""
    from raven.autopilot.hunt import Hunt, Options
    with guarded(lab, the_rules, **session_kw) as (guard, session):
        session.client.stop = NoWait()
        if clock:
            guard._clock = clock
        if ask is None:
            guard.auto()
        if before:
            before(guard, session)
        options = Options(**{"browser": False, "oob_wait": 0.0, **(options or {})})
        run = Hunt(session, guard, ask or (lambda step: "no"), options)
        out = run.run([lab.url(t) if t.startswith("/") else t for t in targets], seeds).to_dict()
        return out, guard, run
