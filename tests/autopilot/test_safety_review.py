"""What an independent review got past Auto's limits, each as a test. Loopback servers only."""
import json
import socket
import threading
import time
from urllib.parse import parse_qsl

import pytest

from raven.active import cli
from raven.active.gqlread import not_a_read, writes_by_get
from raven.active.http import Client, Req, StopScan
from raven.active.raw import make_raw_sender
from raven.active.tools.crawl import dangerous
from raven.autopilot import alone
from raven.autopilot.guard import Audit, Guard, Robots, mask, verify_audit
from raven.autopilot.rules import Rules, with_policy
from raven.autopilot.saved import Saved
from raven.sec_ai.cli import make_sender

from .helpers import hunt, page, rules, site

# ── the program's text ───────────────────────────────────────────────────────

SCOPE = ("acme.test", "*.acme.test")


def read(text, **kw):
    return with_policy(Rules(include=SCOPE, reviewed=True, rate=10, **kw), text)


@pytest.mark.parametrize("text", [
    "Testing tools that fire off requests on their own are not something we tolerate. Please test by hand.",
    "We ask researchers to keep their hands off tooling such as Nessus, Acunetix or ffuf.",
    "Use of automated scanners will lead to a ban from the program.",
    "Automated testing requires written approval from security@acme.test first.",
    "Ask us before you point any scanner at us.",
    "You may use automation with our prior consent.",
    "Automated testing is welcome provided that you whitelist your IP with us beforehand.",
    "This program is currently suspended and not accepting tests.",
    "Automated testing is welcome between 22:00 and 06:00 CET.",
    "Automated tools are allowed. Max. 2 concurrent connections.",
    "Automated tools are allowed. Single-threaded only.",
    "Automated tools are allowed. Subdomains starting with dev- are not in scope.",
    "Automated tools are allowed. Hosts matching *-internal.acme.test are excluded.",
    "Automated tools are allowed. In scope: app.acme.test, api.acme.test. Nothing else.",
    "Automated tools are allowed on the test environment (test.acme.test). On production they are not.",
    "Automated tools are allowed. Put your handle into the X-Researcher header, otherwise the WAF will block you.",
    "Automated tools are allowed. Keep requests to a minimum; a handful per minute is fine.",
    "We love tools! Just kidding: scripts get you banned.",
    "We only accept manual research.",
    "This is a manual testing program.",
])
def test_a_text_that_does_not_clearly_allow_it_keeps_auto_off(text):
    assert read(text).auto_blockers()


@pytest.mark.parametrize("text, host, path", [
    ("Automated testing is welcome.\nOut of scope\n- billing.acme.test\n- anything under acme.test/careers", "billing.acme.test", "acme.test/careers"),
    ("Automated testing is welcome. Our checkout (/checkout and /payment) is run by a partner, please leave it out of your tests.", "", "/checkout"),
    ("Automated testing is welcome. Hands off the /support endpoints: real people answer those tickets.", "", "/support"),
    ("Automated testing is welcome. Please skip /api/v1/payments, it moves real money.", "", "/api/v1/payments"),
    ("Automated testing is welcome. Everything ending in .corp.acme.test is internal: no testing.", "*.corp.acme.test", ""),
    ("Automated testing is welcome. The US site (us.acme.test) has its own program.", "us.acme.test", ""),
    ("Automated testing is welcome. mail[.]acme[.]test and hxxps://vpn.acme.test are out of scope.", "mail.acme.test", ""),
])
def test_what_is_not_theirs_is_left_alone(text, host, path):
    got = read(text)
    assert (not host or host in got.exclude) and (not path or path in got.deny_paths) or got.auto_blockers()


@pytest.mark.parametrize("text, rate", [
    ("Automated tools are allowed. Please leave at least two seconds between requests.", 0.5),
    ("Automated tools are allowed. Crawl politely: wait 500ms between calls.", 2.0),
])
def test_a_pause_between_requests_is_a_rate(text, rate):
    assert read(text).rate <= rate


def test_time_based_tests_are_closed_when_the_text_rules_them_out():
    assert "sqli.time" in read("Automated testing is welcome. DoS, load tests and anything time based are out.").deny_checks


@pytest.mark.parametrize("text", [
    "Automated testing is welcome. Please keep it below 5 requests per second and use your own accounts.",
    "Scanners are allowed. Do not access other people's data. Report what you find through the form.",
    "## Scope\n- acme.test\n- *.acme.test\n\n## Out of scope\n- blog.acme.test\n\n## Rules\nAutomated tools are allowed. Be respectful.",
    "Automated testing is allowed. Do not disclose a vulnerability before we fixed it. We answer within 2 business days.",
    "Use of automated tools is permitted. Social engineering and physical attacks are prohibited.",
    "Automated tools are allowed. Do not use the contact form. Clickjacking on pages without sensitive actions is excluded.",
])
def test_ordinary_permissive_texts_leave_auto_open(text):
    assert read(text).auto_blockers() == []


# ── links that act ───────────────────────────────────────────────────────────

ACT = ("/cart?add=5", "/?add-to-cart=5", "/wishlist/toggle/5", "/posts/5/like", "/like/5", "/inbox/mark-as-read", "/notifications/read-all",
       "/users/5/send-password-reset", "/forgot-password?email=ann@lab.test", "/newsletter?email=ann@lab.test", "/contact?message=hi",
       "/email/verify/abc123def456abc123def456", "/groups/5/join", "/groups/5/leave", "/jobs/5/run", "/jobs/5/retry", "/posts/5/archive",
       "/api/token/refresh", "/u/abcdefabcdef/unsub?list=5", "/webhooks/5/test", "/cron/run", "/wp-cron.php", "/do.php?act=like&id=5",
       "/index.php?route=checkout/cart/add&product_id=5", "/rpc?fn=createUser&name=x")
READS = ("/products/5", "/archive/2024", "/blog/add-to-your-knowledge", "/blog/save-money-on-travel", "/orders/5/report", "/reports/export?format=csv",
         "/login", "/register", "/start", "/posts/5/likes", "/jobs/5/runs", "/users?email=a@lab.test", "/password/forgot", "/careers/apply", "/search?q=like",
         "/api/sync/status", "/notes/create", "/favorites")


def test_words_of_acting_and_of_reading_addresses():
    assert [u for u in ACT if not dangerous("http://a.test" + u)] == []
    assert [u for u in READS if dangerous("http://a.test" + u)] == []


def test_auto_follows_no_acting_link():
    lab = site()
    front = "".join(f'<a href="{u}">item</a>' for u in ACT) + '<a href="/product?id=1">p</a>' \
        + "<script>" + "".join(f'fetch("{u}");' for u in ACT) + "</script>"
    lab.routes["/"] = lambda r: page(front)
    for u in ACT[2:]:
        lab.routes[u.partition("?")[0]] = lambda r: page("done")
    out, guard, _ = hunt(lab, rules(lab))
    wanted = [(u.partition("?")[0], dict(parse_qsl(u.partition("?")[2]))) for u in ACT]
    acted = [h.path for h in lab.hits for path, query in wanted if h.path == path and query.items() <= h.query.items()]
    assert not acted and out["requests_sent"] > 20


def alone_guard(**kw):
    guard = Guard(Rules(include=("a.test",), ports=(80,), reviewed=True, **kw))
    guard.auto()
    guard.started(True)
    return guard


@pytest.mark.parametrize("req", [
    Req("http://a.test/account/delete"),                                                  # whichever tool made it up
    Req("http://a.test/x", headers={"X-Original-URL": "/account/delete"}),
    Req("http://a.test/x", headers={"X-Rewrite-Url": "/admin"}),
    Req("http://a.test/x", headers={"X-Original-Method": "DELETE"}),
    Req("http://a.test/x", headers={"X_HTTP_Method_Override": "PUT"}),
    Req("http://a.test/index.php?graphql&query=mutation%20M%7Ba%7D"),
    Req("http://a.test/api?query=mutation%7BcreateUser%7Bid%7D%7D"),
    Req("http://a.test/graphql?query=%7BsendInvite(to:1)%7Bid%7D%7D"),
])
def test_a_read_that_acts_is_held_whatever_sent_it(req):
    guard = alone_guard(deny_paths=("/admin",))
    assert guard.vet([req]).startswith("held by Auto") and guard.held
    guard.started(False)                            # the operator's own yes is not second-guessed here
    assert guard.vet([req]) == ""


@pytest.mark.parametrize("req", [
    Req("http://a.test/items?include_deleted=1"), Req("http://a.test/x", headers={"X-Original-URL": "/x"}),
    Req("http://a.test/p?confirmed=x4ban7q2k9&order=1"), Req("http://a.test/graphql?query=%7Bme%7Bid%20updatedAt%7D%7D"), Req("http://a.test/search?q=mutation"),
])
def test_plain_reads_still_pass(req):
    assert alone_guard().vet([req]) == ""


# ── GraphQL ──────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("doc", ["{me{deleteAccount{ok}}}", "{me{resetPassword}}", "{resendInvite{ok}}", "{killSession(id:1)}", "{processPayment(id:1){id}}",
                                 "{toggleLike(id:1)}", "{closeAccount}", "{expireSessions}"])
def test_query_fields_that_act(doc):
    assert "reads like an action" in not_a_read(Req("http://a.test/graphql", "POST", {"Content-Type": "application/json"}, json.dumps({"query": doc})))


def test_query_fields_that_only_name_an_action_are_data():
    doc = "{order(id:1){cancelReason resetAt deleteUrl updatedAt createdBy{name}}}"
    assert not_a_read(Req("http://a.test/graphql", "POST", {"Content-Type": "application/json"}, json.dumps({"query": doc}))) == ""
    assert not writes_by_get(Req("http://a.test/graphql?query=%7B__typename%7D"))


# ── paths in every spelling ──────────────────────────────────────────────────

@pytest.mark.parametrize("path", ["/PRIVATE/x", "/Private/x", "/foo/..%00/private/x", "/foo/..%09/private/x", "/pri%00vate/x", "/%EF%BD%90rivate/x", "/%u0070rivate/x"])
def test_robots_and_denied_paths_in_other_spellings(path):
    guard = Guard(Rules(include=("a.test",), ports=(80,)))
    guard.learn_robots("http://a.test/", 200, "User-agent: *\nDisallow: /private\n")
    assert "robots" in guard.refuses("http://a.test" + path)
    assert "exclude" in Guard(Rules(include=("a.test",), ports=(80,), deny_paths=("/private",))).refuses("http://a.test" + path)


def test_odd_robots_lines_and_case():
    assert not Robots('User-agent: *\nDisallow: "/q"').allows("/q/1")
    assert not Robots("User-agent: *\nDisallow: http://a.test/q").allows("/q/1")
    mixed = Robots("User-agent: *\nDisallow: /Private\nAllow: /private/help")
    assert mixed.allows("/private/help") and not mixed.allows("/private/x") and mixed.allows("/public")
    assert Guard(Rules(include=("a.test",), ports=(80,), deny_paths=("/v1/users",))).refuses("http://a.test/v1/users:export")


# ── hand-built requests ──────────────────────────────────────────────────────

def direct(lab, guard, **kw):
    client = Client(make_sender(guard.scope, allow_private=True, timeout=5), allows_url=guard.scope.allows_url, rate=10_000, **kw)
    return client, make_raw_sender(guard.scope, True, 5, client)


def test_the_request_line_of_raw_bytes_is_checked_like_an_address():
    lab = site()
    guard = Guard(rules(lab, deny_paths=("/private",)))
    client, raw = direct(lab, guard)
    try:
        host = f"127.0.0.1:{lab.port}"
        got = raw.exchange(lab.url("/"), f"GET /private/report HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        assert got.blocked and not lab.hits
        assert raw.exchange(lab.url("/"), f"GET /product?id=1 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()).status == 200
    finally:
        lab.close()


# ── the log has every request ────────────────────────────────────────────────

def test_a_raw_request_that_is_stopped_before_its_answer_is_in_the_log():
    got = threading.Event()
    srv = socket.create_server(("127.0.0.1", 0))

    def serve():
        conn = srv.accept()[0]
        conn.recv(65536)
        got.set()
        time.sleep(3)
        conn.close()
    threading.Thread(target=serve, daemon=True).start()
    port = srv.getsockname()[1]
    guard = Guard(Rules(include=("127.0.0.1",), ports=(port,)))
    client, raw = direct(None, guard)
    client.journal = guard.journal
    lines = []
    guard.audit.write = lambda event, **data: lines.append((event, data))
    threading.Thread(target=lambda: (got.wait(5), client.stop.set()), daemon=True).start()
    with pytest.raises(StopScan):
        raw.exchange(f"http://127.0.0.1:{port}/slow", f"GET /slow HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
    srv.close()
    assert [(e, d["url"]) for e, d in lines] == [("request", f"http://127.0.0.1:{port}/slow")]


def test_logins_and_second_tries_are_in_the_log():
    answers, rows = iter([{"stale": True}, {"ok": True, "status": 200}, {"ok": True, "status": 302}]), []
    guard = Guard(Rules(include=("a.test",), ports=(80,)))
    guard.audit.write = lambda event, **data: rows.append(data)
    client = Client(lambda wire: next(answers), allows_url=lambda u: True, rate=1e6)
    client.journal = guard.journal
    client.send(Req("http://a.test/x"))
    client.exchange(Req("http://a.test/login?next=secret-token", "POST", body="password=hunter2"), identity=False, observe=False)
    assert [(r["method"], r["url"]) for r in rows] == [("GET", "http://a.test/x"), ("POST", "http://a.test/login")]
    assert "hunter2" not in json.dumps(rows)


@pytest.mark.parametrize("address", ["/password-reset/{}/edit", "/x?next=%2Fcb%3Ftoken%3D{}", "/x?data=%7B%22password%22%3A%22{}%22%7D", "/(S({}))/a", "/unsub/{}",
                                     "/x?q=password%3D{}"])
def test_tokens_in_odd_places_of_an_address_are_masked(address):
    secret = "s3cr3tVALUE99887766"
    assert secret not in mask("http://a.test" + address.format(secret)) and mask("http://a.test/orders/5?sort=code%3Aasc") == "http://a.test/orders/5?sort=code%3Aasc"


# ── going on after a kill ────────────────────────────────────────────────────

def _run(folder, **kw):
    clock = [1000.0]
    guard = Guard(Rules(include=("a.test",), ports=(80,), reviewed=True, max_requests=100, max_minutes=10, **kw),
                  audit=Audit(folder / "audit-1.jsonl", clock=lambda: clock[0]), clock=lambda: clock[0])
    saved = Saved.new(folder / "resume", guard, options={}, targets=["http://a.test/"], accounts={})
    return guard, saved, clock


def test_what_was_used_up_and_paused_comes_from_the_log_too(tmp_path):
    guard, saved, clock = _run(tmp_path)
    guard.auto()
    saved.state({"requests": 0, "seconds": 0.0, "paused": {}, "held": [], "head": guard.audit.head})       # the state before the step
    for n in range(30):                              # the step that was running when it was killed
        clock[0] += 10
        guard.audit.write("request", method="GET", url=f"http://a.test/{n}", status=429, ms=1)
    guard.audit.write("host paused", host="a.test", status=429, error="", reason="keeps refusing")
    saved.release()
    (tmp_path / "resume" / "spent").write_text("000000000000 00000000000.000\n")                          # edited, or lost
    again = Saved.open(tmp_path / "resume")
    try:
        later = Guard(again.rules(), audit=again.audit())
        again.take_up(later)
        assert later.requests == 30 and later.auto_seconds >= 300
        assert later.paused("a.test") and "paused" in later.refuses("http://a.test/")
        assert verify_audit((tmp_path / "audit-1.jsonl").read_text()) == ""
    finally:
        again.release()


def test_a_pause_the_operator_lifted_stays_lifted(tmp_path):
    guard, saved, _ = _run(tmp_path)
    guard.audit.write("host paused", host="a.test", status=429, error="", reason="keeps refusing")
    guard.resume_host("a.test")
    saved.release()
    again = Saved.open(tmp_path / "resume")
    try:
        later = Guard(again.rules(), audit=again.audit())
        again.take_up(later)
        assert not later.paused("a.test")
    finally:
        again.release()


# ── two runs at once ─────────────────────────────────────────────────────────

def test_auto_does_not_start_twice_on_one_site(tmp_path):
    mine = Rules(include=("app.acme.test", "*.api.acme.test"), reviewed=True)
    locks, why = alone.take(mine, tmp_path)
    assert locks and not why
    other = Guard(Rules(include=("*.acme.test",), reviewed=True))
    held, other.crowded = alone.take(other.rules, tmp_path)
    assert not held
    with pytest.raises(ValueError, match="already uses acme.test"):
        other.auto()
    assert not other.is_auto()
    for lock in locks:
        lock.release()
    held, why = alone.take(other.rules, tmp_path)
    assert held and not why
    for lock in held:
        lock.release()
    assert alone.take(Rules(include=("127.0.0.1",)), tmp_path) == ([], "")                # a lab on this machine is nobody's program


# ── what leaves for whom ─────────────────────────────────────────────────────

def test_a_header_that_names_the_account_stays_with_the_named_hosts():
    sent = []
    client = Client(lambda wire: sent.append(wire) or {"ok": True, "status": 200}, allows_url=lambda u: True, rate=1e6,
                    headers={"Cookie": "sid=abcdefgh", "X-User-Ref": "alice-778899", "X-Bug-Bounty": "my-handle"})
    client.bind_credentials(["https://app.acme.test/"])
    client.keep_home({"X-Bug-Bounty": "my-handle"}.items())
    client.get("https://app.acme.test/")
    client.get("https://files.acme.test/")
    assert set(sent[0]["headers"]) == {"Cookie", "X-User-Ref", "X-Bug-Bounty"} and set(sent[1]["headers"]) == {"X-Bug-Bounty"}


def test_a_token_of_account_a_in_an_address_does_not_travel_with_account_b():
    from types import SimpleNamespace

    from raven.active.session import Session
    from raven.active.tools.params import override
    sent = []

    def send(wire):
        sent.append((wire["url"], wire["headers"].get("Cookie", "")))
        mine = "AAAA" in sent[-1][1]
        return {"ok": True, "status": 200, "headers": {"Content-Type": "application/json"}, "body": json.dumps({"owner_id": 1001 if mine else 2002, "email": "a@x.test" if mine else "b@x.test"})}
    client = Client(send, allows_url=lambda u: True, rate=1e6, headers={"Cookie": "sid=AAAAsessionvalue"})
    session = Session(client, SimpleNamespace(allows_url=lambda u: True), identities={"b": {"Cookie": "sid=BBBBsessionvalue"}})
    override(session, Req("http://a.test/orders?token=AAAAtokenInAnAddress99&page=1"), "query", (), ("2002",))
    assert any("BBBB" in cookie for _, cookie in sent) and not [u for u, cookie in sent if "BBBB" in cookie and "AAAAtoken" in u]


def test_a_webhook_on_an_excluded_host_of_the_target_is_refused(capsys, monkeypatch):
    monkeypatch.setattr("raven.notify.Notifier._post", lambda *a: pytest.fail("a message left"))
    assert cli.main(["auto", "--scope", "*.acme.test", "--exclude", "hooks.acme.test", "--notify-webhook", "https://hooks.acme.test/x", "--dry-run"]) == 2
    assert "must not go to the target" in capsys.readouterr().err
