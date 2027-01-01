"""Login guard, slow-down, wrong schemes and keep-alive: what all three senders share. Loopback only."""
import base64
import http.server
import json
import random
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from raven.active import registry
from raven.active.engine import Scanner, ScanOptions
from raven.active.h2 import H2Sender, H2Unavailable
from raven.active.http import Client, Req, Resp, wrong_scheme
from raven.active.login import LoginError, LoginSession
from raven.active.loginguard import LoginGuard, attempts_in, verdict
from raven.active.pace import MAX_WAIT, Pace, retry_after
from raven.active.session import BoundRawSender
from raven.scope import Scope
from raven.sec_ai.cli import make_sender

from .h2lab import H2Lab, certificate
from .lab import Lab
from .test_raw import reply, server

J, F = (("Content-Type", "application/json"),), (("Content-Type", "application/x-www-form-urlencoded"),)
ME, GOOD = "me@mail-lab.io", "Correct-1"
U = "http://in.test"


def body(password=GOOD, email=ME, **more):
    return json.dumps({"email": email, "password": password, **more})


def login(r):
    """A plain login: 401 for anything but the right pair."""
    d = r.json if "json" in r.headers.get("content-type", "") else r.form
    ok = isinstance(d, dict) and d.get("email") == ME and d.get("password") == GOOD
    return (200 if ok else 401), dict(J), json.dumps({"ok": ok} if ok else {"error": "invalid credentials"})


def wrong(lab):
    """Passwords that did not match, as the lab received them for the real account."""
    docs = [h.json for h in lab.hits if h.method == "POST" and isinstance(h.json, dict)]
    return [d["password"] for d in docs if d.get("email") == ME and d.get("password") != GOOD]


# ── what is a login ──────────────────────────────────────────────────────────

BASIC = "Basic " + base64.b64encode(b"ann:pw1").decode()
MULTI = '--b\r\nContent-Disposition: form-data; name="user"\r\n\r\nann\r\n--b\r\nContent-Disposition: form-data; name="pass"\r\n\r\npw1\r\n--b--\r\n'


@pytest.mark.parametrize("req", [
    Req(U + "/login", "POST", F, "username=ann&password=pw1"),
    Req(U + "/users/sign_in", "POST", F, "user%5Bemail%5D=ann&user%5Bpassword%5D=pw1&utf8=1"),
    Req(U + "/api/session", "POST", J, '{"credentials":{"login":"ann","userPassword":"pw1"}}'),
    Req(U + "/wp-login.php", "POST", F, "log=ann&pwd=pw1"),
    Req(U + "/x", "POST", F, "ctl00%24Main%24UserName=ann&ctl00%24Main%24Password=pw1"),
    Req(U + "/oauth/token", "POST", F, "grant_type=password&username=ann&password=pw1&client_id=web"),
    Req(U + "/graphql", "POST", J, '{"query":"mutation{login(email:\\"ann\\",password:\\"pw1\\"){token}}"}'),
    Req(U + "/graphql", "POST", J, '{"query":"mutation($e:String,$p:String){login(email:$e,password:$p){token}}","variables":{"email":"ann","password":"pw1"}}'),
    Req(U + "/login", "POST", (("Content-Type", "multipart/form-data; boundary=b"),), MULTI),
    Req(U + "/soap", "POST", (("Content-Type", "text/xml"),), "<s:Body><Login><userName>ann</userName><password>pw1</password></Login></s:Body>"),
    Req(U + "/login?user=ann&pass=pw1"),
    Req(U + "/login", "POST", J, '{"username":"ann","password":"pw1",}'),          # broken JSON: some servers read it
    Req(U + "/", headers=(("Authorization", BASIC),)),
], ids=lambda r: r.url + " " + r.body[:20])
def test_logins_are_recognised(req):
    (a,) = attempts_in(req)
    assert (a.account, a.secret) == ("ann", "pw1")


@pytest.mark.parametrize("path, text, secret", [
    ("/login/2fa", "code=123456", "123456"), ("/api/mfa/verify", "pin=1234", "1234"), ("/x", "otp=123456&user=ann", "123456"),
    ("/x", "two_factor_code=1", "1"), ("/account/change-password", "current_password=old&new_password=n&confirm_password=n", "old"),
    ("/login", "password=a&password=b&user=ann", "a\0b")])
def test_second_steps_and_current_passwords_count(path, text, secret):
    (a,) = attempts_in(Req(U + path, "POST", F, text))
    assert a.secret == secret


@pytest.mark.parametrize("req", [
    Req(U + "/register", "POST", F, "email=a&password=b"), Req(U + "/x", "POST", F, "email=a&password1=b&password2=b"),
    Req(U + "/createAccount", "POST", J, body()), Req(U + "/forgot-password", "POST", F, "email=a"),
    Req(U + "/reset", "POST", F, "token=t&password=b"), Req(U + "/cart", "POST", F, "coupon_code=SAVE&code=1"),
    Req(U + "/oauth/callback?code=abc&state=1"), Req(U + "/oauth/token", "POST", F, "grant_type=authorization_code&code=abc"),
    Req(U + "/x?id=1&password=zqz&debug=1"), Req(U + "/x", "POST", F, "&".join(f"n{i}=1" for i in range(60)) + "&user=a&password=b"),
    Req(U + "/", headers=(("Authorization", "Bearer abc"),)), Req(U + "/api", "POST", J, "[" * 5000), Req(U + "/search?q=password")],
    ids=lambda r: r.url + " " + r.body[:20])
def test_other_requests_pass(req):
    assert attempts_in(req) == []


def test_each_alias_and_batch_entry_is_an_attempt():
    q = "mutation{" + " ".join(f'a{i}:login(email:"ann",password:"p{i}"){{token}}' for i in range(5)) + "}"
    assert len(attempts_in(Req(U + "/graphql", "POST", J, json.dumps({"query": q})))) == 5
    assert len(attempts_in(Req(U + "/graphql", "POST", J, json.dumps([{"query": "x", "variables": json.loads(body(str(i)))} for i in range(4)])))) == 4


def ans(status=200, text="", kind="text/html", **h):
    headers = {"content-type": kind, **{k.replace("_", "-"): v for k, v in h.items()}}
    return Resp(True, status, headers, text)


@pytest.mark.parametrize("resp, expected", [
    (ans(401), "refused"), (ans(403), "refused"), (ans(422, '{"errors":{"password":["is wrong"]}}', "application/json"), "refused"),
    (ans(200, "<p>Wrong user name or password</p>"), "refused"), (ans(200, "<form><input name=p type='password'></form>"), "refused"),
    (ans(200, '{"success":false}', "application/json"), "refused"), (ans(200, '{"status":"error"}', "application/json"), "refused"),
    (ans(200, '{"errors":[{"message":"x"}],"data":null}', "application/json"), "refused"),
    (ans(302, location="/login"), "refused"), (ans(302, location="/?error=1"), "refused"), (ans(302, location="/signin?x"), "refused"),
    (ans(404, '{"message":"User not found"}', "application/json"), "refused"),
    (ans(200, "<p>Welcome</p>"), "unclear"), (ans(302, location="/"), "unclear"), (ans(500, "Account locked: too many attempts"), "unclear"),
    (ans(200, "<p>Something went wrong, try again later</p>"), "unclear"), (ans(403, "<p>Try again in 15 minutes</p>"), "locked"), (Resp(error="timed out"), "unclear"),
    (ans(200, "<p>Hi</p>", set_cookie="sid=abc; Path=/"), "accepted"), (ans(302, location="/home"), "accepted"), (ans(204), "accepted"),
    (ans(200, '{"access_token":"abcdefghijk"}', "application/json"), "accepted"), (ans(200, '{"mfa_required":true}', "application/json"), "accepted"),
    (ans(200, "<script>var t='Too many attempts, wrong password'</script>", set_cookie="session=1"), "accepted"),
    (ans(429), "locked"), (ans(423), "locked"), (ans(200, "<p>Your account has been temporarily locked.</p>"), "locked"),
    (ans(401, '{"error":"Too many failed login attempts"}', "application/json"), "locked"), (ans(302, location="/account/locked"), "locked"),
    (ans(404), "none"), (ans(415), "none"), (Resp(blocked=True), "none"), (Resp(error="ConnectionRefusedError: x"), "none")])
def test_verdicts(resp, expected):
    assert verdict(Req(U + "/login", "POST", F, "user=a&password=b"), resp) == expected


# ── the limits ───────────────────────────────────────────────────────────────

def scan_login(route, req_body, **guard):
    lab = Lab({"/api/login": route})
    with lab.session(allow=("safe", "intrusive", "state_changing")) as s:
        if guard:
            s.client.logins = LoginGuard(**guard)
        report = Scanner(s, ScanOptions(workers=4, oob_wait=0)).run([Req(lab.url("/api/login"), "POST", J, req_body)])
    return lab, report


def test_a_full_scan_of_a_login_sends_no_wrong_password():
    registry.load()
    lab, report = scan_login(login, body())
    assert wrong(lab) == [] and {h.json["email"] for h in lab.hits if h.json} == {ME}
    assert any("another password" in n and "/api/login" in n for n in report.skipped)


@pytest.mark.parametrize("route", [
    login,
    lambda r: "<p>Invalid password.</p>",                                           # the refusals that look like pages
    lambda r: (302, {"Location": "/api/login?failed=1"}, ""),
    lambda r: "<p>Something</p>"], ids=["401", "200-page", "redirect", "unclear"])
def test_a_stale_recorded_login_is_sent_twice_and_reported(route):
    lab, report = scan_login(route, body("Outdated"))
    assert wrong(lab) == ["Outdated"] * 2
    assert any("me***@mail-lab.io" in n and "2 refused" in n for n in report.skipped) and "Outdated" not in str(report.skipped)


def test_guessing_needs_the_operators_word_and_stays_bounded():
    lab, _ = scan_login(login, body(), attempts=5, fuzz=True)
    assert 1 <= len(wrong(lab)) <= 5


def test_a_lock_message_ends_it_at_once():
    lab, report = scan_login(lambda r: (200, dict(J), '{"error":"Account locked"}'), body("Old"), attempts=50, fuzz=True)
    assert len(wrong(lab)) == 1 and any("locked" in n for n in report.skipped)


def post(client, password, email=ME, path="/api/login", **more):
    return client.send(Req(client.base + path, "POST", J, body(password, email, **more)))


@pytest.fixture
def lab_client():
    lab = Lab({"/api/login": login, "/other/login": login})
    with lab.session() as s:
        s.client.base = lab.base
        s.raw_send = BoundRawSender(s.scope, True, 5, s.client)
        yield lab, s


def test_parallel_workers_do_not_overshoot(lab_client):
    lab, s = lab_client
    s.client.logins = LoginGuard(3, fuzz=True)
    with ThreadPoolExecutor(12) as pool:
        got = list(pool.map(lambda i: post(s.client, f"no-{i}"), range(40)))
    assert len(wrong(lab)) == 3 and sum(r.blocked for r in got) == 37 and s.client.sent == 3


def test_the_good_password_is_free_and_other_fields_stay_testable(lab_client):
    lab, s = lab_client
    assert all(post(s.client, GOOD, next=f"/{i}").status == 200 for i in range(10))
    assert post(s.client, GOOD, otp="1").status == 200                          # a name a check added holds no secret of this form
    for got in (post(s.client, "x"), post(s.client, GOOD, "you@mail-lab.io"), post(s.client, {"$ne": ""})):
        assert got.blocked and "changed password" in got.error
    assert wrong(lab) == [] and len(lab.hits) == 11


def test_the_second_accepted_password_counts(lab_client):
    """A page that greets everybody must not make guessing free."""
    lab, s = lab_client
    lab.routes["/api/login"] = lambda r: (200, {**dict(J), "Set-Cookie": "sid=1"}, "{}")
    s.client.logins = LoginGuard(2, fuzz=True)
    assert sum(not post(s.client, f"p{i}").blocked for i in range(10)) == 3          # the first one and two guesses


def test_an_account_is_one_account_on_every_path(lab_client):
    lab, s = lab_client
    post(s.client, "a"), post(s.client, "b", path="/other/login")
    assert post(s.client, "b", path="/other/login").blocked and len(wrong(lab)) == 2


def test_basic_is_stopped_when_it_is_refused_and_free_when_it_works():
    def page(ok):
        return lambda r: (200, {}, "ok") if ok(r) else (401, {"WWW-Authenticate": "Basic realm=x"}, "no")
    for works in (False, True):
        lab = Lab({}, page(lambda r: works and "authorization" in r.headers))
        with lab.session(headers={"Authorization": BASIC}) as s:
            assert s.client.send(Req(lab.url("/0")), identity=False).status == 401       # proves nothing was sent
            got = [s.client.get(lab.url(f"/{i}")) for i in range(6)]
            assert [r.ok for r in got] == ([True] * 6 if works else [True, True] + [False] * 4)
            lab.fallback = lambda r: (401, {"WWW-Authenticate": "Basic"}, "")
            assert all(s.client.get(lab.url(f"/a{i}")).ok is works for i in range(4))
    lab = Lab({}, lambda r: (401, {"WWW-Authenticate": "Bearer"}, ""))
    with lab.session(headers={"Authorization": BASIC}) as s:
        assert all(s.client.get(lab.url(f"/{i}")).ok for i in range(6))                  # that server did not look at it


def test_raw_bytes_and_races_ask_the_same_guard(lab_client):
    lab, s = lab_client
    url, good = lab.url("/api/login"), Req(lab.url("/api/login"), "POST", J, body())
    for i in range(4):
        got = s.raw_send.exchange(url, s.raw_send.build(good.with_(body=body("Old"))))
    assert got.blocked and "login guard" in got.error and wrong(lab) == ["Old"] * 2
    assert post(s.client, "Old").blocked                                       # counted together with the normal sender
    sent, hits = s.client.sent, len(lab.hits)
    group = s.raw_send.race([good.with_(body=body("New", "b@mail-lab.io"))] * 10, warmup=False)
    assert all(r.blocked for r in group) and (s.client.sent, len(lab.hits)) == (sent, hits)


def test_a_race_with_the_good_password_runs(lab_client):
    lab, s = lab_client
    assert post(s.client, GOOD).ok
    group = s.raw_send.race([Req(lab.url("/api/login"), "POST", J, body())] * 6, warmup=False)
    assert [r.status for r in group] == [200] * 6


def test_http2_asks_the_same_guard():
    with H2Lab({"/login": lambda r: (401, dict(J), '{"error":"x"}')}) as lab:
        s = lab.session()
        h2 = H2Sender(s.raw_send)
        req = Req(lab.base + "/login", "POST", J, body("Old"))
        assert all(r.blocked for r in h2.race_window([req] * 5, warmup=False)) and not lab.hits
        assert [h2.request(req).blocked for _ in range(4)] == [False, False, True, True]
        assert len(lab.hits) == 2 and s.client.send(req).blocked


def test_the_operators_recipe_is_sent_but_what_it_learned_counts(lab_client):
    lab, s = lab_client
    lab.routes["/me"] = lambda r: (200 if "sid=1" in r.headers.get("cookie", "") else 401, {}, "")
    lab.routes["/api/login"] = lambda r: (200, {**dict(J), "Set-Cookie": "sid=1"}, "{}") if r.json["password"] == GOOD else login(r)
    recipe = {"steps": [{"url": lab.url("/api/login"), "json": {"email": ME, "password": "${env:PW}"}}],
              "session": {"cookies": ["sid"]}, "check": {"url": lab.url("/me")}, "max_logins": 10}
    assert LoginSession(recipe, s.client, {"PW": GOOD}).login()
    assert post(s.client, "guess").blocked                                      # no check guesses beside it
    with pytest.raises(LoginError):
        LoginSession(recipe, s.client, {"PW": "Old"}).login()
    assert post(s.client, GOOD).ok and wrong(lab) == ["Old"]


def test_a_stopped_or_refused_send_gives_the_attempt_back():
    c = Client(lambda d: {"ok": True, "status": 401}, allows_url=lambda u: True, rate=1e6, max_requests=1)
    c.get(U + "/")
    req = Req(U + "/login", "POST", J, body())
    with pytest.raises(Exception, match="budget"):
        c.send(req)
    c.max_requests = 9
    assert [c.send(req).blocked for _ in range(3)] == [False, False, True]


def test_the_autopilot_has_no_switch_for_it(capsys):
    from raven.active.cli import parser
    args = parser().parse_args(["scan", "--login-attempts", "4", "--fuzz-login"])
    assert args.login_attempts == 4 and args.fuzz_login
    assert not hasattr(parser().parse_args(["auto"]), "fuzz_login")
    with pytest.raises(ValueError):
        LoginGuard(0)


def test_random_requests_never_raise():
    rnd = random.Random(3)
    bits = ["password", "=", "&", '{"', '":', "[", "]", "}", "user", "%", "\0", "<a>", "</", "query", "mutation{", "$", ".", "\u2028", "1" * 30]
    for _ in range(3000):
        text = "".join(rnd.choices(bits, k=rnd.randint(0, 25)))
        for h in (J, F, (), (("Authorization", "Basic " + text[:9]),)):
            attempts_in(Req(U + "/login?" + text.replace("\0", ""), "POST", h, text))
        verdict(Req(U + "/"), ans(200, text, "application/json"))


# ── throttling ───────────────────────────────────────────────────────────────

class Time:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


class Skip(threading.Event):
    """Waits by moving the clock."""

    def __init__(self, clock):
        super().__init__()
        self.clock = clock

    def wait(self, timeout=None):
        self.clock.t += timeout or 0
        return False


def paced(answer, rate=10.0):
    clock, times = Time(), []

    def send(d):
        times.append(clock.t)
        return {"ok": True, "status": 200, "headers": {}, "body": "", **answer(len(times), d)}
    return Client(send, allows_url=lambda u: True, rate=rate, clock=clock, stop=Skip(clock)), times, clock


def test_429_slows_down_and_recovers_but_never_beyond_the_rate():
    c, times, _ = paced(lambda n, d: {"status": 429} if n in (5, 6) else {})
    for i in range(120):
        c.get(f"{U}/{i}")
    gaps = [round(b - a, 6) for a, b in zip(times, times[1:])]
    assert gaps[:4] == [0.1] * 4 and gaps[4] == gaps[5] == 5.0 and gaps[6] == 0.4      # two refusals: a quarter of the rate
    assert gaps[-1] == 0.1 and min(gaps) >= 0.1 - 1e-9 and gaps[30] == 0.2             # back in steps
    assert any("more slowly, down to 2.5 requests" in n for n in c.notes())


def test_one_burst_counts_once():
    p = Pace(clock := Time())
    clock.t = 10.0
    for _ in range(8):
        p.after("h", ans(429), "http://h/", sent=9.0)
    assert p.factor("h") == 2
    clock.t = 20.0
    for _ in range(9):
        clock.t += 1
        p.after("h", ans(429), "http://h/", sent=clock.t - 0.5)
    assert p.factor("h") == 32


@pytest.mark.parametrize("value, seconds", [("7", 7), ("0", 0), ("-3", 0), ("nan", 0), ("x", 0), ("1e999", 86_400), ("Fri, 01 Jan 2027 10:00:30 GMT", 30), ("", 0)])
def test_retry_after_forms(value, seconds):
    assert retry_after(ans(429, retry_after=value, date="Fri, 01 Jan 2027 10:00:00 GMT")) == seconds


def test_a_long_retry_after_is_kept_to_the_second():
    c, times, clock = paced(lambda n, d: {"status": 429, "headers": {"Retry-After": "600"}} if "/a" in d["url"] else {})
    c.get(U + "/a")
    assert c.get(U + "/b").ok and times[1] - times[0] == MAX_WAIT                # one path: the host goes on, the path rests
    got = c.get(U + "/a?x=1")
    assert got.blocked and "left alone" in got.error and len(times) == 2
    c.get(U + "/a2")
    assert c.get(U + "/c").blocked and any("no further request was sent" in n for n in c.notes())
    clock.t += 601
    assert c.get(U + "/c").ok


def test_requests_already_waiting_queue_behind_the_pause():
    c, times, clock = paced(lambda n, d: {})
    c.get(U + "/")
    inner = c.stop.wait

    def wait(t=None):
        if not c._hold:
            c.back_off("in.test", ans(429, retry_after="9"), U + "/")
        return inner(t)
    c.stop.wait = wait
    c.get(U + "/1")
    assert times[1] >= 9 and c.sent == 2


def test_resets_and_block_pages_slow_down_normal_refusals_do_not():
    p, page = Pace(), ans(403, "<title>Attention Required! | Cloudflare</title><p>Sorry, you have been blocked</p>", server="cloudflare", cf_ray="1")
    for i in range(30):
        p.after("h", ans(403, "<h1>Forbidden</h1>"), f"http://h/{i}"), p.after("h", ans(404), f"http://h/{i}")
    assert p.factor("h") == 1
    for _ in range(5):
        p.after("h", page, "http://h/one")
    assert p.factor("h") == 1                                                   # one path may be closed to everybody
    for i in range(9):
        p.after("h", page, f"http://h/{i}", sent=float("inf"))
    assert p.factor("h") == 4                                                   # a filter, not an overload
    cut = Resp(error="ConnectionResetError: x")
    p.after("g", cut, "http://g/")
    assert p.factor("g") == 1
    p.after("g", cut, "http://g/")
    assert p.factor("g") == 2


def test_the_raw_sender_keeps_to_the_pause():
    lab = Lab({}, lambda r: (429, {"Retry-After": "500"}, ""))
    with lab.session() as s:
        raw = BoundRawSender(s.scope, True, 5, s.client)
        assert raw.exchange(lab.url("/a"), raw.build(Req(lab.url("/a")))).status == 429
        assert raw.exchange(lab.url("/a"), raw.build(Req(lab.url("/a")))).blocked and raw.race([Req(lab.url("/a"))], False)[0].blocked
        assert len(lab.hits) == 1


# ── http or https ────────────────────────────────────────────────────────────

@pytest.fixture
def pem(tmp_path, monkeypatch):
    path = certificate(tmp_path)
    monkeypatch.setenv("SSL_CERT_FILE", path)
    return path


def test_https_to_a_plain_port_is_said_and_not_corrected():
    lab = Lab({}, lambda r: "x")
    with lab.session() as s:
        url = lab.base.replace("http:", "https:") + "/"
        raw = BoundRawSender(s.scope, True, 5, s.client)
        h2 = H2Sender(raw)
        answers = [s.client.get(url), raw.exchange(url, raw.build(Req(url))), *raw.race([Req(url)] * 2, warmup=False),
                   h2.request(Req(url)), *h2.race_window([Req(url)] * 2, warmup=False)]
        for got in answers:
            assert got.error == f"wrong scheme: 127.0.0.1:{lab.port} does not speak TLS, so https:// does not work there. " \
                                f"Give the address as http://127.0.0.1:{lab.port}"
        with pytest.raises(H2Unavailable, match="wrong scheme"):
            h2.probe(url)
        assert not lab.hits


def test_http_to_a_tls_port_is_said():
    with server(reply(b"\x15\x03\x01\x00\x02\x02\x46")) as (port, _):             # a TLS alert
        scope = Scope(include=["127.0.0.1"], exclude=[], ports=[port])
        c, url = Client(make_sender(scope, allow_private=True, timeout=3), allows_url=scope.allows_url, rate=1e6), f"http://127.0.0.1:{port}/"
        raw = BoundRawSender(scope, True, 3, c)
        for got in (c.get(url), raw.exchange(url, raw.build(Req(url)))):
            assert got.status == 0 and f"Give the address as https://127.0.0.1:{port}" in got.error
    assert "https://h:1" in wrong_scheme("http://h:1/", body="<center>The plain HTTP request was sent to HTTPS port</center>")
    assert wrong_scheme("https://h/", "SSLCertVerificationError: CERTIFICATE_VERIFY_FAILED") == "" == wrong_scheme("http://h/", body="fine")


def test_scheme_and_port_of_the_url_are_used(pem):
    with H2Lab({"/x": lambda r: (200, {}, "ok")}, pem=pem) as lab:
        s = lab.session()
        assert H2Sender(s.raw_send).request(Req(lab.base + "/x")).body == "ok"
        assert lab.hits[0].headers[":authority" if ":authority" in lab.hits[0].headers else "host"] == f"127.0.0.1:{lab.port}"


# ── keep-alive ───────────────────────────────────────────────────────────────

class Counting(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64


@pytest.fixture
def keep():
    """A server that counts connections; ``server.script`` may answer a path with raw bytes."""
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self):
            super().setup()
            self.server.connections += 1
            self.number = self.server.connections

        def do_GET(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self.server.seen.append((self.number, self.command, self.path, self.headers.get("Cookie", "")))
            raw = self.server.script.get(self.path)
            if raw == b"close":
                self.close_connection = True
                raw = None
            if raw is None:
                text = f"{self.path}".encode()
                raw = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(text) + (text if self.command != "HEAD" else b"")
            self.wfile.write(raw)
            self.wfile.flush()
        do_POST = do_HEAD = do_GET

        def log_message(self, *a):
            pass
    server = Counting(("127.0.0.1", 0), Handler)
    server.connections, server.seen, server.script = 0, [], {}
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    scope = Scope(include=["127.0.0.1"], exclude=[], ports=[server.server_address[1]])
    server.base, server.scope = f"http://127.0.0.1:{server.server_address[1]}", scope
    yield server
    server.shutdown(), server.server_close()


def keeper(server, **kw):
    send = make_sender(server.scope, allow_private=True, timeout=5, max_body=1000, reuse=True)
    return Client(send, allows_url=server.scope.allows_url, rate=1e6, **kw)


def test_reads_share_a_connection_and_the_default_does_not(keep):
    c = keeper(keep)
    assert [c.get(f"{keep.base}/{i}").body for i in range(8)] == [f"/{i}" for i in range(8)] and keep.connections == 1
    plain = Client(make_sender(keep.scope, allow_private=True), allows_url=keep.scope.allows_url, rate=1e6)
    for i in range(3):
        plain.get(f"{keep.base}/{i}")
    assert keep.connections == 4


def test_accounts_never_share_a_connection(keep):
    c = keeper(keep, headers={"Cookie": "sid=a"})
    for _ in range(3):
        c.get(keep.base + "/"), c.send(Req(keep.base + "/"), identity=False), c.send(Req(keep.base + "/", headers={"Cookie": "sid=b"}))
    by: dict = {}
    for number, _, _, cookie in keep.seen:
        by.setdefault(number, set()).add(cookie)
    assert len(by) == 3 and all(len(v) == 1 for v in by.values())


def test_writes_get_a_connection_of_their_own(keep):
    c = keeper(keep)
    c.get(keep.base + "/")
    for _ in range(3):
        c.send(Req(keep.base + "/w", "POST", F, "a=1"))
    assert [n for n, method, *_ in keep.seen if method == "POST"] == [2, 3, 4]


@pytest.mark.parametrize("raw", [
    b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nxHTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\npoison",
    b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx", b"HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\nx",
    b"HTTP/1.1 204 No Content\r\n\r\n", b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n" + b"y" * 5000])
def test_unclean_answers_end_the_connection(keep, raw):
    keep.script["/odd"] = raw
    c = keeper(keep)
    assert c.get(keep.base + "/odd").ok and c.get(keep.base + "/next").body == "/next" and keep.connections == 2
    c.send(Req(keep.base + "/h", "HEAD"))
    assert c.get(keep.base + "/after").body == "/after" and keep.connections == 3


def test_chunked_answers_are_reused(keep):
    keep.script["/c"] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
    c = keeper(keep)
    assert [c.get(keep.base + "/c").body for _ in range(3)] == ["abc"] * 3 and keep.connections == 1


def test_a_connection_the_server_closed_is_replaced_and_counted(keep, monkeypatch):
    keep.script["/bye"] = b"close"                                              # answers without saying that it will close
    c = keeper(keep)
    c.get(keep.base + "/bye")
    import raven.active.keepalive as ka
    monkeypatch.setattr(ka.select, "select", lambda *a: ([], [], []))           # the race: closed right after the look at it
    threading.Event().wait(0.1)
    assert c.get(keep.base + "/x").body == "/x" and c.sent == 3 and keep.connections == 2
    c.get(keep.base + "/bye"), threading.Event().wait(0.1)
    c.max_requests = 5
    with pytest.raises(Exception, match="budget"):
        c.get(keep.base + "/y")                                                 # the second try needs budget as well


def test_scope_and_address_are_checked_for_every_request(keep, monkeypatch):
    c = keeper(keep)
    c.get(keep.base + "/")
    assert c.get(f"http://127.0.0.1:{keep.server_address[1] + 1}/").blocked
    asked = []
    real = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: asked.append(a[0]) or real("127.0.0.2", *a[1:], **k))
    got = c.get(keep.base + "/")                                                # the name now leads elsewhere: not the old connection
    assert asked and not got.ok and "refused" in got.error.lower() and len(keep.seen) == 1


def test_tls_is_verified_and_shared(pem):
    with H2Lab({}, pem=pem) as lab:
        send = make_sender(Scope(include=["127.0.0.1"], exclude=[], ports=[lab.port]), allow_private=True, timeout=5, reuse=True)
        assert send({"url": lab.base + "/"})["body"] == "h1"


def test_an_unknown_certificate_stays_refused(tmp_path):
    with H2Lab({}, pem=certificate(tmp_path)) as lab:
        send = make_sender(Scope(include=["127.0.0.1"], exclude=[], ports=[lab.port]), allow_private=True, timeout=5, reuse=True)
        assert "CERTIFICATE_VERIFY_FAILED" in send({"url": lab.base + "/"})["error"] and not lab.hits


@pytest.mark.skipif(not hasattr(socket, "TCP_QUICKACK"), reason="Linux only")
def test_a_used_connection_does_not_wait_for_a_delayed_ack():
    """Head and body written apart, as many servers do: each answer on a used connection came 40 ms late."""
    lab = Lab({"/a": lambda r: (200, {"Content-Type": "text/html"}, "x" * 3000)})
    try:
        send = make_sender(Scope(include=["127.0.0.1"], exclude=[], ports=[lab.port]), allow_private=True, timeout=5, reuse=True)
        took = []
        for _ in range(21):
            start = time.perf_counter()
            assert send({"url": lab.url("/a"), "method": "GET"})["status"] == 200
            took.append(time.perf_counter() - start)
    finally:
        lab.close()
    assert sorted(took)[10] < 0.03
