import copy
import itertools
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from raven.active.engine import Scanner, ScanOptions
from raven.active.http import Client, Req, Resp, StopScan
from raven.active.login import MAX_SUSPECTS, SUSPECTS, LoginError, LoginSession, load_recipe, parse_recipe
from raven.security import redaction
from raven.security.redaction import redact

from .lab import Lab

ENV = {"T_USER": "tester", "T_PASSWORD": "correct-horse-9"}


@pytest.fixture(autouse=True)
def clean_secrets(monkeypatch):
    monkeypatch.setattr(redaction, "_known", [])


class App:
    """A small site with a form login (CSRF token and cookie) or a token login."""

    def __init__(self, **over):
        self.valid, self.n, self.posts = set(), itertools.count(1), 0
        self.lock = threading.Lock()
        self.lab = Lab({"/login": self.login, "/api/login": self.api_login, "/me": self.me, "/page": self.page,
                        "/soft": self.soft, "/form": self.form, "/public": lambda r: "hello",
                        "/refused": lambda r: (401, {}, "no"), **over})
        self.url = self.lab.url

    def new(self):
        with self.lock:
            token = f"session-value-{next(self.n):04d}"
            self.posts += 1
            self.valid.add(token)
        return token

    def login(self, r):
        if r.method == "GET":
            return 200, [("Content-Type", "text/html"), ("Set-Cookie", "pre=p1; Path=/")], \
                '<form><input type=hidden name="csrf" value="a&amp;b"><input type="password" name=password></form>'
        if (r.form.get("user"), r.form.get("password"), r.form.get("csrf"), r.cookies.get("pre")) != \
                ("tester", "correct-horse-9", "a&b", "p1"):
            return 200, {"Content-Type": "text/html"}, '<p>Wrong</p><input type="password">'
        return 302, [("Location", "/home"), ("Set-Cookie", f"sid={self.new()}; HttpOnly"), ("Set-Cookie", "lang=en")], ""

    def api_login(self, r):
        if (r.json or {}).get("password") != "correct-horse-9":
            return 401, {"Content-Type": "application/json"}, '{"error":"bad"}'
        return 200, {"Content-Type": "application/json"}, json.dumps({"data": {"token": self.new()}})

    def ok(self, r):
        return r.cookies.get("sid") in self.valid or r.headers.get("authorization", "")[7:] in self.valid

    def me(self, r):
        return (200, {"Content-Type": "application/json"}, '{"user":{"id":7}}') if self.ok(r) else (401, {}, "{}")

    def page(self, r):
        return "<p>private</p>" if self.ok(r) else (401, {}, "no")

    def soft(self, r):
        return "<p>private</p>" if self.ok(r) else (302, {"Location": "/login?next=/soft"}, "")

    def form(self, r):
        return "<p>private</p>" if self.ok(r) else "<form><input name=p type='password'></form>"

    def recipe(self, **over):
        return {"steps": [{"url": self.url("/login"), "extract": {"csrf": {"input": "csrf"}}},
                          {"url": self.url("/login"), "expect": 302,
                           "form": {"user": "${env:T_USER}", "password": "${env:T_PASSWORD}", "csrf": "${csrf}"}}],
                "session": {"cookies": ["sid"]}, "check": {"url": self.url("/me"), "json": "user.id"}, **over}

    def token_recipe(self, **over):
        return {"steps": [{"url": self.url("/api/login"), "json": {"name": "${env:T_USER}", "password": "${env:T_PASSWORD}"},
                           "extract": {"token": {"json": "data.token"}}}],
                "session": {"headers": {"Authorization": "Bearer ${token}"}},
                "check": {"url": self.url("/me")}, **over}

    def count(self, path, method=None):
        return sum(h.path == path and method in (None, h.method) for h in self.lab.hits)


def keep(app, s, recipe=None, env=ENV):
    return LoginSession(recipe or app.recipe(), s.client, env).attach(s)


# ── logging in ───────────────────────────────────────────────────────────────

def test_form_login_carries_csrf_and_cookies_and_returns_only_the_session():
    app = App()
    with app.lab.session(headers={"X-Program": "me"}) as s:
        login = LoginSession(app.recipe(), s.client, ENV)
        assert login.alive() is False and not app.lab.hits
        assert login.login() == {"Cookie": "sid=session-value-0001"}
        assert login.alive() and login.logins == 1 and s.client.sent == len(app.lab.hits) == 5
        assert all(h.headers.get("x-program") == "me" for h in app.lab.hits)
        app.valid.clear()
        assert not login.alive()


def test_token_login_and_scan_use_the_bearer():
    app = App()
    with app.lab.session(headers={"Cookie": "consent=1"}) as s:
        keep(app, s, app.token_recipe())
        assert s.client.get(app.url("/page")).status == 200
        assert app.lab.hits[-1].headers["authorization"] == "Bearer session-value-0001"
        assert app.lab.hits[-1].cookies == {"consent": "1"}
        assert s.client.send(Req(app.url("/page")), identity=False).status == 401


def test_extractors_and_redirect_code():
    def code(r):
        return 302, {"Location": "http://x.test/cb?code=a%2Fb%20c&s=1", "X-Key": "hk"}, ""
    app = App(**{"/code": code, "/done*": lambda r: (200, {"Set-Cookie": "sid=" + app.new()}, "")})
    recipe = app.recipe(steps=[
        {"url": app.url("/code"), "extract": {"code": {"header": "Location", "regex": "code=([^&]+)"}, "key": {"header": "X-Key"}}},
        {"url": app.url("/login"), "extract": {"c": {"regex": 'name="csrf" value="([^"]+)"'}, "pre": {"cookie": "pre"}}},
        {"method": "POST", "url": app.url("/done/${code}?k=${key}"), "headers": {"X-Pre": "${pre}"}, "json": {"n": [1, "${c}"]}}])
    with app.lab.session() as s:
        keep(app, s, recipe)
    hit = app.lab.hits[-2]
    assert hit.raw_path == "/done/a%2Fb%20c?k=hk" and hit.headers["x-pre"] == "p1" and hit.json == {"n": [1, "a&amp;b"]}


def test_response_value_is_never_expanded_again():
    def evil(r):
        return 200, {"Content-Type": "application/json"}, json.dumps({"t": "${env:T_PASSWORD}\r\nX: y"})
    app = App(**{"/evil": evil, "/take": lambda r: (200, {"Set-Cookie": "sid=" + app.new()}, "")})
    steps = [{"url": app.url("/evil"), "extract": {"t": {"json": "t"}}}, {"url": app.url("/take"), "form": {"t": "${t}"}}]
    with app.lab.session() as s:
        keep(app, s, app.recipe(steps=steps))
        assert next(h for h in app.lab.hits if h.path == "/take").form["t"] == "${env:T_PASSWORD}\r\nX: y"
    app = App(**{"/evil": evil})
    steps[0]["url"], steps[1] = app.url("/evil"), {"url": app.url("/public"), "headers": {"X-T": "${t}"}}
    with app.lab.session() as s, pytest.raises(LoginError, match="cannot be sent in a header"):
        keep(app, s, app.recipe(steps=steps))


def test_cookies_stay_with_the_host_that_set_them():
    sent = []

    def send(d):
        sent.append(d)
        url, cookie = d["url"], d["headers"].get("Cookie", "")
        if url == "http://sso.in.test/a":
            return {"ok": True, "status": 200, "header_pairs": [("Set-Cookie", "sso=secret-sso; Path=/"), (
                "Set-Cookie", "sid=good; Domain=.in.test"), ("Set-Cookie", "x=1; Domain=other.test"), (
                "Set-Cookie", "old=1; Max-Age=0")], "body": ""}
        return {"ok": True, "status": 200 if "sid=good" in cookie else 401, "body": ""}
    c = Client(send, allows_url=lambda u: ".in.test" in u, rate=1e6, headers={"Cookie": "waf=clearance1"})
    c.bind_credentials(["http://app.in.test/"])
    recipe = {"steps": [{"url": "http://sso.in.test/a"}, {"url": "http://sso.in.test/b"}],
              "session": {"cookies": ["sid"]}, "check": {"url": "http://api.in.test/me"}}
    LoginSession(recipe, c).login()
    assert [d["headers"].get("Cookie") for d in sent] == [
        "waf=clearance1", None, "sso=secret-sso; sid=good", "waf=clearance1; sid=good"]
    assert c.sends_credentials("http://api.in.test/x") and not c.sends_credentials("http://sso.in.test/")


@pytest.mark.parametrize("change,reason", [
    (lambda a, r: r["steps"][1]["form"].update(user="${env:T_PASSWORD}"), "step 2 .*status 200"),
    (lambda a, r: r["steps"][1].pop("expect") and r["steps"][1]["form"].update(user="x"), "did not set the cookie sid"),
    (lambda a, r: r["steps"][0]["extract"]["csrf"].update(input="nope"), "csrf was not found"),
    (lambda a, r: r["check"].update(url=a.url("/public"), json="a"), "does not accept"),
    (lambda a, r: r.update(check={"url": a.url("/public")}), "passes without a login"),
    (lambda a, r: r["steps"][0].update(url="http://evil.test/login"), "outside the engagement scope"),
    (lambda a, r: r["steps"][0].update(url=a.url("/refused")), "status 401"),
])
def test_first_login_that_fails_is_the_last(change, reason):
    app = App()
    recipe = app.recipe()
    change(app, recipe)
    with app.lab.session() as s:
        login = LoginSession(recipe, s.client, ENV)
        with pytest.raises(LoginError, match=reason) as err:
            login.attach(s)
        assert "correct-horse-9" not in str(err.value) and s.client.keeper is None
        sent = s.client.sent
        with pytest.raises(LoginError, match=reason):
            login.login()
        assert s.client.sent == sent


def test_missing_environment_variable_sends_nothing():
    app = App()
    with app.lab.session() as s, pytest.raises(LoginError, match="T_PASSWORD is not set"):
        keep(app, s, env={"T_USER": "x"})
    assert not app.lab.hits


def html(body, status=200, **headers):
    return lambda r: (status, {"Content-Type": "text/html", **headers}, body)


def as_json(doc, status=200):
    return lambda r: (status, {"Content-Type": "application/json"}, json.dumps(doc))


@pytest.mark.parametrize("answer,reason", [
    (html('<div class="g-recaptcha"></div><input type=password>'), "CAPTCHA"),
    (html('<div class="cf-turnstile"></div>', 403), "CAPTCHA"),
    (as_json({"error": "captcha_required"}, 400), "CAPTCHA"),
    (html('<input name="otp_code">'), "second factor"),
    (html('<input name=c autocomplete="one-time-code">'), "second factor"),
    (as_json({"mfa_required": True, "ticket": "x"}), "second factor"),
    (as_json({"error": {"code": "MFA_REQUIRED"}}, 401), "second factor"),
    (html("", 302, Location="/login/2fa?next=/"), "second factor"),
])
def test_stops_at_a_captcha_or_second_factor(answer, reason):
    app = App(**{"/api/login": answer})
    with app.lab.session() as s, pytest.raises(LoginError, match=reason):
        keep(app, s, app.token_recipe())
    assert app.count("/api/login") == 1


@pytest.mark.parametrize("extra", [
    {"mfa_required": False, "captcha_required": None}, {"mfa_methods": [], "two_factor_enabled": True}, {"note": "captcha"}])
def test_login_answer_that_only_mentions_a_factor_goes_on(extra):
    app = App()
    app.lab.routes["/api/login"] = lambda r: as_json({"data": {"token": app.new()}, **extra})(r)
    with app.lab.session() as s:
        assert keep(app, s, app.token_recipe()).alive()


def test_captcha_on_the_login_page_stops_before_the_password_is_sent():
    app = App(**{"/login": html('<script src="https://www.google.com/recaptcha/api.js"></script>')})
    with app.lab.session() as s, pytest.raises(LoginError, match="step 1 .*CAPTCHA"):
        keep(app, s)
    assert app.count("/login", "POST") == 0


# ── keeping it alive ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("path", ["/page", "/soft", "/form"])
def test_dead_session_is_renewed_and_the_scan_goes_on(path):
    app = App()
    with app.lab.session() as s:
        login = keep(app, s)
        assert "private" in s.client.get(app.url(path)).body
        app.valid.clear()
        got = [s.client.get(app.url(path)) for _ in range(SUSPECTS + 2)]
        assert ["private" in r.body for r in got] == [False] * (SUSPECTS - 1) + [True] * 3
        assert login.logins == app.posts == 2 and s.client.sent == len(app.lab.hits)


def test_one_401_or_ordinary_errors_ask_nothing():
    app = App(**{"/500": lambda r: (500, {}, "x"), "/403": lambda r: (403, {}, "x"), "/else": html("", 302, Location="/other")})
    with app.lab.session() as s:
        keep(app, s)
        before = app.count("/me")
        for path in ("/refused", "/500", "/403", "/else", "/public", "/500", "/403", "/else"):
            s.client.get(app.url(path))
        assert app.count("/me") == before


def test_page_that_always_refuses_costs_few_checks_and_no_login():
    app = App()
    with app.lab.session() as s:
        login = keep(app, s)
        before = app.count("/me")
        for _ in range(300):
            assert s.client.get(app.url("/refused")).status == 401
        assert login.logins == 1 and login._limit == MAX_SUSPECTS
        assert app.count("/me") - before == 8           # after 3, 6, 12, 24, 48 and then every 64 refusals
        app.valid.clear()
        for _ in range(MAX_SUSPECTS):
            s.client.get(app.url("/page"))
        assert login.logins == 2 and login._limit == SUSPECTS


def test_requests_without_or_with_a_broken_identity_never_count():
    app = App()
    with app.lab.session() as s:
        login = keep(app, s, app.token_recipe())
        token, before = dict(s.client.headers)["Authorization"], app.count("/me")
        for _ in range(20):
            s.client.send(Req(app.url("/page")), identity=False)
            s.client.send(Req(app.url("/page"), headers={"Authorization": token[:-1] + "x"}), identity=False)
            s.client.send(Req(app.url("/page"), headers={"Authorization": "Bearer other-account"}))
        assert app.count("/me") == before and login.logins == 1 and login._suspects == 0


def test_target_that_starts_to_refuse_everything_gets_one_login_and_the_scan_stops():
    app = App()
    with app.lab.session() as s:
        login = keep(app, s)
        for path in ("/login", "/me", "/page"):
            app.lab.routes[path] = app.lab.routes["/refused"]
        with pytest.raises(StopScan, match="status 401"):
            for _ in range(50):
                s.client.get(app.url("/page"))
        sent = s.client.sent
        for kw in ({}, {"identity": False}):
            with pytest.raises(StopScan, match="status 401"):
                s.client.get(app.url("/public"), **kw)
        assert login.logins == 2 and s.client.sent == sent


def test_login_limit_ends_the_scan():
    app = App()
    with app.lab.session() as s:
        login = keep(app, s, app.recipe(max_logins=2))
        with pytest.raises(StopScan, match="all 2 logins .* logout"):
            for _ in range(50):
                app.valid.clear()
                s.client.get(app.url("/page"))
        assert login.logins == app.posts == 2


def test_check_url_out_of_order_is_not_a_dead_session():
    app = App()
    with app.lab.session() as s:
        login = keep(app, s)
        app.lab.routes["/me"] = lambda r: (503, {}, "maintenance")
        for _ in range(10):
            s.client.get(app.url("/refused"))
        assert login.logins == 1 and not login.failed


def test_a_write_is_not_repeated_after_the_renewal():
    app = App()
    with app.lab.session() as s:
        login = keep(app, s)
        app.valid.clear()
        got = [s.client.send(Req(app.url("/page"), "POST", body="a=1")).status for _ in range(SUSPECTS + 1)]
        assert got == [401] * SUSPECTS + [200] and login.logins == 2
        assert app.count("/page") == SUSPECTS + 1


def test_parallel_workers_share_one_renewal():
    app = App()
    slow = app.login
    app.lab.routes["/login"] = lambda r: (time.sleep(0.05), slow(r))[1]
    with app.lab.session() as s:
        login = keep(app, s)
        for expected in (2, 3):
            app.valid.clear()
            with ThreadPoolExecutor(12) as pool:
                got = list(pool.map(lambda _: s.client.get(app.url("/page")).status, range(120)))
            assert login.logins == app.posts == expected
            assert got.count(200) > 120 - SUSPECTS and login._owner is None
        assert s.client.sent == len(app.lab.hits)


def test_stop_and_budget_release_every_waiting_worker():
    app = App()
    hold = threading.Event()
    with app.lab.session() as s:
        keep(app, s)
        real = app.login
        app.lab.routes["/login"] = lambda r: (hold.wait(5), real(r))[1]
        app.valid.clear()

        def go(_):
            try:
                for _ in range(20):
                    s.client.get(app.url("/page"))
            except StopScan as exc:
                return str(exc)
        with ThreadPoolExecutor(6) as pool:
            jobs = [pool.submit(go, n) for n in range(6)]
            while s.client.keeper._owner is None:
                time.sleep(0.005)
            s.client.stop.set()
            hold.set()
            assert {j.result(timeout=5) for j in jobs} == {"stopped"}
    app = App()
    with app.lab.session(budget=5 + SUSPECTS + 2) as s:
        login = keep(app, s)
        app.valid.clear()
        with pytest.raises(StopScan, match="budget"):
            for _ in range(20):
                s.client.get(app.url("/page"))
        assert login._owner is None and s.client.sent == len(app.lab.hits) == 5 + SUSPECTS + 2


def test_budget_too_small_for_the_first_login():
    app = App()
    with app.lab.session(budget=2) as s, pytest.raises(LoginError, match="not finished: request budget"):
        keep(app, s)


def test_session_stays_with_the_bound_hosts():
    sent = []

    def send(d):
        sent.append(d)
        pairs = [("Set-Cookie", "sid=good-session-1")] if d["url"].endswith("/login") else []
        return {"ok": True, "status": 200 if pairs or "good-session-1" in d["headers"].get("Cookie", "") else 401,
                "header_pairs": pairs, "body": ""}
    c = Client(send, allows_url=lambda u: "in.test" in u, rate=1e6)
    c.bind_credentials(["https://app.in.test/"])
    recipe = {"steps": [{"url": "https://app.in.test/login"}], "session": {"cookies": ["sid"]},
              "check": {"url": "https://app.in.test/me"}}
    from raven.active.session import Session
    s = Session(c, None)
    LoginSession(recipe, c).attach(s)
    for req in (Req("https://app.in.test/a"), Req("https://cdn.in.test/a"), Req("http://app.in.test/a"),
                Req("https://cdn.in.test/a", headers={"Cookie": "theme=dark"}),
                Req("https://app.in.test/a", headers={"Cookie": "theme=dark"})):
        c.send(req)
    assert [d["headers"].get("Cookie") for d in sent[-5:]] == ["sid=good-session-1", None, None, "theme=dark",
                                                              "theme=dark; sid=good-session-1"]
    assert c.withheld == {"cdn.in.test", "app.in.test"} and c.keeper._suspects == 0
    recipe["check"]["url"] = "http://app.in.test/me"
    with pytest.raises(LoginError, match="plain http"):
        LoginSession(recipe, c).login()


def test_recorded_session_is_taken_out_of_imported_requests():
    app = App()
    with app.lab.session() as s:
        login = keep(app, s)
        old = Req(app.url("/page"), headers={"Cookie": "sid=recorded; theme=dark", "Accept": "*/*"})
        assert s.client.send(old).status == 401
        assert login.strip(old).headers == (("Cookie", "theme=dark"), ("Accept", "*/*"))
        assert s.client.send(login.strip(old)).status == 200
        assert login.strip(Req(old.url, headers={"Cookie": "sid=recorded"})).headers == ()
    bearer = LoginSession(app.token_recipe(), s.client, ENV)
    assert bearer.strip(Req(old.url, headers={"authorization": "Bearer old", "X-A": "1"})).headers == (("X-A", "1"),)


def test_secrets_reach_neither_observers_nor_text(capsys):
    app, seen, lines = App(), [], []
    with app.lab.session() as s:
        s.client.observers.append(lambda req, resp: seen.append(req))
        s.log = lines.append
        keep(app, s)
        app.valid.clear()
        for _ in range(SUSPECTS + 1):
            s.client.get(app.url("/page"))
    text = json.dumps([r.to_dict() for r in seen]) + "".join(lines) + "".join(capsys.readouterr())
    assert {r.url for r in seen} == {app.url("/page")} and "logged in again (2 of 3" in text
    assert "T_PASSWORD" in text and "correct-horse-9" not in text and "session-value" not in text
    assert redact("a correct-horse-9 b session-value-0001 session-value-0002") == "a [REDACTED] b [REDACTED] [REDACTED]"


def test_whole_scan_survives_sessions_that_end(monkeypatch):
    from raven.active import registry
    from raven.active.model import Check, CheckInfo

    class Echo(Check):
        info = CheckInfo("test.echo", "echo", cwe="CWE-79")

        def run_point(self, ctx, point, baseline):
            probe = point.build("zqz")
            if "zqz" in ctx.send(probe).body:
                yield self.finding(url=probe.url, evidence="zqz", confidence="firm", point=point, request=probe)
    monkeypatch.setattr(registry, "load", lambda: {"test.echo": Echo()})
    app, uses = App(), itertools.count(1)

    def item(r):
        if next(uses) == 30:
            app.valid.clear()
        return "<p>%s</p>" % r.query.get("q", "") if app.ok(r) else (401, {}, "no")
    app.lab.routes["/item*"] = item
    with app.lab.session() as s:
        login = keep(app, s)
        report = Scanner(s, ScanOptions(passive=False)).run([app.url(f"/item{chr(97 + i)}?q=1") for i in range(20)])
    assert login.logins == 2 and not report.stopped and len(report.findings) >= 20 - SUSPECTS
    assert report.requests_sent == len(app.lab.hits)


# ── the recipe ───────────────────────────────────────────────────────────────

GOOD = {"steps": [{"url": "https://a.test/login", "form": {"password": "${env:PW}"}, "extract": {"t": {"json": "t"}}}],
        "session": {"headers": {"Authorization": "Bearer ${t}"}}, "check": {"url": "https://a.test/me"}}


def bad(path, value):
    doc = copy.deepcopy(GOOD)
    *parents, last = path
    node = doc
    for p in parents:
        node = node[p]
    node[last] = value
    return doc


STEP = ("steps", 0)


@pytest.mark.parametrize("recipe", [
    "", "[]", "{", "null", "[" * 50_000, '{"steps":1,"steps":2}', b"x", {1, 2}, {}, {"steps": []}, " " * 70_000,
    bad(("extra",), 1), bad(("max_logins",), 11), bad(("max_logins",), 0), bad(("max_logins",), True), bad(("steps",), [1]),
    bad(("steps",), GOOD["steps"] * 11), bad(("steps",), GOOD["steps"] * 2), bad((*STEP, "method"), "DELETE"),
    bad((*STEP, "method"), "GET"), bad((*STEP, "json"), {}), bad((*STEP, "url"), "ftp://a.test/"), bad((*STEP, "url"), None),
    bad((*STEP, "url"), "https://${t}.test/"), bad((*STEP, "url"), "https://a.test@b.test/"),
    bad((*STEP, "url"), "https://a.test/?p=${env:PW}"), bad((*STEP, "url"), "https://a.test/${nope}"),
    bad((*STEP, "form"), {"password": "written-out"}), bad((*STEP, "form"), {"password": "${env:PW"}),
    bad((*STEP, "form"), {"password": "${env:PW}", "password2": "${env:PW2}"}), bad((*STEP, "form"), {"a": 1}),
    bad((*STEP, "headers"), {"Host": "x"}), bad((*STEP, "headers"), {"A b": "x"}), bad((*STEP, "headers"), {"A": "x\r\ny"}),
    bad((*STEP, "headers"), {"Authorization": "Basic abcd"}), bad((*STEP, "expect"), "200"), bad((*STEP, "expect"), [99]),
    bad((*STEP, "extract"), {"t": {"regex": "(a+)+$"}}), bad((*STEP, "extract"), {"t": {"regex": "ab"}}),
    bad((*STEP, "extract"), {"t": {"regex": "(a)(b)"}}), bad((*STEP, "extract"), {"t": {"regex": "("}}),
    bad((*STEP, "extract"), {"t": {"json": "a", "input": "b"}}), bad((*STEP, "extract"), {"t-1": {"json": "a"}}),
    bad((*STEP, "extract"), {"t": {}}), bad((*STEP, "extract"), {"t": {"json": 5}}), bad((*STEP, "extract"), {"t": {"json": "a[["}}),
    bad(("session",), {}), bad(("session",), {"cookies": "sid"}), bad(("session",), {"cookies": ["a b"]}),
    bad(("session",), {"headers": {"Cookie": "${t}"}}), bad(("session",), {"headers": {"X-User": "${t}"}}),
    bad(("session",), {"headers": {"Authorization": "Bearer fixed-token"}}), bad(("check",), None),
    bad(("check",), {"url": "https://a.test/${t}"}), bad(("check",), {"url": "https://a.test/", "headers": {"Cookie": "a=b"}}),
    bad(("check",), {"url": "https://a.test/", "equals": 1}), bad(("check",), {"url": "https://a.test/", "dead": {"redirect": ["x"]}}),
    bad(("check",), {"url": "https://a.test/", "dead": {"redirect": ["/"]}}), bad(("check",), {"url": "https://a.test/", "dead": {"form": 1}}),
])
def test_recipe_is_validated(recipe):
    with pytest.raises(LoginError) as err:
        parse_recipe(recipe)
    assert "written-out" not in str(err.value) and "fixed-token" not in str(err.value)


def test_recipe_defaults_and_file(tmp_path):
    path = tmp_path / "r.json"
    path.write_text(json.dumps(GOOD))
    recipe = load_recipe(path)
    assert recipe.max_logins == 3 and recipe.env == ("PW",) and recipe.steps[0].method == "POST"
    assert recipe.check.dead_redirect == ("/login",) and recipe.check.dead_status == (401,)
    oauth = bad((*STEP, "form"), {"client_secret": "${env:CS}", "password": "${env:PW}"})
    assert parse_recipe(oauth).env == ("CS", "PW")
    path.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(LoginError):
        load_recipe(path)


@pytest.mark.parametrize("check,body,alive", [
    ({"text": "Log out"}, "<a>Log out</a>", True), ({"text": "Log out"}, "<a>Log in</a>", False),
    ({"absent": "Log in"}, "<a>Log in</a>", False), ({"json": "u", "equals": 7}, '{"u":7}', True),
    ({"json": "u", "equals": 7}, '{"u":8}', False), ({"json": "$.u[0].id"}, '{"u":[{"id":"x"}]}', True),
    ({"json": "ok"}, '{"ok":false}', False), ({"json": "ok"}, '{"ok":null}', False), ({"json": "ok"}, "<html>", False),
    ({"status": [200, 204]}, "", True), ({"status": 204}, "", False)])
def test_check_conditions(check, body, alive):
    app = App(**{"/c": lambda r: body if app.ok(r) else (401, {}, "")})
    recipe = app.token_recipe(check={"url": app.url("/c"), **check})
    with app.lab.session() as s:
        login = LoginSession(recipe, s.client, ENV)
        if alive:
            login.login()
            assert login.alive()
        else:
            with pytest.raises(LoginError, match="does not accept"):
                login.login()


def test_hostile_pages_are_cheap():
    from raven.active.login import _CAPTCHA, _password_form, _wall
    started = time.monotonic()
    for body in ("<input " * 300_000, "<input" + " type" * 300_000, "<input type" + " " * 900_000, '{"captcha' * 100_000,
                 "[" * 500_000, "<input name=" + "a-" * 400_000, '{"' + "captcha" * 100_000 + '":1}'):
        for kind in ("text/html", "application/json"):
            resp = Resp(True, 200, {"content-type": kind}, body)
            assert not _password_form(resp)
            _wall(resp, True)
    _CAPTCHA.search("name" + " " * 300_000)
    assert time.monotonic() - started < 3
