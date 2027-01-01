"""CSRF check against a small account application: cookie session, flash messages, tokens of several kinds."""
import re
import secrets

import pytest

from raven.active.checks import csrf
from raven.active.http import Req

from .lab import Lab, run_check

H = {"Content-Type": "text/html"}
FORM = {"Content-Type": "application/x-www-form-urlencoded"}
SID, TOKEN = "s3ss10n0f0perator", "7f3a9c1e5b2d4f6a8c0e1b3d5f7a9c2e"
WORST, WRITES = 2 + 15, 2 + 5


class App:
    """``check(request)`` decides whether the token is accepted; ``style``: redirect, page or json."""

    def __init__(self, check=lambda r: True, samesite="; SameSite=None; Secure", style="redirect", silent=False, set_cookie=True):
        self.check, self.samesite, self.style, self.silent, self.set_cookie = check, samesite, style, silent, set_cookie
        self.flash, self.names = [], []
        self.lab = Lab({"/": self.home, "/profile": self.profile, "/account/update": self.update, "/login": lambda r: (200, H, "<h1>Sign in</h1>")},
                       fallback=self.update)

    def home(self, r):
        return 200, {**H, **({"Set-Cookie": f"sessionid={secrets.token_hex(8)}; HttpOnly{self.samesite}"} if self.set_cookie else {})}, "<h1>Home</h1>"

    def profile(self, r):
        if r.cookies.get("sessionid") != SID:
            return 302, {"Location": "/login"}, ""
        shown, self.flash = self.flash, []
        return 200, H, "".join(f"<p class=msg>{m}</p>" for m in shown) + f'<form><input name=csrf_token value="{secrets.token_hex(16)}"></form>'

    def update(self, r):
        if r.method == "GET":
            return 405, H, "no"
        if r.cookies.get("sessionid") != SID:
            return 302, {"Location": "/login"}, ""
        ok = self.check(r)
        if ok:
            self.names.append(r.form.get("name"))
        if self.style == "json":
            return (200, {"Content-Type": "application/json"}, '{"saved":true}') if ok else (403, H, "Invalid token")
        if self.style == "page":
            return 200, H, "<h1>Settings</h1>" + ("" if self.silent else "<p>Saved</p>" if ok else "<p>The form has expired</p>")
        if not self.silent:
            self.flash.append("Saved" if ok else "The form has expired")
        return 302, {"Location": "/profile"}, ""

    def scan(self, body=f"name=Ann&csrf_token={TOKEN}", headers=(), path="/account/update", method="POST", allow=("safe", "state_changing"),
             session=("Cookie", f"sessionid={SID}; theme=dark")):
        req = Req(self.lab.url(path), method, {**FORM, **dict(headers)}, body)
        with self.lab.session(allow=allow, headers=dict([session])) as s:
            self.found = run_check(s, csrf.CsrfToken(), req)
        self.hits = self.lab.hits
        self.writes = [h for h in self.hits if h.method != "GET"]
        assert len(self.hits) <= WORST and len(self.writes) <= WRITES
        return self.found


def same(r):
    return r.form.get("csrf_token") == TOKEN


@pytest.mark.parametrize("style", ["redirect", "page", "json"])
@pytest.mark.parametrize("check,what", [(lambda r: True, "is not needed"),
                                        (lambda r: r.form.get("csrf_token", TOKEN) == TOKEN, "is not needed"),
                                        (lambda r: len(r.form.get("csrf_token", "")) == 32, "is not compared")])
def test_token_that_is_not_checked(style, check, what):
    app = App(check, style=style)
    found, = app.scan()
    assert found.detail["token"] == what and found.severity == "medium" and found.detail["samesite"] == "none"
    assert found.confidence == ("tentative" if style == "page" else "confirmed")       # a GET of /account/update shows nothing
    forged = [h for h in app.writes if h.headers.get("origin") == csrf.FOREIGN]
    assert len(forged) >= 2 and not any(TOKEN in h.body for h in forged)
    assert set(app.names) == {"Ann"}                                                  # the operator's own values only
    shown = str(found.to_dict())
    assert TOKEN not in shown and SID not in shown


def test_query_and_header_tokens():
    header = App(lambda r: True)
    assert header.scan("name=Ann", {"X-CSRF-Token": TOKEN})[0].detail["token"] == "is not needed"
    assert not any("x-csrf-token" in h.headers for h in header.writes if "origin" in h.headers)
    query = App(lambda r: True)
    assert query.scan("name=Ann", path=f"/account/update?authenticity_token={TOKEN}")[0].detail["token_names"] == ["authenticity_token"]
    assert sum("authenticity_token" not in h.raw_path for h in query.writes) >= 2


@pytest.mark.parametrize("attribute,severity,seen", [("; SameSite=Lax", "low", "lax"), ("; SameSite=Strict", "low", "strict"),
                                                     ("", "medium", "unset"), ("; SameSite=None; Secure", "medium", "none")])
def test_samesite_sets_the_severity(attribute, severity, seen):
    found, = App(samesite=attribute).scan()
    assert found.severity == severity and found.detail["samesite"] == seen and "SameSite" in found.evidence


def test_samesite_not_seen():
    found, = App(set_cookie=False).scan()
    assert found.detail["samesite"] == "not seen" and "was not seen" in found.evidence


@pytest.mark.parametrize("attribute,hit", [("; SameSite=None; Secure", True), ("", True), ("; SameSite=Lax", False), ("; SameSite=Strict", False)])
def test_form_without_any_token(attribute, hit):
    app = App(samesite=attribute)
    assert bool(app.scan("name=Ann")) is hit
    assert hit or len(app.writes) == 2                                                # nothing was replayed


def test_form_without_a_token_needs_the_attribute():
    assert App(set_cookie=False).scan("name=Ann") == []


def one_time():
    used = set()

    def check(r):
        token = r.form.get("csrf_token")
        return not (token in used or used.add(token))
    return check


def own_origin(r):
    origin = r.headers.get("origin")
    return origin is None or "127.0.0.1" in origin


SAFE = {
    "checked, flash tells": dict(check=same),
    "checked, page tells": dict(check=same, style="page"),
    "checked, json": dict(check=same, style="json"),
    "one-time token": dict(check=one_time()),
    "one-time token on a page": dict(check=one_time(), style="page"),
    "origin checked": dict(check=own_origin),
    "fetch metadata": dict(check=lambda r: r.headers.get("sec-fetch-site", "same-origin") == "same-origin"),
}


@pytest.mark.parametrize("name", SAFE)
def test_safe_twins(name):
    assert App(**SAFE[name]).scan() == []


def custom(handler):
    app = App()
    app.update = handler
    app.lab.routes["/account/update"] = handler
    return app


@pytest.mark.parametrize("handler", [
    lambda r: (200, H, f"<p>{r.body}</p>"),                                          # echo, the same for everybody
    lambda r: (200, H, "<p>thank you</p>"),                                          # contact form without a session
    lambda r: (500, H, "error"),                                                     # constant error
    lambda r: (200, H, f"<p>{secrets.token_urlsafe(6)}</p>"),                        # random content
    lambda r: (403, H, "<h1>Blocked</h1>") if csrf.FOREIGN in str(r.headers) else (200, H, r.cookies.get("sessionid", "no")),
    lambda r: (404, H, "<h1>Not Found</h1>"),
    lambda r: (200, H, "<h1>Not Found</h1>"),                                        # soft 404
])
def test_other_answers_are_silent(handler):
    assert custom(handler).scan() == []


def test_silent_application_is_only_tentative():
    """Refuses the forged request without saying so: looks accepted, so it must not be called proven."""
    found = App(same, silent=True).scan()
    assert [f.confidence for f in found] == ["tentative"] and "by hand" in found[0].description


@pytest.mark.parametrize("kw", [
    dict(allow=("safe",)), dict(method="DELETE"), dict(session=("Authorization", "Bearer abc")), dict(session=("X-Nothing", "1")),
    dict(path="/account/delete"), dict(path="/cart/checkout"), dict(path="/messages/send"), dict(path="/login"),
    dict(path="/forgot"), dict(path="/account/recover"), dict(path="/newsletter"),
    dict(body=f"_method=delete&csrf_token={TOKEN}"), dict(body=f"action=remove_all&csrf_token={TOKEN}"),
    dict(body='{"name":"Ann"}', headers={"Content-Type": "application/json"}),
    dict(headers={"Authorization": "Basic YTpi"})])
def test_not_replayed(kw):
    app = App()
    assert app.scan(**kw) == [] and len(app.hits) == 2                               # only what the engine itself sent


def test_risk_class_and_helpers():
    assert csrf.CsrfToken.info.risk == "state_changing"
    assert all(len(csrf.other_token(t)) == len(t) and csrf.other_token(t) != t for t in (TOKEN, "aB3-x_=="))
    assert re.fullmatch("[0-9a-f]{32}", csrf.other_token(TOKEN))
    assert not csrf._TOKEN.search("/account/settings/profile/2") and csrf._TOKEN.sub("#", f'value="a/{TOKEN}+x="') == 'value="#"'


def shop(body):
    """Public forms under a menu that differs with the session, as on the home page."""
    def page(r):
        menu = "<nav><a href=/logout>Log out</a></nav>" if r.cookies.get("sessionid") == SID else "<nav><a href=/login>Log in</a></nav>"
        return 200, {**H, "Set-Cookie": "sessionid=x; SameSite=None; Secure"}, menu + (body(r) if r.method == "POST" else "<h1>Lamps</h1>")
    app = custom(page)
    app.lab.routes["/"] = page
    return app


def test_a_menu_that_knows_the_session_is_no_dependence():
    assert shop(lambda r: "<p>Thank you for your question</p>").scan() == []
    found, = shop(lambda r: "<p>Saved</p>" if r.cookies.get("sessionid") == SID else "<p>Please sign in first</p>").scan()
    assert found.confidence == "confirmed"                                            # the answer itself depends on it


def test_token_from_the_default_headers_is_not_the_forms():
    """-H 'X-CSRF-Token: ...' goes with every request; the form never had a token."""
    def scan(samesite):
        app = App(samesite=samesite)
        req = Req(app.lab.url("/account/update"), "POST", FORM, "name=Ann")
        with app.lab.session(allow=("safe", "state_changing"), headers={"Cookie": f"sessionid={SID}", "X-CSRF-Token": TOKEN}) as s:
            return run_check(s, csrf.CsrfToken(), req)
    found, = scan("; SameSite=None; Secure")
    assert found.detail["token"] == "none" and found.detail["token_names"] == [] and "no anti-CSRF token" in found.evidence
    assert scan("; SameSite=Lax") == []
