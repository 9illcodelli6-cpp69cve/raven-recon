import hashlib
import html
import json
import re
import secrets
from urllib.parse import parse_qs, quote, urlencode, urlsplit

import pytest

from raven.active.checks.oauth import (Flow, Metadata, MissingState, PkceDowngrade, RedirectUri, authorization_urls, carries,
                                       is_authorization, landing, metadata_urls, variants)
from raven.active.http import Req, Resp

from .lab import Lab, run_check

H = {"Content-Type": "text/html"}
URI = "https://client.test/cb/oauth"
CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWuVQyYQvkY0k"


class Server:
    """An authorization server. ``match(uri)`` is its redirect_uri rule.

    page: "login" shows a login page, "blind" too but without the URI in it, "redirect" sends the browser to /login/<id>.
    """

    def __init__(self, match=lambda uri: uri == URI, page="login", silent=True, session=False, pkce="ignore",
                 pick=lambda values: values[0], login_first=False, send_errors=False):
        self.__dict__.update(locals())

    def __call__(self, r):
        q, values = r.query, r.query_all.get("redirect_uri", [""])
        uri = self.pick(values)
        login = self.login(r, uri)
        if self.login_first and not self.session:
            return login
        if q.get("client_id") != "web" or not self.match(uri):
            if self.send_errors:
                return 302, {**H, "Location": f"{uri}?error=redirect_uri_mismatch"}, ""
            return 400, H, f"<html><h1>Error</h1><p>redirect_uri_mismatch: {html.escape(uri)}</p></html>"
        sep = "&" if "?" in uri else "?"

        def back(**kw):
            return 302, {**H, "Location": uri + sep + urlencode({**kw, "state": q.get("state", "")})}, ""

        method = q.get("code_challenge_method", "plain")
        if self.pkce != "ignore" and "code_challenge" in q and method not in ("S256", "plain"):
            return back(error="invalid_request", error_description="code challenge method")
        if self.pkce == "strict" and (method != "S256" or "code_challenge" not in q):
            return back(error="invalid_request", error_description="PKCE S256 required")
        if self.session:
            return back(code=secrets.token_hex(16))
        if q.get("prompt") == "none" and self.silent:
            return back(error="login_required")
        return login

    def login(self, r, uri):
        csrf = secrets.token_hex(16)
        if self.page == "redirect":
            return 302, {**H, "Location": f"/login/{secrets.token_urlsafe(16)}?next={quote(r.raw_path, safe='')}"}, ""
        hidden = "" if self.page == "blind" else f'<input type="hidden" name="redirect_uri" value="{html.escape(uri)}">'
        return 200, H, (f"<html><head><title>Sign in</title></head><body><h1>Sign in to Web</h1>\n<form method=post action=/login>\n"
                        f"<input name=user>\n<input name=pw type=password>\n<input type=hidden name=csrf value={csrf}>\n{hidden}\n"
                        "<button>Sign in</button>\n</form>\n<p>Forgot your password?</p>\n<footer>Example IdP</footer></body></html>")


def authz(uri=URI, **extra):
    return "/authorize?" + urlencode({"response_type": "code", "client_id": "web", "redirect_uri": uri, "scope": "openid",
                                      "state": "af0ifjsldkj", **extra})


def scan(check, routes, path, **kw):
    lab = Lab(routes)
    with lab.session(**kw) as s:
        found = run_check(s, check, Req(lab.url(path)))
    return found, lab


def redirect_uri(server, path=None):
    return scan(RedirectUri(), {"/authorize": server}, path or authz())


def one(found):
    assert len(found) == 1, found
    return found[0]


# ── redirect_uri ─────────────────────────────────────────────────────────────

host = lambda uri: urlsplit(uri).hostname or ""


@pytest.mark.parametrize("server", [
    Server(match=lambda u: True), Server(match=lambda u: True, session=True), Server(match=lambda u: True, page="redirect")])
def test_any_foreign_host(server):
    found, lab = redirect_uri(server)
    f = one(found)
    assert (f.severity, f.confidence, f.detail["variant"]) == ("high", "confirmed", "any foreign host")
    assert len(lab.hits) <= 6
    assert not re.search(r"code=[0-9a-f]{32}", f.evidence)


@pytest.mark.parametrize("server", [
    Server(),                                                   # exact match
    Server(page="blind"), Server(page="redirect"), Server(session=True), Server(silent=False),
    Server(match=lambda u: True, login_first=True, silent=False),             # says nothing before the login
    Server(match=lambda u: False),                              # unknown client: always an error
])
def test_strict_or_silent_servers(server):
    found, lab = redirect_uri(server)
    assert not found
    assert len(lab.hits) <= 16            # two of them are the baseline


@pytest.mark.parametrize("match, variant, severity", [
    (lambda u: u.startswith("https://client.test"), "registered host as prefix of another domain", "high"),
    (lambda u: u.startswith("https://client.test/") or u.startswith("https://client.test@"), "registered host as userinfo", "high"),
    (lambda u: "https://client.test/cb" in u, "registered URI in the query of another host", "high"),
    (lambda u: u.partition("@")[2].startswith("client.test/") or u == URI, "backslash before @", "high"),
    (lambda u: u == URI or u.startswith("http://localhost"), "localhost as prefix of another domain", "high"),
    (lambda u: "\\" not in u and (host(u) == "client.test" or host(u).endswith(".client.test")), "any subdomain", "medium"),
    (lambda u: u.partition("://")[2] == URI.partition("://")[2], "plain http", "low"),
    (lambda u: u == URI or host(u) == "localhost", "localhost", "low"),
    (lambda u: u.startswith("https://client.test/") and "@" not in u, "any path on the registered host", "low"),
    (lambda u: u.startswith(URI), "../ out of the registered path", "low"),
    (lambda u: u.startswith(URI) and ".." not in u, "anything below the registered path", "info"),
])
@pytest.mark.parametrize("page", ["login", "redirect"])
def test_validation_slips(match, variant, severity, page):
    found, lab = redirect_uri(Server(match=match, page=page))
    f = one(found)
    assert (f.detail["variant"], f.severity, f.confidence) == (variant, severity, "confirmed")
    assert f.detail["proof"] == "redirect" and "refused (HTTP 400)" in f.evidence
    assert len(lab.hits) <= 26


def test_parameter_pollution():
    class Polluted(Server):                 # validates the first value, uses the last one
        def __call__(self, r):
            values = r.query_all["redirect_uri"]
            if values[0] != URI:
                return 400, H, "<h1>redirect_uri_mismatch</h1>"
            return 302, {"Location": values[-1] + "?error=login_required"}, ""
    f = one(redirect_uri(Polluted())[0])
    assert (f.detail["variant"], f.severity) == ("second redirect_uri parameter", "high")


def test_login_page_is_only_firm():
    f = one(redirect_uri(Server(match=lambda u: u.startswith("https://client.test"), silent=False))[0])
    assert (f.severity, f.confidence, f.detail["proof"]) == ("high", "firm", "page")


def test_login_page_without_the_uri_is_no_proof():
    assert not redirect_uri(Server(match=lambda u: u.startswith("https://client.test"), silent=False, page="blind"))[0]


def test_errors_sent_to_an_unregistered_uri_are_an_open_redirect():
    f = one(redirect_uri(Server(send_errors=True))[0])
    assert f.severity == "medium" and "redirects errors" in f.title


def test_same_host_as_the_server_is_not_confused_by_its_login_redirect():
    """Location: /login?next=...redirect_uri=https://server/<marker> stays on the server; that is no acceptance."""
    lab = Lab({})
    uri = f"{lab.base}/cb"

    def server(r):
        if r.query["redirect_uri"] != uri:
            return 302, {**H, "Location": f"{lab.base}/error?redirect_uri={quote(r.query['redirect_uri'], safe='')}"}, ""
        return 302, {**H, "Location": f"{lab.base}/login?next={quote(r.raw_path, safe='')}"}, ""
    lab.routes["/authorize"] = server
    with lab.session() as s:
        assert not run_check(s, RedirectUri(), Req(lab.url(authz(uri))))


def test_static_application_page():
    assert not redirect_uri(lambda r: (200, H, "<html><div id=app></div><script src=/app.js></script></html>"))[0]


def test_reflecting_error_page_with_status_200():
    def server(r):
        uri = r.query["redirect_uri"]
        if uri != URI:
            return 200, H, f"<html><h1>Error</h1>\n<p>The redirect_uri {html.escape(uri)} is not registered</p>\n</html>"
        return Server()(r)
    assert not redirect_uri(server)[0]


def test_form_post_response():
    def server(r):
        uri = r.query["redirect_uri"]
        return 200, H, (f'<html><body onload="document.forms[0].submit()"><form method="post" action="{html.escape(uri)}">'
                        '<input type="hidden" name="error" value="login_required"></form></body></html>')
    f = one(redirect_uri(server, authz(response_mode="form_post"))[0])
    assert (f.severity, f.confidence) == ("high", "confirmed")


def test_app_scheme_only_gets_the_foreign_uri():
    found, lab = redirect_uri(Server(match=lambda u: u == "com.app:/cb"), authz("com.app:/cb"))
    assert not found and len(lab.hits) == 3


def test_request_objects_out_of_scope_servers_and_other_requests_are_left_alone():
    for path in (authz(request="eyJhbGciOiJub25lIn0.e30."), "/authorize?response_type=code&client_id=web", "/authorize?a=1"):
        found, lab = redirect_uri(Server(match=lambda u: True), path)
        assert not found and len(lab.hits) == 2
    found, lab = scan(RedirectUri(), {"/go": lambda r: (302, {"Location": "https://idp.test" + authz()}, "")}, "/go")
    assert not found and len(lab.hits) == 2


def test_login_link_leads_to_the_server_once():
    page = lambda r: (200, H, f'<a href="{html.escape(authz())}">Log in</a>')
    lab = Lab({"/a": page, "/b": page, "/authorize": Server(match=lambda u: True)})
    with lab.session() as s:
        assert len(run_check(s, RedirectUri(), Req(lab.url("/a")))) == 1
        before = len(lab.hits)
        assert not run_check(s, RedirectUri(), Req(lab.url("/b")))
        assert len(lab.hits) == before + 2          # the page itself


# ── state ────────────────────────────────────────────────────────────────────

def start(location):
    return scan(MissingState(), {"/login": lambda r: (302, {"Location": location()}, "")}, "/login")


IDP = "https://idp.test/auth?response_type=code&client_id=web&redirect_uri=https%3A%2F%2Fclient.test%2Fcb"


def test_login_start_without_state():
    found, lab = start(lambda: IDP)
    f = one(found)
    assert (f.severity, f.confidence) == ("low", "firm") and "no state parameter" in f.evidence
    assert len(lab.hits) == 2
    assert "same state value" in one(start(lambda: IDP + "&state=login")[0]).evidence


@pytest.mark.parametrize("extra", [
    lambda: "&state=" + secrets.token_hex(8), lambda: "&code_challenge=x&code_challenge_method=S256",
    lambda: "&nonce=" + secrets.token_hex(8), lambda: "&request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Aabc"])
def test_login_start_with_protection(extra):
    assert not start(lambda: IDP + extra())[0]


def test_state_of_links_and_of_captured_requests():
    page = lambda r: (200, H, f'<a href="{html.escape(IDP)}">Log in</a>')
    assert one(scan(MissingState(), {"/": page}, "/")[0]).confidence == "tentative"
    assert not scan(MissingState(), {"/authorize": Server()}, "/authorize?" + urlsplit(IDP).query)[0]
    # A session cookie of the operator may well keep one state per session.
    assert not scan(MissingState(), {"/login": lambda r: (302, {"Location": IDP + "&state=abc"}, "")}, "/login",
                    headers={"Cookie": "sid=1"})[0]


# ── PKCE ─────────────────────────────────────────────────────────────────────

def pkce(server, uri=URI, meta=None, **kw):
    routes = {"/authorize": server}
    if meta:
        routes["/.well-known/openid-configuration"] = lambda r: (200, {"Content-Type": "application/json"}, json.dumps(meta))
    return scan(PkceDowngrade(), routes, authz(uri, **{"code_challenge": CHALLENGE, "code_challenge_method": "S256", **kw}))


def test_pkce_optional():
    found, lab = pkce(Server(pkce="optional"), meta={"issuer": "https://x", "code_challenge_methods_supported": ["S256"]})
    f = one(found)
    assert (f.severity, f.confidence) == ("low", "firm")
    assert f.detail["accepted"] == ["without code_challenge", "with code_challenge_method=plain"]
    assert "advertises S256" in f.evidence and CHALLENGE not in f.evidence and len(lab.hits) <= 10


def test_pkce_optional_for_an_app_and_with_a_session():
    app = lambda u: u == "http://127.0.0.1:9000/cb"
    assert one(pkce(Server(match=app, pkce="optional"), "http://127.0.0.1:9000/cb")[0]).severity == "medium"
    assert one(pkce(Server(session=True))[0]).detail["accepted"] == ["without code_challenge"]


def test_pkce_enforced_or_not_judged():
    for server in (Server(pkce="strict"), Server(pkce="strict", session=True), Server(pkce="strict", page="redirect"),
                   Server(pkce="ignore"), Server(login_first=True), Server(match=lambda u: False)):
        found, lab = pkce(server)
        assert not found and len(lab.hits) <= 6
    assert not pkce(Server(pkce="optional"), code_challenge_method="plain")[0]


# ── metadata ─────────────────────────────────────────────────────────────────

GOOD = {"issuer": "https://idp.test", "authorization_endpoint": "https://idp.test/auth", "response_types_supported": ["code"],
        "token_endpoint": "https://idp.test/token", "code_challenge_methods_supported": ["S256"]}


def meta_scan(doc, where="/.well-known/openid-configuration", path=None):
    lab = Lab({"/authorize": Server(), "/realms/x/protocol/openid-connect/auth": Server()})
    doc = {**doc, "issuer": lab.base + where.split("/.well-known")[0]}
    lab.routes[where] = lambda r: (200, {"Content-Type": "application/json"}, json.dumps(doc))
    with lab.session() as s:
        return run_check(s, Metadata(), Req(lab.url(path or authz()))), lab


def test_metadata():
    found, lab = meta_scan({**GOOD, "code_challenge_methods_supported": ["plain"], "grant_types_supported": ["password"]})
    f = one(found)
    assert f.severity == "low" and {o["option"] for o in f.detail["options"]} == {"pkce-no-s256", "password-grant"}
    assert len(lab.hits) == 3
    assert one(meta_scan({**GOOD, "token_endpoint": "http://idp.test/token"})[0]).severity == "medium"
    assert one(meta_scan({**GOOD, "grant_types_supported": ["implicit"]})[0]).severity == "info"
    assert not meta_scan(GOOD)[0]


def test_metadata_below_a_realm_or_read_directly():
    bad = {**GOOD, "code_challenge_methods_supported": ["plain"]}
    path = "/realms/x/protocol/openid-connect/auth?" + urlsplit(authz()).query
    assert one(meta_scan(bad, "/realms/x/.well-known/openid-configuration", path)[0])
    doc = "/.well-known/openid-configuration"
    assert one(meta_scan(bad, doc, doc)[0])
    found, lab = scan(Metadata(), {"/authorize": Server()}, authz())
    assert not found and len(lab.hits) <= 6


# ── pure functions ───────────────────────────────────────────────────────────

def test_helpers():
    assert is_authorization(IDP) and not is_authorization("com.app:/x?" + urlsplit(IDP).query)
    assert metadata_urls("https://i.test/oauth2/default/v1/authorize")[1] == "https://i.test/oauth2/default/.well-known/openid-configuration"
    url = "https://idp.test/auth"
    go = lambda where: Resp(ok=True, status=302, headers={"location": where})
    assert landing(url, go(URI + "?code=abc"), URI)[1] == {"code": "abc"}
    assert "abc" not in landing(url, go(URI + "?code=abcdefgh"), URI)[0]
    assert landing(url, go("com.app:/cb#access_token=x"), "com.app:/cb")[1] == {"access_token": "x"}
    assert landing(url, go("https://idp.test/login?u=" + URI), URI) is None
    assert landing(url, go("https://client.test/cb/oauthx"), URI) is None
    assert carries(Resp(body="x?next=%2Fa%3Fredirect_uri%3Dhttps%253A%252F%252Fclient.test%252Fcb%252Foauth"), URI)
    assert not carries(Resp(body="https://client.test/"), URI)
    hosts = {urlsplit(v.make("rvnx")[1].replace("\\", "/")).hostname for v in variants(URI) if v.severity == "high"}
    assert all(h.endswith("rvnx.example") for h in hosts)


def test_links_are_bounded():
    body = "".join(f'<a href="{html.escape(IDP.replace("=web", f"=c{i}"))}">x</a>' for i in range(50))
    resp = Resp(ok=True, status=200, headers={"content-type": "text/html"}, body=body)
    assert len(authorization_urls(Req("https://client.test/"), resp)) == 3
