"""Secrets, private data as a script and reset tokens in answers, each with pages that only look like it."""
import json
import random
import secrets as rnd
import string

import pytest

from raven.active.checks import leaks
from raven.active.http import Req

from .lab import Lab, run_check

HTML, JSON, JS, TEXT = ({"Content-Type": t} for t in ("text/html", "application/json", "application/javascript", "text/plain"))
_rng = random.Random(11)
word = lambda n: "".join(_rng.choice(string.ascii_letters + string.digits) for _ in range(n))  # noqa: E731
PASSWORD, STRIPE, SERVICE = word(16), "sk_" + "live_" + word(24), "svc_" + word(36)
DSN = f"postgres://app:{PASSWORD}@db-2.internal:5432/app"


def scan(routes, path, check, *, method="GET", body="", headers=None, allow=("safe",), fallback=None):
    lab = Lab(routes, fallback)
    with lab.session(headers={"Cookie": "sid=alice-7f3a91"} if headers is None else headers, allow=allow) as s:
        req = Req(lab.url(path), method, {"Content-Type": "application/json"} if body else {}, body)
        return run_check(s, check(), req), lab.hits


def signed(r):
    return "sid=alice" in r.headers.get("cookie", "")


# ── secrets ──────────────────────────────────────────────────────────────────

ENV = json.dumps({"NODE_ENV": "production", "DATABASE_URL": DSN})
LEAKS = {
    "debug route": (lambda r: (200, JSON, ENV), "high"),
    "for members": (lambda r: (200, JSON, ENV) if signed(r) else (401, JSON, "{}"), "medium"),
    "plain file": (lambda r: (200, TEXT, f"APP_ENV=production\nDATABASE_URL={DSN}\n"), "high"),
    "minified script": (lambda r: (200, JS, "!function(){var a=1;" + "b=2;" * 200 + f'const c={{key:"{STRIPE}"}}}}()'), "high"),
    "script in a page": (lambda r: (200, HTML, f"<html><p>Shop</p><script>window.cfg={json.dumps({'k': STRIPE})}</script></html>"), "high"),
}


@pytest.mark.parametrize("name", LEAKS)
def test_secret_found(name):
    route, severity = LEAKS[name]
    found, hits = scan({"/x": route}, "/x", leaks.SecretInAnswer)
    assert [(f.check_id, f.severity, f.confidence) for f in found] == [("exposure.secret", severity, "confirmed")]
    assert len(hits) == 2 + 3
    told = json.dumps(found[0].to_dict())
    assert PASSWORD not in told and STRIPE not in told


QUIET = {
    "documentation page": lambda r: (200, HTML, f"<html><h1>Setup</h1><p>Use a key such as</p><pre>{STRIPE}\n{DSN}</pre></html>"),
    "article in JSON": lambda r: (200, JSON, json.dumps({"body": f"<p>Set the address to <code>{DSN}</code> and restart.</p>"})),
    "sentence in JSON": lambda r: (200, JSON, json.dumps({"help": f"Please put your own address in place of {DSN} before you start the service."})),
    "readme": lambda r: (200, TEXT, f"To connect to the sample database you can use {DSN} from any client you like.\n"),
    "example": lambda r: (200, JSON, json.dumps({"url": "postgres://user:password@localhost/db", "key": "sk_" + "live_" + "x" * 24})),
    "publishable": lambda r: (200, JSON, json.dumps({"key": "pk_" + "live_" + word(24)})),
    "another one each time": lambda r: (200, JSON, json.dumps({"url": f"postgres://t:{rnd.token_hex(12)}@h/db"})),
}


@pytest.mark.parametrize("name", QUIET)
def test_no_secret(name):
    found, hits = scan({"/x": QUIET[name]}, "/x", leaks.SecretInAnswer)
    assert found == [] and len(hits) <= 2 + 3


def test_secret_on_every_page_is_said():
    found, _ = scan({}, "/a/x", leaks.SecretInAnswer, fallback=lambda r: (200, JSON, ENV))
    assert [f.confidence for f in found] == ["firm"] and "every page shows it" in found[0].evidence


def bundle(content, sent="main.js.map"):
    doc = json.dumps({"version": 3, "sources": ["webpack://app/src/env.ts"], "sourcesContent": [content], "names": [], "mappings": "AAAA"})
    return {"/static/main.js": lambda r: (200, JS, f"!function(){{}}();\n//# sourceMappingURL={sent}"), "/static/main.js.map": lambda r: (200, JSON, doc)}


def test_secret_in_the_original_code_of_a_script():
    found, hits = scan(bundle(f"// nightly job\nconst SERVICE_KEY = '{SERVICE}';\n"), "/static/main.js", leaks.SecretInAnswer)
    (f,) = found
    assert f.url.endswith("/static/main.js.map") and (f.severity, f.confidence) == ("medium", "firm") and "judged by its name" in f.evidence
    assert SERVICE not in json.dumps(f.to_dict()) and len(hits) == 2 + 1 + 3


@pytest.mark.parametrize("code", ["const KEY = 'data-key'; const TOKEN = 'csrf-token';", "subscribe({applicationServerKey: 'BEl62iUYgUivxIkv69yViEuiBIa40HI80Y3q'})",
                                  "const SERVICE_KEY = process.env.SERVICE_KEY;", "const adminKey = 'admin.users.list.title';"])
def test_names_in_the_original_code(code):
    found, hits = scan(bundle(code), "/static/main.js", leaks.SecretInAnswer)
    assert found == [] and len(hits) == 2 + 1


def test_a_source_map_elsewhere_is_not_read():
    found, hits = scan(bundle("x", "https://maps.invalid/main.js.map"), "/static/main.js", leaks.SecretInAnswer)
    assert found == [] and len(hits) == 2


# ── private data as a script ─────────────────────────────────────────────────

ME = {"id": 7, "name": "Alice", "email": "alice@shop.test"}


def jsonp(data=lambda r: ME if signed(r) else {"error": "sign in"}, kind=JS, wrap=lambda r, d: f"/**/{r.query.get('callback', 'cb')}({d});"):
    return lambda r: (200, kind, wrap(r, json.dumps(data(r))))


@pytest.mark.parametrize("route,callback", [
    (jsonp(), "callback"), (jsonp(wrap=lambda r, d: f"var me = {d};"), ""), (jsonp(wrap=lambda r, d: f"window.me={d}"), "")],
    ids=["jsonp", "variable", "property"])
def test_private_script_found(route, callback):
    found, hits = scan({"/me.js": route}, "/me.js?callback=show", leaks.PrivateScript)
    assert [(f.check_id, f.confidence, f.detail["callback"], f.detail["fields"]) for f in found] == [("jsonp.private_data", "confirmed", callback, ["email"])]
    assert len(hits) <= 2 + 4 and "alice@shop.test" not in json.dumps(found[0].to_dict()) and "SameSite" in found[0].detail["not_tested"][0]


SAFE_SCRIPTS = {
    "public data": jsonp(lambda r: {"rate": 1.2, "contact": "help@shop.test"}),
    "nothing private": jsonp(lambda r: {"id": 7 if signed(r) else 0}),
    "refuses other sites": jsonp(lambda r: ME if signed(r) and r.headers.get("sec-fetch-site") != "cross-site" else {}),
    "checks the referer": jsonp(lambda r: ME if signed(r) and "site.invalid" not in r.headers.get("referer", "") else {}),
    "json": jsonp(kind=JSON, wrap=lambda r, d: d),
    "a bare object": jsonp(wrap=lambda r, d: d),
    "page": jsonp(kind=HTML, wrap=lambda r, d: f"<script>me({d})</script>"),
}


@pytest.mark.parametrize("name", SAFE_SCRIPTS)
def test_private_script_quiet(name):
    found, hits = scan({"/me.js": SAFE_SCRIPTS[name]}, "/me.js?callback=show", leaks.PrivateScript)
    assert found == [] and len(hits) <= 2 + 4


def test_private_script_needs_a_session_that_a_browser_sends_by_itself():
    route = lambda r: (200, JS, f"cb({json.dumps(ME)})") if "authorization" in r.headers else (401, JS, "cb({})")  # noqa: E731
    for headers in ({"Authorization": "Bearer abcdef0123456789"}, {"Cookie": "a=b", "Authorization": "Bearer abcdef0123456789"}):
        found, hits = scan({"/me.js": route}, "/me.js?callback=cb", leaks.PrivateScript, headers=headers)
        assert found == [] and len(hits) == 2


# ── the reset token ──────────────────────────────────────────────────────────

def reset(answer, path="/auth/forgot", allow=("safe", "state_changing")):
    return scan({path: lambda r: (200, JSON, json.dumps(answer(r)))}, path, leaks.ResetToken, method="POST", body='{"email":"alice@shop.test"}', allow=allow)


@pytest.mark.parametrize("answer", [lambda r: {"ok": True, "resetToken": rnd.token_urlsafe(32)}, lambda r: {"data": {"reset_code": 482913}},
                                    lambda r: {"preview": f"https://shop.test/reset?token={rnd.token_hex(16)}"}])
def test_reset_token_found(answer):
    found, hits = reset(answer)
    assert [(f.check_id, f.confidence) for f in found] == [("reset.token_in_answer", "firm")] and len(hits) == 2 + 1
    assert "cookie" not in hits[-1].headers and found[0].detail["not_tested"]
    assert "482913" not in json.dumps(found[0].to_dict())


@pytest.mark.parametrize("answer", [
    lambda r: {"ok": True, "requestId": rnd.token_hex(8)}, lambda r: {"ok": True, "token": rnd.token_hex(8)}, lambda r: {"resetToken": None, "password_reset": True},
    lambda r: {"next": "https://shop.test/reset"}, lambda r: {"resetToken": rnd.token_hex(8)} if signed(r) else {"ok": True}, lambda r: {"resetLinkSent": "true"}])
def test_reset_quiet(answer):
    found, hits = reset(answer)
    assert found == [] and len(hits) <= 2 + 1


def test_reset_only_where_it_belongs():
    assert reset(lambda r: {"resetToken": rnd.token_hex(8)}, "/api/settings")[0] == []
    assert leaks.ResetToken.info.risk == "state_changing"
