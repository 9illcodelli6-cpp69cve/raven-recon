import itertools
import re

import pytest

from raven.active.checks.cors_probe import CorsMisconfig
from raven.active.http import Client, Req
from raven.active.session import Session

from .lab import Lab, run_check

HTML = {"Content-Type": "text/html"}
COOKIE = {"Cookie": "session=s3cr3tvalue"}


def page(r):
    return "<p>Profile</p><p>bob@corp.example</p>" if "session" in r.cookies or "authorization" in r.headers \
        else "<p>Please log in</p>"


def cors(allow, creds="true", body=page):
    """Handler whose CORS policy is ``allow(origin) -> value or None``."""
    def handler(r):
        h, got = dict(HTML), allow(r.headers.get("origin", ""))
        if got:
            h["Access-Control-Allow-Origin"] = got
            if creds:
                h["Access-Control-Allow-Credentials"] = creds
        return 200, h, body(r)
    return handler


echo = cors(lambda o: o)


def probe(handler, *, headers=COOKIE, req=None, host="", allow=("safe",)):
    """Run the check. With ``host`` the lab answers for that name, so name-based rules can be tested."""
    lab = Lab({"/a": handler})
    with lab.session(headers=headers, allow=allow) as s:
        url = lab.url("/a")
        if host:
            wire, base = s.client, lab.base
            send = lambda d: wire._send({**d, "url": re.sub(r"^https?://[^/]+", base, d["url"])})
            s = Session(Client(send, allows_url=lambda u: f"//{host}/" in u, rate=1e6, headers=headers), s.scope)
            url = f"https://{host}/a"
        found = run_check(s, CorsMisconfig(), (req or Req(url)).with_(url=url))
    assert len(lab.hits) <= 2 + 9
    return found, lab


def one(found):
    assert len(found) == 1 and found[0].confidence == "confirmed"
    return found[0]


def test_reflection_with_session_data_is_high_and_leaks_no_secret():
    found, lab = probe(echo)
    f = one(found)
    assert f.severity == "high" and f.detail["bypass"] == "arbitrary-origin"
    assert "s3cr3tvalue" not in str(f.to_dict()) and "bob@corp" not in str(f.to_dict())
    assert len(lab.hits) == 2 + 3
    probes = [r for r in lab.hits if "origin" in r.headers]
    assert all(r.headers["origin"].endswith(".attacker.example") and "rvncb" in r.query for r in probes)


@pytest.mark.parametrize("handler,headers,severity", [
    (cors(lambda o: o, body=lambda r: "<p>public</p>"), COOKIE, "low"),     # same for everyone
    (echo, None, "medium"),                                                 # no session to compare with
    (echo, {"Authorization": "Bearer abc"}, "low"),                         # browsers never attach it
    (lambda r: (200, {**echo(r)[1], "Content-Type": "application/javascript"}, "var a=1"), None, "low"),   # static file
    (lambda r: (302, {**echo(r)[1], "Location": "/login"}, ""), None, "low"),
    (lambda r: (401, echo(r)[1], ""), None, "medium"),                      # protected: worth a look with a session
])
def test_severity_follows_impact(handler, headers, severity):
    assert one(probe(handler, headers=headers)[0]).severity == severity


def test_null_origin():
    f = one(probe(cors(lambda o: "null" if o == "null" else None))[0])
    assert f.detail["bypass"] == "null-origin" and f.severity == "high" and "(none)" in f.evidence


@pytest.mark.parametrize("rule,bypass,severity", [
    (lambda o: o.startswith("https://example.com"), "prefix-confusion", "high"),
    (lambda o: o.startswith("https://app.example.com"), "prefix-confusion-host", "high"),
    (lambda o: o.endswith("example.com"), "suffix-confusion", "high"),
    (lambda o: re.fullmatch(r"https://app.example\.com", o), "unescaped-dot", "high"),
    (lambda o: re.fullmatch(r"https?://app\.example\.com", o), "http-downgrade", "medium"),
])
def test_allowlist_bypasses(rule, bypass, severity):
    f = one(probe(cors(lambda o: o if rule(o) else None), host="app.example.com")[0])
    assert (f.detail["bypass"], f.severity) == (bypass, severity)


def test_credentialed_bypass_wins_over_plain_reflection():
    def handler(r):
        o = r.headers.get("origin", "")
        h = {"Access-Control-Allow-Origin": o or "*"}
        if o.endswith("example.com"):
            h["Access-Control-Allow-Credentials"] = "true"
        return 200, h, page(r)
    assert one(probe(handler, host="app.example.com")[0]).detail["bypass"] == "suffix-confusion"


counter = itertools.count()


@pytest.mark.parametrize("handler", [
    cors(lambda o: "*", creds=""),
    cors(lambda o: "*"),                                                    # refused by browsers
    cors(lambda o: "https://www.example.com"),                              # fixed value
    cors(lambda o: o if re.fullmatch(r"https://([a-z-]+\.)?example\.com", o) else None),   # exact allowlist
    cors(lambda o: o if o == "http://app.example.com" else None, creds=""),
    lambda r: (200, HTML, f"<p>Access-Control-Allow-Origin: {r.headers.get('origin')}</p>"),   # only in the body
    lambda r: (200, {"X-Debug-Origin": r.headers.get("origin", "")}, page(r)),
    lambda r: (500, HTML, "error"),
    lambda r: (200, HTML, f"<p>random {next(counter)}</p>"),
    lambda r: (200, {"Access-Control-Allow-Credentials": "true",            # flaky: echoes once only
                     **({"Access-Control-Allow-Origin": r.headers["origin"]} if "origin" in r.headers
                        and next(once) == 0 else {})}, page(r)),
])
def test_no_false_positive(handler):
    global once
    once = itertools.count()
    assert probe(handler, host="app.example.com")[0] == []


@pytest.mark.parametrize("creds", ["", "True", "false"])
def test_reflection_without_credentials_is_no_more_than_a_star(creds):
    assert probe(cors(lambda o: o, creds=creds))[0] == []


def test_origin_is_not_sent_to_a_cache_that_ignores_the_query():
    """The reflected origin would be stored for every visitor of the page."""
    _, lab = probe(lambda r: (200, {**echo(r)[1], "X-Cache": "HIT"}, page(r)))
    assert len(lab.hits) == 3 and not any("origin" in r.headers for r in lab.hits)


def test_wildcard_costs_one_request():
    assert len(probe(cors(lambda o: "*", creds=""))[1].hits) == 3


def test_state_changing_request_is_only_preflighted():
    def handler(r):
        assert r.method in ("OPTIONS", "POST")
        ok = r.method == "OPTIONS" and r.headers.get("access-control-request-method") == "POST"
        return (204 if ok else 200), {"Access-Control-Allow-Origin": r.headers.get("origin", "x"),
                                      "Access-Control-Allow-Credentials": "true"}, ""
    found, lab = probe(handler, req=Req("x:", "POST", body="a=1"), allow=("safe", "state_changing"))
    assert one(found).severity == "medium"
    assert [r.method for r in lab.hits] == ["POST"] * 2 + ["OPTIONS"] * 2      # the POSTs are the lab's baseline
    assert all("cookie" not in r.headers for r in lab.hits[2:])
