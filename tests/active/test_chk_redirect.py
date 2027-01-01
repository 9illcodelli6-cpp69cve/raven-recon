import html
import json
import re
import time
from urllib.parse import quote

import pytest

from raven.active.checks.redirect import OpenRedirect, external, name_words, navigations, parse_page, refresh_url
from raven.active.http import Req, Resp

from .lab import Lab, run_check

H = {"Content-Type": "text/html"}


def go(where, status=302):
    return status, {**H, "Location": where}, "moved"


def scan(handler, path="/go?next=/home", method="GET", body="", headers=()):
    lab = Lab({"/go": handler, "/go/*": handler})
    with lab.session(allow=("safe", "state_changing")) as s:
        found = run_check(s, OpenRedirect(), Req(lab.url(path), method, headers, body))
    return found, lab


def one(found):
    assert len(found) == 1, found
    return found[0]


def page(inner):
    return 200, H, f"<html><head>{inner}</head><body>hi</body></html>"


def test_plain_location():
    found, lab = scan(lambda r: go(r.query["next"]))
    f = one(found)
    assert (f.confidence, f.severity, f.detail["mechanism"]) == ("confirmed", "medium", "Location header")
    assert ".example" in f.detail["target"] and len(lab.hits) == 2 + 3
    assert all(h.path == "/go" for h in lab.hits), "redirects are not followed"


# Each filter below is a real mistake; the value is the variant that gets through it.
@pytest.mark.parametrize("ok,variant", [
    (lambda v: v.startswith("/"), "scheme-relative //"),
    (lambda v: v.startswith("/") and not v.startswith("//"), "slash backslash"),
    (lambda v: v.startswith("https://127.0.0.1"), "site name as userinfo"),
    (lambda v: v.startswith("https://127.0.0.1") and "@" not in v, "site name as host prefix"),
    (lambda v: v.endswith("127.0.0.1") and "@" not in v, "site name as URL suffix"),
    (lambda v: v[:1] == "/" and v[1:2] not in "/\\", "tab between slashes"),
    (lambda v: re.search(r"@127\.0\.0\.1/$", v), "backslash before @"),
    (lambda v: "//" not in v and "\\" not in v and v[:1] != "/", "scheme without slashes"),
])
def test_weak_filters(ok, variant):
    found, lab = scan(lambda r: go(r.query["next"] if ok(r.query["next"]) else "/home"))
    assert one(found).detail["variant"] == variant and len(lab.hits) <= 17


def test_concatenated_host():
    f = one(scan(lambda r: go("https://app.test" + r.query["next"]))[0])
    assert f.detail["variant"] == "@ after a fixed host"


@pytest.mark.parametrize("build,how,confidence", [
    (lambda v: (200, {**H, "Refresh": f"0; url={v}"}, "x"), "Refresh header", "confirmed"),
    (lambda v: page(f'<meta http-equiv="Refresh" content="1;URL=\'{html.escape(v)}\'">'), "meta refresh", "confirmed"),
    (lambda v: page("<script>window.location.href = %s;</script>" % json.dumps(v).replace("/", "\\/")), "script", "firm"),
])
def test_client_side_sinks(build, how, confidence):
    def handler(r):
        v = r.query["next"]
        return build(v if v.startswith(("/", "http")) else "/home")
    f = one(scan(handler)[0])
    assert (f.detail["mechanism"], f.confidence, f.severity) == (how, confidence, "medium")


def test_javascript_scheme_in_script_is_xss():
    f = one(scan(lambda r: page("<script>location.replace(%s)</script>" % json.dumps(r.query["next"])))[0])
    assert (f.severity, f.cwe, f.confidence) == ("high", "CWE-79", "firm") and "javascript:" in f.detail["target"]


def test_javascript_scheme_in_header_is_low():
    f = one(scan(lambda r: go("/home" if "example" in r.query["next"] else r.query["next"]))[0])
    assert f.severity == "low" and "javascript:" in f.title


def test_form_json_and_unnamed_parameter():
    f = one(scan(lambda r: go(r.form["next"]), "/go", "POST", "next=%2F",
                 {"Content-Type": "application/x-www-form-urlencoded"})[0])
    assert (f.point, f.severity) == ("form", "low")
    f = one(scan(lambda r: go(r.json["a"]["zz"]), "/go", "POST", '{"a":{"zz":"1"}}', {"Content-Type": "application/json"})[0])
    assert f.param == "a.zz"


@pytest.mark.parametrize("handler", [
    lambda r: go("/login?next=" + r.query["next"]),                                     # raw, but in the query
    lambda r: go("https://sso.test/auth?return=" + quote(r.query["next"], safe="")),     # fixed other host
    lambda r: go("/" + r.query["next"].lstrip("/\\ \t")),                               # forced local path
    lambda r: go("https://127.0.0.1/" + r.query["next"]),
    lambda r: (200, {**H, "Location": r.query["next"]}, "created"),                     # not a redirect
    lambda r: (400, H, "bad target " + html.escape(r.query["next"])),
    lambda r: page(html.escape(r.query["next"]) + f"<p>{time.time_ns()}</p>"),
    lambda r: page(f'<a href="{html.escape(r.query["next"])}">continue</a>'),           # needs a click
    lambda r: page(f'<!-- <meta http-equiv=refresh content="0;url={r.query["next"]}"> -->'),
    lambda r: page('<textarea><meta http-equiv="refresh" content="0;url=%s"></textarea>' % r.query["next"]),
    lambda r: page("<p>location = \"%s\"</p>" % html.escape(r.query["next"])),
    lambda r: page("<script>// location = \"%s\"\nvar u = \"%s\"; cfg.location = \"%s\";</script>" % ((r.query["next"],) * 3)),
    lambda r: page('<script type="application/json">{"x":"location=\'%s\'"}</script>' % r.query["next"]),
    lambda r: go(r.query["next"]) if re.fullmatch(r"/[a-z0-9]*", r.query["next"]) else go("/"),
    lambda r: (500, H, "error"),
    lambda r, last=[]: (last.append(r.query["next"]), go(last[1 if len(last) > 1 else 0]))[1],  # answers with an old target
])
def test_safe_pages(handler):
    found, lab = scan(handler)
    assert not found and len(lab.hits) <= 2 + 12


def test_cheap_when_nothing_reacts():
    assert len(scan(lambda r: page("static"), "/go?q=1&page=2")[1].hits) == 2 + 2
    assert len(scan(lambda r: page("static"))[1].hits) == 2 + 4


def test_helpers():
    assert refresh_url('5; URL="https://a.example/;x" ') == "https://a.example/;x" and refresh_url("5") == ""
    assert {"return", "url", "returnurl"} <= name_words("returnUrl") and "url" in name_words("data.image_url")
    r = Resp(True, 302, {"location": "//m.example\\@app.test"})
    assert external("https://app.test/", r, "m.example") and not external("https://app.test/", r, "app.test.example")


def test_hostile_page_is_bounded():
    for text in ("<script>" + "location = \"" * 30_000, "<meta " * 60_000, "<!--" * 80_000, "<script>/*" + "location='m.example" * 20_000,
                 "<script>" + "\\" * 300_000 + "m.example"):
        t = time.perf_counter()
        navigations(Resp(True, 200, {"content-type": "text/html"}, text + "m.example"), "m.example")
        parse_page(text)
        assert time.perf_counter() - t < 2


def test_filter_that_insists_on_the_http_scheme():
    f = one(scan(lambda r: go(r.query["next"] if r.query["next"].startswith("http://") else "/"), "/go?next=http://shop.test/a")[0])
    assert f.detail["target"].startswith("http://rvn") and f.confidence == "confirmed"


def test_script_target_with_something_appended():
    def script(code):
        return lambda r: page("<script>%s</script>" % code.replace("$", json.dumps(r.query["next"] if r.query["next"][:4] in ("http", "/rvn") else "/")))
    assert one(scan(script("location.href = $ + location.hash"))[0]).detail["mechanism"] == "script"
    # Without a slash after it the host is still open: "https://x.example" + ".shop.test"
    assert not navigations(Resp(True, 200, {"content-type": "text/html"}, "<script>location='https://m.example'+x</script>"), "m.example")
