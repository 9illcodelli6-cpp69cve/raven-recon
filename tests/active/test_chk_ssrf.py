import html
import json
import random
import re
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

import pytest

from raven.active import registry
from raven.active.checks.ssrf import SsrfInband, SsrfOob, SsrfOobHeaders, distinctive, fetch_error, named_site, takes_url
from raven.active.engine import Scanner, ScanOptions
from raven.active.http import Req
from raven.active.model import insertion_points
from raven.active.oob import Interaction, Oob

from .lab import Lab, run_check

H = {"Content-Type": "text/html"}
ROBOTS = "User-agent: *\nDisallow: /internal-reports/\nSitemap: https://app.test/sitemap-main.xml\n"
HOME = "<html><head><title>Acme Widgets Online Store</title></head><body><p>Welcome to the largest widget shop.</p></body></html>"


def fetch(url):
    """What a server-side HTTP client does, without real DNS: only loopback is ever contacted."""
    host = urlsplit(url).hostname or ""
    if host.endswith(".test"):
        return "remote file"
    if host != "127.0.0.1":
        raise OSError(f"<urlopen error [Errno -2] Name or service not known: {host}>")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        return opener.open(url, timeout=5).read().decode()
    except urllib.error.HTTPError as exc:
        return exc.read().decode()


def scan(handler, path="/fetch?url=https%3A%2F%2Fcdn.test%2Fa.png", robots=ROBOTS, home=HOME, method="GET", body="", headers=()):
    routes = {"/fetch": handler, "/": lambda r: home}
    if robots:
        routes["/robots.txt"] = lambda r: (200, {"Content-Type": "text/plain"}, robots)
    lab = Lab(routes)
    with lab.session(allow=("safe", "state_changing")) as s:
        found = run_check(s, SsrfInband(), Req(lab.url(path), method, headers, body))
    mine = [h for h in lab.hits if h.path == "/fetch"]
    return found, mine, lab


def safe_fetch(url, on_error="could not load the preview"):
    try:
        return fetch(url)
    except OSError as exc:
        return on_error if on_error is not None else str(exc)


def test_content_returned():
    found, mine, _ = scan(lambda r: safe_fetch(r.query["url"]))
    assert [(f.confidence, f.severity, f.detail["proof"], f.detail["any_host"]) for f in found] == \
        [("confirmed", "medium", "content", False)]
    assert "/internal-reports/" in found[0].evidence and len(mine) <= 2 + 6


def test_content_and_open_to_other_hosts_is_high():
    found, mine, _ = scan(lambda r: safe_fetch(r.query["url"], None))
    assert [(f.severity, f.detail["any_host"]) for f in found] == [("high", True)] and len(mine) <= 2 + 6


def test_link_preview_returns_only_the_title():
    def preview(r):
        m = re.search("<title>(.*?)</title>", safe_fetch(r.json["link"]))
        return 200, {"Content-Type": "application/json"}, json.dumps({"title": m and m[1]})
    found, _, _ = scan(preview, "/fetch", robots="", method="POST", body='{"link":"https://a.test/"}',
                       headers={"Content-Type": "application/json"})
    assert [(f.param, f.detail["resource"]) for f in found] == [("link", "/")]


def test_host_parameter_completed_by_the_server():
    found, _, _ = scan(lambda r: "<pre>%s</pre>" % html.escape(safe_fetch(f"http://{r.query['host']}/status")), "/fetch?host=api.test")
    assert [f.detail["proof"] for f in found] == ["content"]


def test_error_only():
    def handler(r):
        try:
            fetch(r.query["url"])
            return "<p>saved</p>"
        except OSError as exc:
            return 500, H, html.escape(str(exc))
    found, mine, _ = scan(handler)
    assert [(f.detail["proof"], f.severity, f.confidence) for f in found] == [("error", "medium", "confirmed")]
    assert "Name or service not known" in found[0].evidence and len(mine) <= 2 + 6
    assert len(scan(handler, robots="", home="<p>x</p>")[0]) == 1, "works without reference content"


@pytest.mark.parametrize("handler", [
    lambda r: "<p>%s</p>" % html.escape(r.query["url"]),
    lambda r: "static",
    lambda r: f"<p>{time.time_ns()}</p>",
    lambda r: (302, {**H, "Location": r.query["url"]}, ""),
    lambda r: (400, H, "URL not allowed"),
    lambda r: (500, H, "upstream: connection refused"),                                   # always
    lambda r: (502, H, "getaddrinfo ENOTFOUND db.internal") if "url" in r.query and "cdn" not in r.query["url"] else "ok",
    lambda r: "<title>Acme Widgets Online Store</title>" + ROBOTS,                         # already on the page
    lambda r: HOME if "cdn.test" not in r.query["url"] else "image",                       # any bad value shows the home page
    lambda r: HOME + ROBOTS if "127.0.0.1" in r.query["url"] else "image",                 # own host shows it, whatever the path
])
def test_safe_pages(handler):
    found, mine, _ = scan(handler)
    assert not found and len(mine) <= 2 + 6


def test_one_off_error_is_not_reported():
    seen = []

    def handler(r):
        seen.append(1)
        return (500, H, "connection refused") if len(seen) == 3 else "ok"
    assert not scan(handler)[0]


def test_spa_robots_is_no_reference():
    lab = Lab({"/fetch": lambda r: "x"}, fallback=lambda r: HOME)
    with lab.session() as s:
        assert not run_check(s, SsrfInband(), Req(lab.url("/fetch?url=http://a.test/")))


def test_only_url_points_are_probed_and_no_internal_address_is_named():
    assert len(scan(lambda r: "x", "/fetch?q=1&page=2")[1]) == 2
    _, mine, lab = scan(lambda r: safe_fetch(r.query["url"], None))
    for h in mine[2:]:
        assert re.fullmatch(rf"(?:cdn\.test@)?(?:127\.0\.0\.1:{lab.port}|rvn\w+\.invalid)", urlsplit(h.query["url"]).netloc)


def test_takes_url():
    def kinds(url):
        return {p.name: takes_url(p) for p in insertion_points(Req(url), headers=True) if p.kind == "query"}
    assert kinds("http://a.test/?imageUrl=x&q=//c.test/a&domain=c.test&ghost=1&page=2&path=a") == {
        "imageUrl": "url", "q": "url", "domain": "host", "ghost": "", "page": "", "path": ""}


def test_helpers():
    assert fetch_error("Error: getaddrinfo ENOTFOUND x")[0] == "name resolution" and not fetch_error("unknown host name given")
    assert distinctive("User-agent: *\nDisallow: /\nDisallow: /internal-reports/", True) == ["Disallow: /internal-reports/"]
    t = time.perf_counter()
    for text in ("<title" * 40_000, ">" * 200_000, "> " * 100_000, " " * 200_000, "disallow" * 20_000):
        distinctive(text, True), distinctive(text, False), fetch_error(text)
    assert time.perf_counter() - t < 3


# ── out of band ──────────────────────────────────────────────────────────────

class FakeOob(Oob):
    """Records a hit for every name under its domain that the lab server 'contacts'."""

    def __init__(self):
        super().__init__(domain="oob.test")
        self.seen = []

    def contact(self, text, protocol="http"):
        self.seen += [Interaction(t, protocol, "192.0.2.1") for t in re.findall(r"([0-9a-f]{16})\.oob\.test", text)]

    def poll(self):
        out, self.seen = self.seen, []
        return out


def oob_scan(monkeypatch, check, make_handler, path):
    monkeypatch.setattr(registry, "load", lambda: {check.info.id: check})
    oob = FakeOob()
    lab = Lab({"/fetch": make_handler(oob)})
    with lab.session(oob=oob) as s:
        report = Scanner(s, ScanOptions(oob_wait=0, passive=False)).run([lab.url(path)])
    assert not report.errors
    return report.findings, lab, oob


def test_oob_hit_confirms(monkeypatch):
    found, lab, _ = oob_scan(monkeypatch, SsrfOob(), lambda o: lambda r: (o.contact(r.query["url"]), "ok")[1],
                             "/fetch?url=http%3A%2F%2Fa.test%2F&q=1")
    assert [(f.check_id, f.param, f.confidence) for f in found] == [("ssrf.oob", "url", "confirmed")]
    assert found[0].detail["interactions"][0]["protocol"] == "http" and len(lab.hits) == 2 + 4


def test_oob_userinfo_variant_passes_a_prefix_check(monkeypatch):
    def handler(o):
        return lambda r: (o.contact(r.query["url"]) if r.query["url"].startswith("http://127.0.0.1") else None, "ok")[1]
    assert len(oob_scan(monkeypatch, SsrfOob(), handler, "/fetch?url=http%3A%2F%2Fa.test%2F")[0]) == 1


def test_oob_silence_and_off(monkeypatch):
    found, _, oob = oob_scan(monkeypatch, SsrfOob(), lambda o: lambda r: r.query["url"], "/fetch?url=http%3A%2F%2Fa.test%2F")
    assert not found and len(oob.handles) == 4
    lab = Lab({"/fetch": lambda r: "x"})
    with lab.session() as s:
        for check in (SsrfOob(), SsrfOobHeaders()):
            assert not run_check(s, check, Req(lab.url("/fetch?url=http://a.test/")))
    assert len(lab.hits) == 3


def test_oob_headers_name_the_header(monkeypatch):
    found, lab, _ = oob_scan(monkeypatch, SsrfOobHeaders(), lambda o: lambda r: (o.contact(r.headers.get("referer", "")), "ok")[1], "/fetch")
    assert [(f.param, f.confidence, f.severity) for f in found] == [("Referer", "confirmed", "medium")]
    assert len(lab.hits) == 4 and re.search(r"\?rvn\w+=1$", lab.hits[-1].raw_path)


def test_no_fetched_header_is_sent_when_the_cache_ignores_the_query(monkeypatch):
    found, lab, _ = oob_scan(monkeypatch, SsrfOobHeaders(), lambda o: lambda r: (200, {**H, "X-Cache": "HIT"}, "x"), "/fetch")
    assert not found and len(lab.hits) == 3 and not any("x-forwarded-host" in h.headers for h in lab.hits)


TEASERS = [f"<p>Customer number {n} says this shop is the best place in town</p>" for n in range(30)]


def rotating_shop(rng, fetches):
    """Home page and every other page show a random pick of the same teasers. Single-threaded, so seeded."""
    def teasers(r=None):
        return "<html><title>Acme Widgets Store</title>" + "".join(rng.sample(TEASERS, 12)) + "</html>"

    def fetch(r):
        own = fetches and urlsplit(r.query["url"]).path == "/"
        return teasers().replace("<title>Acme Widgets Store</title>", teasers() if own else "")
    return {"/fetch": fetch, "/": teasers}


@pytest.mark.parametrize("seed", range(12))
def test_rotating_content_is_not_taken_for_a_fetch(seed):
    lab = Lab(rotating_shop(random.Random(seed), False))
    with lab.session() as s:
        assert not run_check(s, SsrfInband(), Req(lab.url("/fetch?url=http://cdn.test/")))


def test_real_fetch_on_a_page_that_changes_by_itself():
    """The rotating lines prove nothing; the robots rule that only the fetched file has does."""
    lab = Lab({"/fetch": lambda r: "<p>" + random.choice(TEASERS) + "</p>" + (ROBOTS if "/robots.txt" in r.query["url"] else ""),
               "/robots.txt": lambda r: (200, {"Content-Type": "text/plain"}, ROBOTS)})
    with lab.session() as s:
        f, = run_check(s, SsrfInband(), Req(lab.url("/fetch?url=http://cdn.test/")))
    assert f.confidence == "confirmed" and f.detail["resource"] == "/robots.txt" and len(lab.hits) <= 2 + 2 + 16


def test_error_is_found_when_the_scanned_value_fails_too():
    """``url=test`` is a typical value of a parameter that was guessed, not seen."""
    def handler(r):
        return "ok" if "127.0.0.1" in r.query["url"] else (502, H, "curl: (6) Could not resolve host")
    found, mine, _ = scan(handler, "/fetch?url=test")
    assert [f.detail["proof"] for f in found] == ["error"] and len(mine) <= 2 + 8


# ── allow-lists that compare text ────────────────────────────────────────────

CDN = "/fetch?url=http%3A%2F%2Fcdn.test%2Fimg%2Fa.png"
CHECKS_TEXT = {
    "start of the value": lambda u: u.startswith("http://cdn.test"),
    "name anywhere, image only": lambda u: "cdn.test" in u and u.endswith(".png"),
    "no userinfo, start of the host": lambda u: "@" not in u and u.startswith("http://cdn.test") and u.endswith(".png"),
}


@pytest.mark.parametrize("name", CHECKS_TEXT)
def test_oob_allow_list_is_passed_with_the_host_in_the_value(monkeypatch, name):
    def handler(o):
        def fetch_it(r):
            if not CHECKS_TEXT[name](r.query["url"]):
                return 400, H, "address not allowed"
            o.contact(urlsplit(r.query["url"]).hostname)              # what a client would really connect to
            return "ok"
        return fetch_it
    found, _, oob = oob_scan(monkeypatch, SsrfOob(), handler, CDN)
    assert [(f.check_id, f.confidence) for f in found] == [("ssrf.oob", "confirmed")] and len(oob.handles) == 4


def test_oob_allow_list_that_compares_the_parsed_host_is_quiet(monkeypatch):
    def handler(o):
        return lambda r: (o.contact(r.query["url"]), "ok")[1] if urlsplit(r.query["url"]).hostname == "cdn.test" else (400, H, "no")
    assert oob_scan(monkeypatch, SsrfOob(), handler, CDN)[0] == []


def test_oob_host_parameter_with_a_prefix_check(monkeypatch):
    def handler(o):
        return lambda r: (o.contact(urlsplit("http://" + r.query["host"] + "/status").hostname), "ok")[1] \
            if r.query["host"].startswith("api.partner.test") else (400, H, "no")
    assert len(oob_scan(monkeypatch, SsrfOob(), handler, "/fetch?host=api.partner.test")[0]) == 1


@pytest.mark.parametrize("strict", [False, True])
def test_inband_allow_list(strict):
    def handler(r):
        u = urlsplit(r.query["url"])
        if (u.hostname != "cdn.test") if strict else ("//cdn.test" not in r.query["url"]):
            return 400, H, "address not allowed"
        try:
            return 200, H, "<pre>" + fetch(u._replace(netloc=u.netloc.rpartition("@")[2]).geturl()) + "</pre>"
        except OSError as exc:
            return 502, H, str(exc)
    found, mine, _ = scan(handler)
    if strict:
        assert not found
    else:
        f, = found
        assert f.confidence == "confirmed" and f.detail["allow_list_bypass"] == "cdn.test@" and "only compares the start" in f.evidence
    assert len(mine) <= 2 + 16


def test_named_site():
    assert named_site("https://u:p@cdn.test:8443/a/b.png?x=1") == ("https", "cdn.test:8443", "cdn.test", "/a/b.png?x=1")
    assert named_site("//cdn.test") == ("http", "cdn.test", "cdn.test", "/") and named_site("api.test:80")[1] == "api.test:80"
    assert not any(map(named_site, ("", "test", "/a/b", "http://[::1]/", "http://a.test:99999999/", "http://", "x y.test")))
