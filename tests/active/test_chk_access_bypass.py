"""access.bypass_403: real front-end/back-end mismatches against look-alikes."""
import html
import itertools
from urllib.parse import unquote

import pytest

from raven.active.checks.access_bypass import Bypass403, has_content, tricks
from raven.active.http import Req, Resp

from .lab import Lab, run_check

HTML = {"Content-Type": "text/html"}
ADMIN = (200, HTML, "<html><title>Admin console</title><h1>User management</h1><table><tr><td>accounts</td></tr></table></html>")
HOME = (200, HTML, "<html><title>Shop</title><h1>Welcome to the shop</h1><p>Buy many nice things here</p></html>")
DENIED = (403, HTML, "<h1>403 Forbidden</h1><p>nginx</p>")
MISSING = (404, HTML, "<h1>Not Found</h1>")


def app(path, r):
    """The back end: knows the real page once the front end lets a request through."""
    return HOME if path == "/" else ADMIN if path.rstrip("/") == "/admin" else MISSING


def site(front):
    """``front(raw_path, r)`` returns None to deny, else the path the back end sees."""
    def handle(r):
        path = front(r.raw_path.split("?")[0], r)
        return DENIED if path is None else app(path, r)
    return Lab({}, fallback=handle)


def scan(lab, url="/admin", method="GET", allow=("safe",)):
    with lab.session(allow=allow) as s:
        return run_check(s, Bypass403(), Req(lab.url(url), method))


def deny_exact(normalise):
    return lambda raw, r: None if raw in ("/admin", "/admin/") else normalise(raw)


@pytest.mark.parametrize("trick,normalise", [
    ("doubled slash", lambda p: p.replace("//", "/") if p.startswith("/a/") else p),
    ("'/./' segment", lambda p: p.replace("/./", "/")),
    ("encoded dot segment", lambda p: p.replace("/%2e/", "/")),
    ("';' after the name", lambda p: p.replace(";/", "")),
    ("';' segment", lambda p: p.replace("/;/", "/")),
    ("'..;' segment", lambda p: p.replace("/x/..;/", "/")),
    ("upper case", lambda p: p.lower()),
    ("encoded letter", lambda p: p.replace("%61", "a")),
    ("trailing %20", lambda p: p.removesuffix("%20")),
    ("trailing %09", lambda p: p.removesuffix("%09")),
    ("trailing encoded slash", lambda p: p.removesuffix("%2f")),
])
def test_path_variants_are_found_and_confirmed(trick, normalise):
    if trick == "doubled slash":             # http.server collapses a leading "//", so use a sub-folder
        lab = Lab({}, fallback=lambda r: HOME if r.raw_path == "/" else DENIED if r.raw_path.split("?")[0] == "/a/admin"
                  else ADMIN if r.raw_path == "/a//admin" else MISSING)
        found = scan(lab, "/a/admin")
    else:
        lab = site(deny_exact(normalise))
        found = scan(lab)
    assert len(found) == 1 and trick in found[0].title
    f = found[0]
    assert (f.confidence, f.severity) == ("confirmed", "high")
    assert "403" in f.evidence and "Admin console" in f.evidence
    assert f.url.endswith("/admin") and f.request.url != f.url
    assert len(lab.hits) <= 28


def test_trailing_slash():
    lab = site(lambda raw, r: None if raw == "/admin" else raw)
    found = scan(lab)
    assert len(found) == 1 and "trailing slash" in found[0].title and len(lab.hits) <= 10


@pytest.mark.parametrize("header", ["X-Original-URL", "X-Rewrite-URL"])
def test_url_override_headers(header):
    lab = site(lambda raw, r: None if raw.startswith("/admin") else r.headers.get(header.lower(), raw))
    found = scan(lab)
    assert len(found) == 1 and header in found[0].title and found[0].confidence == "confirmed"
    # Every overridden request has its own cache key.
    urls = [h.raw_path for h in lab.hits if header.lower() in h.headers]
    assert len(urls) == len(set(urls)) and all("?rv" in u for u in urls)


def test_client_address_header_is_named():
    lab = site(lambda raw, r: raw if raw != "/admin" and not raw.startswith("/admin") or r.headers.get("x-real-ip") == "127.0.0.1" else None)
    found = scan(lab)
    assert len(found) == 1 and "X-Real-IP" in found[0].title
    assert found[0].detail["header"] == "X-Real-IP"
    assert found[0].request.header("X-Real-IP") == "127.0.0.1" and not found[0].request.header("X-Forwarded-For")


def test_host_wide_refusal_sends_only_header_probes():
    lab = Lab({}, fallback=lambda r: DENIED)
    assert scan(lab) == [] and len(lab.hits) == 2 + 2 + 1 + 3
    lab = Lab({}, fallback=lambda r: app(r.path, r) if r.headers.get("x-forwarded-for") == "127.0.0.1" else DENIED)
    assert "X-Forwarded-For" in scan(lab)[0].title


def test_json_suffix_is_only_firm():
    lab = Lab({"/": lambda r: HOME, "/users": lambda r: DENIED,
               "/users.json": lambda r: (200, {"Content-Type": "application/json"}, '{"users": [{"name": "public profile"}]}')})
    f = scan(lab, "/users")
    assert [(x.confidence, x.severity) for x in f] == [("firm", "medium")]


COUNTER = itertools.count()
SAFE = {
    "properly denied": lambda r: DENIED if "admin" in r.path.lower() else app(r.path, r),
    "variants show the home page": lambda r: DENIED if r.raw_path == "/admin" else HOME,
    "variants show a page for any name": lambda r: DENIED if r.raw_path.split("?")[0] == "/admin" else HOME if r.raw_path == "/"
        else MISSING if r.raw_path.count("/") == 1 and r.raw_path[1:2] == "r" and len(r.raw_path) == 12 else
        (200, HTML, "<h1>Catalogue</h1><p>All products on one page</p>"),
    "variants are echoed": lambda r: DENIED if r.raw_path.split("?")[0] == "/admin" else HOME if r.raw_path == "/"
        else (200, HTML, f"<h1>Search</h1><p>No results for your query {r.raw_path}</p>"),
    "variants show the login form": lambda r: DENIED if r.raw_path.split("?")[0] == "/admin" else HOME if r.raw_path == "/" else
        MISSING if "admin" not in r.path.lower() else (200, HTML, "<h1>Members area</h1><form><input name=p type='password'></form>"),
    "refusal sent as 200": lambda r: DENIED if r.raw_path == "/admin" else HOME if r.raw_path == "/" else
        MISSING if "admin" not in r.path.lower() else (200, HTML, "<h1>Sorry</h1><p>Access denied for this area.</p>"),
    "empty 200": lambda r: DENIED if r.raw_path == "/admin" else HOME if r.raw_path == "/" else (200, HTML, ""),
    "redirect to login": lambda r: DENIED if r.raw_path == "/admin" else HOME if r.raw_path == "/" else (302, {"Location": "/login"}, ""),
    "random page every time": lambda r: DENIED if r.raw_path.split("?")[0] == "/admin" else HOME if r.raw_path == "/" else
        (200, HTML, "".join(f"<p>{chr(97 + (next(COUNTER) * 7 + i) % 26) * 9}</p>" for i in range(12)) + str(next(COUNTER))),
    "header trusted but page is the home page": lambda r: HOME if r.raw_path.startswith("/?") or r.raw_path == "/" else
        DENIED if "admin" in r.path.lower() else MISSING,
    "always 500 elsewhere": lambda r: DENIED if r.raw_path == "/admin" else (500, HTML, "<h1>Internal error, please try later</h1>"),
}


@pytest.mark.parametrize("name", SAFE)
def test_no_false_positive(name):
    lab = Lab({}, fallback=SAFE[name])
    assert scan(lab) == []
    assert len(lab.hits) <= 2 + 2 + 19 + 9


@pytest.mark.parametrize("line", [
    "No results for your query {raw}", "Page {path} was not found", "Nothing called {name} here", "No page {decoded}!",
])
@pytest.mark.parametrize("target", ["/admin", "/internal/administration-console", "/reports/q3&q4"])
def test_soft_404_that_repeats_the_address_in_any_spelling(line, target):
    """The wording is the same for every name; only the repeated address differs."""
    def handle(r):
        raw = r.headers.get("x-original-url") or r.raw_path
        path = raw.split("?")[0]
        if path == target:
            return DENIED
        said = line.format(raw=raw, path=path, name=path.rstrip("/").rsplit("/")[-1].title(), decoded=unquote(path))
        return 200, HTML, f"<p>{html.escape(said)}</p>"
    for _ in range(3):
        assert scan(Lab({}, fallback=handle), target) == []


def test_site_with_a_page_for_every_name_is_only_firm():
    def handle(r):
        path = r.raw_path.split("?")[0]
        name = path.strip("/").lower()
        return HOME if path == "/" else DENIED if path == "/admin" else \
            (200, HTML, "<h1>Search</h1><p>Three articles: roles, rights, backup of accounts</p>" if "admin" in name else "<h1>Search</h1><p>Nothing</p>")
    f, = scan(Lab({}, fallback=handle))
    assert (f.confidence, f.severity) == ("firm", "medium")


def test_rule_on_the_exact_request_line():
    found = scan(Lab({}, fallback=lambda r: DENIED if r.raw_path == "/admin" or "%" in r.raw_path or ";" in r.raw_path else app(r.path, r)
                     if r.raw_path.startswith("/admin?") or r.raw_path == "/" else MISSING))
    assert len(found) == 1 and "added query parameter" in found[0].title and found[0].confidence == "confirmed"


def test_no_header_trick_when_the_cache_ignores_the_query():
    """Otherwise the page reached with X-Original-URL would be stored for every visitor of "/"."""
    store = {}

    def front(r):
        path = r.raw_path.split("?")[0]
        hit = path in store
        out = store[path] if hit else app(r.headers.get("x-original-url", path), r) if not path.startswith("/admin") else DENIED
        if out[0] == 200:
            store[path] = out
        return out[0], {**HTML, "X-Cache": "HIT" if hit else "MISS"}, out[2]
    lab = Lab({}, fallback=front)
    assert scan(lab) == [] and store == {"/": HOME}
    assert not any({"x-original-url", "x-rewrite-url", "x-forwarded-for"} & set(h.headers) for h in lab.hits)


def test_refusal_that_goes_away_is_not_a_bypass():
    """A temporary block that ends during the scan looks like a bypass until the original is asked again."""
    hits = itertools.count()
    lab = Lab({}, fallback=lambda r: HOME if r.raw_path == "/" else MISSING if "admin" not in r.path
              else DENIED if next(hits) < 2 else ADMIN)
    assert scan(lab) == []


def test_public_page_and_state_changing_request_are_left_alone():
    lab = Lab({"/admin": lambda r: ADMIN})
    assert scan(lab) == [] and len(lab.hits) == 2
    lab = Lab({}, fallback=lambda r: DENIED)
    assert scan(lab, method="POST") == [] and len(lab.hits) == 2


def test_verbs():
    def get_only(r):
        if r.path == "/":
            return HOME
        return MISSING if r.path != "/admin" or "%" in r.raw_path or "x-original-url" in r.headers else DENIED if r.method == "GET" else ADMIN
    lab = Lab({}, fallback=get_only)
    found = scan(lab)
    assert [(f.title, f.severity, f.confidence) for f in found] == [("Access restriction does not cover HEAD", "low", "firm")]
    assert {h.method for h in lab.hits} == {"GET", "HEAD"}
    lab = Lab({}, fallback=get_only)
    found = scan(lab, allow=("safe", "state_changing"))
    assert len(found) == 1 and "POST" in found[0].title
    assert not {h.method for h in lab.hits} & {"PUT", "PATCH", "DELETE"}


def test_every_variant_reaches_the_wire_unchanged():
    lab = Lab({}, fallback=lambda r: MISSING)
    with lab.session() as s:
        for t in tricks(Req(lab.url("/a/admin?q=1")), post=True):
            req = t.apply("admin")
            s.send(req)
            assert req.url == lab.base + lab.hits[-1].raw_path, t.label
            assert "q=1" in req.url or t.label.startswith("X-")
    assert len(lab.hits) == 18


def test_has_content():
    page = lambda b, s=200: Resp(ok=True, status=s, headers=dict(HTML), body=b)
    assert has_content(page(ADMIN[2])) and not has_content(page("<html><body>  </body></html>"))
    assert not has_content(page(ADMIN[2], 302))
