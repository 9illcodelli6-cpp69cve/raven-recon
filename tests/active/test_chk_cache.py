"""The lab is an origin behind a small shared cache with a configurable key and storage rule."""
import itertools
import re
from urllib.parse import parse_qsl, unquote, urlsplit

import pytest

from raven.active.checks.cache import (
    CacheDeception,
    UnkeyedHeader,
    UnkeyedParam,
    is_hit,
)
from raven.active.http import Req, Resp

from .lab import Lab, run_check

HTML = {"Content-Type": "text/html"}
COOKIE = {"Cookie": "session=s3cr3tvalue", "X-Program": "tester"}


class Front:
    """Caching proxy. ``ignore``: query names left out of the key (None = the whole query).
    ``vary``: request headers in the key. ``store(raw_path, status)``: storage rule."""

    def __init__(self, origin, *, ignore=(), vary=(), store=lambda path, status: True, mark=True):
        self.origin, self.ignore, self.vary, self.store, self.mark = origin, ignore, vary, store, mark
        self.entries = {}

    def key(self, r):
        u = urlsplit(r.raw_path)
        query = () if self.ignore is None else tuple(
            p for p in parse_qsl(u.query, keep_blank_values=True) if p[0] not in self.ignore)
        return (u.path, query, *(r.headers.get(h) for h in self.vary))

    def __call__(self, r):
        key = self.key(r)
        hit = key in self.entries
        status, headers, body = self.entries[key] if hit else self.origin(r)
        if not hit and self.store(r.raw_path, status):
            self.entries[key] = (status, headers, body)
        return status, {**headers, **({"X-Cache": "HIT" if hit else "MISS"} if self.mark else {})}, body


def scan(check, front, *, path="/p", headers=None, cap=23):
    lab = Lab({}, fallback=front)
    with lab.session(headers=headers, allow=("safe", "intrusive")) as s:
        found = run_check(s, check, Req(lab.url(path)))
    assert len(lab.hits) <= cap
    assert all(f.confidence == "confirmed" for f in found) and len(found) <= 1
    return found, lab


# ── poisoning ────────────────────────────────────────────────────────────────

def links(name):
    """Page that builds an absolute script URL from a request header."""
    return lambda r: (200, HTML, f"<script src='//{r.headers.get(name, 'www.site.example')}/a.js'></script>")


def scheme_redirect(r):
    if r.headers.get("x-forwarded-scheme", "https") != "https":
        return 301, {"Location": f"https://{r.headers.get('x-forwarded-host', 'site.example')}/p"}, ""
    return 200, HTML, "<p>home</p>"


def override(r):
    path = r.headers.get("x-original-url", r.path)
    return (200, HTML, "<p>home</p>") if path == "/p" else (404, HTML, "<h1>Not Found</h1>")


def host_and_waf(r):
    return (403, HTML, "blocked") if "forwarded" in r.headers else links("x-forwarded-host")(r)


@pytest.mark.parametrize("origin,param,severity,effect", [
    (links("x-forwarded-host"), "X-Forwarded-Host", "high", "marker"),
    (links("x-host"), "X-Host", "high", "marker"),
    (host_and_waf, "X-Forwarded-Host", "high", "marker"),
    (lambda r: (200, {**HTML, "X-Backend": r.headers.get("forwarded", "-")}, "<p>home</p>"), "Forwarded", "medium", "marker"),
    (scheme_redirect, "X-Forwarded-Scheme + X-Forwarded-Host", "high", "marker"),
    (override, "X-Original-URL", "medium", "status"),
])
def test_unkeyed_header(origin, param, severity, effect):
    front = Front(origin)
    found, lab = scan(UnkeyedHeader(), front, headers=COOKIE)
    f = found[0]
    assert (f.param, f.severity, f.detail["effect"]) == (param, severity, effect)
    # Nothing but random busted URLs was changed, and no probe carried the session.
    untouched = [e for k, e in front.entries.items() if not any(n == "rvncb" for n, _ in k[1])]
    assert untouched and all("rvn" not in str(e) and e[0] == 200 for e in untouched)
    assert all("cookie" not in r.headers and r.headers["x-program"] == "tester" for r in lab.hits if "rvncb" in r.query)
    assert "s3cr3tvalue" not in str(f.to_dict())


dynamic = itertools.count()


@pytest.mark.parametrize("front", [
    lambda: Front(links("x-forwarded-host"), vary=("x-forwarded-host",)),           # header is keyed
    lambda: Front(links("x-forwarded-host"), store=lambda p, s: False),             # never stored
    lambda: Front(links("x-forwarded-host"), mark=False),                           # cache not visible
    lambda: Front(lambda r: (200, HTML, "<p>home</p>")),                            # ignores the headers
    lambda: Front(lambda r: (200, HTML, f"<p>{next(dynamic)}</p>")),
    lambda: Front(lambda r: (200, HTML, f"<p>{r.raw_path}</p>")),                   # reflects the URL only
    lambda: Front(lambda r: (500, HTML, "error")),
    lambda: (lambda r: (*links("x-forwarded-host")(r)[:1], {**HTML, "X-Cache": "HIT"}, "<p>x</p>")),   # always HIT
])
def test_unkeyed_header_safe(front):
    assert scan(UnkeyedHeader(), front(), cap=2 + 14)[0] == []


def test_marker_kept_by_the_application_is_not_cache_poisoning():
    last = {"host": "-"}

    def origin(r):
        last["host"] = r.headers.get("x-forwarded-host", last["host"])
        return 200, HTML, f"<p>last seen {last['host']}</p>"
    assert scan(UnkeyedHeader(), Front(origin))[0] == []


def test_value_shown_once_by_the_application_is_not_cache_poisoning():
    flash = []

    def origin(r):
        shown = flash.pop() if flash else "-"
        if "x-forwarded-host" in r.headers:
            flash.append(r.headers["x-forwarded-host"])
            shown = flash[-1]
        return 200, HTML, f"<p>{shown}</p>"
    assert scan(UnkeyedHeader(), Front(origin, vary=("x-forwarded-host",)))[0] == []


def test_no_probe_when_only_anonymous_requests_share_an_unkeyed_entry():
    """The session bypasses the cache, so the first busted request is a miss although the buster is ignored."""
    front = Front(links("x-forwarded-host"), ignore=("rvncb",))

    def bypass(r):
        return (200, {**HTML, "X-Cache": "BYPASS"}, "<p>me</p>") if "cookie" in r.headers else front(r)
    found, lab = scan(UnkeyedHeader(), bypass, headers=COOKIE)
    assert found == [] and len(lab.hits) == 2 + 3
    assert not any("x-forwarded-host" in r.headers for r in lab.hits)


@pytest.mark.parametrize("check", [UnkeyedHeader(), UnkeyedParam()])
def test_no_probe_when_the_buster_is_not_part_of_the_key(check):
    for ignore in (None, ("rvncb",)):
        found, lab = scan(check, Front(links("x-forwarded-host"), ignore=ignore))
        assert found == [] and len(lab.hits) <= 5
        assert not any("x-forwarded-host" in r.headers or "utm_source" in r.query for r in lab.hits)


def test_uncached_site_costs_nothing():
    for check in (UnkeyedHeader(), UnkeyedParam()):
        lab = scan(check, links("x-forwarded-host"))[1]
        assert len(lab.hits) == 2                                                   # only the baseline


def canonical(r):
    return 200, HTML, f"<link rel=canonical href='/p?{r.raw_path.partition('?')[2]}'>"


def test_unkeyed_param():
    found, _ = scan(UnkeyedParam(), Front(canonical, ignore=("gclid", "fbclid")), path="/p?id=7")
    assert found[0].param == "gclid" and found[0].severity == "medium"


@pytest.mark.parametrize("front", [
    lambda: Front(canonical),                                                       # every parameter is keyed
    lambda: Front(lambda r: (200, HTML, "<p>home</p>"), ignore=("utm_source",)),     # unkeyed but not reflected
    lambda: Front(canonical, store=lambda p, s: False),
])
def test_unkeyed_param_safe(front):
    assert scan(UnkeyedParam(), front(), cap=2 + 14)[0] == []


def test_both_checks_share_the_key_test():
    lab = Lab({}, fallback=Front(lambda r: (200, HTML, "<p>home</p>")))
    with lab.session() as s:
        for check in (UnkeyedHeader(), UnkeyedParam()):
            assert run_check(s, check, Req(lab.url("/p"))) == []
    assert len(lab.hits) == 2 + 4 + 5 + 1


@pytest.mark.parametrize("headers,hit", [
    ({"cf-cache-status": "HIT"}, True), ({"cf-cache-status": "DYNAMIC"}, False), ({"age": "12"}, True), ({"age": "0"}, False),
    ({"x-proxy-cache": "HIT"}, True), ({"x-proxy-cache": "MISS"}, False), ({"cache-control": "hit"}, False), ({}, False)])
def test_is_hit(headers, hit):
    assert is_hit(Resp(True, 200, headers)) is hit


# ── deception ────────────────────────────────────────────────────────────────

def css(raw_path, status):
    """Cache rule by file extension, decided on the URL as sent."""
    return status == 200 and raw_path.endswith(".css")


def account(cut):
    """Personal page; ``cut`` turns the raw path into the route the application sees."""
    def origin(r):
        if cut(r.raw_path) != "/account":
            return 404, HTML, "<h1>Not Found</h1>"
        if "session" not in r.cookies:
            return 302, {"Location": "/login"}, ""
        return 200, HTML, "<h1>Account</h1><p>bob@corp.example</p><p>Balance 42</p>"
    return origin


def exact(raw):
    return raw.partition("?")[0]


CUTS = {
    "/": lambda raw: re.sub(r"^(/account)/.*", r"\1", exact(raw)),
    ";": lambda raw: exact(raw).partition(";")[0],
    "%2F": lambda raw: re.sub(r"^(/account)%2F.*", r"\1", exact(raw)),
    "%0A": lambda raw: unquote(exact(raw)).partition("\n")[0],
    "%3F": lambda raw: unquote(raw).partition("?")[0],
}


@pytest.mark.parametrize("suffix", list(CUTS))
def test_deception(suffix):
    front = Front(account(CUTS[suffix]), store=css)
    f = scan(CacheDeception(), front, path="/account", headers=COOKIE, cap=2 + 11)[0][0]
    assert f.detail["suffix"] == suffix and f.severity == "high"
    assert all(re.search(r"rvn[0-9a-f]{12}\.css", k[0]) for k in front.entries)      # unguessable names only
    assert not any(x in str(f.to_dict()) for x in ("s3cr3tvalue", "bob@corp", "Balance"))


def test_deception_when_the_cache_is_invisible():
    front = Front(account(CUTS["/"]), store=css, mark=False)
    assert scan(CacheDeception(), front, path="/account", headers=COOKIE)[0]


def test_query_variant_only_after_the_query_is_proved_keyed():
    def origin(r):
        who = "bob@corp.example" if "session" in r.cookies else "guest"
        return (200, HTML, f"<p>Hello {who}</p>") if exact(r.raw_path) == "/account" else (404, HTML, "no")
    found, _ = scan(CacheDeception(), Front(origin, store=css), path="/account", headers=COOKIE, cap=2 + 16)
    assert found[0].detail["suffix"] == "?"
    front = Front(origin, store=css, ignore=None)                                   # the name would be dropped
    assert scan(CacheDeception(), front, path="/account", headers=COOKIE)[0] == [] and "bob@corp" not in str(front.entries)


def shell(r):
    """Protected page whose sub-paths are a public app shell with the same text."""
    if r.path == "/account" and "session" not in r.cookies:
        return 302, {"Location": "/login"}, ""
    return 200, HTML, "<h1>Account</h1><p>Loading your data</p>"


@pytest.mark.parametrize("menu,found", [
    ("<nav><a href='/desk'>My desk</a>\n<a href='/logout'>Sign out</a></nav>", False),
    ("<nav>alice@corp.example\n<a href='/logout'>Sign out</a></nav>", True),
    ("<nav><form action='/logout'>\n<input name='csrf' value='x1'></form></nav>", True)])
def test_a_menu_for_signed_in_visitors_is_no_private_page(menu, found):
    """Every page has it, a missing one too. It counts only with something in it that is worth stealing."""
    def origin(r):
        known = r.path.startswith("/help")
        return 200 if known else 404, HTML, "<h1>Site</h1>\n" + (menu if "session" in r.cookies else "<a href='/login'>Sign in</a>") + (
            "\n<p>How to start</p>" if known else "\n<p>Nothing here</p>")
    assert bool(scan(CacheDeception(), Front(origin, store=css), path="/help", headers=COOKIE)[0]) == found


@pytest.mark.parametrize("front,headers", [
    (lambda: Front(account(CUTS["/"]), store=css), {"X-Program": "tester"}),         # no session supplied
    (lambda: Front(account(CUTS["/"]), store=lambda p, s: False), COOKIE),           # private page never stored
    (lambda: Front(account(exact), store=css), COOKIE),                             # unknown sub-paths are 404
    (lambda: Front(shell, store=css), COOKIE),                                      # nothing private in it
    (lambda: Front(lambda r: (200, HTML, "<p>public</p>"), store=css), COOKIE),
    (lambda: Front(lambda r: (200, HTML, f"<p>item {next(dynamic)}</p>"), store=css), COOKIE),
    (lambda: Front(account(CUTS["/"]), store=css, vary=("cookie",)), COOKIE),
])
def test_deception_safe(front, headers):
    assert scan(CacheDeception(), front(), path="/account", headers=headers, cap=2 + 10)[0] == []


@pytest.mark.parametrize("bad", [(0, 2), (0, 2, 4), (0, 1, 3)])
def test_cached_errors_of_an_unstable_origin_are_not_poisoning(bad):
    """The origin fails for some requests, whoever sends them, and the cache keeps the error pages."""
    seen = itertools.count()

    def origin(r):
        if "x-original-url" in r.headers or probing:
            probing.append(1)
            return (502, HTML, "bad gateway") if next(seen) in bad else (200, HTML, "<p>home</p>")
        return 200, HTML, "<p>home</p>"
    probing = []
    assert scan(UnkeyedHeader(), Front(origin), cap=30)[0] == []


def test_header_that_always_breaks_the_page_is_still_found():
    found, lab = scan(UnkeyedHeader(), Front(lambda r: (500, HTML, "boom") if "x-original-url" in r.headers else (200, HTML, "<p>home</p>")), cap=29)
    assert found[0].param == "X-Original-URL" and found[0].detail["stored_status"] == 500
