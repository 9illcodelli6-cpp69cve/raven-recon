import io
import json
import urllib.request
from urllib.parse import parse_qs, urlsplit

import pytest

from raven.active import osint
from raven.active.http import StopScan

D = "example.com"


def fake(**over):
    """Canned answers per source host; ``calls`` records what was asked."""
    calls = []
    answers = {
        "crt.sh": json.dumps([{"name_value": "*.dev.example.com\nwww.example.com\nadmin@example.com", "common_name": "example.com"},
                              {"name_value": "evil-example.com", "common_name": None}]),
        "api.certspotter.com": json.dumps([{"id": "1", "dns_names": ["API.example.com", "other.org"]}]),
        "api.hackertarget.com": "ht.example.com,192.0.2.1\nexample.com.evil.org,192.0.2.2",
        "web.archive.org": "http://example.com:80/item?id=1\nhttps://example.com/item?id=2\nhttp://www.example.com/a.PNG\n"
                           "http://wb.example.com/app.js\nhttp://evil.org/?u=example.com\njavascript:alert(1)\nhttp://[bad/\n",
        "index.commoncrawl.org": '{"url": "https://cc.example.com/p/123?b=1&a=2"}\n{"url": "https://cc.example.com/p/9?a=1&b=3"}\n{"url": "htt',
        "otx.alienvault.com": json.dumps({"passive_dns": [{"hostname": "otx.example.com"}, "junk"], "has_next": False,
                                          "url_list": [{"url": "https://otx.example.com/x y?q=a b"}, {"url": None}]}),
        "urlscan.io": json.dumps({"results": [{"page": {"url": "https://us.example.com/login"}, "task": {"url": "https://example.com/"}}],
                                  "has_more": False}),
    }
    answers.update(over)

    def fetch(url):
        osint._check(url)
        calls.append(url)
        if url.endswith("/collinfo.json"):
            return 200, json.dumps([{"cdx-api": "https://index.commoncrawl.org/CC-MAIN-2026-50-index"}, {"cdx-api": "old"}])
        value = answers[urlsplit(url).hostname]
        value = value(url) if callable(value) else value
        if isinstance(value, Exception):
            raise value
        return value if isinstance(value, tuple) else (200, value)
    fetch.calls = calls
    return fetch


def test_subdomains_merge_and_validate():
    r = osint.subdomains("*.Example.com", fetch=fake())
    assert r.names == sorted(["example.com", "dev.example.com", "www.example.com", "api.example.com", "ht.example.com",
                              "wb.example.com", "cc.example.com", "otx.example.com", "us.example.com"])
    assert r.errors == {} and r.sources["crt.sh"] == 3 and set(r.sources) >= {"wayback", "commoncrawl", "urlscan"}


def test_one_bad_source_is_reported_not_fatal():
    r = osint.subdomains(D, fetch=fake(**{
        "crt.sh": OSError("down"), "api.certspotter.com": (429, ""), "api.hackertarget.com": "API count exceeded",
        "urlscan.io": "<html>", "otx.alienvault.com": "[1]"}))
    assert set(r.errors) == {"crt.sh", "certspotter", "hackertarget", "urlscan", "otx"}
    assert "429" in r.errors["certspotter"] and "wb.example.com" in r.names


def test_operator_stop_is_not_swallowed():
    with pytest.raises(StopScan):
        osint.subdomains(D, fetch=fake(**{"crt.sh": StopScan("stopped")}))


def test_archived_urls_filter_dedupe_and_order():
    r = osint.archived_urls(D, fetch=fake())
    assert sum("/item?id=" in u for u in r.urls) == 1 and "https://example.com/item?id=2" in r.urls      # https wins
    assert sum("cc.example.com" in u for u in r.urls) == 1
    assert "http://wb.example.com/app.js" in r.urls and "https://otx.example.com/x%20y?q=a%20b" in r.urls
    assert not any("PNG" in u or "evil" in u or "javascript" in u for u in r.urls)
    flags = ["?" in u for u in r.urls]
    assert flags == sorted(flags, reverse=True)
    assert r.errors == {} and r.sources["wayback"] == 3
    assert len(osint.archived_urls(D, limit=2, fetch=fake()).urls) == 2


def test_archived_urls_exact_host_only():
    f = fake()
    r = osint.archived_urls(D, subdomains=False, fetch=f)
    assert {urlsplit(u).hostname for u in r.urls} == {D}
    assert "host" in [parse_qs(urlsplit(u).query).get("matchType", [""])[0] for u in f.calls]


def test_paging_keeps_earlier_pages():
    def urlscan(url):
        after = parse_qs(urlsplit(url).query).get("search_after")
        if after == ["5,abc"]:
            return 429, ""
        return 200, json.dumps({"results": [{"page": {"url": "https://one.example.com/"}, "sort": [5, "abc"]}], "has_more": True})
    r = osint.archived_urls(D, fetch=fake(**{"urlscan.io": urlscan}))
    assert "https://one.example.com/" in r.urls and "urlscan" in r.errors


def test_no_captures_is_not_an_error():
    assert "commoncrawl" not in osint.archived_urls(D, fetch=fake(**{"index.commoncrawl.org": (404, "No Captures")})).errors


def test_cut_off_json_keeps_complete_rows():
    assert osint._rows('[{"a":1},{"a":2},{"a"') == [{"a": 1}, {"a": 2}]
    assert osint._rows('{"a":1}\n{"a":2}\n{"a') == [{"a": 1}, {"a": 2}] and osint._rows("") == []
    with pytest.raises(osint.SourceError):
        osint._rows("<html>busy</html>")


@pytest.mark.parametrize("url", [
    "http://crt.sh/", "https://example.com/", "https://crt.sh.evil.org/", "https://crt.sh@evil.org/",
    "https://user:pw@crt.sh/", "https://crt.sh:8443/", "file:///etc/passwd"])
def test_only_allowlisted_https(url):
    with pytest.raises(ValueError):
        osint.fetch(url)


def test_redirects_stay_on_the_host():
    h, req = osint._SameHost(), urllib.request.Request("https://crt.sh/a")
    assert h.redirect_request(req, None, 302, "", {}, "https://crt.sh/b").full_url == "https://crt.sh/b"
    for bad in ("https://urlscan.io/", "https://evil.org/", "http://crt.sh/"):
        with pytest.raises(ValueError):
            h.redirect_request(req, None, 302, "", {}, bad)


def test_fetch_is_capped_and_anonymous(monkeypatch):
    seen = []

    class Body(io.BytesIO):
        status = 200

    class Opener:
        def open(self, request, timeout):
            seen.append((dict(request.header_items()), timeout))
            return Body(b"x" * 500)
    monkeypatch.setattr(osint.urllib.request, "build_opener", lambda *a: Opener())
    monkeypatch.setattr(osint, "MAX_BYTES", 100)
    assert osint.fetch("https://crt.sh/?q=a") == (200, "x" * 100)
    assert set(seen[0][0]) == {"User-agent", "Accept"} and seen[0][1] == 25


@pytest.mark.parametrize("bad", ["com", "1.2.3.4", "a.com/x", "a.com&x=1", "::1"])
def test_domain_is_validated(bad):
    with pytest.raises(ValueError):
        osint.archived_urls(bad, fetch=fake())
