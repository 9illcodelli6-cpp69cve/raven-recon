import json

import pytest

from raven.active.osint import ArchiveResult
from raven.active.session import coerce_params
from raven.active.tools import history

from .lab import Lab

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlLXZhbHVl"


def _run(lab, monkeypatch, urls, errors=None, **params):
    asked = []

    def fake(domain, *, subdomains=True, limit=20000, fetch=None):
        asked.append((domain, subdomains, limit))
        return ArchiveResult(urls, {"wayback": len(urls)}, errors or {})
    monkeypatch.setattr(history, "archived_urls", fake)
    with lab.session() as s:
        result = history.run(s, coerce_params(history, {"domain": "127.0.0.1", **params}))
    json.dumps(result.to_dict())
    return result, asked


def _shapes(*urls):
    return len(history.declutter(urls)[0])


def test_declutter_collapses_values():
    h = "https://a.test"
    assert _shapes(h + "/u/1", h + "/u/2", "http://a.test/u/33/") == 1
    assert _shapes(h + "/en/help", h + "/fr-FR/help", h + "/de/help") == 1
    assert _shapes(h + "/2021/01/02/x", h + "/2022/11/09/x") == 1
    assert _shapes(h + "/blog/how-to-do-a-thing", h + "/blog/why-we-built-this-app") == 1
    assert _shapes(h + "/p?id=1&utm_source=x", h + "/p?id=2", h + "/p?gclid=1&id=9") == 1
    assert _shapes(h + "/r/invoice-100.pdf", h + "/r/invoice-101.pdf") == 1


def test_declutter_keeps_real_differences():
    h = "https://a.test"
    assert _shapes(h + "/api/v1/u", h + "/api/v2/u") == 2
    assert _shapes(h + "/index.php?page=home", h + "/index.php?page=admin") == 2
    assert _shapes(h + "/p?id=1", h + "/p?id=1&next=/") == 2
    assert _shapes(h + "/select-plan", h + "/alert-list") == 2


@pytest.mark.parametrize("a,b", [
    ("/a;jsessionid=AB12", "/a;jsessionid=CD34"), ("/p?PHPSESSID=abc", "/p"), ("/a//b", "/a/b"), ("/p?i[0]=1", "/p?i[1]=1"),
    ("/x/5f3a9c1b2d4e", "/x/aabbccddeeff"), ("/x/507f1f77bcf86cd799439011", "/x/aabbccddeeffaabbccddeeff")])
def test_session_ids_indexes_and_hex_ids_are_values(a, b):
    assert history.shape("https://h.test" + a) == history.shape("https://h.test" + b)


def test_crowded_folder_keeps_a_few_examples():
    people = [f"https://h.test/user/{a}{b}" for a in "abcdefgh" for b in ("ann", "bob", "cid", "dan", "eve", "fay", "gus", "hal")]
    routes = [u.replace("/user/", "/api/") for u in people]
    kept, dropped = history.declutter([*people, "https://h.test/user/admin", "https://h.test/user/ann?tab=x", *routes])
    users = [u for u in kept if "/user/" in u]
    assert len(users) == 11 and "https://h.test/user/admin" in users and "https://h.test/user/ann?tab=x" in users
    assert len(kept) - len(users) == 64 and dropped["same page, other values"] == 55 and sum(kept.values()) == 130


def test_declutter_drops_noise_and_prefers_filled_https():
    kept, dropped = history.declutter([
        "http://a.test/p?id=1", "https://a.test/p?id=", "https://a.test/p?id=7", "https://a.test/a.css",
        "https://a.test/s?q=%3Cscript%3Ealert(1)", "https://a.test/s?q=%253Csvg", "https://a.test/app.js"])
    assert list(kept) == ["https://a.test/p?id=7"] and kept["https://a.test/p?id=7"] == 3
    assert dropped["static files"] == 1 and dropped["broken or payload-like"] == 2


def test_redaction():
    safe, kinds = history.redact_url(f"https://a.test/reset/{'a1' * 20}?s={JWT}&e=joe%40mail.test&x=1")
    assert safe == "https://a.test/reset/redacted?s=redacted&e=redacted&x=1"
    assert kinds == ["token in path", "s", "e-mail address"]
    plain = "https://a.test/products/a1b2c3d4e5f6a7b8c9d0?x=1"
    assert history.redact_url(plain) == (plain, [])


def test_old_versions():
    got = history.old_versions(["https://a.test/api/v1/users/5", "https://a.test/api/v3/users/9",
                                "https://a.test/api/v3/only-new", "https://b.test/api/v1/users"])
    assert [(g["path"], g["versions"], g["newest_on_host"]) for g in got] == [("/api/v{n}/users/{n}", [1, 3], 3)]


def test_run_offline_summary(monkeypatch):
    lab = Lab({})
    b = lab.base
    urls = [f"{b}/go?next=/home", f"{b}/item?id=1", f"{b}/item?id=2", f"{b}/old/site.sql", f"{b}/static/app.js",
            f"{b}/cb?access_token=supersecretvalue1", "https://other.test/x?id=1", "not a url", f"{b}/logo.png"]
    r, asked = _run(lab, monkeypatch, urls, errors={"commoncrawl": "timeout"})
    assert asked == [("127.0.0.1", True, 20000)] and lab.hits == []
    d = r.data
    assert d["dropped"]["out of scope"] == 1 and d["dropped"]["unusable"] == 1
    assert sum("/item?" in u for u in r.urls) == 1 and not any("other.test" in u for u in r.urls)
    assert d["parameters"]["redirect"]["params"][0]["name"] == "next"
    assert d["files"]["database"]["examples"] == [f"{b}/old/site.sql"] and d["scripts"] == [f"{b}/static/app.js"]
    assert d["secrets_in_urls"]["access_token"]["count"] == 1
    assert "supersecretvalue1" not in json.dumps(r.to_dict())
    assert r.hosts == ["127.0.0.1"] and any("commoncrawl" in ln for ln in r.lines)


def test_live_check(monkeypatch):
    lab = Lab({"/real": lambda r: "ok", "/gone": lambda r: (410, {}, ""), "/adm": lambda r: (403, {}, "no"),
               "/get-only": lambda r: (405, {}, "") if r.method == "HEAD" else (200, {}, "x")})
    paths = ["/real?id=1", "/gone", "/adm", "/get-only", "/missing", "/logout", "/user/delete?id=4",
             "/verify?token=abcdefgh123"]
    r, _ = _run(lab, monkeypatch, [lab.url(p) for p in paths], check_live=True)
    state = {x["url"].removeprefix(lab.base): x["state"] for x in r.data["live"]}
    assert state == {"/real?id=1": "live", "/gone": "gone", "/adm": "denied", "/get-only": "live", "/missing": "gone"}
    assert not any(h.path in ("/logout", "/user/delete", "/verify") for h in lab.hits)
    assert {h.method for h in lab.hits} <= {"HEAD", "GET"} and len(lab.hits) <= 12


def test_live_check_soft_404_is_unclear(monkeypatch):
    lab = Lab({}, fallback=lambda r: "single page app")
    r, _ = _run(lab, monkeypatch, [lab.url("/a"), lab.url("/b")], check_live=True)
    assert {x["state"] for x in r.data["live"]} == {"unclear"}


def test_live_check_is_bounded(monkeypatch):
    lab = Lab({}, fallback=lambda r: (404, {}, ""))
    words = [a + b for a in "abcdefghijklmnop" for b in "qrstuvwxyz"]
    _run(lab, monkeypatch, [lab.url("/x" + w) for w in words], check_live=True)
    assert len(lab.hits) <= 2 * history.MAX_LIVE + 2


def test_out_of_scope_domain_is_refused(monkeypatch):
    lab = Lab({})
    with pytest.raises(ValueError, match="outside the scope"):
        _run(lab, monkeypatch, [], domain="other.test")
