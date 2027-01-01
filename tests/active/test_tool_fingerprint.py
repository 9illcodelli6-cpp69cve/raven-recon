import base64
import json

import pytest

from raven.active import registry
from raven.active.http import Client, Resp
from raven.active.model import Check, CheckInfo
from raven.active.nuclei.dsl import murmur3_32
from raven.active.session import Session, coerce_params
from raven.active.tools import fingerprint as fp
from raven.scope import Scope

from .lab import Lab

SVG = '<svg xmlns="http://www.w3.org/2000/svg"><circle r="4"/></svg>'
PNG = b"\x89PNG\r\n\x1a\n\x00\xff\xfe" * 9


def _run(lab, *paths):
    with lab.session() as s:
        result = fp.run(s, coerce_params(fp, {"urls": [lab.url(p) for p in paths]}))
    json.dumps(result.to_dict())
    return result


@pytest.mark.parametrize("data,seed,expected", [
    (b"", 0, 0), (b"", 1, 0x514E28B7), (b"", 0xFFFFFFFF, 0x81F16F39), (b"\xff\xff\xff\xff", 0, 0x76293B50),
    (b"!Ce\x87", 0, 0xF55B516B), (b"!Ce", 0, 0x7E4A8634), (b"!C", 0, 0xA0F7B07A), (b"!", 0, 0x72661CF4),
    (b"test", 0, 0xBA6BD213), (b"test", 0x9747B28C, 0x704B81DC), (b"Hello, world!", 0, 0xC0363E43),
    (b"Hello, world!", 0x9747B28C, 0x24884CBA),
    (b"The quick brown fox jumps over the lazy dog", 0, 0x2E4FF723)])
def test_murmur3_published_vectors(data, seed, expected):
    assert murmur3_32(data, seed) == expected


def test_favicon_hash_is_signed_and_uses_wrapped_base64():
    assert murmur3_32(b"foo") - (1 << 32) == -156908512      # value in the mmh3 package's README
    icon = bytes(range(200))
    h = murmur3_32(base64.encodebytes(icon))
    assert base64.encodebytes(icon).count(b"\n") > 1 and fp.favicon_hash(icon) % (1 << 32) == h
    assert -(1 << 31) <= fp.favicon_hash(icon) < 1 << 31


def _wordpress(r):
    return (200, {"Content-Type": "text/html", "Server": "nginx/1.18.0", "X-Powered-By": "PHP/8.1.2"},
            '<title>My shop</title><meta name="generator" content="WordPress 6.4.1">'
            '<link rel="icon" href="/i.svg"><script src="/wp-content/themes/a/x.js"></script>')


def test_technology_favicon_error_page_and_security_txt():
    lab = Lab({"/": _wordpress, "/other": _wordpress, "/i.svg": lambda r: (200, {"Content-Type": "image/svg+xml"}, SVG),
               "/.well-known/security.txt": lambda r: (200, {"Content-Type": "text/plain"},
                                                       "Contact: mailto:sec@a.test\nExpires: 2020-01-01T00:00:00Z\n")})
    r = _run(lab, "/", "/other")
    row = r.data["results"][0]
    names = {t["name"]: t["version"] for t in row["technologies"]}
    assert names["WordPress"] == "6.4.1" and names["nginx"] == "1.18.0" and names["PHP"] == "8.1.2"
    assert row["title"] == "My shop" and row["favicon"]["mmh3"] == fp.favicon_hash(SVG.encode())
    assert row["error_page"]["status"] == 404 and row["security_txt"]["contact"] == ["mailto:sec@a.test"]
    assert row["security_txt"]["notes"] and "x-powered-by" in row["header_order"]
    assert any("WordPress" in h["because"] for h in row["next_steps"])
    assert len(lab.hits) == 5 and r.findings == []      # 2 pages, and once: error page, icon, security.txt


def test_plain_site_gets_no_invented_facts():
    lab = Lab({}, fallback=lambda r: "<html><title>App</title>hello</html>")      # answers everything with 200
    row = _run(lab, "/").data["results"][0]
    assert {t["name"] for t in row["technologies"]} == {"Python"}      # the lab server's own Server header
    assert row["waf"] == [] and row["next_steps"] == []
    assert row["favicon"] == {} and row["security_txt"] == {} and row["blocked"] is None


def test_binary_icon_has_no_false_number():
    lab = Lab({"/": lambda r: "<p>x</p>", "/favicon.ico": lambda r: (200, {"Content-Type": "image/x-icon"}, PNG)})
    assert _run(lab, "/").data["results"][0]["favicon"]["mmh3"] == fp.favicon_hash(PNG)      # the sender gives exact bytes
    lab = Lab({"/": lambda r: "<p>x</p>", "/favicon.ico": lambda r: (200, {"Content-Type": "image/x-icon"}, PNG)})
    with lab.session() as s:
        exact, s.client._send = s.client._send, lambda d: {**exact(d), "raw": b""}            # as inside the app
        icon = fp.run(s, coerce_params(fp, {"urls": [lab.url("/")]})).data["results"][0]["favicon"]
    assert icon["mmh3"] is None and icon["group"] and "group key only" in icon["note"]


def test_inline_binary_icon_is_exact():
    uri = "data:image/png;base64," + base64.b64encode(PNG).decode()
    lab = Lab({"/": lambda r: f'<link rel="shortcut icon" href="{uri}">'})
    assert _run(lab, "/").data["results"][0]["favicon"]["mmh3"] == fp.favicon_hash(PNG)


def test_waf_block_page():
    lab = Lab({}, fallback=lambda r: (403, {"Server": "cloudflare", "CF-RAY": "8a1b2c3d4e5f6789-AMS", "Content-Type": "text/html"},
                                      "<title>Attention Required! | Cloudflare</title>Sorry, you have been blocked"))
    row = _run(lab, "/").data["results"][0]
    assert any("loudflare" in w["vendor"] + w["product"] for w in row["waf"]) and row["blocked"]


def _fake(pages, include=("*.a.test",)):
    """Several host names without sockets. ``pages``: host -> body."""
    scope, asked = Scope(list(include), [], [80, 443]), []

    def send(req):
        asked.append(req["url"])
        scheme, _, host, *path = req["url"].split("/")
        if host not in pages or scheme == "https:" and host.startswith("plain"):
            return {"error": "refused"}
        found = path in ([""], ["favicon.ico"])
        body = {"favicon.ico": "icon " + pages[host]}.get(path[0], pages[host] if found else "no such page on this server, sorry")
        return {"ok": True, "status": 200 if found else 404, "headers": {"Content-Type": "text/plain"}, "body": body}
    return Session(Client(send, allows_url=scope.allows_url, rate=10_000), scope), asked


def test_groups_scheme_fallback_and_scope():
    same = "the very same application page, long enough to hash"
    s, asked = _fake({"x.a.test": same, "plain.a.test": same, "z.a.test": "a completely different application page here"})
    r = fp.run(s, {"urls": ["x.a.test", "plain.a.test", "https://z.a.test/", "other.test", "down.a.test"]})
    assert r.data["groups"]["favicon"][0]["origins"] == ["https://x.a.test", "http://plain.a.test"]
    assert r.data["groups"]["body"][0]["origins"] == ["https://x.a.test", "http://plain.a.test"]
    assert r.data["skipped"] == ["other.test"] and not any("//other.test" in u for u in asked)
    assert r.hosts == ["plain.a.test", "x.a.test", "z.a.test"]


def test_next_steps_name_only_what_exists(monkeypatch):
    class C(Check):
        info = CheckInfo("exposure.files", "x", tags=("exposure",))
    monkeypatch.setattr(registry, "load", lambda: {"exposure.files": C()})
    monkeypatch.setattr(registry, "tools", lambda: {"graphql": None})
    got = {h["because"][0]: h for h in fp.next_steps({"WordPress", "GraphQL", "Unknown"})}
    assert got["WordPress"]["check_tags"] == ["exposure"] and got["WordPress"]["tools"] == []
    assert got["GraphQL"]["tools"] == ["graphql"] and len(got) == 2


def test_hints_use_names_the_detector_knows():
    from raven.analyzers.tech_fingerprint import RULES
    assert {t for h in fp.HINTS for t in h[0]} <= {r.name for r in RULES}


def test_hints_name_registered_checks_tags_and_tools():
    checks, tools = registry.load(), registry.tools()
    known = set(checks) | {t for c in checks.values() for t in c.info.tags}
    assert {w for h in fp.HINTS for w in h[2]} <= known and {t for h in fp.HINTS for t in h[3]} <= set(tools)


def test_raw_bytes_are_used_when_the_client_has_them():
    resp = Resp(ok=True, status=200, headers={"content-type": "image/png"}, body="\ufffdPNG")
    resp.raw = PNG
    s, _ = _fake({})
    s.client.send = lambda req, **kw: resp
    assert fp.favicon(s, Resp(ok=True, status=200, body=""), "https://x.a.test/")["mmh3"] == fp.favicon_hash(PNG)
