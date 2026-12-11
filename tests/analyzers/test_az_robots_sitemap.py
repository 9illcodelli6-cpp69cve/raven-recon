"""Discovery files: robots.txt, sitemaps, security.txt, well-known JSON, legacy policies."""
import gzip
import json
import time
from datetime import datetime, timedelta, timezone

import pytest

from raven.analyzers import robots_sitemap as rs
from raven.analyzers.base import SEVERITIES, Signal
from raven.analyzers.robots_sitemap import (
    HONOUR_NOTE,
    DiscoveryError,
    DiscoveryReport,
    Lead,
    Robots,
    SecurityTxt,
    Sitemap,
    UnsafeXmlError,
    analyze_crossdomain,
    analyze_discovery,
    analyze_security_txt,
    classify_path,
    parse_humans_txt,
    parse_robots,
    parse_security_txt,
    parse_sitemap,
    parse_well_known_json,
    robots_leads,
)
from raven.scope import Scope

NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
BASE = "https://example.com"

# Fake credentials are assembled from pieces so no credential-shaped literal exists.
FAKE_TOKEN = "tok" + "9f8e7d6c" * 4
FAKE_AWS = "AK" + "IA" + "1234567890ABCDEF"
FAKE_JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + "." + "c2lnbmF0dXJlLXBhcnQ"
FAKE_PASSWORD = "hunter2" + "-correct-horse"

ROBOTS = """\
# sample
User-agent: *
Disallow: /admin/
Disallow: /api/v1/internal/
Allow: /admin/public/
Disallow: /search?q=
Disallow: /*.bak$
Crawl-delay: 5

User-agent: Googlebot
User-agent: bingbot
Disallow: /nogoogle/
Crawl-delay: 1

Sitemap: https://example.com/sitemap.xml
Sitemap: https://example.com/sitemap.xml
Host: example.com
Clean-param: ref /articles/
"""

URLSET = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"
        xmlns:image="http://www.google.com/schemas/sitemap-image/1.1"
        xmlns:video="http://www.google.com/schemas/sitemap-video/1.1"
        xmlns:news="http://www.google.com/schemas/sitemap-news/0.9"
        xmlns:xhtml="http://www.w3.org/1999/xhtml">
  <url>
    <loc>https://example.com/</loc>
    <lastmod>2026-11-30</lastmod>
    <changefreq>Daily</changefreq>
    <priority>0.8</priority>
    <image:image><image:loc>https://cdn.example.com/hero.png</image:loc></image:image>
    <video:video>
      <video:thumbnail_loc>https://cdn.example.com/thumb.jpg</video:thumbnail_loc>
      <video:content_loc>https://cdn.example.com/clip.mp4</video:content_loc>
      <video:player_loc>https://example.com/player?v=1</video:player_loc>
    </video:video>
    <xhtml:link rel="alternate" hreflang="de" href="https://example.com/de/"/>
    <xhtml:link rel="alternate" hreflang="ar" href="https://example.com/ar/"/>
  </url>
  <url>
    <loc>https://example.com/news/launch</loc>
    <news:news>
      <news:publication><news:name>Example Times</news:name><news:language>en</news:language></news:publication>
      <news:publication_date>2026-12-01</news:publication_date>
      <news:title>Launch day</news:title>
    </news:news>
  </url>
  <url><loc>https://example.com/admin/login</loc><priority>7</priority></url>
</urlset>
"""

SITEMAP_INDEX = """<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap><loc>https://example.com/sitemap-posts.xml</loc><lastmod>2026-12-01T10:00:00+00:00</lastmod></sitemap>
  <sitemap><loc>https://static.example.net/sitemap-media.xml.gz</loc></sitemap>
</sitemapindex>
"""

SECURITY_TXT = """\
# Our security policy
Contact: mailto:security@example.com
Contact: https://example.com/report
Expires: 2027-06-30T23:59:59Z
Encryption: https://example.com/pgp.asc
Acknowledgments: https://example.com/hall-of-fame
Preferred-Languages: en, ar, he
Canonical: https://example.com/.well-known/security.txt
Policy: https://example.com/security-policy
Hiring: https://example.com/jobs
X-Custom: value
"""

CROSSDOMAIN = """<?xml version="1.0"?>
<!DOCTYPE cross-domain-policy SYSTEM "http://www.adobe.com/xml/dtds/cross-domain-policy.dtd">
<cross-domain-policy>
  <site-control permitted-cross-domain-policies="all"/>
  <allow-access-from domain="*" secure="false"/>
  <allow-access-from domain="*.example.com"/>
  <allow-http-request-headers-from domain="*" headers="*"/>
</cross-domain-policy>
"""


def kinds(signals):
    return [s.kind for s in signals]


def by_kind(signals, kind):
    found = [s for s in signals if s.kind == kind]
    assert found, f"{kind} not in {kinds(signals)}"
    return found[0]


def dumped(obj):
    return json.dumps(obj.to_dict() if hasattr(obj, "to_dict") else obj, ensure_ascii=False)


# --- robots.txt: parsing ----------------------------------------------------

def test_robots_groups_rules_and_file_wide_directives():
    robots = parse_robots(ROBOTS)
    assert isinstance(robots, Robots)
    assert [g.user_agents for g in robots.groups] == [["*"], ["googlebot", "bingbot"]]
    first = robots.groups[0]
    assert [(r.allow, r.pattern) for r in first.rules] == [
        (False, "/admin/"),
        (False, "/api/v1/internal/"),
        (True, "/admin/public/"),
        (False, "/search?q="),
        (False, "/*.bak$"),
    ]
    assert [r.line for r in first.rules] == [3, 4, 5, 6, 7]
    assert first.crawl_delay == 5.0
    assert robots.sitemaps == ["https://example.com/sitemap.xml"]
    assert robots.host == "example.com"
    assert robots.rule_count == 6
    assert robots.unknown == [(18, "Clean-param: ref /articles/")]


def test_robots_user_agent_after_rules_opens_a_new_group():
    robots = parse_robots("User-agent: a\nDisallow: /x\nUser-agent: b\nDisallow: /y\n")
    assert [g.user_agents for g in robots.groups] == [["a"], ["b"]]
    assert robots.is_allowed("a", "/y") and not robots.is_allowed("b", "/y")


def test_robots_bytes_bom_crlf_and_comments():
    raw = b"\xef\xbb\xbfUser-agent: *\r\nDisallow: /private/ # keep out\r\n\r\n# done\r\n"
    robots = parse_robots(raw)
    assert robots.groups[0].rules[0].pattern == "/private/"
    assert robots.unknown == []


def test_robots_tolerates_typos_and_missing_colon():
    robots = parse_robots("User agent: *\nDissallow: /a\nDisallow /b:c\nCrawlDelay: 2\n")
    assert [r.pattern for r in robots.groups[0].rules] == ["/a", "/b:c"]
    assert robots.crawl_delay("anything") == 2.0


def test_robots_rule_before_any_group_is_unknown():
    robots = parse_robots("Disallow: /early\nUser-agent: *\nDisallow: /late\n")
    assert robots.unknown == [(1, "Disallow: /early")]
    assert robots.is_allowed("x", "/early")


def test_robots_absolute_url_rule_is_not_treated_as_a_path():
    robots = parse_robots("User-agent: *\nDisallow: https://example.com/secret\n")
    assert robots.groups[0].rules == []
    assert robots.unknown_count == 1


def test_robots_value_without_leading_slash_gets_one():
    robots = parse_robots("User-agent: *\nDisallow: tmp/\n")
    assert robots.groups[0].rules[0].pattern == "/tmp/"
    assert not robots.is_allowed("x", "/tmp/file")


@pytest.mark.parametrize("value", ["nan", "inf", "-1", "soon", "1e99", ""])
def test_robots_invalid_crawl_delay_is_not_applied(value):
    robots = parse_robots(f"User-agent: *\nCrawl-delay: {value}\n")
    assert robots.crawl_delay("x") is None


def test_robots_html_body_is_flagged_and_yields_no_rules():
    robots = parse_robots("<!DOCTYPE html><html><body>Not found</body></html>")
    assert robots.looks_like_html
    assert robots.groups == []
    assert robots.is_allowed("x", "/anything")


def test_robots_oversized_input_is_truncated_not_rejected():
    text = "User-agent: *\n" + "Disallow: /p\n" * 100_000
    assert len(text) > rs.MAX_ROBOTS_CHARS
    robots = parse_robots(text)
    assert robots.truncated
    assert 0 < robots.rule_count <= rs.MAX_ROBOTS_CHARS // 13


def test_robots_overlong_disallow_is_shortened_and_overlong_allow_dropped():
    long_path = "/" + "a" * 3000
    robots = parse_robots(f"User-agent: *\nDisallow: {long_path}\nAllow: {long_path}\n")
    rules = robots.groups[0].rules
    assert len(rules) == 1 and not rules[0].allow
    assert len(rules[0].pattern) == rs.MAX_PATTERN_CHARS
    assert not robots.is_allowed("x", long_path)


def test_robots_unknown_lines_are_bounded():
    robots = parse_robots("\n".join(f"junk-{i}" for i in range(1000)))
    assert robots.unknown_count == 1000
    assert len(robots.unknown) == rs.MAX_UNKNOWN_LINES


@pytest.mark.parametrize("value", [None, 12345, b"", "", "\x00\x00", "\ufeff"])
def test_robots_degenerate_input_gives_an_empty_result(value):
    robots = parse_robots(value)
    assert robots.groups == [] and robots.sitemaps == []
    assert robots.is_allowed("x", "/")


# --- robots.txt: matching (RFC 9309) -----------------------------------------

def test_is_allowed_without_rules_or_with_empty_disallow():
    assert parse_robots("").is_allowed("bot", "/x")
    assert parse_robots("User-agent: *\nDisallow:\n").is_allowed("bot", "/x")


def test_is_allowed_longest_match_wins_and_allow_wins_a_tie():
    robots = parse_robots(
        "User-agent: *\nDisallow: /shop/\nAllow: /shop/public/\nDisallow: /tie\nAllow: /tie\n"
    )
    assert not robots.is_allowed("bot", "/shop/cart")
    assert robots.is_allowed("bot", "/shop/public/item")
    assert robots.is_allowed("bot", "/tie")
    assert robots.is_allowed("bot", "/elsewhere")


@pytest.mark.parametrize("pattern,path,blocked", [
    ("/fish", "/fish.html", True),
    ("/fish", "/Fish.asp", False),
    ("/fish*", "/fishheads/yummy.html", True),
    ("/fish/", "/fish", False),
    ("/*.php", "/index.php?x=1", True),
    ("/*.php$", "/index.php", True),
    ("/*.php$", "/index.php?x=1", False),
    ("/*.php$", "/index.php5", False),
    ("/fish*.php", "/fishheads/catfish.php?id=1", True),
    ("/fish*.php", "/Fish.PHP", False),
    ("/a*b*c$", "/a-b-b-c", True),
    ("/a*b*c$", "/a-b-c-d", False),
    ("/a**b", "/a/b", True),
    ("*", "/anything", True),
    ("/$", "/", True),
    ("/$", "/x", False),
])
def test_is_allowed_wildcard_and_end_anchor(pattern, path, blocked):
    robots = parse_robots(f"User-agent: *\nDisallow: {pattern}\n")
    assert robots.is_allowed("bot", path) is (not blocked)


@pytest.mark.parametrize("pattern,path", [
    ("/a%3cd.html", "/a%3Cd.html"),
    ("/%7Ejoe/", "/~joe/index"),
    ("/caf\u00e9", "/caf%C3%A9/menu"),
    ("/caf%c3%a9", "/caf\u00e9"),
    ("/a b", "/a%20b"),
])
def test_is_allowed_percent_encoding_is_normalised(pattern, path):
    robots = parse_robots(f"User-agent: *\nDisallow: {pattern}\n")
    assert not robots.is_allowed("bot", path)


def test_is_allowed_reserved_characters_stay_distinct():
    robots = parse_robots("User-agent: *\nDisallow: /a%2Fb\n")
    assert robots.is_allowed("bot", "/a/b")
    assert not robots.is_allowed("bot", "/a%2fb")


def test_is_allowed_robots_txt_itself_is_always_allowed():
    robots = parse_robots("User-agent: *\nDisallow: /\n")
    assert robots.is_allowed("bot", "/robots.txt")
    assert robots.is_allowed("bot", "https://example.com/robots.txt?x=1")
    assert not robots.is_allowed("bot", "/")


def test_is_allowed_specific_group_replaces_the_wildcard_group():
    robots = parse_robots(ROBOTS)
    assert not robots.is_allowed("RAVEN", "/admin/users")
    assert robots.is_allowed("Googlebot", "/admin/users")
    assert not robots.is_allowed("GOOGLEBOT", "/nogoogle/x")
    assert robots.is_allowed("RAVEN", "/nogoogle/x")


def test_is_allowed_full_user_agent_string_and_combined_groups():
    robots = parse_robots(
        "User-agent: raven\nDisallow: /one\n\nUser-agent: other\nDisallow: /zero\n\n"
        "User-agent: Raven/1.0\nDisallow: /two\n"
    )
    agent = "Mozilla/5.0 (compatible; RAVEN/7.0; +https://example.org/bot)"
    assert not robots.is_allowed(agent, "/one")
    assert not robots.is_allowed(agent, "/two")
    assert robots.is_allowed(agent, "/zero")


def test_is_allowed_accepts_absolute_url_and_uses_the_query():
    robots = parse_robots("User-agent: *\nDisallow: /search?q=\n")
    assert not robots.is_allowed("bot", "https://example.com/search?q=shoes#top")
    assert robots.is_allowed("bot", "https://example.com/search")
    assert robots.is_allowed("bot", "search")


def test_crawl_delay_specific_group_fallback_and_maximum():
    robots = parse_robots(ROBOTS + "\nUser-agent: bingbot\nCrawl-delay: 9\n")
    assert robots.crawl_delay("Googlebot") == 1.0
    assert robots.crawl_delay("bingbot") == 9.0
    assert robots.crawl_delay("RAVEN") == 5.0
    assert parse_robots("User-agent: x\nDisallow: /\n").crawl_delay("RAVEN") is None


@pytest.mark.parametrize("agent,path", [(None, None), (b"x", b"/y"), (1, 2.5), ("", ""), ("*", "\x00")])
def test_is_allowed_never_raises_on_odd_arguments(agent, path):
    robots = parse_robots(ROBOTS)
    assert robots.is_allowed(agent, path) in (True, False)
    robots.crawl_delay(agent)


# --- robots.txt: leads --------------------------------------------------------

@pytest.mark.parametrize("path,category", [
    ("/admin/", "admin"),
    ("/wp-admin/", "admin"),
    ("/administrator/index.php", "admin"),
    ("/api/v2/users", "api"),
    ("/graphql", "api"),
    ("/backup/site.tar.gz", "backup"),
    ("/db.sql", "backup"),
    ("/*.bak$", "backup"),
    ("/login", "auth"),
    ("/oauth/authorize", "auth"),
    ("/internal/reports", "internal"),
    ("/.git/config", "internal"),
    ("/staging/", "staging"),
    ("/dev/", "staging"),
    ("/users/profile", "user-data"),
    ("/checkout", "user-data"),
    ("/search", "search"),
    ("/?s=term", "search"),
    ("/blog/2026/hello", "other"),
    ("/badminton/club", "other"),
    ("/capital", "other"),
])
def test_classify_path(path, category):
    assert classify_path(path) == category


def test_robots_leads_resolve_classify_and_carry_the_note():
    leads = robots_leads(parse_robots(ROBOTS), base_url="https://example.com/deep/page?x=1")
    assert all(isinstance(lead, Lead) for lead in leads)
    index = {lead.path: lead for lead in leads}
    assert index["/admin/"].url == "https://example.com/admin/"
    assert index["/admin/"].category == "admin" and index["/admin/"].priority == "medium"
    assert index["/api/v1/internal/"].category == "internal"
    assert index["/search?q="].category == "search" and index["/search?q="].priority == "info"
    assert index["/nogoogle/"].detail["user_agents"] == ["bingbot", "googlebot"]
    assert "/admin/public/" not in index
    for lead in leads:
        assert lead.source == "robots.txt"
        assert lead.detail["note"] == HONOUR_NOTE
        assert "honours" in lead.detail["note"] and "program rules" in lead.detail["note"]


def test_robots_leads_keep_wildcard_patterns_unexpanded():
    robots = parse_robots("User-agent: *\nDisallow: /api/*/export$\nDisallow: /files/*.zip\n")
    leads = robots_leads(robots, base_url=BASE)
    assert [lead.is_pattern for lead in leads] == [True, True]
    assert {lead.url for lead in leads} == {
        "https://example.com/api/*/export$", "https://example.com/files/*.zip",
    }
    assert all("not expanded" in lead.detail["pattern_note"] for lead in leads)


def test_robots_leads_skip_whole_site_empty_and_allow_rules():
    robots = parse_robots("User-agent: *\nDisallow: /\nDisallow:\nDisallow: /*\nAllow: /open\n")
    assert robots_leads(robots, base_url=BASE) == []


def test_robots_leads_merge_duplicates_across_groups():
    robots = parse_robots("User-agent: a\nDisallow: /x\nUser-agent: b\nDisallow: /x\n")
    leads = robots_leads(robots, base_url=BASE)
    assert len(leads) == 1
    assert leads[0].detail["user_agents"] == ["a", "b"] and leads[0].line == 2


def test_robots_leads_keep_port_and_reject_bad_base_url():
    robots = parse_robots("User-agent: *\nDisallow: /admin\n")
    assert robots_leads(robots, base_url="http://example.com:8080/x")[0].url == "http://example.com:8080/admin"
    for bad in ("example.com", "ftp://example.com/", "https://user:pw@example.com/", "", None):
        with pytest.raises(ValueError):
            robots_leads(robots, base_url=bad)


def test_robots_leads_order_is_priority_first_and_stable():
    robots = parse_robots("User-agent: *\nDisallow: /zzz\nDisallow: /search\nDisallow: /login\nDisallow: /backup\n")
    first = robots_leads(robots, base_url=BASE)
    assert [lead.category for lead in first] == ["backup", "auth", "other", "search"]
    assert first == robots_leads(parse_robots(robots_text_roundtrip(robots)), base_url=BASE)


def robots_text_roundtrip(robots):
    lines = []
    for group in robots.groups:
        lines += [f"User-agent: {agent}" for agent in group.user_agents]
        lines += [f"{'Allow' if rule.allow else 'Disallow'}: {rule.pattern}" for rule in group.rules]
    return "\n".join(lines) + "\n"


def test_robots_secret_in_rule_is_redacted_in_leads_and_to_dict():
    text = (
        f"User-agent: *\nDisallow: /download?token={FAKE_TOKEN}\n"
        f"Disallow: /keys/{FAKE_AWS}\nNoindex: /x?password={FAKE_PASSWORD}\n"
        f"Sitemap: https://bob:{FAKE_PASSWORD}@example.com/sitemap.xml\n"
    )
    robots = parse_robots(text)
    leads = robots_leads(robots, base_url=BASE)
    output = dumped(robots) + json.dumps([lead.to_dict() for lead in leads])
    for secret in (FAKE_TOKEN, FAKE_AWS, FAKE_PASSWORD):
        assert secret not in output
    assert "redacted" in output
    # The model keeps the rule as fetched so matching stays exact.
    assert not robots.is_allowed("bot", f"/download?token={FAKE_TOKEN}")


def test_robots_lead_cap(monkeypatch):
    monkeypatch.setattr(rs, "MAX_LEADS", 10)
    robots = parse_robots("User-agent: *\n" + "".join(f"Disallow: /p{i}\n" for i in range(50)))
    assert len(robots_leads(robots, base_url=BASE)) == 10


# --- sitemaps -----------------------------------------------------------------

def test_sitemap_urlset_core_fields():
    sitemap = parse_sitemap(URLSET)
    assert isinstance(sitemap, Sitemap)
    assert sitemap.kind == "urlset" and not sitemap.errors and not sitemap.compressed
    assert sitemap.locs == [
        "https://example.com/", "https://example.com/news/launch", "https://example.com/admin/login",
    ]
    home = sitemap.urls[0]
    assert (home.lastmod, home.changefreq, home.priority) == ("2026-11-30", "daily", 0.8)
    assert sitemap.urls[2].priority is None    # 7 is outside 0.0-1.0


def test_sitemap_image_video_news_and_hreflang_extensions():
    sitemap = parse_sitemap(URLSET.encode("utf-8"))
    assert sitemap.image_urls == ["https://cdn.example.com/hero.png"]
    assert sitemap.video_urls == [
        "https://cdn.example.com/thumb.jpg", "https://cdn.example.com/clip.mp4",
        "https://example.com/player?v=1",
    ]
    assert sitemap.news_urls == ["https://example.com/news/launch"]
    assert sitemap.urls[1].news == {
        "name": "Example Times", "language": "en", "publication_date": "2026-12-01", "title": "Launch day",
    }
    assert sitemap.alternates == [("de", "https://example.com/de/"), ("ar", "https://example.com/ar/")]
    # An extension <loc> never overwrites the page URL.
    assert sitemap.urls[0].loc == "https://example.com/"


def test_sitemap_index_lists_nested_sitemaps_without_fetching():
    sitemap = parse_sitemap(SITEMAP_INDEX)
    assert sitemap.kind == "index" and sitemap.urls == []
    assert [(ref.loc, ref.lastmod) for ref in sitemap.sitemaps] == [
        ("https://example.com/sitemap-posts.xml", "2026-12-01T10:00:00+00:00"),
        ("https://static.example.net/sitemap-media.xml.gz", ""),
    ]


def test_sitemap_plain_text_list():
    text = "\ufeffhttps://example.com/a\n\nhttps://example.com/b?x=1\nnot a url\nftp://example.com/c\n"
    sitemap = parse_sitemap(text)
    assert sitemap.kind == "text"
    assert sitemap.locs == ["https://example.com/a", "https://example.com/b?x=1"]
    assert sitemap.skipped == 2


def test_sitemap_text_that_is_not_a_sitemap_reports_an_error():
    sitemap = parse_sitemap("hello world\nnothing here\n")
    assert sitemap.kind == "text" and sitemap.urls == [] and sitemap.errors


def test_sitemap_gzip_bytes_are_decompressed():
    sitemap = parse_sitemap(gzip.compress(URLSET.encode("utf-8")))
    assert sitemap.compressed and sitemap.kind == "urlset" and len(sitemap.urls) == 3


def test_sitemap_gzip_output_is_capped(monkeypatch):
    monkeypatch.setattr(rs, "MAX_SITEMAP_BYTES", 4096)
    body = "<urlset>" + "<url><loc>https://example.com/p</loc></url>" * 5000 + "</urlset>"
    bomb = gzip.compress(body.encode("utf-8"))
    assert len(bomb) < 4096 < len(body)
    sitemap = parse_sitemap(bomb)
    assert sitemap.truncated and sitemap.compressed
    assert 0 < len(sitemap.urls) < 200
    assert any("capped" in error for error in sitemap.errors)


def test_sitemap_corrupt_and_incomplete_gzip_do_not_raise():
    corrupt = parse_sitemap(b"\x1f\x8b\x08\x00garbage-not-deflate-data")
    assert corrupt.compressed and corrupt.urls == [] and corrupt.errors
    whole = gzip.compress(URLSET.encode("utf-8"))
    partial = parse_sitemap(whole[: len(whole) // 2])
    assert partial.compressed and partial.errors


@pytest.mark.parametrize("payload", [
    '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;">]>'
    "<urlset><url><loc>https://example.com/&b;</loc></url></urlset>",
    '<?xml version="1.0"?><!DOCTYPE urlset SYSTEM "file:///etc/hostname"><urlset/>',
    '<!DOCTYPE urlset [<!ENTITY xxe SYSTEM "file:///etc/hostname">]><urlset><url><loc>&xxe;</loc></url></urlset>',
    '<!DOCTYPE urlset PUBLIC "-//x//y" "https://attacker.example/x.dtd"><urlset/>',
    "<urlset><!-- <!ENTITY x 'y'> --></urlset>",
])
def test_sitemap_doctype_and_entity_are_refused(payload):
    with pytest.raises(UnsafeXmlError):
        parse_sitemap(payload)
    with pytest.raises(UnsafeXmlError):
        parse_sitemap(payload.encode("utf-8"))
    with pytest.raises(DiscoveryError):
        parse_sitemap(gzip.compress(payload.encode("utf-8")))


def test_sitemap_doctype_in_utf16_is_refused_by_the_parser_itself():
    payload = '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE urlset [<!ENTITY a "b">]><urlset/>'
    with pytest.raises(UnsafeXmlError):
        parse_sitemap(payload.encode("utf-16"))


def test_sitemap_undeclared_entity_reference_is_an_error_not_an_expansion():
    sitemap = parse_sitemap("<urlset><url><loc>https://example.com/&xxe;</loc></url></urlset>")
    assert sitemap.urls == [] and sitemap.errors


def test_sitemap_malformed_xml_keeps_what_was_read():
    broken = URLSET[: URLSET.index("<url><loc>https://example.com/admin/login")] + "<url><loc>https://exa"
    sitemap = parse_sitemap(broken)
    assert sitemap.kind == "urlset"
    assert sitemap.locs == ["https://example.com/", "https://example.com/news/launch"]
    assert len(sitemap.errors) == 1 and "XML parse error" in sitemap.errors[0]


def test_sitemap_relative_loc_needs_a_base_url():
    xml = "<urlset><url><loc>/about</loc></url><url><loc>contact</loc></url></urlset>"
    assert parse_sitemap(xml).skipped == 2
    resolved = parse_sitemap(xml, base_url="https://example.com/maps/sitemap.xml")
    assert resolved.locs == ["https://example.com/about", "https://example.com/maps/contact"]


@pytest.mark.parametrize("loc", [
    "javascript:alert(1)", "file:///etc/passwd", "data:text/html,x", "//example.com/x",
    "https://exa mple.com/", "http://", "", "   ", "gopher://example.com/",
])
def test_sitemap_non_http_locations_are_skipped(loc):
    sitemap = parse_sitemap(f"<urlset><url><loc>{loc}</loc></url></urlset>")
    assert sitemap.urls == [] and sitemap.skipped == 1


def test_sitemap_unknown_root_and_html_page():
    feed = parse_sitemap("<rss><channel><item><link>https://example.com/x</link></item></channel></rss>")
    assert feed.kind == "unknown" and feed.urls == [] and "unsupported root" in feed.errors[0]
    page = parse_sitemap("<html><body><p>Not found<br></body></html>")
    assert page.kind == "unknown" and page.errors


@pytest.mark.parametrize("value", ["", b"", "   \n", None, 42, ["https://example.com/"]])
def test_sitemap_empty_or_wrong_type(value):
    sitemap = parse_sitemap(value)
    assert sitemap.kind == "empty" and sitemap.urls == []


def test_sitemap_url_cap(monkeypatch):
    monkeypatch.setattr(rs, "MAX_SITEMAP_URLS", 5)
    xml = "<urlset>" + "".join(f"<url><loc>https://example.com/{i}</loc></url>" for i in range(20)) + "</urlset>"
    sitemap = parse_sitemap(xml)
    assert len(sitemap.urls) == 5 and sitemap.truncated
    text = parse_sitemap("\n".join(f"https://example.com/{i}" for i in range(20)))
    assert len(text.urls) == 5 and text.truncated


def test_sitemap_nesting_and_element_limits(monkeypatch):
    deep = parse_sitemap("<urlset>" + "<a>" * 500 + "</a>" * 500 + "</urlset>")
    assert any("nesting" in error for error in deep.errors)
    monkeypatch.setattr(rs, "MAX_XML_ELEMENTS", 50)
    wide = parse_sitemap("<urlset>" + "<x/>" * 500 + "</urlset>")
    assert any("element limit" in error for error in wide.errors)


def test_sitemap_prefixed_core_namespace_and_declared_encoding():
    xml = (
        '<?xml version="1.0" encoding="ISO-8859-1"?>'
        '<sm:urlset xmlns:sm="http://www.sitemaps.org/schemas/sitemap/0.9" '
        'xmlns:img="http://www.google.com/schemas/sitemap-image/1.1">'
        "<sm:url><sm:loc>https://example.com/caf\u00e9</sm:loc>"
        "<img:image><img:loc>https://example.com/i.png</img:loc></img:image></sm:url></sm:urlset>"
    ).encode("latin-1")
    sitemap = parse_sitemap(xml)
    assert sitemap.locs == ["https://example.com/caf\u00e9"]
    assert sitemap.image_urls == ["https://example.com/i.png"]


def test_sitemap_to_dict_redacts_but_model_keeps_the_fetched_value():
    loc = f"https://bob:{FAKE_PASSWORD}@example.com/export?access_token={FAKE_TOKEN}&page=2"
    other = f"https://example.com/t/{FAKE_JWT}"
    sitemap = parse_sitemap(f"{loc}\n{other}\n")
    assert sitemap.locs == [loc, other]
    output = dumped(sitemap)
    for secret in (FAKE_PASSWORD, FAKE_TOKEN, FAKE_JWT, "bob:"):
        assert secret not in output
    assert "page=2" in output and "redacted" in output
    assert sitemap.to_dict(limit=1)["url_count"] == 2 and len(sitemap.to_dict(limit=1)["urls"]) == 1


# --- security.txt ---------------------------------------------------------------

def test_security_txt_fields_are_parsed():
    sec = parse_security_txt(SECURITY_TXT)
    assert isinstance(sec, SecurityTxt)
    assert sec.contact == ["mailto:security@example.com", "https://example.com/report"]
    assert sec.expires == datetime(2027, 6, 30, 23, 59, 59, tzinfo=timezone.utc)
    assert sec.policy == ["https://example.com/security-policy"]
    assert sec.hiring == ["https://example.com/jobs"]
    assert sec.acknowledgments == ["https://example.com/hall-of-fame"]
    assert sec.encryption == ["https://example.com/pgp.asc"]
    assert sec.canonical == ["https://example.com/.well-known/security.txt"]
    assert sec.preferred_languages == ["en", "ar", "he"]
    assert sec.other == {"x-custom": ["value"]}
    assert not sec.signed and sec.malformed_lines == 0
    assert json.loads(dumped(sec))["expires"] == "2027-06-30T23:59:59+00:00"


def test_security_txt_field_names_are_case_insensitive_and_legacy_spelling_accepted():
    sec = parse_security_txt(b"CONTACT: mailto:a@example.com\nacknowledgements: https://example.com/thanks\nexpires: 2027-01-01T00:00:00+02:00\n")
    assert sec.contact == ["mailto:a@example.com"]
    assert sec.acknowledgments == ["https://example.com/thanks"]
    assert sec.expires == datetime(2026, 12, 31, 22, 0, tzinfo=timezone.utc)


def test_security_txt_signed_message_is_unwrapped():
    signed = (
        "-----BEGIN PGP " + "SIGNED MESSAGE-----\nHash: SHA512\n\n"
        "Contact: mailto:security@example.com\n- Policy: https://example.com/policy\n"
        "Expires: 2027-01-01T00:00:00Z\n"
        "-----BEGIN PGP " + "SIGNATURE-----\n\nContact: mailto:evil@attacker.example\nabcd\n"
        "-----END PGP " + "SIGNATURE-----\n"
    )
    sec = parse_security_txt(signed)
    assert sec.signed
    assert sec.contact == ["mailto:security@example.com"]
    assert sec.policy == ["https://example.com/policy"]
    assert "Hash" not in dumped(sec) and "attacker" not in dumped(sec)
    assert "discovery.security-txt.signed" in kinds(analyze_security_txt(sec, now=NOW))


def test_security_signals_put_policy_and_contact_first():
    signals = analyze_security_txt(parse_security_txt(SECURITY_TXT), now=NOW)
    assert kinds(signals)[:2] == ["discovery.security-txt.policy", "discovery.security-txt.contact"]
    policy, contact = signals[0], signals[1]
    assert policy.confidence == 1.0 and "https://example.com/security-policy" in policy.evidence
    assert policy.detail["policy"] == ["https://example.com/security-policy"]
    assert contact.detail["contact"] == ["mailto:security@example.com", "https://example.com/report"]
    rest = set(kinds(signals)[2:])
    assert rest == {
        "discovery.security-txt.hiring", "discovery.security-txt.acknowledgments",
        "discovery.security-txt.encryption", "discovery.security-txt.canonical",
        "discovery.security-txt.languages", "discovery.security-txt.unsigned",
    }
    assert by_kind(signals, "discovery.security-txt.languages").detail["preferred_languages"] == ["en", "ar", "he"]
    assert all(s.severity == "info" for s in signals)


def test_security_missing_contact_policy_and_expires():
    signals = analyze_security_txt(parse_security_txt("Hiring: https://example.com/jobs\n"), now=NOW)
    assert by_kind(signals, "discovery.security-txt.contact-missing").severity == "low"
    assert by_kind(signals, "discovery.security-txt.expires-missing").severity == "low"
    assert by_kind(signals, "discovery.security-txt.policy-missing").severity == "info"
    assert "discovery.security-txt.contact" not in kinds(signals)


@pytest.mark.parametrize("expires,kind", [
    ("2026-12-01T00:00:00Z", "discovery.security-txt.expired"),
    ("2020-01-01T00:00:00.000Z", "discovery.security-txt.expired"),
    ("2026-12-20T00:00:00Z", "discovery.security-txt.expires-soon"),
    ("2029-01-01T00:00:00Z", "discovery.security-txt.expires-far"),
    ("next year", "discovery.security-txt.expires-invalid"),
    ("9999-99-99T99:99:99Z", "discovery.security-txt.expires-invalid"),
    ("0001-01-01T00:00:00+23:59", "discovery.security-txt.expires-invalid"),
])
def test_security_expires_states(expires, kind):
    sec = parse_security_txt(f"Contact: mailto:a@example.com\nExpires: {expires}\n")
    signals = analyze_security_txt(sec, now=NOW)
    assert kind in kinds(signals)
    if kind.endswith("expired"):
        assert by_kind(signals, kind).severity == "low" and by_kind(signals, kind).detail["days_ago"] >= 10


def test_security_valid_expires_gives_no_expiry_signal_and_repeats_are_noted():
    fine = analyze_security_txt(parse_security_txt("Contact: mailto:a@example.com\nExpires: 2027-06-01T00:00:00Z\n"), now=NOW)
    assert not [k for k in kinds(fine) if "expire" in k]
    twice = parse_security_txt("Contact: mailto:a@example.com\nExpires: bogus\nExpires: 2027-06-01T00:00:00Z\n")
    assert twice.expires is not None
    assert "discovery.security-txt.expires-repeated" in kinds(analyze_security_txt(twice, now=NOW))


def test_security_now_accepts_timestamp_and_naive_datetime_and_rejects_junk():
    sec = parse_security_txt("Contact: mailto:a@example.com\nExpires: 2026-12-01T00:00:00Z\n")
    for moment in (NOW.timestamp(), NOW.replace(tzinfo=None), NOW + timedelta(days=400)):
        assert "discovery.security-txt.expired" in kinds(analyze_security_txt(sec, now=moment))
    assert "discovery.security-txt.expired" not in kinds(analyze_security_txt(sec, now=datetime(2026, 11, 1)))
    assert analyze_security_txt(sec)    # default clock must simply work
    for junk in ("today", True, float("inf"), [2026]):
        with pytest.raises(ValueError):
            analyze_security_txt(sec, now=junk)


def test_security_contact_format_and_malformed_lines():
    sec = parse_security_txt("Contact: security@example.com\nthis is not a field\n: empty\nContact:\n")
    signals = analyze_security_txt(sec, now=NOW)
    assert "security@example.com" in by_kind(signals, "discovery.security-txt.contact-format").evidence
    assert by_kind(signals, "discovery.security-txt.malformed-lines").detail["count"] == 3


def test_security_html_soft_404_yields_one_signal():
    sec = parse_security_txt("<!DOCTYPE html>\n<html><head><title>404</title></head></html>")
    assert sec.looks_like_html and sec.contact == []
    assert kinds(analyze_security_txt(sec, now=NOW)) == ["discovery.security-txt.not-text"]


def test_security_field_values_are_bounded():
    text = "".join(f"Contact: mailto:u{i}@example.com\n" for i in range(500)) + "Policy: https://example.com/" + "p" * 10_000
    sec = parse_security_txt(text)
    assert len(sec.contact) == rs.MAX_FIELD_VALUES
    assert len(sec.policy[0]) <= 2048
    assert all(len(s.evidence) <= 300 for s in analyze_security_txt(sec, now=NOW))


# --- well-known JSON ------------------------------------------------------------

OIDC = {
    "issuer": "https://login.example.com",
    "authorization_endpoint": "https://login.example.com/oauth2/authorize",
    "token_endpoint": "https://login.example.com/oauth2/token",
    "userinfo_endpoint": "https://login.example.com/userinfo",
    "jwks_uri": "https://login.example.com/.well-known/jwks.json",
    "registration_endpoint": "https://login.example.com/connect/register",
    "end_session_endpoint": "http://login.example.com/logout",
    "mtls_endpoint_aliases": {"token_endpoint": "https://mtls.example.com/token", "note": "x"},
    "scopes_supported": ["openid", "email"],
    "client_secret": FAKE_PASSWORD,
    "bogus_endpoint": "javascript:alert(1)",
    "numeric_endpoint": 7,
}


def test_openid_configuration_is_an_endpoint_inventory_only():
    result = parse_well_known_json("openid-configuration", json.dumps(OIDC))
    assert result["kind"] == "openid-configuration"
    assert result["issuer"] == "https://login.example.com"
    assert result["endpoints"] == {
        "authorization_endpoint": "https://login.example.com/oauth2/authorize",
        "end_session_endpoint": "http://login.example.com/logout",
        "issuer": "https://login.example.com",
        "jwks_uri": "https://login.example.com/.well-known/jwks.json",
        "mtls.token_endpoint": "https://mtls.example.com/token",
        "registration_endpoint": "https://login.example.com/connect/register",
        "token_endpoint": "https://login.example.com/oauth2/token",
        "userinfo_endpoint": "https://login.example.com/userinfo",
    }
    assert result["hosts"] == ["login.example.com", "mtls.example.com"]
    assert result["invalid_endpoints"] == 1
    text = json.dumps(result)
    assert FAKE_PASSWORD not in text and "scopes_supported" not in text and "javascript" not in text


@pytest.mark.parametrize("kind,expected", [
    ("/.well-known/oauth-authorization-server", "oauth-authorization-server"),
    ("https://example.com/realms/a/.well-known/openid-configuration?x=1", "openid-configuration"),
    ("OpenID-Configuration", "openid-configuration"),
    ("assetlinks.json", "assetlinks"),
    ("/.well-known/apple-app-site-association.json", "apple-app-site-association"),
])
def test_well_known_kind_accepts_names_and_paths(kind, expected):
    body = "[]" if expected == "assetlinks" else "{}"
    assert parse_well_known_json(kind, body)["kind"] == expected


@pytest.mark.parametrize("kind,text", [
    ("robots.txt", "{}"),
    ("", "{}"),
    (None, "{}"),
    ("openid-configuration", ""),
    ("openid-configuration", "not json"),
    ("openid-configuration", "[1, 2]"),
    ("openid-configuration", '"string"'),
    ("openid-configuration", "{" * 100_000),
    ("openid-configuration", "[" * 100_000 + "]" * 100_000),
    ("openid-configuration", '{"a": ' + "9" * 10_000 + "}x"),
    ("apple-app-site-association", "null"),
    ("assetlinks", "12"),
    ("assetlinks", None),
])
def test_well_known_bad_input_raises_discovery_error(kind, text):
    with pytest.raises(DiscoveryError):
        parse_well_known_json(kind, text)


def test_well_known_oversized_json_is_refused():
    with pytest.raises(DiscoveryError):
        parse_well_known_json("assetlinks", "[" + " " * (rs.MAX_JSON_CHARS + 10) + "]")


def test_apple_app_site_association_inventory():
    doc = {
        "applinks": {
            "apps": [],
            "details": [
                {"appID": "ABCDE12345.com.example.app", "paths": ["/buy/*", "NOT /buy/internal/*", "*"]},
                {"appIDs": ["ABCDE12345.com.example.beta", "ABCDE12345.com.example.app"],
                 "components": [
                     {"/": "/account/*", "?": {"token": FAKE_TOKEN, "tab": "se??ings"}, "comment": "x"},
                     {"/": "/help/*", "exclude": True},
                     {"#": "nondeeplinking"},
                     "junk",
                 ]},
                "junk",
            ],
        },
        "webcredentials": {"apps": ["ABCDE12345.com.example.app"]},
        "appclips": {"apps": ["ABCDE12345.com.example.app.Clip"]},
    }
    result = parse_well_known_json("apple-app-site-association", json.dumps(doc))
    assert result["app_ids"] == [
        "ABCDE12345.com.example.app", "ABCDE12345.com.example.app.Clip", "ABCDE12345.com.example.beta",
    ]
    links = {(link["pattern"], link["exclude"]) for link in result["deep_links"]}
    assert links == {("/buy/*", False), ("/buy/internal/*", True), ("*", False),
                     ("/account/*", False), ("/help/*", True)}
    account = [link for link in result["deep_links"] if link["pattern"] == "/account/*"][0]
    assert account["app_ids"] == ["ABCDE12345.com.example.beta", "ABCDE12345.com.example.app"]
    assert "tab=se??ings" in account["query"] and FAKE_TOKEN not in json.dumps(result)
    assert result["services"] == {
        "appclips": ["ABCDE12345.com.example.app.Clip"], "webcredentials": ["ABCDE12345.com.example.app"],
    }


def test_apple_app_site_association_oldest_dict_format_and_junk_shapes():
    legacy = {"applinks": {"details": {"TEAM.com.example": {"paths": ["/x/*"]}, "bad": 5}}}
    result = parse_well_known_json("apple-app-site-association", json.dumps(legacy))
    assert result["app_ids"] == ["TEAM.com.example"]
    assert result["deep_links"][0]["pattern"] == "/x/*"
    for junk in ({"applinks": 5}, {"applinks": {"details": "x"}}, {"webcredentials": {"apps": 9}}, {}):
        empty = parse_well_known_json("apple-app-site-association", json.dumps(junk))
        assert empty["app_ids"] == [] and empty["deep_links"] == []


def test_assetlinks_inventory():
    doc = [
        {"relation": ["delegate_permission/common.handle_all_urls"],
         "target": {"namespace": "android_app", "package_name": "com.example.app",
                    "sha256_cert_fingerprints": ["14:6D:E9:83:C5:73:06:50"]}},
        {"relation": ["delegate_permission/common.get_login_creds"],
         "target": {"namespace": "android_app", "package_name": "com.example.app",
                    "sha256_cert_fingerprints": ["14:6D:E9:83:C5:73:06:50", "AA:BB"]}},
        {"relation": ["delegate_permission/common.get_login_creds"],
         "target": {"namespace": "web", "site": "https://accounts.example.net"}},
        {"include": "https://example.com/.well-known/more-links.json"},
        {"target": "junk"}, 5, None,
    ]
    result = parse_well_known_json("assetlinks", json.dumps(doc))
    assert result["android_apps"] == [{
        "package_name": "com.example.app",
        "relations": ["delegate_permission/common.get_login_creds", "delegate_permission/common.handle_all_urls"],
        "sha256_cert_fingerprints": ["14:6D:E9:83:C5:73:06:50", "AA:BB"],
    }]
    assert result["web_targets"] == [
        {"site": "https://accounts.example.net", "relations": ["delegate_permission/common.get_login_creds"]},
    ]
    assert result["includes"] == ["https://example.com/.well-known/more-links.json"]


# --- crossdomain.xml / clientaccesspolicy.xml -------------------------------------

def test_crossdomain_permissive_policy_signals():
    signals = analyze_crossdomain(CROSSDOMAIN)
    assert all(isinstance(s, Signal) and s.analyzer == "discovery" for s in signals)
    assert by_kind(signals, "discovery.crossdomain.allow-any-domain").severity == "low"
    assert by_kind(signals, "discovery.crossdomain.secure-false").detail["domains"] == ["*"]
    control = by_kind(signals, "discovery.crossdomain.site-control")
    assert control.severity == "low" and control.detail["value"] == "all"
    assert by_kind(signals, "discovery.crossdomain.wildcard-domain").detail["domains"] == ["*.example.com"]
    assert "discovery.crossdomain.headers-any-domain" in kinds(signals)
    assert by_kind(signals, "discovery.crossdomain.domains").detail["count"] == 2
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)


def test_crossdomain_restrictive_policy_is_inventory_only():
    xml = (
        '<cross-domain-policy><site-control permitted-cross-domain-policies="master-only"/>'
        '<allow-access-from domain="partner.example.org" secure="true"/></cross-domain-policy>'
    )
    signals = analyze_crossdomain(xml.encode("utf-8"))
    assert {s.severity for s in signals} == {"info"}
    assert set(kinds(signals)) == {"discovery.crossdomain.site-control", "discovery.crossdomain.domains"}


@pytest.mark.parametrize("doctype", [
    '<!DOCTYPE cross-domain-policy SYSTEM "http://www.adobe.com/xml/dtds/cross-domain-policy.dtd">',
    '<!DOCTYPE cross-domain-policy SYSTEM "http://www.macromedia.com/xml/dtds/cross-domain-policy.dtd">',
    "<!DOCTYPE cross-domain-policy\n  SYSTEM 'https://www.adobe.com/xml/dtds/cross-domain-policy.dtd' >",
])
def test_crossdomain_well_known_doctype_is_stripped(doctype):
    xml = f'<?xml version="1.0"?>\n{doctype}\n<cross-domain-policy><allow-access-from domain="*"/></cross-domain-policy>'
    assert "discovery.crossdomain.allow-any-domain" in kinds(analyze_crossdomain(xml))


@pytest.mark.parametrize("doctype", [
    '<!DOCTYPE cross-domain-policy SYSTEM "http://attacker.example/cross-domain-policy.dtd">',
    '<!DOCTYPE cross-domain-policy SYSTEM "http://www.adobe.com/xml/dtds/cross-domain-policy.dtd" [<!ENTITY a "b">]>',
    '<!DOCTYPE cross-domain-policy [<!ENTITY xxe SYSTEM "file:///etc/hostname">]>',
    '<!DOCTYPE cross-domain-policy SYSTEM "http://www.adobe.com/xml/dtds/cross-domain-policy.dtd">'
    '<!DOCTYPE cross-domain-policy SYSTEM "http://www.adobe.com/xml/dtds/cross-domain-policy.dtd">',
    '<!DOCTYPE other SYSTEM "http://www.adobe.com/xml/dtds/cross-domain-policy.dtd">',
    '<!DOCTYPE cross-domain-policy SYSTEM "http://www.adobe.com/xml/dtds/cross-domain-policy.dtd?x">',
])
def test_crossdomain_any_other_doctype_is_refused(doctype):
    xml = f'<?xml version="1.0"?>{doctype}<cross-domain-policy><allow-access-from domain="&a;"/></cross-domain-policy>'
    with pytest.raises(UnsafeXmlError):
        analyze_crossdomain(xml)


def test_crossdomain_malformed_unknown_root_and_empty():
    broken = analyze_crossdomain('<cross-domain-policy><allow-access-from domain="*"/><oops')
    assert {"discovery.crossdomain.allow-any-domain", "discovery.crossdomain.malformed"} <= set(kinds(broken))
    assert kinds(analyze_crossdomain("<html><body>404</body></html>")) == ["discovery.crossdomain.unrecognised"]
    assert kinds(analyze_crossdomain("just text")) == ["discovery.crossdomain.malformed"]
    for empty in ("", b"", None, "  \n"):
        assert analyze_crossdomain(empty) == []


def test_clientaccesspolicy_signals():
    xml = (
        '<?xml version="1.0" encoding="utf-8"?><access-policy><cross-domain-access><policy>'
        '<allow-from http-request-headers="*"><domain uri="*"/><domain uri="https://app.example.com"/></allow-from>'
        '<grant-to><resource path="/" include-subpaths="true"/></grant-to>'
        "</policy></cross-domain-access></access-policy>"
    )
    signals = analyze_crossdomain(xml)
    wide = by_kind(signals, "discovery.clientaccesspolicy.allow-any-domain")
    assert wide.severity == "low" and wide.detail["resources"] == ["/ include-subpaths=true"]
    assert "discovery.clientaccesspolicy.headers-any" in kinds(signals)
    assert by_kind(signals, "discovery.clientaccesspolicy.domains").detail["count"] == 2


def test_signal_titles_state_observations_not_verdicts():
    files = full_files()
    report = analyze_discovery(files, base_url=BASE, now=NOW)
    assert report.signals
    for signal in report.signals:
        assert signal.severity in SEVERITIES and signal.analyzer == "discovery"
        assert signal.kind.startswith("discovery.")
        lowered = signal.title.lower()
        assert "vulnerab" not in lowered and "exploit" not in lowered


# --- humans.txt ---------------------------------------------------------------------

def test_humans_txt_names_only():
    text = (
        "/* TEAM */\nDeveloper: Jane Doe\nContact: jane [at] example.com\nTwitter: @jane\n"
        "From: Haifa, Israel\nDesigner: Jos\u00e9 \u00c1lvarez\nChef: R2D2 unit 7\nQA: Jean-Luc O'Brien Jr.\n"
        "/* SITE */\nLast update: 2026/11/01\nStandards: HTML5, CSS3\nSoftware: Vim\n"
        "Backend: https://example.com/secret\nDeveloper: Jane Doe\n"
    )
    assert parse_humans_txt(text) == ["Jane Doe", "Jos\u00e9 \u00c1lvarez", "Jean-Luc O'Brien Jr."]
    assert parse_humans_txt("") == [] and parse_humans_txt(None) == []


# --- analyze_discovery ----------------------------------------------------------------

def full_files():
    return {
        "/robots.txt": ROBOTS + "Sitemap: https://static.example.net/sitemap-media.xml.gz\n",
        "/sitemap.xml": URLSET,
        "/sitemap_index.xml": SITEMAP_INDEX.encode("utf-8"),
        "/.well-known/security.txt": SECURITY_TXT,
        "/.well-known/openid-configuration": json.dumps(OIDC),
        "/.well-known/apple-app-site-association": json.dumps({
            "applinks": {"details": [{"appID": "T.com.example.app", "paths": ["/admin/app/*", "/promo", "NOT /x/*", "*"]}]},
        }),
        "/.well-known/assetlinks.json": json.dumps([
            {"relation": ["delegate_permission/common.get_login_creds"],
             "target": {"namespace": "android_app", "package_name": "com.example.app",
                        "sha256_cert_fingerprints": ["AA:BB"]}},
            {"relation": ["delegate_permission/common.handle_all_urls"],
             "target": {"namespace": "web", "site": "https://partner.example.org"}},
        ]),
        "/crossdomain.xml": CROSSDOMAIN,
        "/humans.txt": "Developer: Jane Doe\n",
        "/ads.txt": "ads.example.net, 1234, DIRECT\n",
        "/favicon.ico": b"\x00\x01",
    }


def test_discovery_runs_everything_and_summarises():
    report = analyze_discovery(full_files(), base_url="https://example.com/some/page", now=NOW)
    assert isinstance(report, DiscoveryReport)
    summary = report.summary
    assert report.base_url == summary["base_url"] == "https://example.com/"
    assert summary["note"] == HONOUR_NOTE
    assert summary["program"] == {
        "policy": ["https://example.com/security-policy"],
        "contact": ["mailto:security@example.com", "https://example.com/report"],
    }
    assert summary["files"]["ignored"] == ["/ads.txt"]
    assert summary["files"]["unrecognised"] == ["/favicon.ico"]
    assert len(summary["files"]["analysed"]) == 9
    assert summary["scope"] == {"applied": False, "in_scope": len(report.leads), "out_of_scope": 0,
                                "base_in_scope": None}
    assert report.out_of_scope == []
    assert summary["leads"]["total"] == len(report.leads) > 10
    assert sum(summary["leads"]["by_category"].values()) == len(report.leads)
    assert summary["robots"]["groups"] == 2 and summary["robots"]["crawl_delay_any_agent"] == 5.0
    assert summary["sitemaps"]["urls"] == 3 and summary["sitemaps"]["nested_sitemaps"] == 2
    assert summary["sitemaps"]["hosts"] == {"example.com": 3}
    assert summary["signals"]["total"] == len(report.signals)
    assert set(summary["well_known"]) == {
        "/.well-known/openid-configuration", "/.well-known/apple-app-site-association",
        "/.well-known/assetlinks.json",
    }
    sources = {lead.source for lead in report.leads}
    assert sources == {"robots.txt", "sitemap", "openid-configuration", "apple-app-site-association", "assetlinks"}
    assert isinstance(report.parsed["/robots.txt"], Robots)
    assert isinstance(report.parsed["/sitemap.xml"], Sitemap)
    assert isinstance(report.parsed["/.well-known/security.txt"], SecurityTxt)


def test_discovery_expected_signals_and_pinned_order():
    report = analyze_discovery(full_files(), base_url=BASE, now=NOW)
    found = kinds(report.signals)
    assert found[:2] == ["discovery.security-txt.policy", "discovery.security-txt.contact"]
    assert report.signals[0].location == "/.well-known/security.txt#Policy"
    for kind in (
        "discovery.robots.crawl-delay", "discovery.robots.inventory", "discovery.sitemap.inventory",
        "discovery.oidc.endpoints", "discovery.oidc.registration-endpoint", "discovery.oidc.http-endpoint",
        "discovery.oidc.issuer-host", "discovery.aasa.inventory", "discovery.assetlinks.inventory",
        "discovery.assetlinks.login-creds", "discovery.crossdomain.allow-any-domain", "discovery.humans.names",
    ):
        assert kind in found
    assert "discovery.security-txt.not-supplied" not in found
    ranks = [s.rank for s in report.signals[2:]]
    assert ranks == sorted(ranks, reverse=True)
    assert by_kind(report.signals, "discovery.humans.names").confidence == 0.3


def test_discovery_scope_separates_out_of_scope_leads():
    scope = Scope(include=["example.com"], exclude=[], ports=[443])
    unscoped = analyze_discovery(full_files(), base_url=BASE, now=NOW)
    report = analyze_discovery(full_files(), base_url=BASE, scope=scope, now=NOW)
    assert report.summary["scope"]["applied"] and report.summary["scope"]["base_in_scope"] is True
    assert report.leads and report.out_of_scope
    assert len(report.leads) + len(report.out_of_scope) == len(unscoped.leads)
    assert report.summary["scope"]["out_of_scope"] == len(report.out_of_scope)
    assert report.summary["leads"]["total"] == len(report.leads)
    assert all(scope.allows_url(lead.url) or lead.is_pattern for lead in report.leads)
    assert not any(lead.url.startswith("https://example.com/") for lead in report.out_of_scope)
    outside = {lead.url for lead in report.out_of_scope}
    assert "https://login.example.com/oauth2/token" in outside       # third-party identity provider
    assert "https://static.example.net/sitemap-media.xml.gz" in outside
    assert "https://partner.example.org" in outside
    assert outside.isdisjoint({lead.url for lead in report.leads})
    assert json.loads(dumped(report))["out_of_scope"]


def test_discovery_pattern_leads_are_judged_by_origin():
    files = {"/robots.txt": "User-agent: *\nDisallow: /api/*/keys$\nDisallow: /admin\n"}
    inside = analyze_discovery(files, base_url=BASE, scope=Scope(["example.com"], [], [443]), now=NOW)
    assert [lead.is_pattern for lead in inside.leads] == [False, True] and not inside.out_of_scope
    outside = analyze_discovery(files, base_url=BASE, scope=Scope(["other.example.org"], [], [443]), now=NOW)
    assert outside.leads == [] and len(outside.out_of_scope) == 2
    assert outside.summary["scope"]["base_in_scope"] is False
    wrong_port = analyze_discovery(files, base_url="https://example.com:8443", scope=Scope(["example.com"], [], [443]), now=NOW)
    assert wrong_port.leads == [] and len(wrong_port.out_of_scope) == 2


def test_discovery_scope_object_that_misbehaves_means_out_of_scope():
    class Broken:
        def allows_url(self, url):
            raise ValueError("boom")

    report = analyze_discovery({"/robots.txt": "User-agent: *\nDisallow: /admin\n"}, base_url=BASE, scope=Broken(), now=NOW)
    assert report.leads == [] and len(report.out_of_scope) == 1


def test_discovery_unsafe_xml_and_bad_json_become_signals():
    files = {
        "/sitemap.xml": '<!DOCTYPE urlset [<!ENTITY a "b">]><urlset><url><loc>https://example.com/&a;</loc></url></urlset>',
        "/crossdomain.xml": '<!DOCTYPE x SYSTEM "http://attacker.example/x.dtd"><cross-domain-policy/>',
        "/.well-known/openid-configuration": "<html>not json</html>",
        "/.well-known/assetlinks.json": "{" * 50_000,
        "/robots.txt": "User-agent: *\nDisallow: /admin\n",
    }
    report = analyze_discovery(files, base_url=BASE, now=NOW)
    assert kinds(report.signals).count("discovery.unsafe-xml") == 2
    assert kinds(report.signals).count("discovery.parse-error") == 2
    assert [lead.url for lead in report.leads] == ["https://example.com/admin"]
    assert "/sitemap.xml" not in report.parsed


def test_discovery_handles_odd_file_entries():
    files = {
        "/robots.txt": None,
        "/sitemap.xml": 12,
        "https://example.com/humans.txt": "Developer: Jane Doe\n",
        "security.txt": "Contact: mailto:a@example.com\nExpires: 2027-01-01T00:00:00Z\n",
        "/SITEMAP.TXT": "https://example.com/login\n",
        7: "x",
    }
    report = analyze_discovery(files, base_url=BASE, now=NOW)
    assert {entry["path"] for entry in report.summary["files"]["skipped"]} == {"/robots.txt", "/sitemap.xml"}
    assert report.summary["files"]["unrecognised"] == ["7"]
    assert "discovery.humans.names" in kinds(report.signals)
    assert report.summary["program"]["contact"] == ["mailto:a@example.com"]
    assert [lead.category for lead in report.leads] == ["auth"]


def test_discovery_without_security_txt_says_so():
    report = analyze_discovery({}, base_url=BASE, now=NOW)
    assert kinds(report.signals) == ["discovery.security-txt.not-supplied"]
    assert report.leads == [] and report.summary["program"] == {"policy": [], "contact": []}


def test_discovery_robots_edge_signals_and_canonical_host():
    files = {
        "/robots.txt": "User-agent: *\nDisallow: /\n",
        "/.well-known/security.txt": "Contact: mailto:a@example.com\nExpires: 2027-01-01T00:00:00Z\n"
                                     "Canonical: https://corp.example.org/.well-known/security.txt\n",
    }
    report = analyze_discovery(files, base_url=BASE, now=NOW)
    assert "discovery.robots.disallow-all" in kinds(report.signals)
    assert "discovery.security-txt.canonical-host" in kinds(report.signals)
    html = analyze_discovery({"/robots.txt": "<html><body>404</body></html>"}, base_url=BASE, now=NOW)
    assert "discovery.robots.html-body" in kinds(html.signals)


def test_discovery_argument_validation():
    for bad in ("example.com", "javascript:alert(1)", "https://u:p@example.com/", None, 5):
        with pytest.raises(ValueError):
            analyze_discovery({}, base_url=bad)
    for bad in (None, [("robots.txt", "x")], "robots.txt"):
        with pytest.raises(DiscoveryError):
            analyze_discovery(bad, base_url=BASE)
    with pytest.raises(ValueError):
        analyze_discovery({}, base_url=BASE, now="yesterday")


def test_discovery_output_is_redacted_everywhere():
    files = {
        "/robots.txt": f"User-agent: *\nDisallow: /reset?token={FAKE_TOKEN}\nDisallow: /k/{FAKE_AWS}/\n"
                       f"X-Note: password={FAKE_PASSWORD}\n",
        "/sitemap.xml": "<urlset><url><loc>https://alice:" + FAKE_PASSWORD + "@example.com/admin/export?api_key="
                        + FAKE_TOKEN + "</loc></url><url><loc>https://example.com/login/" + FAKE_JWT
                        + "</loc></url></urlset>",
        "/.well-known/security.txt": f"Contact: https://example.com/report?session={FAKE_TOKEN}\n",
        "/.well-known/openid-configuration": json.dumps({
            "issuer": BASE, "token_endpoint": f"https://example.com/token?client_secret={FAKE_PASSWORD}",
            "client_secret": FAKE_PASSWORD,
        }),
        "/crossdomain.xml": f'<cross-domain-policy><allow-access-from domain="{FAKE_AWS}.example.com"/></cross-domain-policy>',
    }
    report = analyze_discovery(files, base_url=BASE, scope=Scope(["example.com"], [], [443]), now=NOW)
    output = dumped(report) + dumped(report.parsed["/robots.txt"]) + dumped(report.parsed["/sitemap.xml"])
    output += dumped(report.parsed["/.well-known/security.txt"])
    for secret in (FAKE_TOKEN, FAKE_AWS, FAKE_JWT, FAKE_PASSWORD):
        assert secret not in output
    assert "alice:" not in output
    exposed = by_kind(report.signals, "discovery.sitemap.credential-url")
    assert exposed.severity == "low" and "redacted" in exposed.evidence
    # Scope is decided on the real URL, so redaction does not push leads out of scope.
    assert len(report.leads) >= 4 and report.out_of_scope == []


def test_discovery_is_deterministic_and_json_serialisable():
    first = analyze_discovery(full_files(), base_url=BASE, scope=Scope(["example.com"], [], [443]), now=NOW)
    reordered = dict(reversed(list(full_files().items())))
    second = analyze_discovery(reordered, base_url=BASE, scope=Scope(["example.com"], [], [443]), now=NOW)
    assert dumped(first) == dumped(second)
    data = json.loads(dumped(first))
    assert set(data) == {"base_url", "summary", "leads", "out_of_scope", "signals"}
    assert [lead["url"] for lead in data["leads"]] == [lead.url for lead in first.leads]


def test_discovery_file_and_lead_caps(monkeypatch):
    monkeypatch.setattr(rs, "MAX_FILES", 2)
    monkeypatch.setattr(rs, "MAX_LEADS", 3)
    files = {f"/sitemap-{i}.txt": "\n".join(f"https://example.com/admin/{i}/{j}" for j in range(5)) for i in range(4)}
    report = analyze_discovery(files, base_url=BASE, now=NOW)
    assert report.summary["files"]["not_read"] == 2
    assert len(report.leads) == 3 and report.summary["leads"]["capped"]


# --- hostile input and performance ------------------------------------------------------

def test_scrubbing_handles_token_shapes_without_touching_ordinary_text():
    assert rs._scrub("see /blog/a-perfectly-ordinary-long-path-segment.html") == "see /blog/a-perfectly-ordinary-long-path-segment.html"
    assert rs._scrub("page=2&sort=asc") == "page=2&sort=asc"
    assert rs._scrub("/*?sessionid=*") == "/*?sessionid=*"
    for secret in (FAKE_AWS, FAKE_JWT, "gh" + "p_" + "a" * 36, "xox" + "b-" + "1" * 24, "sk_" + "live_" + "a" * 24):
        assert secret not in rs._scrub(f"prefix {secret} suffix")


def test_performance_hostile_robots_one_megabyte():
    chunks = [
        "User-agent: *\n",
        "".join(f"Disallow: /{'a*' * 40}{i}$\n" for i in range(4000)),
        "".join(f"Disallow: /p{i}?token={'eyJ' * 30}&key={'a-' * 40}\n" for i in range(3000)),
        "Disallow: " + "%" * 3000 + "\n",
        "Disallow: /" + "\u00e9" * 3000 + "\n",
    ]
    text = "".join(chunks)
    text += "x" * (1_000_000 - len(text))
    assert len(text) >= 1_000_000
    start = time.perf_counter()
    robots = parse_robots(text)
    leads = robots_leads(robots, base_url=BASE)
    robots.is_allowed("raven", "/" + "a" * 4000)
    robots.is_allowed("raven", "/" + "a*" * 2000 + "$")
    json.dumps(robots.to_dict())
    elapsed = time.perf_counter() - start
    assert leads and robots.rule_count > 7000
    assert elapsed < 2.0, f"took {elapsed:.2f}s"


def test_performance_hostile_discovery_bundle():
    sitemap = "<urlset>" + "".join(
        f"<url><loc>https://h{i % 50}.example.com/a/{i}?k={'eyJ' * 10}</loc><x><y><z/></y></x></url>"
        for i in range(12_000)
    ) + "</urlset>"
    assert len(sitemap) > 1_000_000
    files = {
        "/sitemap.xml": sitemap,
        "/sitemap2.xml": "<urlset>" + "<a>" * 200_000,
        "/sitemap3.txt": "https://example.com/" + "a-" * 500_000,
        "/.well-known/security.txt": ("Contact: " + "a" * 5000 + "\n") * 150 + "-" * 200_000,
        "/crossdomain.xml": "<cross-domain-policy>" + '<allow-access-from domain="*"/>' * 6000,
        "/humans.txt": ("Name: " + "a " * 40 + "\n") * 2000 + "a" * 200_000,
        "/.well-known/apple-app-site-association": json.dumps({
            "applinks": {"details": [{"appID": "T.x", "paths": ["/p" + "*?" * 200] * 3000}]},
        }),
    }
    start = time.perf_counter()
    report = analyze_discovery(files, base_url=BASE, scope=Scope(["example.com"], [], [443]), now=NOW)
    json.dumps(report.to_dict())
    elapsed = time.perf_counter() - start
    assert report.summary["sitemaps"]["urls"] == 12_000
    assert elapsed < 2.0, f"took {elapsed:.2f}s"
