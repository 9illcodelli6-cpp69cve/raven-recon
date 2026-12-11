"""Redirect review: Location resolution, reflection, chains, candidates, method inventory."""
import base64
import json
import time

import pytest

from raven.analyzers.base import Signal
from raven.analyzers.redirects import (
    ANALYZER,
    ChainReport,
    Hop,
    LocationTarget,
    analyze_chain,
    analyze_method_exposure,
    analyze_redirect,
    parse_location,
    redirect_param_candidates,
    registrable_domain,
)

BASE = "https://app.example.com/account/login?x=1"
# Fake values, built from pieces so no credential-shaped literal exists in this file.
SESSION_TOKEN = "tk" + "9f8e7d6c5b4a39281706f5e4d3c2b1a0"
API_KEY = "sk_" "live_" + "a1B2" * 6
PASSWORD = "hunter2" + "-correct-horse"
AUTH_CODE = "SplxlOBeZQQYbYS6WxSbIA"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


JWT = ".".join([
    _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()),
    _b64(json.dumps({"sub": "1234567890", "admin": True}).encode()),
    "c2lnbmF0dXJlLWJ5dGVzLWhlcmU",
])


def _kinds(signals):
    return [s.kind for s in signals]


def _one(signals, kind):
    found = [s for s in signals if s.kind == f"redirects.{kind}"]
    assert len(found) == 1, f"expected exactly one {kind}, got {_kinds(signals)}"
    assert "review candidate" in found[0].title and found[0].severity != "high"
    return found[0]


def _none(signals, kind):
    assert f"redirects.{kind}" not in _kinds(signals), _kinds(signals)


def _dump(obj) -> str:
    if isinstance(obj, list):
        obj = [s.to_dict() if isinstance(s, Signal) else s for s in obj]
    return json.dumps(obj, sort_keys=True, default=str)


def _redirect(location, url=BASE, status=302, body="", **extra):
    headers = {"Location": location}
    headers.update(extra.pop("headers", {}))
    return analyze_redirect(url, status, headers, body, **extra)


# ---------------------------------------------------------------- parse_location

def test_parse_absolute_location():
    t = parse_location(BASE, "https://Other.Example.org:8443/p/a?q=1#frag")
    assert isinstance(t, LocationTarget)
    assert (t.kind, t.scheme, t.host, t.port) == ("absolute", "https", "other.example.org", 8443)
    assert (t.path, t.query, t.fragment) == ("/p/a", "q=1", "frag")
    assert t.url == "https://other.example.org:8443/p/a?q=1#frag"
    assert t.origin == "https://other.example.org:8443"


def test_parse_default_port_is_elided():
    t = parse_location(BASE, "https://app.example.com:443/home")
    assert t.port is None and t.origin == "https://app.example.com"


def test_parse_scheme_relative_takes_request_scheme():
    t = parse_location("http://app.example.com/a", "//cdn.example.net/x")
    assert (t.kind, t.scheme, t.host, t.path) == ("scheme-relative", "http", "cdn.example.net", "/x")


def test_parse_path_absolute_and_relative_with_dot_segments():
    assert parse_location(BASE, "/home").url == "https://app.example.com/home"
    rel = parse_location(BASE, "../settings/./profile?tab=2")
    assert rel.kind == "path-relative"
    assert rel.url == "https://app.example.com/settings/profile?tab=2"
    assert parse_location(BASE, "/a/%2e%2e/b").path == "/b"


def test_parse_query_only_and_fragment_only():
    q = parse_location(BASE, "?step=2")
    assert (q.kind, q.path, q.query) == ("query-only", "/account/login", "step=2")
    f = parse_location(BASE, "#done")
    assert (f.kind, f.path, f.query, f.fragment) == ("fragment-only", "/account/login", "x=1", "done")


@pytest.mark.parametrize("value", [
    "/\\evil.example/x", "\\\\evil.example/x", "\\/evil.example/x",
    "https:\\\\evil.example/x", "https:/\\evil.example/x",
])
def test_parse_backslash_forms_resolve_to_a_host(value):
    t = parse_location(BASE, value)
    assert t.host == "evil.example" and t.path == "/x"
    assert "backslash" in t.quirks


def test_parse_tab_and_newline_are_removed_like_browsers_do():
    t = parse_location(BASE, "/\t/evil.example")
    assert t.kind == "scheme-relative" and t.host == "evil.example"
    assert "tab-or-newline" in t.quirks
    assert parse_location(BASE, "ht\ntps://evil.example/").host == "evil.example"


def test_parse_leading_control_character_is_a_quirk():
    t = parse_location(BASE, "\x0b//evil.example/")
    assert t.host == "evil.example" and "leading-whitespace" in t.quirks


def test_parse_slash_count_quirks():
    extra = parse_location(BASE, "///evil.example/a")
    assert extra.host == "evil.example" and "slash-count" in extra.quirks
    # Same scheme without "//" is a relative reference; another scheme is an authority.
    same = parse_location(BASE, "https:evil.example")
    assert same.kind == "path-relative" and same.host == "app.example.com"
    assert "scheme-without-authority" in same.quirks
    other = parse_location(BASE, "http:evil.example")
    assert (other.kind, other.scheme, other.host) == ("absolute", "http", "evil.example")
    assert "slash-count" in other.quirks
    assert parse_location(BASE, "https:/local/path").url == "https://app.example.com/local/path"


def test_parse_userinfo_host_is_after_the_last_at_sign():
    t = parse_location(BASE, "https://app.example.com:" + PASSWORD + "@evil.example/")
    assert t.host == "evil.example" and t.userinfo and "userinfo" in t.quirks
    assert PASSWORD not in t.display and PASSWORD not in _dump(t.to_dict())
    assert PASSWORD not in repr(t) and PASSWORD not in t.url
    assert t.display == "https://***@evil.example/"


def test_parse_idn_host_is_shown_in_both_forms():
    uni = parse_location(BASE, "https://m\u00fcnchen.example/")
    assert uni.host == "xn--mnchen-3ya.example" and uni.host_display == "m\u00fcnchen.example"
    puny = parse_location(BASE, "https://xn--mnchen-3ya.example/")
    assert puny.host_display == "m\u00fcnchen.example" and "idn-host" in puny.quirks
    assert puny.to_dict()["host"] == "xn--mnchen-3ya.example"


def test_parse_invalid_punycode_is_kept_and_flagged():
    t = parse_location(BASE, "https://xn--999999999.example/")
    assert t.host == "xn--999999999.example" and "invalid-punycode" in t.quirks


def test_parse_percent_encoded_and_fullwidth_hosts_are_normalised():
    pct = parse_location(BASE, "https://%65vil.example/")
    assert pct.host == "evil.example" and "percent-encoded-host" in pct.quirks
    wide = parse_location(BASE, "https://\uff45\uff56\uff49\uff4c\u3002example/")
    assert wide.host == "evil.example" and "unicode-normalised-host" in wide.quirks


@pytest.mark.parametrize("value,expected", [
    ("http://2130706433/", "127.0.0.1"),
    ("http://0x7f.1/", "127.0.0.1"),
    ("http://017700000001/", "127.0.0.1"),
    ("http://127.1/", "127.0.0.1"),
    ("http://10.0.0.1/", "10.0.0.1"),
])
def test_parse_numeric_ipv4_forms(value, expected):
    t = parse_location(BASE, value)
    assert t.host == expected
    assert ("ipv4-shorthand" in t.quirks) == (expected not in value)


def test_parse_ipv6_literal():
    t = parse_location(BASE, "https://[0:0:0:0:0:0:0:1]:8443/x")
    assert (t.host, t.port, t.origin) == ("::1", 8443, "https://[::1]:8443")
    assert parse_location(BASE, "https://[::1%25eth0]/").kind == "unparseable"


@pytest.mark.parametrize("value,reason", [
    ("https://host.example:99999/", "invalid port"),
    ("https://host.example:8a/", "invalid port"),
    ("https://exa mple.com/", "invalid host"),
    ("https:///", "empty host"),
    ("https://[::zz]/", "invalid IPv6 host"),
    ("https://1.2.3.999/", "invalid IPv4 host"),
])
def test_parse_unparseable_values_carry_a_reason(value, reason):
    t = parse_location(BASE, value)
    assert t.kind == "unparseable" and t.reason == reason and not t.is_http


def test_parse_non_http_scheme_hides_script_content():
    t = parse_location(BASE, "javascript:fetch('/api?k=" + API_KEY + "')")
    assert (t.kind, t.scheme) == ("non-http", "javascript")
    assert API_KEY not in t.display and t.display.startswith("javascript:[")
    app = parse_location(BASE, "myapp://callback/path?code=" + AUTH_CODE)
    assert (app.kind, app.scheme, app.host) == ("non-http", "myapp", "callback")
    assert AUTH_CODE not in app.display


def test_parse_empty_and_missing_base():
    assert parse_location(BASE, "").kind == "empty"
    assert parse_location(BASE, " \t ").kind == "empty"
    assert parse_location(BASE, None).kind == "empty"
    no_base = parse_location("not a url", "/home")
    assert no_base.kind == "unparseable" and "request URL" in no_base.reason
    assert parse_location(None, "https://a.example/x").host == "a.example"


def test_parse_never_raises_on_hostile_text():
    samples = [
        "\x00", "\\" * 500, "/" * 9000, "https://" + "@" * 300, "https://[", "https://]:1/",
        "http://%/", "http://%zz%ff/", "://", ":", "a:" * 400, "https://\u202eevil.example/",
        "https://" + "xn--" * 80 + ".example/", "https://a..b/", "https://-.-/", "?" * 300,
        "#" * 300, "\ud800", "https://" + "a" * 300 + ".example/", "https://1.2.3.4.5/",
        "https://0x/", "https://0xffffffffff/", b"\xff\xfe//evil.example".decode("latin-1"),
    ]
    for sample in samples:
        target = parse_location(BASE, sample)
        assert isinstance(target, LocationTarget)
        json.dumps(target.to_dict())
        repr(target)


def test_display_redacts_tokens_in_query_fragment_and_path():
    t = parse_location(BASE, "/reset/" + SESSION_TOKEN * 2 + "?api_key=" + API_KEY + "&lang=en#" + JWT)
    for secret in (SESSION_TOKEN, API_KEY, JWT):
        assert secret not in t.display
        assert secret not in _dump(t.to_dict())
    assert "lang=en" in t.display
    assert API_KEY in t.url        # the resolved URL itself is documented as unredacted


def test_display_redacts_nested_url_values():
    inner = "https://sso.example.org/cb?token=" + SESSION_TOKEN
    t = parse_location(BASE, "/go?next=" + inner.replace("?", "%3F").replace("=", "%3D"))
    assert SESSION_TOKEN not in t.display and "sso.example.org" in t.display


# ---------------------------------------------------------------- registrable_domain

@pytest.mark.parametrize("host,site", [
    ("www.example.com", "example.com"),
    ("a.b.example.co.uk", "example.co.uk"),
    ("shop.example.com.au", "example.com.au"),
    ("tenant.github.io", "tenant.github.io"),
    ("bucket.s3.amazonaws.com", "bucket.s3.amazonaws.com"),
    ("deep.sub.example.gov.zz", "example.gov.zz"),
    ("EXAMPLE.com.", "example.com"),
    ("localhost", "localhost"),
    ("192.168.1.10", "192.168.1.10"),
    ("[::1]", "::1"),
    ("co.uk", "co.uk"),
    ("", ""),
])
def test_registrable_domain_heuristic(host, site):
    assert registrable_domain(host) == site


def test_registrable_domain_accepts_odd_input():
    assert registrable_domain(None) == ""
    assert registrable_domain(12345) == "12345"
    assert registrable_domain(b"a.b.example.org") == "example.org"


# ---------------------------------------------------------------- analyze_redirect: basics

def test_plain_same_origin_redirect_is_quiet():
    assert _redirect("/home") == []
    assert _redirect("https://app.example.com/home") == []


def test_cross_site_redirect_is_noted_with_heuristic_label():
    signals = _redirect("https://partner.example.org/welcome")
    s = _one(signals, "cross-site")
    assert s.severity == "info" and s.analyzer == ANALYZER
    assert s.detail["from_site"] == "example.com" and s.detail["to_site"] == "example.org"
    assert "heuristic" in s.detail["site_method"] and "heuristic" in s.title


def test_same_site_other_origin_is_distinguished():
    signals = _redirect("https://sso.example.com/start")
    s = _one(signals, "cross-origin")
    assert s.detail["relation"] == "same-site"
    _none(signals, "cross-site")
    port = _redirect("https://app.example.com:8443/x")
    assert _one(port, "cross-origin").detail["to_origin"] == "https://app.example.com:8443"


def test_http_to_https_upgrade_on_the_same_host_is_quiet():
    upgrade = analyze_redirect("http://app.example.com/a?b=1", 301,
                               {"Location": "https://app.example.com/a?b=1", "Set-Cookie": "a=b"})
    assert upgrade == []
    moved = analyze_redirect("http://app.example.com/a", 308, {"Location": "https://app.example.com:8443/a"})
    assert _one(moved, "cross-origin").detail["relation"] == "same-site"
    assert "redirects.method-preserved-cross-origin" in _kinds(moved)


def test_https_to_http_downgrade():
    signals = _redirect("http://app.example.com/home")
    s = _one(signals, "https-downgrade")
    assert s.severity == "low" and s.detail["same_host"] is True
    _none(_redirect("https://app.example.com/x", url="http://app.example.com/"), "https-downgrade")


def test_redirect_status_without_location():
    for status in (301, 302, 303, 307, 308):
        s = _one(analyze_redirect(BASE, status, {}), "location-missing")
        assert s.detail["status"] == status and s.severity == "info"
    empty = _one(analyze_redirect(BASE, 302, {"Location": "  "}), "location-missing")
    assert empty.detail["empty_location_header"] is True


def test_non_redirect_statuses_ignore_location():
    assert analyze_redirect(BASE, 201, {"Location": "https://evil.example/r/1"}) == []
    assert analyze_redirect(BASE, 304, {}) == []
    assert analyze_redirect(BASE, 300, {}) == []
    assert analyze_redirect(BASE, 200, {}) == []


def test_multiple_differing_location_headers():
    headers = [("Location", "/a"), ("location", "https://evil.example/b")]
    signals = analyze_redirect(BASE, 302, headers)
    s = _one(signals, "location-multiple")
    assert s.detail["distinct"] == 2 and s.detail["analysed"] == "/a"
    _none(signals, "cross-site")        # only the first value is analysed
    same = analyze_redirect(BASE, 302, [("Location", "/a"), ("Location", "/a")])
    _none(same, "location-multiple")


def test_location_quirks_signal_and_severity():
    cross = _one(_redirect("/\\evil.example/x"), "location-quirks")
    assert cross.severity == "low" and "backslash" in cross.detail["quirks"]
    assert cross.detail["resolved_host"] == "evil.example"
    local = _one(_redirect("https:/local"), "location-quirks")
    assert local.severity == "info" and local.detail["relation"] == "same-origin"


def test_location_with_tab_is_reported_readably():
    s = _one(_redirect("/\t/evil.example"), "location-quirks")
    assert "tab-or-newline" in s.detail["quirks"]
    assert "tab or newline removed" in s.evidence and "\t" not in s.evidence


def test_userinfo_signal_never_shows_the_password():
    signals = _redirect("https://admin:" + PASSWORD + "@evil.example/x")
    s = _one(signals, "location-userinfo")
    assert s.severity == "low" and s.detail["resolved_host"] == "evil.example"
    assert s.detail["has_password"] is True and s.detail["looks_like_host"] is False
    assert PASSWORD not in _dump(signals) and "admin:" not in _dump(signals)
    _none(signals, "location-quirks")
    lookalike = _one(_redirect("https://app.example.com@evil.example/"), "location-userinfo")
    assert lookalike.detail["looks_like_host"] is True and lookalike.detail["has_password"] is False


def test_idn_host_signal_shows_both_forms_and_mixed_script():
    s = _one(_redirect("https://ex\u0430mple.org/"), "location-idn-host")   # Cyrillic "\u0430"
    assert s.detail["host"].startswith("xn--") and s.detail["host_display"] == "ex\u0430mple.org"
    assert s.detail["mixed_script_label"] is True and s.severity == "info"
    plain = _one(_redirect("https://m\u00fcnchen.example/"), "location-idn-host")
    assert plain.detail["mixed_script_label"] is True
    pure = _one(_redirect("https://\u4f8b\u3048.example/"), "location-idn-host")
    assert pure.detail["mixed_script_label"] is False


def test_unparseable_location_is_reported_not_raised():
    s = _one(_redirect("https://exa mple.com:99999999/"), "location-unparsed")
    assert s.detail["reason"] in ("invalid port", "invalid host")


def test_non_http_scheme_signals():
    js = _one(_redirect("javascript:alert(document.domain)"), "non-http-scheme")
    assert js.severity == "low" and "alert" not in _dump([js])
    app = _one(_redirect("com.example.app://cb"), "non-http-scheme")
    assert app.severity == "info" and app.detail["scheme"] == "com.example.app"


def test_request_url_that_is_not_absolute_http():
    signals = analyze_redirect("/relative/only?next=/a", 302, {"Location": "/a"})
    assert "redirects.request-url-unparsed" in _kinds(signals)
    assert "redirects.location-unparsed" in _kinds(signals)
    absolute = analyze_redirect("ftp://files.example/", 302, {"Location": "https://a.example/"})
    assert "redirects.request-url-unparsed" in _kinds(absolute)
    _none(absolute, "cross-site")


# ---------------------------------------------------------------- analyze_redirect: reflection

def test_reflection_of_whole_url_is_the_only_medium():
    signals = analyze_redirect(
        "https://app.example.com/login?next=https://evil.example/landing", 302,
        {"Location": "https://evil.example/landing"})
    s = _one(signals, "reflection-url")
    assert s.severity == "medium" and s.confidence >= 0.9
    assert s.detail["parameter"] == "next" and s.detail["controls"] == "url"
    assert s.detail["source"] == "query" and s.detail["relation"] == "cross-site"
    assert "open redirect review candidate" in s.title
    assert signals[0] is s                      # sorted by review priority


def test_reflection_of_url_with_server_appended_query():
    signals = analyze_redirect(
        "https://app.example.com/sso?service=https://client.example.net/cb", 302,
        {"Location": "https://client.example.net/cb?ticket=" + SESSION_TOKEN})
    s = _one(signals, "reflection-url")
    assert s.detail["parameter"] == "service" and s.severity == "medium"
    assert SESSION_TOKEN not in _dump(signals)


def test_reflection_of_host_only():
    signals = analyze_redirect(
        "https://app.example.com/go?domain=shop.example.org", 302,
        {"Location": "https://shop.example.org/welcome"})
    s = _one(signals, "reflection-host")
    assert s.severity == "medium" and s.detail["controls"] == "host"
    url_host = analyze_redirect(
        "https://app.example.com/go?u=https://shop.example.org/a", 302,
        {"Location": "https://shop.example.org/other"})
    assert _one(url_host, "reflection-host").severity == "medium"


def test_reflection_of_domain_suffix_and_host_label():
    suffix = analyze_redirect(
        "https://app.example.com/go?d=example.org", 302, {"Location": "https://www.example.org/"})
    assert _one(suffix, "reflection-host").confidence == pytest.approx(0.6)
    label = analyze_redirect(
        "https://app.example.com/go?tenant=acme", 302, {"Location": "https://acme.example.com/"})
    s = _one(label, "reflection-subdomain")
    assert s.severity == "low" and "host label" in s.title


def test_reflection_matching_own_host_is_low_confidence_not_medium():
    signals = analyze_redirect(
        "https://app.example.com/go?site=https://app.example.com/", 302,
        {"Location": "https://app.example.com/dashboard"})
    s = _one(signals, "reflection-host")
    assert s.severity == "low" and s.confidence <= 0.3 and "coincidence" in s.detail["note"]


def test_reflection_of_path_is_low():
    signals = analyze_redirect(
        "https://app.example.com/login?next=/billing/invoices", 302,
        {"Location": "/billing/invoices"})
    s = _one(signals, "reflection-path")
    assert s.severity == "low" and "scheme-relative" in s.detail["look_at"]
    prefixed = analyze_redirect(
        "https://app.example.com/login?next=/invoices", 302, {"Location": "/app/invoices"})
    assert _one(prefixed, "reflection-path").confidence == pytest.approx(0.6)
    segment = analyze_redirect(
        "https://app.example.com/login?page=settings", 302, {"Location": "/user/settings"})
    assert _one(segment, "reflection-path").confidence == pytest.approx(0.5)


def test_reflection_of_scheme_relative_value_is_url_control():
    signals = analyze_redirect(
        "https://app.example.com/login?next=//evil.example/p", 302,
        {"Location": "//evil.example/p"})
    assert _one(signals, "reflection-url").severity == "medium"
    backslash = analyze_redirect(
        "https://app.example.com/login?next=/%5Cevil.example", 302,
        {"Location": "/\\evil.example"})
    assert _one(backslash, "reflection-url").detail["target_host"] == "evil.example"


def test_reflection_into_query_is_info():
    signals = analyze_redirect(
        "https://app.example.com/start?campaign=spring-sale", 302,
        {"Location": "/landing?c=spring-sale"})
    s = _one(signals, "reflection-query")
    assert s.severity == "info" and s.detail["controls"] == "query"


def test_reflection_into_fragment_is_info():
    signals = analyze_redirect(
        "https://app.example.com/start?section=pricing-table", 302,
        {"Location": "/landing#pricing-table"})
    s = _one(signals, "reflection-fragment")
    assert s.severity == "info" and s.detail["parameter"] == "section"
    router = analyze_redirect(
        "https://app.example.com/start?section=pricing-table", 302,
        {"Location": "/app#/view?tab=pricing-table"})
    assert _one(router, "reflection-fragment").detail["controls"] == "fragment"


def test_whole_query_carried_is_not_reported_per_parameter():
    signals = analyze_redirect(
        "http://app.example.com/a?campaign=spring-sale&ref=newsletter", 301,
        {"Location": "https://app.example.com/a?campaign=spring-sale&ref=newsletter"})
    assert not [k for k in _kinds(signals) if "reflection" in k]


def test_reflection_of_double_encoded_value():
    signals = analyze_redirect(
        "https://app.example.com/r?to=https%253A%252F%252Fevil.example%252Fx", 302,
        {"Location": "https://evil.example/x"})
    assert _one(signals, "reflection-url").detail["parameter"] == "to"


@pytest.mark.parametrize("body_params", [
    {"return_to": "https://evil.example/after"},
    [("return_to", "https://evil.example/after")],
    {"return_to": ["https://evil.example/after"]},
    "csrf=1&return_to=https%3A%2F%2Fevil.example%2Fafter",
    b"return_to=https%3A%2F%2Fevil.example%2Fafter",
])
def test_reflection_from_request_body_parameters(body_params):
    signals = analyze_redirect(
        "https://app.example.com/session", 303, {"Location": "https://evil.example/after"},
        request_body_params=body_params)
    s = _one(signals, "reflection-url")
    assert s.detail["source"] == "body" and s.detail["parameter"] == "return_to"


def test_short_or_unrelated_values_are_not_reflections():
    signals = analyze_redirect(
        "https://app.example.com/login?a=1&lang=en&x=/", 302,
        {"Location": "https://en.example.org/1/?lang=en"})
    assert not [k for k in _kinds(signals) if "reflection" in k]


def test_reflected_secret_value_is_redacted_everywhere():
    signals = analyze_redirect(
        "https://app.example.com/go?step=1&token=" + SESSION_TOKEN, 302,
        {"Location": "/next?token=" + SESSION_TOKEN})
    s = _one(signals, "reflection-query")
    assert s.detail["parameter"] == "token"
    assert SESSION_TOKEN not in _dump(signals)


def test_reflection_signal_count_is_bounded():
    query = "&".join(f"p{i}=value-number-{i}" for i in range(150))
    signals = analyze_redirect(
        "https://app.example.com/go?" + query, 302,
        {"Location": "/next?" + "&".join(f"q{i}=value-number-{i}" for i in range(150))})
    assert len([k for k in _kinds(signals) if "reflection" in k]) == 20


# ---------------------------------------------------------------- analyze_redirect: body, cookies

def test_small_redirect_stub_body_is_quiet():
    stub = '<html><body>You are being <a href="/dashboard/logout">redirected</a>.</body></html>'
    assert _redirect("/dashboard/logout", body=stub) == []


def test_substantial_body_that_looks_authenticated():
    page = ("<html><nav><a href='/logout'>Sign out</a></nav><h1>Dashboard</h1>"
            + "<tr><td>invoice</td></tr>" * 200 + "</html>")
    s = _one(_redirect("/login", body=page), "body-on-redirect")
    assert s.severity == "low" and s.detail["looks_authenticated"] is True
    assert s.detail["body_size"] == len(page) and s.detail["redirects_to_login"] is True
    assert {"logout-link", "account-ui"} <= set(s.detail["markers"])
    assert "invoice" not in _dump([s])          # body content is never quoted


def test_substantial_body_without_markers_is_info():
    s = _one(_redirect("/elsewhere", body="lorem ipsum " * 200), "body-on-redirect")
    assert s.severity == "info" and s.detail["looks_authenticated"] is False
    assert s.detail["markers"] == []


def test_short_json_body_with_user_data_counts():
    body = json.dumps({"email": "user@example.com", "role": "admin", "id": 7})
    s = _one(_redirect("/login", body=body), "body-on-redirect")
    assert s.detail["looks_authenticated"] is True and "user@example.com" not in _dump([s])


def test_body_as_bytes_reports_bytes_and_content_length():
    body = b"<form>" + b"\xff\xfe" * 2000
    signals = _redirect("/x", body=body, headers={"Content-Length": "4006", "Content-Type": "text/html"})
    s = _one(signals, "body-on-redirect")
    assert s.detail["size_unit"] == "bytes" and s.detail["body_size"] == 4006
    assert s.detail["content_length"] == 4006 and "4006-byte" in s.title


def test_set_cookie_on_cross_site_redirect_lists_names_only():
    cookie_value = "s3ss10n" + SESSION_TOKEN
    signals = _redirect("https://partner.example.org/in", headers={
        "Set-Cookie": ["sid=" + cookie_value + "; Path=/; HttpOnly", "theme=dark"]})
    s = _one(signals, "cross-origin-set-cookie")
    assert s.severity == "low" and s.detail["cookie_names"] == ["sid", "theme"]
    assert cookie_value not in _dump(signals)
    same_site = _redirect("https://sso.example.com/in", headers={"Set-Cookie": "a=b"})
    assert _one(same_site, "cross-origin-set-cookie").severity == "info"
    _none(_redirect("/home", headers={"Set-Cookie": "a=b"}), "cross-origin-set-cookie")


# ---------------------------------------------------------------- analyze_redirect: client side

def test_refresh_header_redirect():
    signals = analyze_redirect(BASE, 200, {"Refresh": "5; url=https://partner.example.org/x"})
    s = _one(signals, "refresh-header")
    assert s.severity == "info" and s.detail["relation"] == "cross-site"
    assert s.detail["target"] == "https://partner.example.org/x"
    assert analyze_redirect(BASE, 200, {"Refresh": "30"}) == []        # plain reload
    quoted = analyze_redirect(BASE, 200, {"Refresh": "0, URL='/next page'"})
    assert _one(quoted, "refresh-header").detail["kind"] == "path-absolute"


def test_meta_refresh_in_body():
    body = '<html><head><META HTTP-EQUIV="Refresh" CONTENT="0; URL=/a?b=1&amp;c=2"></head></html>'
    s = _one(analyze_redirect(BASE, 200, {}, body), "meta-refresh")
    assert s.detail["target"] == "https://app.example.com/a?b=1&c=2" and s.location == "body:meta-refresh"
    unquoted = "<meta http-equiv=refresh content=0;url=https://partner.example.org/>"
    assert _one(analyze_redirect(BASE, 200, {}, unquoted), "meta-refresh").detail["relation"] == "cross-site"
    other_meta = '<meta name="description" content="0; url=/x">'
    assert analyze_redirect(BASE, 200, {}, other_meta) == []


@pytest.mark.parametrize("script", [
    'window.location = "https://partner.example.org/a";',
    "document.location.href='https://partner.example.org/a'",
    'top.location.replace( "https://partner.example.org/a" )',
    "location.assign(`https://partner.example.org/a`)",
])
def test_script_location_literal_targets(script):
    s = _one(analyze_redirect(BASE, 200, {}, "<script>" + script + "</script>"), "script-location")
    assert s.detail["target"] == "https://partner.example.org/a" and s.severity == "info"


@pytest.mark.parametrize("script", [
    'if (location == "https://partner.example.org/a") {}',
    'location.href = "https://partner.example.org/?u=" + user;',
    "location = `https://${host}/a`;",
    'geolocation = "https://partner.example.org/a";',
    'var relocation="https://partner.example.org/a";',
    '{"location": "https://partner.example.org/a"}',
    "location = target;",
])
def test_script_patterns_that_are_not_literal_redirects(script):
    assert analyze_redirect(BASE, 200, {}, "<script>" + script + "</script>") == []


def test_client_side_target_that_repeats_location_is_skipped():
    stub = ('<meta http-equiv="refresh" content="0;url=https://partner.example.org/in">'
            '<script>location.replace("https://partner.example.org/in")</script>')
    signals = _redirect("https://partner.example.org/in", body=stub)
    _none(signals, "meta-refresh")
    _none(signals, "script-location")


def test_reflection_into_client_side_target():
    body = '<script>window.location.href = "https://evil.example/landing";</script>'
    signals = analyze_redirect(
        "https://app.example.com/bounce?url=https://evil.example/landing", 200, {}, body)
    s = _one(signals, "reflection-url")
    assert s.location == "body:script" and s.severity == "medium"
    assert s.detail["observed_in"] == "body:script"


def test_client_side_targets_are_bounded():
    body = "".join(f'<script>location.href="/p{i}"</script>' for i in range(500))
    signals = analyze_redirect(BASE, 200, {}, body)
    assert len(signals) == 10


# ---------------------------------------------------------------- analyze_redirect: credentials, OAuth

def test_token_in_redirect_query_is_reported_and_redacted():
    signals = _redirect("https://files.example.net/dl?access_token=" + SESSION_TOKEN + "&name=report")
    s = _one(signals, "url-credentials")
    assert s.severity == "low" and "Referer" in s.title
    assert s.detail["parameters"][0]["parameter"] == "access_token"
    assert s.detail["parameters"][0]["where"] == "query"
    assert SESSION_TOKEN not in _dump(signals) and "name=report" in s.evidence


def test_api_key_and_password_in_redirect_url_are_redacted():
    signals = _redirect("/next?api_key=" + API_KEY + "&password=" + PASSWORD)
    s = _one(signals, "url-credentials")
    assert [p["parameter"] for p in s.detail["parameters"]] == ["api_key", "password"]
    dumped = _dump(signals)
    assert API_KEY not in dumped and PASSWORD not in dumped


def test_jwt_in_fragment_under_innocuous_name():
    signals = _redirect("https://spa.example.org/#/welcome?t=" + JWT)
    s = _one(signals, "url-credentials")
    assert s.detail["parameters"] == [
        {"parameter": "t", "where": "fragment", "value": s.detail["parameters"][0]["value"],
         "jwt_shaped": True}]
    assert JWT not in _dump(signals)


def test_generic_values_under_token_like_names_are_not_credentials():
    signals = _redirect("/list?next_token=" + SESSION_TOKEN + "&key=home&auth=required&session=new")
    _none(signals, "url-credentials")


def test_oauth_response_is_noted_and_left_to_the_oauth_module():
    signals = analyze_redirect(
        "https://as.example.com/authorize?client_id=web&redirect_uri=https://client.example.org/cb"
        "&state=st-4t3-v4lu3-xyz", 302,
        {"Location": "https://client.example.org/cb?code=" + AUTH_CODE + "&state=st-4t3-v4lu3-xyz"})
    s = _one(signals, "oauth-shaped")
    assert s.severity == "info" and s.detail["role"] == "authorization-response"
    assert "oauth module" in s.title
    _none(signals, "url-credentials")
    _none(signals, "reflection-query")          # the state value is an OAuth matter
    reflected = _one(signals, "reflection-url")
    assert reflected.detail["parameter"] == "redirect_uri" and reflected.detail["oauth_context"] is True
    assert AUTH_CODE not in _dump(signals) and "st-4t3-v4lu3-xyz" not in _dump(signals)


def test_oauth_implicit_fragment_and_authorization_request():
    implicit = _redirect("https://client.example.org/cb#access_token=" + SESSION_TOKEN
                         + "&token_type=bearer&expires_in=3600")
    s = _one(implicit, "oauth-shaped")
    assert s.detail["token_in_fragment"] is True and s.detail["token_in_query"] is False
    _none(implicit, "url-credentials")
    assert SESSION_TOKEN not in _dump(implicit)
    request = _redirect("https://idp.example.net/authorize?client_id=abc&response_type=code"
                        "&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb")
    assert _one(request, "oauth-shaped").detail["role"] == "authorization-request"


def test_client_secret_in_oauth_redirect_is_still_a_credential():
    signals = _redirect("https://client.example.org/cb?code=" + AUTH_CODE + "&state=abcdef123456"
                        "&client_secret=" + API_KEY)
    s = _one(signals, "url-credentials")
    assert [p["parameter"] for p in s.detail["parameters"]] == ["client_secret"]
    assert API_KEY not in _dump(signals)


def test_307_and_308_to_another_origin():
    signals = analyze_redirect(
        "https://app.example.com/api/login", 307, {"Location": "https://auth.example.org/login"},
        request_body_params={"username": "alice", "password": PASSWORD})
    s = _one(signals, "method-preserved-cross-origin")
    assert s.severity == "low" and s.detail["status"] == 307
    assert s.detail["body_parameter_names"] == ["password", "username"]
    assert s.detail["sensitive_body_parameters"] == ["password"]
    assert PASSWORD not in _dump(signals) and "alice" not in _dump(signals)
    same_site = analyze_redirect("https://app.example.com/a", 308, {"Location": "https://api.example.com/a"})
    assert _one(same_site, "method-preserved-cross-origin").severity == "info"
    _none(analyze_redirect("https://app.example.com/a", 308, {"Location": "/b"}),
          "method-preserved-cross-origin")
    _none(_redirect("https://auth.example.org/login", status=302), "method-preserved-cross-origin")


# ---------------------------------------------------------------- analyze_redirect: inputs, contract

def test_header_input_forms_are_equivalent():
    expected = _dump(analyze_redirect(BASE, 302, {"Location": "https://partner.example.org/"}))
    raw_block = "HTTP/1.1 302 Found\r\nServer: x\r\nLOCATION:   https://partner.example.org/\r\n\r\n"
    for headers in (
        [("location", "https://partner.example.org/")],
        (("Location", ["https://partner.example.org/"]),),
        raw_block,
        raw_block.encode(),
    ):
        assert _dump(analyze_redirect(BASE, 302, headers)) == expected
    assert analyze_redirect(BASE, 200, None) == []


def test_unsupported_argument_types_raise_type_error():
    with pytest.raises(TypeError):
        analyze_redirect(BASE, 302, 42)
    with pytest.raises(TypeError):
        analyze_redirect(BASE, 302, {}, request_body_params=42)
    with pytest.raises(TypeError):
        analyze_method_exposure(200, object())


def test_malformed_header_items_and_statuses_are_tolerated():
    headers = [("Location",), "junk", None, ("", "x"), (None, None), ("Location", None),
               ("Location", "/ok"), (b"X-Bytes", b"\xff")]
    assert analyze_redirect(BASE, "302", headers) == []
    for status in (None, True, -1, 99999, "abc", "30x", 3.02, [], "\u0663\u0660\u0662"):
        assert analyze_redirect(BASE, status, {"Location": "https://evil.example/"}) == []


def test_every_title_says_review_candidate_and_only_reflection_is_medium():
    collected = []
    collected += _redirect("https://u:p@evil.example/\t?token=" + SESSION_TOKEN,
                           url="https://app.example.com/?n=https://evil.example/", status=307,
                           body="logout " * 400, headers={"Set-Cookie": "a=b", "Refresh": "0;url=/z"})
    collected += _redirect("http://m\u00fcnchen.example/#id_token=" + JWT)
    collected += _redirect("javascript:1")
    collected += _redirect("https://exa mple/")
    collected += analyze_redirect("nope", 302, {})
    collected += analyze_redirect(BASE, 302, [("Location", "/a"), ("Location", "/b")])
    collected += analyze_redirect(BASE, 200, {}, '<meta http-equiv=refresh content="1;url=/q">'
                                                 '<script>location="/w"</script>')
    collected += analyze_method_exposure(405, {"Allow": "GET, TRACE, PUT, PROPFIND, FOO",
                                               "DAV": "1", "Public": "GET"})
    chain = analyze_chain([Hop("http://a.example/?next=https://evil.example/x", 302, {"Location": "https://a.example/s?token=" + SESSION_TOKEN}),
                           Hop("https://a.example/s?token=" + SESSION_TOKEN, 302, {"Location": "http://evil.example/x?token=" + SESSION_TOKEN}),
                           Hop("http://evil.example/x?token=" + SESSION_TOKEN, 302, {"Location": "http://a.example/?next=https://evil.example/x"})])
    collected += list(chain.signals)
    assert len({s.kind for s in collected}) >= 20
    for s in collected:
        assert isinstance(s, Signal) and s.analyzer == "redirects" and s.kind.startswith("redirects.")
        assert "review candidate" in s.title, s.title
        assert "vulnerable" not in s.title.lower()
        if s.severity == "medium":
            assert s.kind in ("redirects.reflection-url", "redirects.reflection-host")
        assert s.severity in ("info", "low", "medium")
    assert SESSION_TOKEN not in _dump(collected) and JWT not in _dump(collected)


def test_signals_are_sorted_and_deterministic():
    args = ("https://app.example.com/go?next=https://evil.example/x&b=/x", 307,
            [("Set-Cookie", "z=1"), ("Set-Cookie", "a=1"), ("Location", "https://evil.example/x?key=" + API_KEY)],
            "account settings " * 100)
    first = analyze_redirect(*args, request_body_params={"b": "1", "a": "2"})
    second = analyze_redirect(*args, request_body_params={"a": "2", "b": "1"})
    assert _dump(first) == _dump(second)
    ranks = [(-s.rank, -s.confidence) for s in first]
    assert ranks == sorted(ranks) and len(first) >= 5


# ---------------------------------------------------------------- Hop and analyze_chain

def test_hop_derived_fields_and_redacted_dict():
    hop = Hop("https://app.example.com/cb?code=" + AUTH_CODE + "&lang=en&empty=", 302,
              [("Location", "/home?session=" + SESSION_TOKEN), ("Set-Cookie", "sid=" + SESSION_TOKEN)],
              "x" * 10)
    assert hop.request_url_params == (("code", AUTH_CODE), ("lang", "en"), ("empty", ""))
    assert hop.location == "/home?session=" + SESSION_TOKEN
    data = hop.to_dict()
    assert data["status"] == 302 and data["body_chars"] == 10
    assert data["header_names"] == ["location", "set-cookie"]
    assert {"name": "lang", "value": "en"} in data["request_url_params"]
    for text in (_dump(data), repr(hop)):
        assert AUTH_CODE not in text and SESSION_TOKEN not in text
    assert Hop("https://a.example/").request_url_params == ()
    assert Hop("https://a.example/", headers=42).location == ""


def test_hop_from_exchange_reads_the_response_side():
    from raven.importers.base import ImportedRequest

    exchange = ImportedRequest(
        method="POST", url="https://app.example.com/login?next=/home",
        headers={"Cookie": "sid=" + SESSION_TOKEN}, body="user=a",
        response_status=302, response_headers={"Location": "/home"}, response_body="moved")
    hop = Hop.from_exchange(exchange)
    assert (hop.url, hop.status, hop.location, hop.body) == (exchange.url, 302, "/home", "moved")
    assert hop.request_url_params == (("next", "/home"),)
    bare = Hop.from_exchange(ImportedRequest(method="GET", url="https://app.example.com/"))
    assert (bare.status, bare.location, bare.body) == (0, "", "")
    assert Hop.from_exchange(object()).url == ""
    assert analyze_chain([hop, bare]).length == 2


def _simple_chain():
    return [
        Hop("http://example.com/start?ref=newsletter-42", 301,
            {"Location": "https://example.com/start?ref=newsletter-42"}),
        Hop("https://example.com/start?ref=newsletter-42", 302,
            {"Location": "https://www.example.com/home?ref=newsletter-42",
             "Strict-Transport-Security": "max-age=31536000; includeSubDomains"}),
        Hop("https://www.example.com/home?ref=newsletter-42", 200, {}),
    ]


def test_chain_basic_report():
    report = analyze_chain(_simple_chain())
    assert isinstance(report, ChainReport)
    assert (report.length, report.redirect_count) == (3, 2)
    assert report.final_url == "https://www.example.com/home?ref=newsletter-42"
    assert (report.final_status, report.final_captured) == (200, True)
    assert not report.loop and report.loop_at is None
    assert report.downgrades == () and report.gaps == () and report.third_party_entries == ()
    assert [h["via"] for h in report.hops] == ["location", "location", ""]
    assert [h["scheme"] for h in report.hops] == ["http", "https", "https"]
    assert report.hsts == {"hop": 1, "present": True, "max_age": 31536000,
                           "include_subdomains": True, "preload": False, "effective": True}
    assert _kinds(report.signals) == []
    json.dumps(report.to_dict())


def test_chain_carried_parameters():
    report = analyze_chain(_simple_chain())
    carried = report.carried_params[0]
    assert carried["name"] == "ref" and carried["hops"] == [0, 1, 2]
    assert carried["value"] == "newsletter-42" and carried["reaches_third_party"] is False


def test_chain_hsts_missing_is_low_when_chain_starts_on_http():
    hops = _simple_chain()
    hops[1] = Hop(hops[1].url, 302, {"Location": hops[1].location})
    report = analyze_chain(hops)
    s = _one(report.signals, "chain-hsts-missing")
    assert s.severity == "low" and report.hsts["present"] is False
    https_only = analyze_chain([Hop("https://example.com/a", 302, {"Location": "/b"}),
                                Hop("https://example.com/b", 200, {})])
    assert _one(https_only.signals, "chain-hsts-missing").severity == "info"
    zero = analyze_chain([Hop("https://example.com/a", 200, {"Strict-Transport-Security": "max-age=0"})])
    assert zero.hsts["present"] is True and zero.hsts["effective"] is False
    assert analyze_chain([Hop("http://example.com/a", 200, {})]).hsts is None


def test_chain_loop_detection():
    report = analyze_chain([
        Hop("https://example.com/a", 302, {"Location": "/b"}),
        Hop("https://example.com/b", 302, {"Location": "/a"}),
        Hop("https://example.com/a", 302, {"Location": "/b"}),
    ])
    assert report.loop and report.loop_at == 2
    assert _one(report.signals, "chain-loop").detail["first_seen_at"] == 0
    via_location = analyze_chain([
        Hop("https://example.com/a", 302, {"Location": "/b"}),
        Hop("https://example.com/b", 302, {"Location": "/a#again"}),
    ])
    assert via_location.loop and via_location.loop_at == 2 and not via_location.final_captured


def test_chain_downgrade_anywhere_in_the_chain():
    report = analyze_chain([
        Hop("https://example.com/a", 302, {"Location": "https://example.com/b"}),
        Hop("https://example.com/b", 302, {"Location": "http://legacy.example.com/c"}),
        Hop("http://legacy.example.com/c", 200, {}),
    ])
    assert len(report.downgrades) == 1
    assert report.downgrades[0]["at"] == 1 and report.downgrades[0]["same_host"] is False
    assert _one(report.signals, "chain-downgrade").severity == "low"


def test_chain_third_party_entry_and_uncaptured_final_destination():
    report = analyze_chain([
        Hop("https://example.com/out", 302, {"Location": "https://tracker.example.net/c?id=1"}),
        Hop("https://tracker.example.net/c?id=1", 302, {"Location": "https://shop.example.org/landing"}),
    ])
    assert report.final_url == "https://shop.example.org/landing"
    assert report.final_status is None and report.final_captured is False
    assert [(e["hop"], e["site"], e["introduced_by"], e["captured"])
            for e in report.third_party_entries] == [
        (1, "example.net", 0, True), (2, "example.org", 1, False)]
    assert len([s for s in report.signals if s.kind == "redirects.chain-third-party"]) == 2
    assert "heuristic" in report.to_dict()["site_method"]


def test_chain_credential_parameter_carried_to_third_party_is_redacted():
    hops = [
        Hop("https://example.com/sso?token=" + SESSION_TOKEN, 302,
            {"Location": "https://partner.example.org/in?auth_token=" + SESSION_TOKEN}),
        Hop("https://partner.example.org/in?auth_token=" + SESSION_TOKEN, 200, {}),
    ]
    report = analyze_chain(hops)
    carried = report.carried_params[0]
    assert carried["names"] == ["auth_token", "token"] and carried["renamed"] is True
    assert carried["sensitive"] and carried["reaches_third_party"]
    s = _one(report.signals, "chain-param-to-third-party")
    assert s.severity == "low"
    assert SESSION_TOKEN not in _dump(report.to_dict())


def test_chain_gap_when_hops_do_not_connect():
    report = analyze_chain([
        Hop("https://example.com/a", 302, {"Location": "/b"}),
        Hop("https://example.com/zzz", 200, {}),
    ])
    assert report.gaps == (0,)
    s = _one(report.signals, "chain-gap")
    assert s.detail["expected"] == "https://example.com/b"


def test_chain_follows_meta_refresh_and_refresh_header_hops():
    report = analyze_chain([
        Hop("https://example.com/a", 200, {}, '<meta http-equiv="refresh" content="0;url=/b">'),
        Hop("https://example.com/b", 200, {"Refresh": "0; url=/c"}),
        Hop("https://example.com/c", 200, {}, "<script>var x = 1;</script>"),
    ])
    assert [h["via"] for h in report.hops] == ["meta-refresh", "refresh-header", ""]
    assert report.redirect_count == 2 and report.gaps == () and report.final_captured


def test_chain_long_and_truncated():
    hops = [Hop(f"https://example.com/p{i}", 302, {"Location": f"/p{i + 1}"}) for i in range(60)]
    report = analyze_chain(hops)
    assert report.truncated and report.length == 50
    s = _one(report.signals, "chain-long")
    assert s.detail["redirect_count"] == 50 and s.detail["exceeds_browser_limit"] is True
    short = analyze_chain(hops[:3])
    assert not short.truncated and "redirects.chain-long" not in _kinds(short.signals)


def test_chain_destination_supplied_by_first_request_parameter():
    report = analyze_chain([
        Hop("https://example.com/login?next=https://evil.example/landing", 302,
            {"Location": "/sso?return=abc"}),
        Hop("https://example.com/sso?return=abc", 302, {"Location": "https://evil.example/landing"}),
        Hop("https://evil.example/landing", 200, {}),
    ])
    s = _one(report.signals, "reflection-url")
    assert s.severity == "medium" and s.location == "chain destination"
    assert s.detail["parameter"] == "next"
    single = analyze_chain([
        Hop("https://example.com/login?next=https://evil.example/landing", 302,
            {"Location": "https://evil.example/landing"})])
    assert "redirects.reflection-url" not in _kinds(single.signals)   # per-hop analysis owns it


def test_chain_accepts_mappings_and_sequences_and_skips_junk():
    report = analyze_chain([
        {"url": "https://example.com/a", "status": 302, "headers": {"Location": "/b"}},
        ("https://example.com/b", 200, {}),
        None, 42, {"status": 200}, ("only-one",), "https://example.com/c",
    ])
    assert report.length == 2 and report.final_url == "https://example.com/b"
    odd = analyze_chain([Hop(None, None, 42, None), Hop("::::", "x", [("a",)], b"\xff")])
    assert odd.length == 2 and odd.final_status == 0
    json.dumps(odd.to_dict())


def test_chain_empty_and_wrong_types():
    empty = analyze_chain([])
    assert (empty.length, empty.final_url, empty.hsts, empty.signals) == (0, "", None, ())
    assert empty.to_dict()["hops"] == []
    for bad in (None, "https://example.com/", 42, {"url": "x"}, Hop("https://example.com/")):
        with pytest.raises(TypeError):
            analyze_chain(bad)


# ---------------------------------------------------------------- redirect_param_candidates

SEEN_URLS = [
    "https://app.example.com/login?next=/dashboard&lang=en",
    "https://app.example.com/login?next=/settings&lang=de",
    "https://app.example.com/out?u=https://partner.example.org/promo",
    "https://app.example.com/search?q=shoes&page=2",
    "https://as.example.com/oauth/authorize?client_id=web&redirect_uri=https://app.example.com/cb",
    "https://app.example.com/view?doc=/files/a.pdf",
    "https://app.example.com/profile?returnUrl=",
    "https://app.example.com/spa#/login?continue=/inbox",
]


def test_candidates_are_found_by_name_and_value():
    found = redirect_param_candidates(SEEN_URLS)
    by_name = {c["parameter"]: c for c in found}
    assert set(by_name) == {"next", "u", "redirect_uri", "doc", "returnUrl", "continue"}
    assert by_name["next"]["name_match"] == "strong" and by_name["next"]["value_kind"] == "path"
    assert by_name["u"]["value_kind"] == "absolute-url" and by_name["u"]["name_match"] == "weak"
    assert by_name["u"]["value_host"] == "partner.example.org"
    assert by_name["u"]["value_same_site"] is False
    assert by_name["doc"]["name_match"] == "none" and by_name["returnUrl"]["value_kind"] == "empty"
    assert by_name["redirect_uri"]["value_same_site"] is True


def test_candidates_are_ranked_and_aggregated():
    found = redirect_param_candidates(SEEN_URLS)
    assert [c["rank"] for c in found] == list(range(1, len(found) + 1))
    scores = [c["score"] for c in found]
    assert scores == sorted(scores, reverse=True) and scores[0] == 100
    assert found[0]["parameter"] == "redirect_uri" and found[-1]["parameter"] == "doc"
    nxt = next(c for c in found if c["parameter"] == "next")
    assert nxt["occurrences"] == 2 and nxt["host"] == "app.example.com" and nxt["path"] == "/login"
    assert any("login" in reason for reason in nxt["reasons"])
    assert redirect_param_candidates(SEEN_URLS + SEEN_URLS) == found      # same URL counted once


def test_candidates_describe_the_manual_check_without_test_values():
    found = redirect_param_candidates(SEEN_URLS)
    by_name = {c["parameter"]: c for c in found}
    assert "Repeater" in by_name["u"]["manual_check"]
    assert "Repeater" in by_name["next"]["manual_check"]
    assert "oauth module" in by_name["redirect_uri"]["manual_check"]
    assert by_name["redirect_uri"]["oauth_related"] is True
    assert by_name["continue"]["where"] == "fragment"
    assert "fragment" in by_name["continue"]["manual_check"]
    inputs = " ".join(SEEN_URLS)
    for c in found:
        text = c["manual_check"]
        assert "://" not in text and "%" not in text and "\\" not in text
        # Examples only ever echo what was captured.
        assert c["example_value"] in inputs


@pytest.mark.parametrize("value,kind", [
    ("https://a.example/x", "absolute-url"),
    ("HTTP://a.example", "absolute-url"),
    ("//a.example/x", "scheme-relative"),
    ("/%5Ca.example", "scheme-relative"),
    ("https%253A%252F%252Fa.example", "encoded-url"),
    (base64.b64encode(b"https://a.example/landing").decode(), "base64-url"),
    ("/local/path", "path"),
    ("a.example/path", "host-like"),
    ("index.html", "other"),
    ("hello", "other"),
])
def test_candidate_value_kinds(value, kind):
    quoted = value.replace("+", "%2B").replace("=", "%3D")
    found = redirect_param_candidates(["https://app.example.com/r?target=" + quoted])
    assert len(found) == 1 and found[0]["value_kind"] == kind


def test_candidates_skip_ordinary_parameters_and_bad_items():
    urls = ["https://app.example.com/s?q=shoes&id=42&file=index.html&site=en&token=abc",
            None, 42, b"https://app.example.com/b?goto=/x", "not a url", "", "mailto:a@b.example",
            "/relative/login?return_to=/home", "//host.example/x?next=/a"]
    found = redirect_param_candidates(urls)
    assert sorted((c["host"], c["parameter"]) for c in found) == [
        ("", "return_to"), ("app.example.com", "goto")]
    assert redirect_param_candidates(None) == [] and redirect_param_candidates([]) == []
    for bad in ("https://app.example.com/?next=/a", b"x", 42):
        with pytest.raises(TypeError):
            redirect_param_candidates(bad)


def test_candidates_redact_secrets_in_examples():
    url = ("https://app.example.com/reset/" + SESSION_TOKEN * 2 + "?next=https://app.example.com/cb%3Ftoken%3D"
           + SESSION_TOKEN + "&api_key=" + API_KEY + "&callback=" + JWT)
    found = redirect_param_candidates([url])
    assert {c["parameter"] for c in found} == {"next", "callback"}
    dumped = _dump(found)
    for secret in (SESSION_TOKEN, API_KEY, JWT):
        assert secret not in dumped


def test_candidates_are_bounded_and_deterministic():
    urls = [f"https://app{i}.example.com/login?next=/p{i}" for i in range(700)]
    found = redirect_param_candidates(urls)
    assert len(found) == 500
    assert redirect_param_candidates(reversed(urls)) == found
    wide = redirect_param_candidates(
        ["https://app.example.com/?" + "&".join(f"next{i}=/a" for i in range(1000))])
    assert len(wide) == 200


# ---------------------------------------------------------------- analyze_method_exposure

def test_method_inventory_from_options_response():
    signals = analyze_method_exposure(200, {
        "Allow": "OPTIONS, GET, HEAD, POST, PUT, DELETE, TRACE, PROPFIND, MKCOL, COPY, MOVE",
        "DAV": "1, 2", "Public": "OPTIONS, TRACE, GET, HEAD, POST",
        "Access-Control-Allow-Methods": "GET, PATCH"})
    kinds = _kinds(signals)
    assert kinds[0] == "redirects.method-trace"
    assert set(kinds) == {"redirects.method-trace", "redirects.method-write", "redirects.method-webdav",
                          "redirects.method-dav-header", "redirects.method-public-header"}
    trace = _one(signals, "method-trace")
    assert trace.severity == "low" and trace.detail["sources"] == {"allow": ["TRACE"], "public": ["TRACE"]}
    write = _one(signals, "method-write")
    assert write.detail["methods"] == ["DELETE", "PATCH", "PUT"]
    assert write.detail["sources"]["access-control-allow-methods"] == ["PATCH"]
    assert _one(signals, "method-webdav").detail["methods"] == ["COPY", "MKCOL", "MOVE", "PROPFIND"]
    assert _one(signals, "method-dav-header").detail["compliance_classes"] == "1, 2"
    for s in signals:
        assert s.severity in ("info", "low") and "inventory" in s.title
        if "sources" in s.detail:
            assert "acceptance was not observed" in s.detail["note"]


def test_method_inventory_from_405_and_plain_responses():
    s = _one(analyze_method_exposure(405, [("allow", "get, head, put")]), "method-write")
    assert s.detail["status"] == 405 and s.detail["methods"] == ["PUT"] and s.severity == "info"
    assert analyze_method_exposure(200, {"Allow": "GET, HEAD, POST, OPTIONS"}) == []
    assert analyze_method_exposure(200, {}) == [] and analyze_method_exposure(None, None) == []


def test_method_inventory_unusual_and_invalid_tokens():
    signals = analyze_method_exposure(200, {"Allow": "GET, DEBUG, CONNECT, <script>, *, " + "A" * 200 + ", ,"})
    s = _one(signals, "method-unusual")
    assert s.detail["methods"] == ["CONNECT", "DEBUG"] and len(signals) == 1
    assert "<script>" not in _dump(signals)


def test_method_inventory_is_deterministic_and_bounded():
    a = analyze_method_exposure(200, {"Allow": "PUT, DELETE, TRACE", "Public": "TRACK"})
    b = analyze_method_exposure(200, [("public", "TRACK"), ("ALLOW", "TRACE,DELETE,PUT")])
    assert _dump(a) == _dump(b)
    many = analyze_method_exposure(200, {"Allow": ", ".join(f"M{i}" for i in range(5000))})
    assert len(_one(many, "method-unusual").detail["methods"]) == 64


# ---------------------------------------------------------------- performance guards

def test_hostile_megabyte_inputs_complete_quickly():
    mb = 1_000_000
    cases = [
        ("https://a.example/?n=" + "A" * mb, {"Location": "//" + "a" * mb}, "<meta " * (mb // 6)),
        ("https://a.example/?n=/x", {"Location": "/" * mb}, "location=" * (mb // 9)),
        ("https://a.example/?" + "a=%41&" * 150_000,
         {"Location": "https://" + "%41" * 3000 + "/?" + "&" * mb}, "location.href = '" * (mb // 17)),
        ("https://a.example/?n=" + "@" * 5000, {"Location": "https://" + "@" * mb + "x.example/"},
         ("<meta http-equiv=refresh content=" + " " * 3000) * 300),
        ("https://a.example/", {"Location": "https://" + "xn--" * 2000 + ".example/" + "/../" * 2000,
                                "Refresh": "0;" + " " * 8000 + "url=" + "'" * 8000}, b"\xff" * mb),
        ("https://a.example/?" + "\\" * mb, {"Location": "\\" * mb + "?" + "=&" * mb},
         "<script>" + "location.replace(\"" * (mb // 18)),
    ]
    started = time.perf_counter()
    for url, headers, body in cases:
        for status in (302, 200):
            signals = analyze_redirect(url, status, headers, body, request_body_params="b=" + "%" * mb)
            assert all(len(s.evidence) <= 300 for s in signals)
            assert len(_dump(signals)) < 200_000
    assert time.perf_counter() - started < 2.0


def test_hostile_chain_candidates_and_methods_complete_quickly():
    mb = 1_000_000
    started = time.perf_counter()
    hop = Hop("https://a.example/?" + "a=b&" * 2000, 302, {"Location": "/" + "x" * mb},
              "location='" * 100_000)
    assert analyze_chain([hop] * 200).length == 50
    urls = ["https://a.example/p%d?next=%s&u=%s" % (i, "a." * 300 + "com", "QUJD" * 200)
            for i in range(1500)]
    assert len(redirect_param_candidates(urls)) == 500
    assert len(analyze_method_exposure(200, {"Allow": "," * mb, "Public": "A" * mb, "DAV": "1" * mb})) == 2
    assert registrable_domain("a." * mb) == "a.a"
    assert time.perf_counter() - started < 2.0
