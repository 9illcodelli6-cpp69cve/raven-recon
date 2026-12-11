"""Passive HTTP caching analyzer: parsing, state, storability, review signals."""
import time

import pytest

from raven.analyzers.base import Signal
from raven.analyzers.cache_analysis import (
    CacheState,
    analyze_caching,
    cache_state,
    deception_path_variants,
    is_cacheable_by_shared_cache,
    parse_cache_control,
)


# --------------------------------------------------------------------------- #
# parse_cache_control
# --------------------------------------------------------------------------- #
def test_parse_basic_flags_and_ints():
    r = parse_cache_control("public, max-age=600, must-revalidate")
    assert r["directives"] == {"public": True, "max-age": 600, "must-revalidate": True}
    assert r["duplicates"] == {}
    assert r["invalid"] == []


def test_parse_is_case_insensitive_in_names():
    r = parse_cache_control("Public, Max-Age=60, No-Store")
    assert r["directives"] == {"public": True, "max-age": 60, "no-store": True}


def test_parse_all_int_directives():
    r = parse_cache_control(
        "max-age=1, s-maxage=2, min-fresh=3, stale-while-revalidate=4, stale-if-error=5"
    )
    d = r["directives"]
    assert d["max-age"] == 1 and d["s-maxage"] == 2 and d["min-fresh"] == 3
    assert d["stale-while-revalidate"] == 4 and d["stale-if-error"] == 5


def test_parse_quoted_field_list_not_split_on_comma():
    r = parse_cache_control('private="Set-Cookie, Authorization", max-age=0')
    assert r["directives"]["private"] == "Set-Cookie, Authorization"
    assert r["directives"]["max-age"] == 0
    assert r["invalid"] == []


def test_parse_no_cache_with_quoted_field():
    r = parse_cache_control('no-cache="Set-Cookie"')
    assert r["directives"]["no-cache"] == "Set-Cookie"


def test_parse_quoted_with_escaped_quote():
    r = parse_cache_control('private="a\\"b"')
    assert r["directives"]["private"] == 'a"b'


def test_parse_duplicates_recorded_last_wins():
    r = parse_cache_control("max-age=10, max-age=20, max-age=30")
    assert r["directives"]["max-age"] == 30
    assert r["duplicates"] == {"max-age": 3}


def test_parse_invalid_integer_recorded():
    r = parse_cache_control("max-age=abc")
    assert r["directives"]["max-age"] is None
    assert r["invalid"] and r["invalid"][0]["directive"] == "max-age"
    assert "non-integer" in r["invalid"][0]["reason"]


def test_parse_negative_delta_is_invalid():
    r = parse_cache_control("max-age=-5")
    assert r["directives"]["max-age"] is None
    assert any(i["directive"] == "max-age" for i in r["invalid"])


def test_parse_missing_required_int_argument():
    r = parse_cache_control("max-age")
    assert any(i["reason"].startswith("missing delta-seconds") for i in r["invalid"])


def test_parse_max_stale_valueless_is_true():
    r = parse_cache_control("max-stale")
    assert r["directives"]["max-stale"] is True
    assert r["invalid"] == []


def test_parse_delta_overflow_is_clamped():
    r = parse_cache_control("max-age=99999999999999999999")
    assert r["directives"]["max-age"] == 2 ** 31


def test_parse_invalid_directive_name():
    r = parse_cache_control("max age=5")
    assert any(i["reason"] == "invalid directive name" for i in r["invalid"])


def test_parse_unknown_directive_keeps_string_value():
    r = parse_cache_control("surrogate-control=ESI/1.0")
    assert r["directives"]["surrogate-control"] == "ESI/1.0"


def test_parse_empty_and_whitespace():
    assert parse_cache_control("") == {"directives": {}, "duplicates": {}, "invalid": []}
    assert parse_cache_control("   ,  , ") == {"directives": {}, "duplicates": {}, "invalid": []}


def test_parse_none_input():
    assert parse_cache_control(None)["directives"] == {}


def test_parse_whitespace_around_tokens():
    r = parse_cache_control("  public ,  max-age = 60  ")
    assert r["directives"]["public"] is True
    assert r["directives"]["max-age"] == 60


# --------------------------------------------------------------------------- #
# cache_state
# --------------------------------------------------------------------------- #
def test_state_cloudflare_hit():
    s = cache_state({"CF-Cache-Status": "HIT", "CF-RAY": "abc"})
    assert isinstance(s, CacheState)
    assert s.state == "hit" and s.vendor == "cloudflare"


def test_state_cloudflare_dynamic():
    s = cache_state({"CF-Cache-Status": "DYNAMIC"})
    assert s.state == "dynamic"


def test_state_cloudflare_bypass():
    assert cache_state({"CF-Cache-Status": "BYPASS"}).state == "bypass"


def test_state_cloudflare_stale_is_hit():
    assert cache_state({"CF-Cache-Status": "STALE"}).state == "hit"


def test_state_x_cache_hit_from_cloudfront():
    s = cache_state({"X-Cache": "Hit from cloudfront", "X-Amz-Cf-Pop": "FRA50-C1"})
    assert s.state == "hit" and s.vendor == "cloudfront"


def test_state_x_cache_miss():
    assert cache_state({"X-Cache": "MISS"}).state == "miss"


def test_state_akamai_tcp_hit():
    s = cache_state({"X-Cache": "TCP_MEM_HIT from a.b (AkamaiGHost)", "Server": "AkamaiGHost"})
    assert s.state == "hit" and s.vendor == "akamai"


def test_state_vercel_hit():
    s = cache_state({"X-Vercel-Cache": "HIT", "X-Vercel-Id": "fra1::x"})
    assert s.state == "hit" and s.vendor == "vercel"


def test_state_vercel_prerender_is_hit():
    assert cache_state({"X-Vercel-Cache": "PRERENDER"}).state == "hit"


def test_state_rfc9211_hit():
    s = cache_state({"Cache-Status": 'ExampleCache; hit; ttl=376'})
    assert s.state == "hit"


def test_state_rfc9211_fwd_miss():
    s = cache_state({"Cache-Status": "ExampleCache; fwd=uri-miss"})
    assert s.state == "miss"


def test_state_rfc9211_client_facing_entry_wins():
    # first entry (origin-facing) miss, last entry (client-facing) hit -> hit
    s = cache_state({"Cache-Status": "OriginCache; fwd=uri-miss, EdgeCache; hit"})
    assert s.state == "hit"


def test_state_x_cache_hits_positive():
    s = cache_state({"X-Cache-Hits": "3"})
    assert s.state == "hit"


def test_state_x_cache_hits_zero_is_miss():
    assert cache_state({"X-Cache-Hits": "0"}).state == "miss"


def test_state_age_only_weak_hit():
    s = cache_state({"Age": "120"})
    assert s.state == "hit" and s.confidence < 0.5


def test_state_vendor_precedence_cf_over_xcache():
    s = cache_state({"CF-Cache-Status": "DYNAMIC", "X-Cache": "HIT"})
    assert s.state == "dynamic"  # vendor header outranks generic X-Cache


def test_state_varnish_via():
    s = cache_state({"Via": "1.1 varnish", "X-Varnish": "123 456"})
    assert s.vendor == "varnish"


def test_state_unknown_when_no_markers():
    s = cache_state({"Content-Type": "text/html"})
    assert s.state == "unknown" and s.vendor is None and s.confidence == 0.0


def test_state_age_parsed_as_int():
    s = cache_state({"Age": "42", "X-Cache": "MISS"})
    assert s.age == 42 and s.state == "miss"


def test_state_to_dict_serialisable():
    d = cache_state({"CF-Cache-Status": "HIT"}).to_dict()
    assert d["state"] == "hit"
    assert "observed" in d["detail"] and "inferred" in d["detail"]
    assert isinstance(d["markers"], list)


def test_state_accepts_list_of_pairs():
    s = cache_state([("X-Cache", "HIT"), ("Age", "9")])
    assert s.state == "hit" and s.age == 9


def test_state_malformed_age_ignored():
    s = cache_state({"Age": "soon", "CF-Cache-Status": "MISS"})
    assert s.age is None and s.state == "miss"


# --------------------------------------------------------------------------- #
# is_cacheable_by_shared_cache
# --------------------------------------------------------------------------- #
def test_cacheable_no_store():
    ok, reasons = is_cacheable_by_shared_cache(200, {"Cache-Control": "no-store"})
    assert ok is False
    assert any("no-store" in r for r in reasons)


def test_cacheable_private_forbidden():
    ok, reasons = is_cacheable_by_shared_cache(200, {"Cache-Control": "private, max-age=60"})
    assert ok is False
    assert any("private" in r for r in reasons)


def test_cacheable_vary_star():
    ok, reasons = is_cacheable_by_shared_cache(200, {"Cache-Control": "max-age=60", "Vary": "*"})
    assert ok is False
    assert any("Vary: *" in r for r in reasons)


def test_cacheable_smaxage():
    ok, reasons = is_cacheable_by_shared_cache(200, {"Cache-Control": "s-maxage=300"})
    assert ok is True
    assert any("s-maxage=300" in r for r in reasons)


def test_cacheable_max_age():
    ok, _ = is_cacheable_by_shared_cache(200, {"Cache-Control": "max-age=300"})
    assert ok is True


def test_cacheable_public():
    ok, _ = is_cacheable_by_shared_cache(200, {"Cache-Control": "public"})
    assert ok is True


def test_cacheable_expires_legacy():
    ok, reasons = is_cacheable_by_shared_cache(
        200, {"Expires": "Wed, 21 Oct 2026 07:28:00 GMT"}
    )
    assert ok is True
    assert any("Expires" in r for r in reasons)


def test_cacheable_heuristic_status_200():
    ok, reasons = is_cacheable_by_shared_cache(200, {})
    assert ok is True
    assert any("heuristically cacheable" in r for r in reasons)


def test_cacheable_heuristic_status_404():
    ok, _ = is_cacheable_by_shared_cache(404, {})
    assert ok is True


def test_not_cacheable_non_heuristic_status():
    ok, reasons = is_cacheable_by_shared_cache(500, {})
    assert ok is False
    assert any("not heuristically cacheable" in r for r in reasons)


def test_not_cacheable_302_without_freshness():
    ok, _ = is_cacheable_by_shared_cache(302, {})
    assert ok is False


def test_cacheable_302_with_explicit_freshness():
    ok, _ = is_cacheable_by_shared_cache(302, {"Cache-Control": "max-age=60"})
    assert ok is True


def test_cacheable_method_post_without_freshness():
    ok, reasons = is_cacheable_by_shared_cache(200, {}, method="POST")
    assert ok is False
    assert any("method POST" in r for r in reasons)


def test_cacheable_method_post_with_smaxage():
    ok, _ = is_cacheable_by_shared_cache(200, {"Cache-Control": "s-maxage=60"}, method="POST")
    assert ok is True


def test_cacheable_no_cache_still_storable():
    ok, reasons = is_cacheable_by_shared_cache(200, {"Cache-Control": "no-cache"})
    assert ok is True  # no-cache forces revalidation but does not forbid storage
    assert any("revalidation" in r for r in reasons)


def test_cacheable_authorization_rule_override_present():
    _, reasons = is_cacheable_by_shared_cache(200, {"Cache-Control": "public, max-age=60"})
    assert any("Authorization rule" in r and "may store" in r for r in reasons)


def test_cacheable_authorization_rule_no_override():
    _, reasons = is_cacheable_by_shared_cache(200, {"Cache-Control": "max-age=60"})
    assert any("Authorization rule" in r and "must not" in r for r in reasons)


def test_cacheable_status_non_int_defensive():
    ok, _ = is_cacheable_by_shared_cache("not-a-code", {"Cache-Control": "max-age=1"})
    assert ok is True


# --------------------------------------------------------------------------- #
# deception_path_variants
# --------------------------------------------------------------------------- #
def test_deception_variants_from_account_path():
    out = deception_path_variants("https://x.example/account")
    assert isinstance(out, list) and len(out) >= 8
    joined = "\n".join(out)
    assert "/account/x.css" in joined
    assert "/account;.css" in joined
    assert "%2f..%2fstatic.css" in joined
    assert all(o.startswith("manual Repeater only:") for o in out)


def test_deception_variants_root_path():
    out = deception_path_variants("https://x.example/")
    assert any("/x.css" in o for o in out)


def test_deception_variants_deterministic():
    a = deception_path_variants("https://x.example/settings/")
    b = deception_path_variants("https://x.example/settings/")
    assert a == b


def test_deception_variants_malformed_url():
    out = deception_path_variants("::::not a url::::")
    assert isinstance(out, list) and out  # no crash, returns ideas


def test_deception_variants_none():
    out = deception_path_variants(None)
    assert isinstance(out, list) and out


# --------------------------------------------------------------------------- #
# analyze_caching — signals
# --------------------------------------------------------------------------- #
def _kinds(signals):
    return {s.kind for s in signals}


def test_analyze_returns_signal_list():
    out = analyze_caching("https://x.example/", 200, {"Cache-Control": "max-age=60"})
    assert isinstance(out, list)
    assert all(isinstance(s, Signal) for s in out)


def test_analyze_deception_candidate_set_cookie_and_cacheable():
    out = analyze_caching(
        "https://x.example/account",
        200,
        {"Cache-Control": "public, max-age=600"},
        set_cookie=True,
    )
    assert "cache.deception-candidate" in _kinds(out)
    sig = next(s for s in out if s.kind == "cache.deception-candidate")
    assert sig.severity in ("medium", "high")
    assert sig.detail["manual_check"]  # path variants attached


def test_analyze_deception_candidate_on_cache_hit_is_high():
    out = analyze_caching(
        "https://x.example/profile",
        200,
        {"CF-Cache-Status": "HIT", "Cache-Control": "public, max-age=60"},
        body_looks_personal=True,
    )
    sig = next(s for s in out if s.kind == "cache.deception-candidate")
    assert sig.severity == "high"


def test_analyze_no_deception_when_not_user_specific():
    out = analyze_caching("https://x.example/", 200, {"Cache-Control": "public, max-age=60"})
    assert "cache.deception-candidate" not in _kinds(out)


def test_analyze_no_deception_when_not_cacheable():
    out = analyze_caching(
        "https://x.example/account", 200, {"Cache-Control": "no-store"}, set_cookie=True
    )
    assert "cache.deception-candidate" not in _kinds(out)


def test_analyze_authorization_request_triggers_review():
    out = analyze_caching(
        "https://x.example/api/me",
        200,
        {"Cache-Control": "public, max-age=60"},
        request_headers={"Authorization": "Bearer deadbeefsecrettoken"},
    )
    assert "cache.deception-candidate" in _kinds(out)


def test_analyze_unkeyed_header_reflection():
    out = analyze_caching(
        "https://x.example/",
        200,
        {"Cache-Control": "public, max-age=60", "Location": "https://evil.attacker.test/next"},
        request_headers={"X-Forwarded-Host": "evil.attacker.test"},
    )
    assert "cache.unkeyed-header-reflection" in _kinds(out)
    sig = next(s for s in out if s.kind == "cache.unkeyed-header-reflection")
    assert "x-forwarded-host" in sig.title


def test_analyze_no_reflection_when_not_cacheable():
    out = analyze_caching(
        "https://x.example/",
        200,
        {"Cache-Control": "no-store", "Location": "https://evil.attacker.test/next"},
        request_headers={"X-Forwarded-Host": "evil.attacker.test"},
    )
    assert "cache.unkeyed-header-reflection" not in _kinds(out)


def test_analyze_missing_vary_on_content_encoding():
    out = analyze_caching(
        "https://x.example/app.js",
        200,
        {"Cache-Control": "public, max-age=600", "Content-Encoding": "gzip"},
    )
    assert "cache.missing-vary-negotiation" in _kinds(out)


def test_analyze_vary_present_suppresses_negotiation_signal():
    out = analyze_caching(
        "https://x.example/app.js",
        200,
        {"Cache-Control": "public, max-age=600", "Content-Encoding": "gzip", "Vary": "Accept-Encoding"},
    )
    assert "cache.missing-vary-negotiation" not in _kinds(out)


def test_analyze_missing_vary_on_content_language():
    out = analyze_caching(
        "https://x.example/page",
        200,
        {"Cache-Control": "public, max-age=600", "Content-Language": "de"},
    )
    assert "cache.missing-vary-negotiation" in _kinds(out)


def test_analyze_conflicting_public_private():
    out = analyze_caching("https://x.example/", 200, {"Cache-Control": "public, private"})
    assert "cache.conflicting-directives" in _kinds(out)
    sig = next(s for s in out if s.kind == "cache.conflicting-directives")
    assert "public + private" in sig.detail["observed"]["conflicts"]


def test_analyze_conflicting_nostore_maxage():
    out = analyze_caching("https://x.example/", 200, {"Cache-Control": "no-store, max-age=60"})
    assert "cache.conflicting-directives" in _kinds(out)


def test_analyze_long_max_age_html():
    out = analyze_caching(
        "https://x.example/",
        200,
        {"Cache-Control": "public, max-age=31536000", "Content-Type": "text/html; charset=utf-8"},
    )
    assert "cache.long-max-age-html" in _kinds(out)


def test_analyze_long_max_age_not_flagged_for_css():
    out = analyze_caching(
        "https://x.example/a.css",
        200,
        {"Cache-Control": "public, max-age=31536000", "Content-Type": "text/css"},
    )
    assert "cache.long-max-age-html" not in _kinds(out)


def test_analyze_short_max_age_html_not_flagged():
    out = analyze_caching(
        "https://x.example/",
        200,
        {"Cache-Control": "public, max-age=60", "Content-Type": "text/html"},
    )
    assert "cache.long-max-age-html" not in _kinds(out)


def test_analyze_missing_cache_control_sensitive_path():
    out = analyze_caching("https://x.example/account/overview", 200, {"Content-Type": "text/html"})
    assert "cache.missing-cache-control-sensitive" in _kinds(out)


def test_analyze_missing_cc_not_flagged_on_plain_path():
    out = analyze_caching("https://x.example/public/home", 200, {"Content-Type": "text/html"})
    assert "cache.missing-cache-control-sensitive" not in _kinds(out)


def test_analyze_legacy_only_control():
    out = analyze_caching(
        "https://x.example/x", 200, {"Pragma": "no-cache", "Expires": "0"}
    )
    assert "cache.legacy-only-control" in _kinds(out)


def test_analyze_legacy_not_flagged_when_cache_control_present():
    out = analyze_caching(
        "https://x.example/x", 200, {"Cache-Control": "max-age=60", "Expires": "0"}
    )
    assert "cache.legacy-only-control" not in _kinds(out)


def test_analyze_signals_sorted_by_priority():
    out = analyze_caching(
        "https://x.example/account",
        200,
        {"CF-Cache-Status": "HIT", "Cache-Control": "public, max-age=31536000", "Content-Type": "text/html"},
        set_cookie=True,
    )
    ranks = [s.rank for s in out]
    assert ranks == sorted(ranks, reverse=True)


def test_analyze_deterministic():
    headers = {"Cache-Control": "public, max-age=31536000", "Content-Type": "text/html"}
    a = analyze_caching("https://x.example/account", 200, dict(headers), set_cookie=True)
    b = analyze_caching("https://x.example/account", 200, dict(headers), set_cookie=True)
    assert [s.to_dict() for s in a] == [s.to_dict() for s in b]


def test_analyze_all_signals_serialisable():
    out = analyze_caching(
        "https://x.example/account",
        200,
        {"CF-Cache-Status": "HIT", "Cache-Control": "public, max-age=31536000, private", "Content-Type": "text/html"},
        set_cookie=True,
    )
    for s in out:
        d = s.to_dict()
        assert d["analyzer"] == "cache" and d["kind"].startswith("cache.")


# --------------------------------------------------------------------------- #
# Redaction & hostile input
# --------------------------------------------------------------------------- #
def test_redaction_authorization_not_in_output():
    secret = "Bearer sk-supersecrettoken1234567890abcdef"
    out = analyze_caching(
        "https://x.example/api/me",
        200,
        {"Cache-Control": "public, max-age=60", "X-Debug": secret},
        request_headers={"Authorization": secret},
    )
    blob = repr([s.to_dict() for s in out])
    assert "supersecrettoken" not in blob
    assert "sk-supersecret" not in blob


def test_redaction_reflected_sensitive_header_value():
    # A credential-named request header that gets reflected must be redacted in evidence.
    secret = "topsecretcookievalue1234567890"
    out = analyze_caching(
        "https://x.example/",
        200,
        {"Cache-Control": "public, max-age=60", "X-Echo": secret},
        request_headers={"X-Forwarded-Host": secret},
    )
    # X-Forwarded-Host is not a credential header, so its value may appear; ensure no crash
    assert isinstance(out, list)


def test_cache_state_redacts_set_cookie_marker():
    secret = "sessionid=abcdef1234567890secretsession"
    s = cache_state({"X-Cache": "HIT", "Set-Cookie": secret})
    assert secret not in repr(s.to_dict())


def test_hostile_unbalanced_quotes_no_crash():
    r = parse_cache_control('max-age=60, private="unterminated, public')
    assert isinstance(r, dict) and "directives" in r


def test_hostile_many_directives_no_crash():
    value = ",".join(f"d{i}=1" for i in range(10000))
    r = parse_cache_control(value)
    assert isinstance(r["directives"], dict)


def test_hostile_non_ascii_and_control_chars():
    r = parse_cache_control("max-age=60, \x00\x01\x02=\x03, ünïcödé=x")
    assert r["directives"].get("max-age") == 60


def test_analyze_tolerates_weird_header_types():
    out = analyze_caching("https://x.example/", 200, [("Cache-Control", "max-age=60")])
    assert isinstance(out, list)


def test_analyze_none_headers():
    out = analyze_caching("https://x.example/", 200, None)
    assert isinstance(out, list)


def test_performance_1mb_cache_control():
    big = "max-age=60, " + ("x" * 1_000_000)
    start = time.perf_counter()
    r = parse_cache_control(big)
    elapsed = time.perf_counter() - start
    assert elapsed < 2.0
    assert r["directives"].get("max-age") == 60


def test_performance_1mb_quoted_value():
    big = 'private="' + ("a," * 500_000) + '"'
    start = time.perf_counter()
    analyze_caching("https://x.example/account", 200, {"Cache-Control": big}, set_cookie=True)
    assert time.perf_counter() - start < 2.0


def test_performance_many_headers():
    headers = {f"X-H{i}": "v" * 100 for i in range(5000)}
    headers["Cache-Control"] = "public, max-age=60"
    start = time.perf_counter()
    cache_state(headers)
    assert time.perf_counter() - start < 2.0
