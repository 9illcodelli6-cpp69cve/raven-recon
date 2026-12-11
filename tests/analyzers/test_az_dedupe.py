"""De-duplication and clustering: fingerprints, clusters, finding similarity, hostile input."""
import json
import random
import time
from dataclasses import dataclass

import pytest

from raven.analysis import family
from raven.analyzers import dedupe
from raven.analyzers.base import Signal
from raven.analyzers.dedupe import (
    MAX_CLUSTER_HOSTS,
    MAX_CLUSTER_PATHS,
    MAX_EVIDENCE_SAMPLES,
    MAX_REPEAT_BOOST,
    PAIRWISE_CAP,
    Cluster,
    cluster_signals,
    dedupe_signals,
    find_duplicates,
    fingerprint_signal,
    group_findings,
    is_site_wide,
    normalise_location,
    similar_findings,
    summarise_clusters,
)

# Credential-shaped test values are assembled from pieces, never written whole.
FAKE_KEY = "sk_" "live_" + "a1B2c3D4" * 3
FAKE_AWS = "AK" + "IA" + "1234567890ABCDEF"
FAKE_PASSWORD = "Tr0ub4dor" + "-horse-staple"
UUID_A = "550e8400-e29b-41d4-a716-446655440000"
UUID_B = "123e4567-e89b-12d3-a456-426614174000"


def sig(location="https://shop.example.com/p/1", *, analyzer="headers", kind="headers.csp-missing",
        title="Content-Security-Policy is missing", severity="medium", confidence=0.8, evidence="", detail=None):
    return Signal(analyzer, kind, title, severity, confidence, evidence=evidence, location=location,
                  detail=detail or {})


def shuffled(items, seed):
    out = list(items)
    random.Random(seed).shuffle(out)
    return out


def dump(clusters):
    return json.dumps([c.to_dict() for c in clusters], sort_keys=True)


# ---------------------------------------------------------------- normalise_location

def test_location_url_is_reduced_to_scheme_host_and_path_family():
    value = f"HTTPS://API.Example.com:443/v1/users/123/orders/{UUID_A}?token=abc&x=1#frag"
    assert normalise_location(value) == "https://api.example.com/v1/users/{id}/orders/{uuid}"


def test_location_drops_userinfo_and_never_echoes_the_password():
    out = normalise_location(f"https://admin:{FAKE_PASSWORD}@example.com/a")
    assert out == "https://example.com/a"
    assert FAKE_PASSWORD not in out


@pytest.mark.parametrize("path", [
    "/", "/users/1", "/users/1/", "/a/007/b/42", f"/o/{UUID_A}", f"/o/{UUID_A}/items/9", "/v1/users",
    "/x1/2y/3", "/deadbeef-not-a-uuid", "/a//5//b", "/files/report-2024.pdf", "/AAAAAAAA-" + "b" * 27,
])
def test_location_path_family_matches_raven_analysis_family(path):
    url = "https://example.com" + path
    assert normalise_location(url + "?b=2&a=1") == family(url)


def test_location_keeps_non_default_port_and_handles_ipv6():
    assert normalise_location("http://Example.com:8080/a/5") == "http://example.com:8080/a/{id}"
    assert normalise_location("http://example.com:80/a") == "http://example.com/a"
    assert normalise_location("https://[2001:DB8::1]:8443/x/7") == "https://[2001:db8::1]:8443/x/{id}"


def test_location_empty_path_becomes_root():
    assert normalise_location("https://example.com") == normalise_location("https://example.com/")


def test_location_url_followed_by_text_keeps_normalised_suffix():
    out = normalise_location("https://api.example.com/v1/me/77 header:Access-Control-Allow-Origin")
    assert out == "https://api.example.com/v1/me/{id} header:access-control-allow-origin"


def test_location_bare_path_gets_family_rule_and_loses_query():
    assert normalise_location("/api/users/42/photos?size=1") == "/api/users/{id}/photos"


@pytest.mark.parametrize("raw, expected", [
    ("Set-Cookie", "set-cookie"),
    ("line 12:34", "line {n}:{n}"),
    ("$.data[3].id", "$.data[{n}].id"),
    ("header:cache-control", "header:cache-control"),
    (f"job {UUID_A} failed", "job {uuid} failed"),
])
def test_location_plain_text_forms(raw, expected):
    assert normalise_location(raw) == expected


@pytest.mark.parametrize("value, expected", [(None, ""), ("", ""), ("   ", ""), (b"/a/1", "/a/{id}"), (17, "{n}")])
def test_location_accepts_odd_types(value, expected):
    assert normalise_location(value) == expected


def test_location_strips_clip_ellipsis_and_control_characters():
    assert normalise_location("https://example.com/a/1…") == "https://example.com/a/{id}"
    assert "\x1b" not in normalise_location("head\x1b[31mer\x00:x")


@pytest.mark.parametrize("value", [
    "https://[::1/x", "https://exa mple.com/x", "https://<script>/x", "http://:80/", "https:///nohost",
    "javascript://x/%0aalert(1)", "https://example.com:99999999/x", "//", "://", "https://" + "a" * 300 + "/",
])
def test_location_malformed_urls_do_not_raise(value):
    out = normalise_location(value)
    assert isinstance(out, str)
    assert out == normalise_location(value)
    assert len(out) <= dedupe.MAX_LOCATION_CHARS


def test_location_with_unsafe_host_is_text_not_a_host():
    cluster = cluster_signals([sig("https://<script>alert(1)</script>/x"), sig("https://exam\"ple.com/x")],
                              host_scope=False)[0]
    assert cluster.hosts == () and cluster.total_hosts == 0 and cluster.pages == 0


def test_location_input_is_bounded():
    out = normalise_location("https://example.com/" + "a" * 50_000)
    assert len(out) <= dedupe.MAX_LOCATION_CHARS


# ---------------------------------------------------------------- fingerprint_signal

def test_fingerprint_is_sha256_hex_and_stable():
    first = fingerprint_signal(sig())
    assert len(first) == 64 and set(first) <= set("0123456789abcdef")
    assert first == fingerprint_signal(sig())


def test_fingerprint_ignores_volatile_location_parts():
    a = fingerprint_signal(sig(f"https://shop.example.com/p/1/o/{UUID_A}?sid=aaa"))
    b = fingerprint_signal(sig(f"https://SHOP.example.com/p/987654/o/{UUID_B}?sid=bbb&t=9#x"))
    assert a == b


def test_fingerprint_ignores_volatile_evidence_parts():
    one = sig(evidence=f"request 4711 id={UUID_A} at 2026-12-11T10:00:00Z trace 9f86d081884c7d65 "
                       "nonce-R4nd0mN0nc3V4lu3AbCdEfGh1234 Tue, 01 Dec 2026 08:00:00 GMT /cb?state=abc")
    two = sig(evidence=f"request 12 id={UUID_B} at 2027-01-02T23:59:59.123+02:00 trace 0a1b2c3d4e5f6a7b "
                       "nonce-Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Q Fri, 25 Dec 2026 18:30:01 GMT /cb?state=zzzzzz")
    assert fingerprint_signal(one) == fingerprint_signal(two)


def test_fingerprint_treats_digit_only_and_lettered_hex_ids_alike():
    prints = {fingerprint_signal(sig(evidence=f"trace {value} done"))
              for value in ("00000000000000000000000000002958", "0000000000000000000000000000a1b2",
                            "9f86d081", "12345678", "42", "0x1F", "9f86d081884c7d659a2feaa0c55ad015")}
    assert len(prints) == 1


def test_fingerprint_keeps_meaningful_evidence_differences():
    assert fingerprint_signal(sig(evidence="unsafe-inline in script-src")) != \
        fingerprint_signal(sig(evidence="unsafe-eval in script-src"))
    # Plain words that happen to be hex letters, and version-like tokens, are not volatile.
    assert fingerprint_signal(sig(evidence="deadbeef v1")) != fingerprint_signal(sig(evidence="cafebabe v2"))


@pytest.mark.parametrize("change", [
    {"analyzer": "cookies"}, {"kind": "headers.hsts-missing"}, {"location": "https://other.example.com/p/1"},
    {"location": "https://shop.example.com/cart"}, {"location": "http://shop.example.com/p/1"},
])
def test_fingerprint_changes_with_identity_fields(change):
    kwargs = {"location": "https://shop.example.com/p/1"}
    kwargs.update(change)
    assert fingerprint_signal(sig(kwargs.pop("location"), **kwargs)) != fingerprint_signal(sig())


def test_fingerprint_ignores_severity_confidence_and_title():
    assert fingerprint_signal(sig(severity="high", confidence=0.1, title="Other words")) == fingerprint_signal(sig())


def test_fingerprint_uses_page_context_from_detail_when_location_is_not_a_url():
    a = sig("header:content-security-policy", detail={"url": "https://a.example.com/x/1"})
    a2 = sig("header:content-security-policy", detail={"url": "https://a.example.com/x/2?q=1"})
    b = sig("header:content-security-policy", detail={"url": "https://b.example.com/x/1"})
    assert fingerprint_signal(a) == fingerprint_signal(a2)
    assert fingerprint_signal(a) != fingerprint_signal(b)


def test_fingerprint_accepts_signal_dict_and_rejects_other_types():
    signal = sig(evidence="x")
    assert fingerprint_signal(signal.to_dict()) == fingerprint_signal(signal)
    for bad in (None, 5, "text", {"kind": "only"}, {"analyzer": "a", "kind": "k", "title": "t", "severity": "zz"}):
        with pytest.raises(TypeError):
            fingerprint_signal(bad)


# ---------------------------------------------------------------- dedupe_signals

def test_dedupe_keeps_highest_confidence_of_exact_duplicates():
    low = sig("https://shop.example.com/p/1", confidence=0.4)
    high = sig("https://shop.example.com/p/2", confidence=0.9)
    mid = sig("https://shop.example.com/p/3", confidence=0.6)
    assert dedupe_signals([low, high, mid]) == [high]


def test_dedupe_confidence_tie_keeps_higher_severity():
    a = sig(severity="low", confidence=0.7)
    b = sig(severity="high", confidence=0.7)
    assert dedupe_signals([a, b]) == [b]
    assert dedupe_signals([b, a]) == [b]


def test_dedupe_keeps_distinct_signals_sorted_by_priority():
    a = sig("https://shop.example.com/a", severity="low")
    b = sig("https://shop.example.com/b", severity="high")
    c = sig("https://shop.example.com/c", severity="high", confidence=0.95)
    assert dedupe_signals([a, b, c]) == [c, b, a]


def test_dedupe_is_independent_of_input_order():
    signals = [sig(f"https://h{i % 4}.example.com/p/{i}", confidence=round(0.3 + (i % 7) / 10, 2),
                   severity=("info", "low", "medium", "high")[i % 4], evidence=f"sample {i % 3} word{i % 2}",
                   detail={"n": i})
               for i in range(60)]
    reference = [s.to_dict() for s in dedupe_signals(signals)]
    for seed in range(5):
        assert [s.to_dict() for s in dedupe_signals(shuffled(signals, seed))] == reference


def test_dedupe_tolerates_junk_and_empty_input():
    good = sig()
    assert dedupe_signals(None) == []
    assert dedupe_signals([]) == []
    assert dedupe_signals("not signals") == []
    assert dedupe_signals([None, 3, "x", {"bad": 1}, object(), good]) == [good]
    assert dedupe_signals(good) == [good]
    with pytest.raises(TypeError):
        dedupe_signals(42)


def test_dedupe_does_not_mutate_input():
    signals = [sig(confidence=0.2), sig(confidence=0.9)]
    before = list(signals)
    dedupe_signals(signals)
    assert signals == before


# ---------------------------------------------------------------- cluster_signals

def test_one_root_cause_on_400_urls_becomes_one_cluster():
    signals = [sig(f"https://shop.example.com/product/{i}?ref={i}") for i in range(400)]
    clusters = cluster_signals(signals)
    assert len(clusters) == 1
    cluster = clusters[0]
    assert isinstance(cluster, Cluster)
    assert (cluster.count, cluster.distinct, cluster.pages) == (400, 1, 400)
    assert cluster.hosts == ("shop.example.com",) and cluster.total_hosts == 1
    assert cluster.path_families == ("/product/{id}",) and cluster.total_path_families == 1


def test_host_scope_splits_and_merges_hosts():
    signals = [sig(f"https://{host}.example.com/p/{i}") for host in ("a", "b", "c") for i in range(4)]
    scoped = cluster_signals(signals)
    assert sorted(c.hosts for c in scoped) == [("a.example.com",), ("b.example.com",), ("c.example.com",)]
    merged = cluster_signals(signals, host_scope=False)
    assert len(merged) == 1
    assert merged[0].total_hosts == 3 and merged[0].count == 12


def test_cluster_by_fields_and_validation():
    signals = [sig("https://a.example.com/x", severity="low"), sig("https://a.example.com/y", severity="high"),
               sig("https://a.example.com/z", kind="headers.hsts-missing", title="HSTS is missing")]
    assert len(cluster_signals(signals)) == 2
    assert len(cluster_signals(signals, by=("analyzer",))) == 1
    assert len(cluster_signals(signals, by=("analyzer", "kind", "severity"))) == 3
    assert len(cluster_signals(signals, by="path")) == 3
    for bad in (("nope",), ("kind", "kind"), ("analyzer", "__class__")):
        with pytest.raises(ValueError):
            cluster_signals(signals, by=bad)
    with pytest.raises(TypeError):
        cluster_signals(7)


def test_cluster_lists_are_bounded_with_true_totals():
    signals = [sig(f"https://h{i:03d}.example.com/section{i:03d}/page") for i in range(60)]
    cluster = cluster_signals(signals, host_scope=False)[0]
    assert cluster.total_hosts == 60 and len(cluster.hosts) == MAX_CLUSTER_HOSTS
    assert cluster.total_path_families == 60 and len(cluster.path_families) == MAX_CLUSTER_PATHS
    assert list(cluster.hosts) == sorted(cluster.hosts)
    assert cluster.hosts[0] == "h000.example.com"


def test_cluster_max_severity_and_representative():
    weak = sig("https://a.example.com/1", severity="low", confidence=0.99)
    strong = sig("https://a.example.com/2/x", severity="high", confidence=0.5)
    stronger = sig("https://a.example.com/3/y", severity="high", confidence=0.7)
    cluster = cluster_signals([weak, strong, stronger])[0]
    assert cluster.max_severity == "high"
    assert cluster.representative is stronger
    assert cluster.max_confidence == 0.99


def test_merged_confidence_single_observation_has_no_boost():
    cluster = cluster_signals([sig(confidence=0.6)])[0]
    assert cluster.confidence == pytest.approx(0.6)
    # Exact repeats of one observation without a page URL are not independent evidence.
    repeats = [sig("header:x-frame-options", confidence=0.6) for _ in range(50)]
    assert cluster_signals(repeats)[0].confidence == pytest.approx(0.6)


@pytest.mark.parametrize("pages", [2, 4, 16, 400, 5000])
def test_merged_confidence_boost_is_bounded(pages):
    signals = [sig(f"https://shop.example.com/c/{i}", confidence=0.5 if i else 0.7) for i in range(pages)]
    cluster = cluster_signals(signals)[0]
    assert cluster.max_confidence == 0.7
    assert 0.7 < cluster.confidence <= 0.7 + MAX_REPEAT_BOOST + 1e-9


def test_merged_confidence_grows_with_repetition_and_never_exceeds_one():
    def merged(pages, confidence):
        return cluster_signals([sig(f"https://a.example.com/q/{i}", confidence=confidence)
                                for i in range(pages)])[0].confidence
    assert merged(2, 0.5) < merged(8, 0.5) <= merged(64, 0.5)
    assert merged(500, 0.97) == 1.0
    assert merged(500, 1.0) == 1.0


def test_cluster_evidence_samples_are_distinct_bounded_and_order_independent():
    signals = [sig(f"https://a.example.com/item/{i}", evidence=f"variant-{'abcdefghij'[i % 10]} seen {i} times")
               for i in range(100)]
    cluster = cluster_signals(signals)[0]
    assert len(cluster.evidence_samples) == MAX_EVIDENCE_SAMPLES
    assert len(set(cluster.evidence_samples)) == MAX_EVIDENCE_SAMPLES
    for seed in range(4):
        assert cluster_signals(shuffled(signals, seed))[0].evidence_samples == cluster.evidence_samples


def test_cluster_output_is_independent_of_input_order():
    signals = []
    for i in range(120):
        signals.append(sig(f"https://h{i % 5}.example.com/s{i % 9}/{i}",
                           analyzer=("headers", "cookies", "cors")[i % 3], kind=f"k.{i % 4}",
                           title=f"Observation {i % 4}", severity=("info", "low", "medium", "high")[i % 4],
                           confidence=round(0.2 + (i % 8) / 10, 2), evidence=f"ev {i % 6} word{i % 5}",
                           detail={"i": i % 2}))
    reference = dump(cluster_signals(signals))
    for seed in range(5):
        assert dump(cluster_signals(shuffled(signals, seed))) == reference
        assert dump(cluster_signals(shuffled(signals, seed), host_scope=False, by=("kind",))) == \
            dump(cluster_signals(signals, host_scope=False, by=("kind",)))


def test_clusters_are_ordered_by_severity_then_confidence_then_size():
    signals = ([sig(f"https://a.example.com/l/{i}", kind="k.low", severity="low") for i in range(30)]
               + [sig("https://a.example.com/h", kind="k.high", severity="high", confidence=0.3)]
               + [sig(f"https://a.example.com/m/{i}", kind="k.med", severity="medium") for i in range(3)])
    assert [c.max_severity for c in cluster_signals(signals)] == ["high", "medium", "low"]


def test_cluster_ids_are_stable_and_distinct():
    signals = [sig("https://a.example.com/1"), sig("https://b.example.com/1")]
    first, second = cluster_signals(signals)
    assert first.cluster_id != second.cluster_id
    assert [c.cluster_id for c in cluster_signals(list(reversed(signals)))] == [first.cluster_id, second.cluster_id]
    assert len(first.cluster_id) == 16


def test_cluster_host_comes_from_detail_when_location_is_a_header_name():
    signals = [sig("header:x-frame-options", detail={"url": f"https://app.example.com/view/{i}"}) for i in range(5)]
    signals.append(sig("header:x-frame-options", detail={"host": "Static.Example.com."}))
    signals.append(sig("header:x-frame-options"))
    clusters = cluster_signals(signals)
    assert sorted((c.hosts, c.count) for c in clusters) == [
        ((), 1), (("app.example.com",), 5), (("static.example.com",), 1)]
    by_host = {c.hosts: c for c in clusters}
    assert by_host[("app.example.com",)].pages == 5
    assert by_host[("app.example.com",)].path_families == ("/view/{id}",)


def test_cluster_to_dict_is_json_serialisable_and_complete():
    cluster = cluster_signals([sig(detail={"when": object(), "items": {3, 1, 2}, "nan": float("nan"),
                                           "deep": {"a": {"b": {"c": {"d": {"e": 1}}}}}})])[0]
    data = json.loads(json.dumps(cluster.to_dict()))
    assert {"id", "key", "representative", "count", "distinct", "pages", "hosts", "total_hosts", "path_families",
            "total_path_families", "max_severity", "confidence", "max_confidence", "evidence_samples",
            "host_scope"} <= set(data)
    assert data["key"] == {"analyzer": "headers", "kind": "headers.csp-missing", "host": "shop.example.com"}
    assert data["representative"]["detail"]["items"] == [1, 2, 3]
    assert data["representative"]["detail"]["nan"] is None


def test_cluster_output_redacts_secrets_from_evidence_detail_and_location():
    jwt = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + "." + "c2lnbmF0dXJlLXZhbHVl"
    leaky = sig(
        f"https://admin:{FAKE_PASSWORD}@shop.example.com/p/1?token={FAKE_KEY}",
        evidence=f"Authorization: Bearer {jwt} key {FAKE_KEY} id {FAKE_AWS} password={FAKE_PASSWORD}",
        detail={"api_key": FAKE_KEY, "nested": {"password": FAKE_PASSWORD, "list": [f"token={FAKE_AWS}"]},
                "note": f"cookie: session={FAKE_PASSWORD}"},
    )
    clusters = cluster_signals([leaky, sig("https://shop.example.com/p/2", evidence=f"secret: {FAKE_PASSWORD}")])
    text = dump(clusters) + json.dumps(summarise_clusters(clusters))
    for secret in (FAKE_KEY, FAKE_AWS, FAKE_PASSWORD, jwt):
        assert secret not in text
    assert "redacted" in text


def test_cluster_output_redacts_a_secret_that_straddles_the_length_cut():
    padding = "x" * 985
    leaky = sig(detail={"note": f"{padding} {FAKE_KEY}", "blob": f"{padding} password={FAKE_PASSWORD}"})
    text = dump(cluster_signals([leaky]))
    assert FAKE_KEY[:12] not in text and FAKE_PASSWORD[:8] not in text


def test_scrub_keeps_ordinary_labels_and_already_redacted_values():
    cookie = sig("set-cookie:sessionid", title="Session cookie: SameSite attribute is missing",
                 evidence="sid=abcd…[redacted 28 chars]; Path=/")
    data = cluster_signals([cookie])[0].to_dict()
    assert data["representative"]["location"] == "set-cookie:sessionid"
    assert data["representative"]["title"] == "Session cookie: SameSite attribute is missing"
    assert data["evidence_samples"] == ["sid=abcd…[redacted 28 chars]; Path=/"]


def test_cluster_handles_hostile_field_values():
    hostile = Signal("an\x00alyzer\n", "k\x1b[31m", "<script>alert(1)</script>", "low", 0.5,
                     evidence="\x00" * 500, location="‮https://ex\u0000ample.com/\x07", detail={1: 2, "\x00": "\x1b"})
    clusters = cluster_signals([hostile, hostile])
    assert len(clusters) == 1 and clusters[0].count == 2
    text = json.dumps(clusters[0].to_dict())
    assert "\\u0000" not in text and "\\u001b" not in text


# ---------------------------------------------------------------- is_site_wide

def test_site_wide_when_signal_is_on_most_pages_of_a_host():
    cluster = cluster_signals([sig(f"https://shop.example.com/page/{i}") for i in range(80)])[0]
    assert is_site_wide(cluster, total_pages=100) is True
    assert is_site_wide(cluster, total_pages=80) is True
    assert is_site_wide(cluster, total_pages=1000) is False


def test_site_wide_needs_a_minimum_number_of_pages():
    two = cluster_signals([sig("https://shop.example.com/a"), sig("https://shop.example.com/b")])[0]
    assert is_site_wide(two, total_pages=2) is False
    assert is_site_wide(two, total_pages=2, min_pages=2) is True


def test_site_wide_counts_pages_not_repeats_or_queries():
    repeats = [sig("https://shop.example.com/only?x=%d" % i) for i in range(50)]
    cluster = cluster_signals(repeats)[0]
    assert cluster.pages == 1
    assert is_site_wide(cluster, total_pages=3) is False


@pytest.mark.parametrize("total", [0, -5, None, "10", 2.5, True])
def test_site_wide_rejects_unusable_totals(total):
    cluster = cluster_signals([sig(f"https://shop.example.com/page/{i}") for i in range(10)])[0]
    assert is_site_wide(cluster, total_pages=total) is False


def test_site_wide_requires_a_cluster_and_clamps_undercounted_totals():
    cluster = cluster_signals([sig(f"https://shop.example.com/page/{i}") for i in range(10)])[0]
    assert is_site_wide(cluster, total_pages=4) is True
    with pytest.raises(TypeError):
        is_site_wide({"pages": 10}, total_pages=10)


# ---------------------------------------------------------------- summarise_clusters

def test_summary_totals_and_reduction():
    signals = ([sig(f"https://a.example.com/p/{i}") for i in range(90)]
               + [sig(f"https://b.example.com/p/{i}", analyzer="cookies", kind="cookies.no-httponly",
                      title="Cookie is set without HttpOnly", severity="low") for i in range(10)])
    summary = summarise_clusters(cluster_signals(signals))
    assert summary["clusters"] == 2 and summary["signals"] == 100
    assert summary["reduction"] == 0.98
    assert summary["by_severity"] == {"info": 0, "low": 1, "medium": 1, "high": 0}
    assert summary["by_analyzer"] == {"cookies": {"clusters": 1, "signals": 10},
                                      "headers": {"clusters": 1, "signals": 90}}
    assert summary["hosts"] == ["a.example.com", "b.example.com"] and summary["total_hosts"] == 2
    assert [row["count"] for row in summary["largest"]] == [90, 10]
    json.dumps(summary)


def test_summary_of_nothing_and_of_junk():
    empty = summarise_clusters([])
    assert empty["clusters"] == 0 and empty["signals"] == 0 and empty["reduction"] == 0.0
    assert summarise_clusters(None) == empty
    assert summarise_clusters(5) == empty
    assert summarise_clusters(["x", None, {"count": 3}]) == empty


def test_summary_flags_truncated_host_lists():
    signals = [sig(f"https://h{i:03d}.example.com/") for i in range(40)]
    summary = summarise_clusters(cluster_signals(signals, host_scope=False))
    assert summary["hosts_truncated"] is True and len(summary["hosts"]) == MAX_CLUSTER_HOSTS
    assert summarise_clusters(cluster_signals(signals))["hosts_truncated"] is False


# ---------------------------------------------------------------- similar_findings

XSS_A = {"title": "Stored XSS in profile bio", "weakness": "Cross-site Scripting (XSS) - Stored",
         "asset": "app.example.com", "endpoint": "/users/12/profile", "parameter": "bio"}
XSS_B = {"title": "Stored cross-site scripting in the profile bio field", "weakness": "CWE-79",
         "asset": "app.example.com", "endpoint": "https://app.example.com/users/99/profile?tab=1",
         "parameter": "bio"}
SQLI = {"title": "SQL injection in report search", "weakness": "SQL Injection", "asset": "app.example.com",
        "endpoint": "/reports/search", "parameter": "q"}


def test_identical_findings_score_one_and_empty_score_zero():
    assert similar_findings(XSS_A, dict(XSS_A)) == 1.0
    assert similar_findings({}, {}) == 0.0
    assert similar_findings(XSS_A, {}) == 0.0


def test_reworded_duplicate_scores_above_default_threshold():
    assert similar_findings(XSS_A, XSS_B) >= dedupe.DEFAULT_THRESHOLD


def test_different_weakness_and_endpoint_scores_low():
    assert similar_findings(XSS_A, SQLI) < 0.5


def test_similarity_is_symmetric_and_in_range():
    samples = [XSS_A, XSS_B, SQLI, {"title": "x"}, {"url": "https://a.example.com/a"}, {}]
    for a in samples:
        for b in samples:
            score = similar_findings(a, b)
            assert 0.0 <= score <= 1.0
            assert score == similar_findings(b, a)


def test_weakness_aliases_are_unified():
    base = {"title": "Issue in comment form", "asset": "a.example.com", "endpoint": "/comments"}
    scores = [similar_findings(dict(base, weakness="XSS"), dict(base, weakness=other))
              for other in ("Cross-Site Scripting", "CWE-79", "cross site scripting", "cwe: 79")]
    assert scores == [1.0] * 4
    assert similar_findings(dict(base, weakness="XSS"), dict(base, weakness="CWE-89")) < 1.0
    assert similar_findings(dict(base, weakness="IDOR"),
                            dict(base, weakness="Insecure Direct Object Reference")) == 1.0


def test_weakness_is_read_from_the_title_when_no_field_is_given():
    a = {"title": "Reflected XSS on search page", "url": "https://shop.example.com/search?q=1"}
    b = {"title": "Search page: reflected cross-site scripting", "url": "https://shop.example.com/search?q=zzz"}
    c = {"title": "Search page: SQL injection", "url": "https://shop.example.com/search?q=zzz"}
    assert similar_findings(a, b) > similar_findings(a, c)
    assert similar_findings(a, b) >= dedupe.DEFAULT_THRESHOLD


def test_asset_same_host_beats_sibling_beats_other_domain():
    base = {"title": "Open redirect in login", "weakness": "Open Redirect", "endpoint": "/login", "parameter": "next"}
    same = similar_findings(dict(base, asset="app.example.com"), dict(base, asset="APP.example.com."))
    sibling = similar_findings(dict(base, asset="app.example.com"), dict(base, asset="shop.example.com"))
    other = similar_findings(dict(base, asset="app.example.com"), dict(base, asset="app.example.org"))
    assert same == 1.0
    assert same > sibling > other
    assert other < dedupe.DEFAULT_THRESHOLD


def test_two_level_suffix_hosts_are_not_siblings():
    base = {"title": "Open redirect in login", "endpoint": "/login"}
    unrelated = similar_findings(dict(base, asset="alpha.co.uk"), dict(base, asset="beta.co.uk"))
    siblings = similar_findings(dict(base, asset="a.alpha.co.uk"), dict(base, asset="b.alpha.co.uk"))
    assert unrelated < siblings


def test_asset_forms_wildcard_www_url_and_port_are_equal():
    base = {"title": "Missing rate limit on login", "endpoint": "/login"}
    forms = ["example.com", "www.example.com", "*.example.com", "https://example.com/", "example.com:443"]
    assert {similar_findings(dict(base, asset="example.com"), dict(base, asset=f)) for f in forms} == {1.0}


def test_endpoint_ids_are_ignored_but_other_paths_differ():
    base = {"title": "IDOR on invoice download", "weakness": "IDOR", "asset": "a.example.com"}
    same = similar_findings(dict(base, endpoint="/api/invoices/1001/pdf"),
                            dict(base, endpoint="GET https://a.example.com/api/invoices/2002/pdf#top"))
    with_query = similar_findings(dict(base, endpoint="/api/invoices/1001/pdf"),
                                  dict(base, endpoint=f"/api/invoices/2002/pdf?dl={UUID_A}"))
    different = similar_findings(dict(base, endpoint="/api/invoices/1001/pdf"),
                                 dict(base, endpoint="/api/users/7/avatar"))
    assert same == 1.0
    # A query key on one side only is an unknown parameter: a mild penalty, not a mismatch.
    assert same > with_query > different


def test_parameter_names_matter_and_come_from_query_when_absent():
    base = {"title": "Reflected XSS", "weakness": "xss", "asset": "a.example.com", "endpoint": "/search"}
    assert similar_findings(dict(base, parameter="q"), dict(base, parameter="Q")) == 1.0
    assert similar_findings(dict(base, parameter="q"), dict(base, parameter="lang")) < 1.0
    assert similar_findings(dict(base, parameter=["q", "lang"]), dict(base, parameter="lang, q")) == 1.0
    from_query = dict(base, endpoint="https://a.example.com/search?q=1")
    assert similar_findings(from_query, dict(base, parameter="q")) == 1.0


def test_field_missing_on_one_side_costs_less_than_a_mismatch():
    full = {"title": "Reflected XSS", "weakness": "xss", "asset": "a.example.com", "endpoint": "/search",
            "parameter": "q"}
    without = {k: v for k, v in full.items() if k != "parameter"}
    mismatch = dict(full, parameter="other")
    assert 1.0 > similar_findings(full, without) > similar_findings(full, mismatch)


def test_candidate_finding_objects_and_url_only_dicts_work():
    @dataclass
    class Candidate:
        title: str
        url: str
        severity: str = "medium"
        asset_id: str = ""

    a = Candidate("Stored XSS in profile bio", "https://app.example.com/users/12/profile")
    b = {"title": "Stored XSS in profile bio", "url": "https://app.example.com/users/777/profile"}
    assert similar_findings(a, b) == 1.0


@pytest.mark.parametrize("bad", [
    None, 0, 3.5, "plain text", b"bytes", [], [1, 2], object(),
    {"title": None, "asset": [], "endpoint": {}, "parameter": 5},
    {"title": ["a", ["b", ["c", ["d"]]]], "weakness": {"name": "XSS", "id": 79}, "asset": {"host": "x.example.com"}},
    {"title": "\x00\x1b[2J", "endpoint": "https://[::1/x", "parameter": {"a", "b"}},
    {1: 2, None: 3},
])
def test_similar_findings_never_raises_on_malformed_input(bad):
    assert 0.0 <= similar_findings(bad, XSS_A) <= 1.0
    assert 0.0 <= similar_findings(XSS_A, bad) <= 1.0
    assert 0.0 <= similar_findings(bad, bad) <= 1.0


def test_nested_weakness_mapping_is_understood():
    a = {"title": "Bio field", "weakness": {"name": "Cross-site Scripting", "id": 79}}
    b = {"title": "Bio field", "weakness": "XSS"}
    assert similar_findings(a, b) > similar_findings(a, {"title": "Bio field", "weakness": "SSRF"})


# ---------------------------------------------------------------- find_duplicates

def test_find_duplicates_flags_earlier_report_sorted_by_score():
    existing = [SQLI, XSS_B, dict(XSS_A), {"title": "Unrelated", "asset": "other.example.net"}]
    matches = find_duplicates(XSS_A, existing)
    assert [index for index, _, _ in matches] == [2, 1]
    assert matches[0][1] == 1.0 and matches[0][1] >= matches[1][1] >= dedupe.DEFAULT_THRESHOLD
    assert "title: identical" in matches[0][2]
    assert any(reason.startswith("title: similar") for reason in matches[1][2])


def test_find_duplicates_threshold_controls_results_and_is_validated():
    existing = [SQLI, XSS_B]
    assert find_duplicates(XSS_A, existing, threshold=1.0) == []
    assert len(find_duplicates(XSS_A, existing, threshold=0.0)) == 2
    for bad in (-0.1, 1.5, "0.8", None, True, float("nan")):
        with pytest.raises(ValueError):
            find_duplicates(XSS_A, existing, threshold=bad)


def test_find_duplicates_reasons_never_contain_field_text():
    new = {"title": f"Leaked key {FAKE_KEY} in bundle", "asset": "cdn.example.com",
           "endpoint": f"/static/app.js?key={FAKE_KEY}", "parameter": FAKE_PASSWORD}
    matches = find_duplicates(new, [dict(new), dict(new, title="Leaked key in bundle")], threshold=0.1)
    assert len(matches) == 2
    text = json.dumps(matches)
    assert FAKE_KEY not in text and FAKE_PASSWORD not in text and "cdn.example.com" not in text


def test_find_duplicates_tolerates_empty_and_malformed_existing():
    assert find_duplicates(XSS_A, None) == []
    assert find_duplicates(XSS_A, []) == []
    assert find_duplicates(XSS_A, 5) == []
    assert find_duplicates(XSS_A, "text") == []
    assert find_duplicates(XSS_A, {"title": "a mapping is not a list"}) == []
    assert [i for i, _, _ in find_duplicates(XSS_A, [None, 7, "x", dict(XSS_A)])] == [3]
    assert find_duplicates({}, [{}, {}], threshold=0.0) == []


def test_find_duplicates_accepts_a_generator_and_is_deterministic():
    existing = [XSS_B, dict(XSS_A), dict(XSS_A), SQLI]
    first = find_duplicates(XSS_A, (item for item in existing))
    assert first == find_duplicates(XSS_A, existing)
    assert [index for index, _, _ in first] == [1, 2, 0]


# ---------------------------------------------------------------- group_findings

def test_group_findings_partitions_all_indices():
    findings = [XSS_A, SQLI, XSS_B, {"title": "Unrelated thing", "asset": "z.example.net"}, dict(SQLI)]
    assert group_findings(findings) == [[0, 2], [1, 4], [3]]


def test_group_findings_links_transitively():
    a = {"title": "Reflected XSS in search box", "weakness": "xss", "asset": "a.example.com", "endpoint": "/search"}
    b = dict(a, title="Reflected XSS in search box of the catalogue page")
    c = dict(b, title="XSS in the catalogue page header search widget")
    assert similar_findings(a, b) >= 0.82 and similar_findings(b, c) >= 0.82
    groups = group_findings([a, c, b], threshold=max(similar_findings(a, c) + 0.001, 0.82))
    assert groups == [[0, 1, 2]]


def test_group_findings_empty_malformed_and_threshold_validation():
    assert group_findings([]) == []
    assert group_findings(None) == []
    assert group_findings(9) == []
    assert group_findings("text") == []
    assert group_findings([None, {}, 5]) == [[0], [1], [2]]
    with pytest.raises(ValueError):
        group_findings([XSS_A], threshold=2)


def test_group_findings_partition_is_independent_of_input_order():
    findings = []
    for i in range(40):
        topic = ("invoice", "avatar", "webhook", "billing", "export")[i % 5]
        findings.append({"id": i, "title": f"IDOR on {topic} resource" + (" endpoint" if i % 2 else ""),
                         "weakness": "IDOR", "asset": f"{topic}.example.com", "endpoint": f"/api/{topic}/{i}"})

    def partition(items):
        return sorted(sorted(items[i]["id"] for i in group) for group in group_findings(items))

    reference = partition(findings)
    assert len(reference) == 5
    for seed in range(4):
        assert partition(shuffled(findings, seed)) == reference


def _word(number):
    letters = "bcdfghjklmnpqrstvwxz"
    out = []
    value = number * 7919 + 104729
    for _ in range(7):
        value, digit = divmod(value, len(letters))
        out.append(letters[digit])
    return "".join(out)


def _blocked_corpus(pairs):
    weaknesses = ("xss", "sqli", "ssrf", "idor", "csrf", "open redirect")
    findings = []
    for k in range(pairs):
        word = _word(k)
        base = {"id": k, "title": f"{weaknesses[k % 6]} in {word} handler", "weakness": weaknesses[k % 6],
                "asset": f"app.site{k % 37}.com", "endpoint": f"/{word}/{_word(k + 5000)}"}
        findings.append(base)
        findings.append(dict(base, title=base["title"] + " endpoint"))
    return findings


def test_group_findings_above_cap_uses_bounded_blocking(monkeypatch):
    findings = shuffled(_blocked_corpus(400), 3)
    assert len(findings) > PAIRWISE_CAP
    calls = {"n": 0}
    real = dedupe._score

    def counting(a, b, reasons=None):
        calls["n"] += 1
        return real(a, b, reasons)

    monkeypatch.setattr(dedupe, "_score", counting)
    groups = group_findings(findings)
    assert sorted(sorted(findings[i]["id"] for i in g) for g in groups) == [[k, k] for k in range(400)]
    total = len(findings)
    bound = total * (1 + dedupe.MAX_BLOCK_TOKENS) * max(dedupe.BLOCK_WINDOW, dedupe.BLOCK_EXACT)
    assert calls["n"] <= bound
    assert calls["n"] < total * (total - 1) // 2 // 4


def test_group_findings_at_cap_matches_blocked_result_for_clear_duplicates():
    findings = _blocked_corpus(PAIRWISE_CAP // 2)
    exact = group_findings(findings)
    assert exact == [[2 * k, 2 * k + 1] for k in range(PAIRWISE_CAP // 2)]
    blocked = group_findings(findings + _blocked_corpus(PAIRWISE_CAP)[PAIRWISE_CAP:PAIRWISE_CAP + 2])
    assert blocked[:len(exact)] == exact


# ---------------------------------------------------------------- performance and hygiene

def test_performance_20k_signals_under_two_seconds():
    signals = [sig(f"https://h{i % 50}.example.com/area{i % 20}/{i}/view?session={i}",
                   kind=f"headers.k{i % 12}", confidence=0.5 + (i % 5) / 10,
                   evidence=f"request {i} at 2026-12-11T10:00:{i % 60:02d}Z id {i:032x}")
               for i in range(20_000)]
    start = time.perf_counter()
    kept = dedupe_signals(signals)
    middle = time.perf_counter()
    clusters = cluster_signals(signals)
    end = time.perf_counter()
    assert middle - start < 2.0
    assert end - middle < 2.0
    # host (i % 50), path family (i % 20) and kind (i % 12) repeat every 300 signals.
    assert len(kept) == 300
    assert sum(c.count for c in clusters) == 20_000
    assert len(clusters) == 300


def test_performance_hostile_megabyte_inputs():
    payloads = [
        "a" * 1_000_000, "0123456789abcdef" * 62_500, "/" + "1/" * 500_000, "https://x/" + "-a" * 500_000,
        "?a=" + "b" * 1_000_000, "2026-12-11 " * 90_000, "eyJ" + "A" * 1_000_000, "token=" * 160_000,
        "password" * 125_000, "[" * 1_000_000, "cross site " * 90_000, "\x00" * 1_000_000,
    ]
    start = time.perf_counter()
    for payload in payloads:
        normalise_location(payload)
        hostile = Signal("a", "k", "t", evidence=payload, location=payload, detail={"url": payload, "token": payload})
        fingerprint_signal(hostile)
        json.dumps(cluster_signals([hostile, hostile])[0].to_dict())
        finding = {"title": payload, "url": payload, "weakness": payload, "parameter": payload, "asset": payload}
        similar_findings(finding, {"title": payload[::-1], "asset": payload})
        find_duplicates(finding, [finding])
    assert time.perf_counter() - start < 2.0


def test_performance_grouping_3000_findings_is_bounded():
    findings = _blocked_corpus(1500)
    start = time.perf_counter()
    groups = group_findings(findings)
    assert time.perf_counter() - start < 2.0
    assert len(groups) == 1500


def test_module_exports_and_stays_offline():
    for name in dedupe.__all__:
        assert hasattr(dedupe, name), name
    source = open(dedupe.__file__, encoding="utf-8").read()
    for forbidden in ("import socket", "import subprocess", "import os", "urlopen", "open(", "eval(", "pickle"):
        assert forbidden not in source
    assert abs(sum(dedupe.FIELD_WEIGHTS.values()) - 1.0) < 1e-9
