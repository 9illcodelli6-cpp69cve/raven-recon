"""Content-Security-Policy parser and evaluator."""
import json
import time

import pytest

from raven.analyzers.base import MAX_INPUT_CHARS, Signal
from raven.analyzers.csp import (
    FALLBACKS,
    INDICATOR_HOSTS,
    KNOWN_DIRECTIVES,
    CspPolicy,
    analyze_csp,
    parse_csp,
    parse_csp_header_list,
)

GOOD_NONCE = "c2VjcmV0LW5vbmNlLXZhbHVlLTEyMzQ="
STRICT = (
    f"script-src 'nonce-{GOOD_NONCE}' 'strict-dynamic'; object-src 'none'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'"
)


def kinds(signals):
    return [s.kind for s in signals]


def find(signals, kind, directive=None):
    hits = [s for s in signals if s.kind == kind
            and (directive is None or s.location.endswith(":" + directive))]
    assert hits, f"{kind} not in {kinds(signals)}"
    return hits[0]


def dump(signals):
    return json.dumps([s.to_dict() for s in signals])


# --- parsing ---------------------------------------------------------------

def test_parse_basic_directives_and_sources():
    policy = parse_csp("default-src 'self'; img-src https://a.example data:")
    assert isinstance(policy, CspPolicy)
    assert policy.directives == {"default-src": ["'self'"], "img-src": ["https://a.example", "data:"]}
    assert list(policy.directives) == ["default-src", "img-src"]


def test_parse_lowercases_names_but_keeps_source_case():
    policy = parse_csp("SCRIPT-SRC 'Nonce-AbC' HTTPS://Example.COM/Path")
    assert policy.directives == {"script-src": ["'Nonce-AbC'", "HTTPS://Example.COM/Path"]}
    assert policy.has("Script-Src") and not policy.has("style-src")


def test_parse_tolerates_stray_semicolons_and_whitespace():
    policy = parse_csp(" ;; default-src\t'self'\n ;\r\n;script-src   'none' ;;")
    assert policy.directives == {"default-src": ["'self'"], "script-src": ["'none'"]}
    assert not policy.truncated


def test_parse_duplicate_directive_keeps_first():
    policy = parse_csp("script-src 'self'; Script-Src *; script-src https:")
    assert policy.directives["script-src"] == ["'self'"]
    assert policy.duplicates == ["script-src"]


def test_parse_directive_without_value():
    policy = parse_csp("upgrade-insecure-requests; default-src")
    assert policy.directives == {"upgrade-insecure-requests": [], "default-src": []}
    assert policy.effective("img-src") == []


def test_parse_drops_non_ascii_directive():
    policy = parse_csp("default-src 'self'; script-src ‘self’; img-src *")
    assert "script-src" not in policy.directives
    assert len(policy.ignored) == 1
    assert list(policy.directives) == ["default-src", "img-src"]


def test_parse_splits_on_ascii_whitespace_only():
    policy = parse_csp("script-src a.example\x0cb.example")
    assert policy.directives["script-src"] == ["a.example", "b.example"]


@pytest.mark.parametrize("value", ["", "   ", ";;;", None, b""])
def test_parse_empty_values(value):
    policy = parse_csp(value)
    assert policy.directives == {} and policy.duplicates == []


def test_parse_accepts_bytes_with_invalid_utf8():
    policy = parse_csp(b"default-src 'self'; img-src \xff\xfe")
    assert policy.directives == {"default-src": ["'self'"]}
    assert len(policy.ignored) == 1


@pytest.mark.parametrize("value", [42, 3.5, ["default-src 'self'"], {"a": 1}, object()])
def test_parse_rejects_unsupported_types(value):
    with pytest.raises(TypeError):
        parse_csp(value)


def test_parse_does_not_split_commas():
    policy = parse_csp("default-src 'self', script-src 'none'")
    assert list(policy.directives) == ["default-src"]
    assert policy.directives["default-src"] == ["'self',", "script-src", "'none'"]


def test_header_list_splits_policies_and_skips_empty_ones():
    policies = parse_csp_header_list("default-src 'self', ,;, script-src 'none' ,")
    assert [list(p.directives) for p in policies] == [["default-src"], ["script-src"]]
    assert all(not p.report_only for p in policies)


def test_header_list_marks_report_only_and_caps_policy_count():
    policies = parse_csp_header_list(",".join(f"img-src h{i}.example" for i in range(100)), report_only=True)
    assert len(policies) == 16
    assert all(p.report_only for p in policies)
    assert policies[-1].truncated and not policies[0].truncated


def test_parse_bounds_sources_names_and_tokens():
    value = "script-src " + " ".join(f"h{i}.example" for i in range(1000)) + "; " + "x" * 500 + " a; img-src " + "y" * 5000
    policy = parse_csp(value)
    assert len(policy.directives["script-src"]) == 256
    assert policy.truncated
    assert all(len(name) <= 64 for name in policy.directives)
    assert len(policy.directives["img-src"][0]) == 512


def test_parse_bounds_directive_count():
    policy = parse_csp(";".join(f"d{i}-src 'self'" for i in range(5000)))
    assert len(policy.directives) == 128 and policy.truncated


def test_parse_marks_oversized_input_truncated():
    policy = parse_csp("img-src " + "a" * (MAX_INPUT_CHARS + 10))
    assert policy.truncated


# --- fallback --------------------------------------------------------------

@pytest.mark.parametrize("target, policy_text, expected", [
    ("script-src-elem", "default-src a; script-src b; script-src-elem c", "script-src-elem"),
    ("script-src-elem", "default-src a; script-src b", "script-src"),
    ("script-src-attr", "default-src a; script-src b; script-src-elem c", "script-src"),
    ("script-src-attr", "default-src a", "default-src"),
    ("style-src-elem", "default-src a; style-src b", "style-src"),
    ("style-src-attr", "default-src a; style-src-elem b", "default-src"),
    ("worker-src", "default-src a; script-src b; child-src c", "child-src"),
    ("worker-src", "default-src a; script-src b", "script-src"),
    ("frame-src", "default-src a; child-src c", "child-src"),
    ("frame-src", "default-src a; script-src b", "default-src"),
    ("object-src", "default-src a", "default-src"),
    ("img-src", "script-src b", None),
    ("base-uri", "default-src a", None),
    ("form-action", "default-src a", None),
    ("frame-ancestors", "default-src a", None),
])
def test_governing_follows_csp3_fallback(target, policy_text, expected):
    assert parse_csp(policy_text).governing(target) == expected


def test_effective_returns_copy_or_none():
    policy = parse_csp("default-src 'self'; script-src a.example")
    effective = policy.effective("Script-Src-Elem ")
    assert effective == ["a.example"]
    effective.append("evil.example")
    assert policy.directives["script-src"] == ["a.example"]
    assert policy.effective("connect-src") == ["'self'"]
    assert policy.effective("base-uri") is None
    assert policy.effective("no-such-directive") is None


def test_meta_policy_ignores_frame_ancestors_in_effective():
    text = "frame-ancestors 'none'; sandbox; default-src 'self'"
    assert parse_csp(text).effective("frame-ancestors") == ["'none'"]
    meta = parse_csp(text, meta=True)
    assert meta.effective("frame-ancestors") is None
    assert meta.governing("sandbox") is None
    assert meta.effective("img-src") == ["'self'"]


def test_fallback_table_is_consistent():
    for name, chain in FALLBACKS.items():
        assert chain[0] == name
        assert chain[-1] == "default-src"
        assert set(chain) <= KNOWN_DIRECTIVES


def test_to_dict_is_json_ready_and_redacts():
    policy = parse_csp(f"script-src 'nonce-{GOOD_NONCE}' https://user:hunter2pass@h.example/p?key=QUERYSECRET99; img-src *")
    data = policy.to_dict()
    text = json.dumps(data)
    assert GOOD_NONCE not in text and "hunter2pass" not in text and "QUERYSECRET99" not in text
    assert data["directives"]["img-src"] == ["*"]
    assert data["governing"]["script-src-elem"] == "script-src"
    assert data["governing"]["base-uri"] is None
    assert data["report_only"] is False and data["meta"] is False
    # Raw tokens stay available for analysis.
    assert GOOD_NONCE in policy.directives["script-src"][0]


# --- analysis: overall -----------------------------------------------------

def test_strict_policy_produces_no_weakness_signals():
    signals = analyze_csp(STRICT)
    assert all(isinstance(s, Signal) and s.analyzer == "csp" for s in signals)
    assert kinds(signals) == []


def test_missing_header_in_mapping():
    signals = analyze_csp({"Content-Type": "text/html"})
    assert kinds(signals) == ["csp.missing"]
    assert signals[0].severity == "low"
    assert "absent" in signals[0].title


@pytest.mark.parametrize("value", ["", "  ;; ", ",,,", b""])
def test_empty_policy_value(value):
    assert kinds(analyze_csp(value)) == ["csp.empty"]


@pytest.mark.parametrize("value", [None, 7, 1.5, object()])
def test_analyze_rejects_unsupported_types(value):
    with pytest.raises(TypeError):
        analyze_csp(value)


@pytest.mark.parametrize("value", [["not-a-pair"], [("a", "b", "c")], {"x", "y"}, [b"raw"]])
def test_analyze_rejects_malformed_header_pairs(value):
    with pytest.raises(TypeError):
        analyze_csp(value)


def test_flags_with_headers_raise_value_error():
    with pytest.raises(ValueError):
        analyze_csp({"content-security-policy": "default-src 'self'"}, report_only=True)
    with pytest.raises(ValueError):
        analyze_csp([("content-security-policy", "default-src 'self'")], meta=True)


def test_headers_are_case_insensitive_and_accept_pairs_bytes_and_lists():
    expected = kinds(analyze_csp("default-src *"))
    assert "csp.wildcard-source" in expected
    assert kinds(analyze_csp({"CONTENT-Security-Policy": "default-src *"})) == expected
    assert kinds(analyze_csp([(b"Content-Security-Policy", b"default-src *")])) == expected
    assert kinds(analyze_csp({"content-security-policy": ["default-src *"]})) == expected
    assert kinds(analyze_csp(iter([("Content-Security-Policy", "default-src *")]))) == expected


def test_titles_are_factual_not_verdicts():
    signals = analyze_csp("default-src * 'unsafe-inline' 'unsafe-eval' data: http://1.2.3.4; plugin-types x; foo bar")
    assert len(signals) > 5
    for signal in signals:
        assert "vulnerable" not in signal.title.lower()
        assert "exploit" not in signal.title.lower()


def test_output_is_sorted_by_priority_and_deterministic():
    value = "default-src * 'unsafe-inline' data: blob:; script-src 'unsafe-eval' https: *.github.io; report-uri /r"
    first, second = analyze_csp(value), analyze_csp(value)
    assert dump(first) == dump(second)
    ranks = [s.rank for s in first]
    assert ranks == sorted(ranks, reverse=True)
    assert first[0].severity == "high"


# --- analysis: unsafe-inline / unsafe-eval ---------------------------------

def test_unsafe_inline_in_script_src_is_high_priority():
    signal = find(analyze_csp("script-src 'self' 'unsafe-inline'"), "csp.unsafe-inline")
    assert signal.severity == "high"
    assert signal.location == "content-security-policy[0]:script-src"
    assert signal.detail["applies_to"] == ["script-src-elem", "script-src-attr"]


def test_unsafe_inline_via_default_src_fallback_reports_script_and_style():
    signals = [s for s in analyze_csp("default-src 'self' 'unsafe-inline'") if s.kind == "csp.unsafe-inline"]
    assert sorted(s.severity for s in signals) == ["high", "low"]
    assert all(s.location.endswith(":default-src") for s in signals)


def test_unsafe_inline_style_only_is_low():
    signals = analyze_csp("default-src 'self'; style-src 'self' 'unsafe-inline'")
    signal = find(signals, "csp.unsafe-inline")
    assert signal.severity == "low" and signal.detail["applies_to"] == ["style-src-elem", "style-src-attr"]
    assert len([s for s in signals if s.kind == "csp.unsafe-inline"]) == 1


@pytest.mark.parametrize("extra, reason", [
    (f"'nonce-{GOOD_NONCE}'", "nonce-or-hash"),
    ("'sha256-B2yPHKaXnvFWtRChIbabYmUBFZdVfKKXHbWtWidDVF8='", "nonce-or-hash"),
    ("'strict-dynamic'", "strict-dynamic"),
])
def test_unsafe_inline_neutralised_for_script(extra, reason):
    signals = analyze_csp(f"script-src 'unsafe-inline' {extra}")
    assert "csp.unsafe-inline" not in kinds(signals)
    signal = find(signals, "csp.unsafe-inline-ignored")
    assert signal.severity == "info" and reason in signal.detail["neutralised_by"]


def test_strict_dynamic_does_not_neutralise_inline_style():
    signals = analyze_csp("default-src 'unsafe-inline' 'strict-dynamic'")
    assert find(signals, "csp.unsafe-inline").detail["applies_to"] == ["style-src-elem", "style-src-attr"]
    assert find(signals, "csp.unsafe-inline-ignored").detail["applies_to"] == ["script-src-elem", "script-src-attr"]


def test_script_src_attr_unsafe_inline_reported_on_its_own_directive():
    signals = analyze_csp(f"script-src 'nonce-{GOOD_NONCE}'; script-src-attr 'unsafe-inline'")
    signal = find(signals, "csp.unsafe-inline", "script-src-attr")
    assert signal.severity == "high" and signal.detail["applies_to"] == ["script-src-attr"]


def test_shadowed_directive_is_not_evaluated_for_inline():
    # script-src no longer decides inline script once -elem and -attr are present.
    signals = analyze_csp("script-src 'unsafe-inline'; script-src-elem 'self'; script-src-attr 'none'")
    assert "csp.unsafe-inline" not in kinds(signals)


def test_unsafe_eval_uses_script_src_then_default_src():
    assert find(analyze_csp("script-src 'self' 'unsafe-eval'"), "csp.unsafe-eval").severity == "medium"
    assert find(analyze_csp("default-src 'unsafe-eval'"), "csp.unsafe-eval").location.endswith(":default-src")
    # script-src-elem does not govern eval; script-src does.
    assert "csp.unsafe-eval" not in kinds(analyze_csp("script-src 'self'; script-src-elem 'unsafe-eval'"))
    assert "csp.unsafe-eval" not in kinds(analyze_csp("default-src 'self'; style-src 'unsafe-eval'"))


# --- analysis: wildcard and scheme sources ---------------------------------

@pytest.mark.parametrize("source, kind, severity", [
    ("*", "csp.wildcard-source", "high"),
    ("https://*", "csp.wildcard-source", "high"),
    ("*.com", "csp.wildcard-source", "high"),
    ("https:", "csp.scheme-source", "high"),
    ("http:", "csp.scheme-source", "high"),
    ("data:", "csp.scheme-source", "high"),
    ("blob:", "csp.scheme-source", "medium"),
    ("filesystem:", "csp.scheme-source", "medium"),
    ("HTTPS:", "csp.scheme-source", "high"),
])
def test_lax_sources_in_script_src(source, kind, severity):
    signal = find(analyze_csp(f"script-src {source}"), kind, "script-src")
    assert signal.severity == severity
    assert "script-src-elem" in signal.detail["governs"]


@pytest.mark.parametrize("directive, source, severity", [
    ("img-src", "*", "info"),
    ("img-src", "data:", "info"),
    ("style-src", "https:", "low"),
    ("connect-src", "*", "low"),
    ("object-src", "*", "medium"),
    ("base-uri", "*", "medium"),
    ("form-action", "https:", "low"),
    ("frame-ancestors", "*", "medium"),
    ("worker-src", "blob:", "low"),
])
def test_lax_source_priority_depends_on_directive(directive, source, severity):
    signals = analyze_csp(f"default-src 'none'; {directive} {source}")
    lax = [s for s in signals if s.kind in ("csp.wildcard-source", "csp.scheme-source")]
    assert len(lax) == 1 and lax[0].severity == severity
    assert lax[0].location.endswith(":" + directive)


def test_default_src_wildcard_lists_what_it_governs():
    signal = find(analyze_csp("default-src *; script-src 'self'; object-src 'none'"), "csp.wildcard-source")
    assert "script-src-elem" not in signal.detail["governs"]
    assert "object-src" not in signal.detail["governs"]
    assert {"img-src", "connect-src", "style-src-elem"} <= set(signal.detail["governs"])
    assert signal.severity == "low"


def test_strict_dynamic_downgrades_host_and_scheme_sources_for_script():
    signals = analyze_csp(f"script-src 'nonce-{GOOD_NONCE}' 'strict-dynamic' https: *; object-src 'none'")
    lax = [s for s in signals if s.kind in ("csp.wildcard-source", "csp.scheme-source")]
    assert len(lax) == 2 and all(s.severity == "info" for s in lax)
    assert all(s.detail["ignored_for_script_by_strict_dynamic"] for s in lax)


def test_specific_hosts_and_subdomain_wildcards_are_not_flagged_as_wildcards():
    signals = analyze_csp("script-src 'self' https://cdn.example.org *.example.org wss://ws.example.org:443")
    assert "csp.wildcard-source" not in kinds(signals) and "csp.scheme-source" not in kinds(signals)


# --- analysis: missing directives ------------------------------------------

def test_missing_directives_reported():
    found = kinds(analyze_csp("script-src 'self'"))
    for kind in ("csp.missing-object-src", "csp.missing-base-uri", "csp.missing-form-action",
                 "csp.missing-frame-ancestors"):
        assert kind in found
    assert "csp.missing-script-src" not in found


def test_default_src_covers_object_src_but_not_the_others():
    found = kinds(analyze_csp("default-src 'self'"))
    assert "csp.missing-object-src" not in found and "csp.missing-script-src" not in found
    assert {"csp.missing-base-uri", "csp.missing-form-action", "csp.missing-frame-ancestors"} <= set(found)


def test_missing_script_restriction():
    signal = find(analyze_csp("img-src 'self'; object-src 'none'"), "csp.missing-script-src")
    assert signal.severity == "medium"
    partial = find(analyze_csp("script-src-elem 'self'"), "csp.missing-script-src")
    assert partial.detail["unrestricted"] == ["script-src-attr"]


def test_missing_base_uri_is_raised_for_nonce_policies():
    assert find(analyze_csp("script-src 'self'"), "csp.missing-base-uri").severity == "low"
    assert find(analyze_csp(f"script-src 'nonce-{GOOD_NONCE}'"), "csp.missing-base-uri").severity == "medium"


def test_missing_frame_ancestors_considers_x_frame_options():
    covered = find(analyze_csp({"Content-Security-Policy": "default-src 'self'", "X-Frame-Options": "DENY"}),
                   "csp.missing-frame-ancestors")
    assert covered.severity == "info" and covered.detail["x_frame_options"] == "DENY"
    bare = find(analyze_csp({"Content-Security-Policy": "default-src 'self'"}), "csp.missing-frame-ancestors")
    assert bare.severity == "low" and bare.detail["x_frame_options_visible"] is True


def test_meta_policy_frame_ancestors_is_ignored_not_missing():
    signals = analyze_csp("default-src 'self'; frame-ancestors 'none'; report-uri /r", meta=True)
    ignored = [s for s in signals if s.kind == "csp.meta-ignored-directive"]
    assert sorted(s.location for s in ignored) == [
        "meta:content-security-policy[0]:frame-ancestors", "meta:content-security-policy[0]:report-uri"]
    assert "csp.missing-frame-ancestors" not in kinds(signals)
    assert "csp.report-uri-without-report-to" in kinds(signals)
    # The same text in a header keeps frame-ancestors effective.
    header = analyze_csp("default-src 'self'; frame-ancestors 'none'")
    assert "csp.meta-ignored-directive" not in kinds(header)
    assert "csp.missing-frame-ancestors" not in kinds(header)


def test_meta_policy_is_parsed_as_a_single_policy():
    signals = analyze_csp("default-src 'self', script-src 'none'", meta=True)
    assert "csp.multiple-policies" not in kinds(signals)
    assert find(signals, "csp.meta-comma").severity == "info"


# --- analysis: nonces ------------------------------------------------------

def test_short_nonce():
    signal = find(analyze_csp("script-src 'nonce-abc123'"), "csp.nonce-short")
    assert signal.severity == "medium"
    assert signal.detail["length"] == 6 and signal.detail["estimated_max_bits"] < 128
    assert "single response" in signal.detail["note"]


def test_hex_nonce_is_measured_at_four_bits_per_character():
    signals = analyze_csp("script-src 'nonce-0123456789abcdef01234567'")
    signal = find(signals, "csp.nonce-short")
    assert signal.detail["alphabet"] == "hex" and signal.detail["estimated_max_bits"] == 96
    assert "csp.nonce-short" not in kinds(analyze_csp("script-src 'nonce-0123456789abcdef0123456789abcdef'"))


def test_good_nonce_has_no_quality_signal_and_reuse_is_never_claimed():
    signals = analyze_csp(f"script-src 'nonce-{GOOD_NONCE}'")
    assert not [k for k in kinds(signals) if k.startswith("csp.nonce")]
    assert "reuse" not in " ".join(s.title.lower() for s in analyze_csp("script-src 'nonce-abc'"))
    assert not [k for k in kinds(analyze_csp("script-src 'nonce-abc'")) if "reuse" in k]


def test_low_variety_and_malformed_nonces():
    low = find(analyze_csp("script-src 'nonce-" + "a" * 32 + "'"), "csp.nonce-low-variety")
    assert low.detail["distinct_characters"] == 1
    bad = find(analyze_csp("script-src 'nonce-abc$%^def'"), "csp.nonce-malformed")
    assert bad.severity == "low"


def test_style_nonce_is_lower_priority_and_img_nonce_is_skipped():
    assert find(analyze_csp("default-src 'none'; style-src 'nonce-abc'"), "csp.nonce-short").severity == "low"
    assert "csp.nonce-short" not in kinds(analyze_csp("default-src 'none'; img-src 'nonce-abc'"))


# --- analysis: host checks -------------------------------------------------

@pytest.mark.parametrize("source, category", [
    ("https://ajax.googleapis.com", "library-cdn"),
    ("cdn.jsdelivr.net", "library-cdn"),
    ("accounts.google.com", "jsonp"),
    ("*.googleapis.com", "jsonp"),
    ("*.github.io", "user-content"),
    ("https://*.amazonaws.com", "user-content"),
    ("storage.googleapis.com", "user-content"),
])
def test_indicator_hosts_in_script_allow_list(source, category):
    signal = find(analyze_csp(f"script-src 'self' {source}"), "csp.allowlist-indicator-host")
    assert category in signal.detail["categories"]
    assert signal.severity == "medium" and signal.confidence <= 0.5
    assert "indicator" in signal.title and "indicator only" in signal.detail["note"]


def test_indicator_hosts_not_flagged_for_single_tenant_or_other_directives():
    assert "csp.allowlist-indicator-host" not in kinds(analyze_csp("script-src mysite.github.io example.org"))
    assert "csp.allowlist-indicator-host" not in kinds(
        analyze_csp("default-src 'none'; img-src cdn.jsdelivr.net; style-src cdnjs.cloudflare.com"))


def test_indicator_host_downgraded_by_strict_dynamic_and_path():
    strict = find(analyze_csp(f"script-src 'nonce-{GOOD_NONCE}' 'strict-dynamic' cdn.jsdelivr.net"),
                  "csp.allowlist-indicator-host")
    assert strict.severity == "info" and strict.detail["ignored_by_strict_dynamic"] is True
    pathed = find(analyze_csp("script-src cdn.jsdelivr.net/npm/pkg@1/"), "csp.allowlist-indicator-host")
    assert pathed.detail["path_restricted"] is True and pathed.confidence < 0.5


def test_indicator_table_is_wellformed():
    assert 10 <= len(INDICATOR_HOSTS) <= 60
    hosts = [host for host, _, _ in INDICATOR_HOSTS]
    assert len(hosts) == len(set(hosts))
    for host, category, note in INDICATOR_HOSTS:
        assert host == host.lower() and "/" not in host and note
        assert category in {"jsonp", "library-cdn", "script-loader", "user-content"}


@pytest.mark.parametrize("source, internal, version", [
    ("http://203.0.113.9", False, 4),
    ("172.32.0.1", False, 4),
    ("172.16.9.1", True, 4),
    ("169.254.169.254", True, 4),
    ("10.0.0.5:8443", True, 4),
    ("https://192.168.1.10/app", True, 4),
    ("127.0.0.1", True, 4),
    ("http://[::1]:8080", True, 6),
])
def test_ip_address_sources(source, internal, version):
    signal = find(analyze_csp(f"script-src {source}"), "csp.ip-source")
    assert signal.severity == "low"
    assert signal.detail["internal_range"] is internal and signal.detail["ip_version"] == version


def test_ip_source_in_passive_directive_is_info_and_non_ips_are_skipped():
    assert find(analyze_csp("default-src 'none'; img-src 10.1.2.3"), "csp.ip-source").severity == "info"
    assert "csp.ip-source" not in kinds(analyze_csp("script-src 1.2.3.example 999.1.1.1 1.2.3"))


def test_plain_http_source_and_https_hints():
    signal = find(analyze_csp("script-src https://a.example http://b.example"), "csp.http-source")
    assert signal.severity == "low" and signal.confidence == 0.5
    assert signal.detail["https_hints"] == ["https sources in the same directive"]
    assert "b.example" in signal.evidence and "a.example" not in signal.evidence
    hsts = find(analyze_csp({"Content-Security-Policy": "script-src http://b.example",
                             "Strict-Transport-Security": "max-age=1"}), "csp.http-source")
    assert hsts.confidence == 0.8
    upgraded = find(analyze_csp("upgrade-insecure-requests; script-src http://b.example ws://c.example"),
                    "csp.http-source")
    assert upgraded.severity == "info"
    assert "csp.http-source" not in kinds(analyze_csp("script-src https://a.example"))


# --- analysis: directives --------------------------------------------------

def test_report_uri_without_report_to():
    assert "csp.report-uri-without-report-to" in kinds(analyze_csp("default-src 'self'; report-uri /csp"))
    both = analyze_csp("default-src 'self'; report-uri /csp; report-to csp-endpoint")
    assert "csp.report-uri-without-report-to" not in kinds(both)


@pytest.mark.parametrize("directive", ["block-all-mixed-content", "plugin-types application/pdf", "referrer origin"])
def test_deprecated_directives(directive):
    signal = find(analyze_csp(f"default-src 'self'; {directive}"), "csp.deprecated-directive")
    assert signal.severity == "info" and signal.detail["reason"]
    assert "csp.unknown-directive" not in kinds(analyze_csp(f"default-src 'self'; {directive}"))


def test_unknown_directive_with_suggestion():
    signal = find(analyze_csp("default-src 'self'; scirpt-src 'self'; totally-made-up x"), "csp.unknown-directive")
    assert signal.severity == "low"
    by_location = {s.location: s for s in analyze_csp("scirpt-src 'self'; totally-made-up x")
                   if s.kind == "csp.unknown-directive"}
    assert by_location["content-security-policy[0]:scirpt-src"].detail["closest_known"] == "script-src"
    assert by_location["content-security-policy[0]:totally-made-up"].detail["closest_known"] == ""


def test_known_directives_are_not_reported_unknown():
    value = "; ".join(f"{name} x" for name in sorted(KNOWN_DIRECTIVES))
    assert "csp.unknown-directive" not in kinds(analyze_csp(value))


def test_duplicate_directive_signal():
    signals = analyze_csp("script-src 'self'; script-src * 'unsafe-inline'")
    assert find(signals, "csp.duplicate-directive").location.endswith(":script-src")
    # The ignored second occurrence must not produce weakness signals.
    assert "csp.unsafe-inline" not in kinds(signals) and "csp.wildcard-source" not in kinds(signals)


def test_non_ascii_directive_signal():
    signals = analyze_csp("default-src 'self'; script-src “self”")
    assert find(signals, "csp.non-ascii-directive").severity == "low"


@pytest.mark.parametrize("token", ["self", "none", "unsafe-inline", "strict-dynamic", "nonce-abcdef", "sha256-abc="])
def test_unquoted_keywords(token):
    signal = find(analyze_csp(f"script-src {token}"), "csp.unquoted-keyword")
    assert signal.severity == "low"
    assert "csp.unsafe-inline" not in kinds(analyze_csp(f"script-src {token}"))


@pytest.mark.parametrize("token", ["'unsafe-inlin'", "'self", "self'", "\"self\"", "https://", "a.example:port", "[::1", "ex!ample"])
def test_invalid_source_expressions(token):
    assert "csp.invalid-source" in kinds(analyze_csp(f"script-src {token}"))


def test_none_with_other_sources():
    assert "csp.none-with-other-sources" in kinds(analyze_csp("object-src 'none' https://a.example"))
    assert "csp.none-with-other-sources" not in kinds(analyze_csp("object-src 'none'"))


def test_non_source_list_directives_are_not_parsed_as_sources():
    signals = analyze_csp(STRICT + "; sandbox allow-scripts; require-trusted-types-for 'script'; "
                                   "trusted-types default 'allow-duplicates'; report-to grp")
    assert kinds(signals) == []


# --- analysis: report-only and multiple policies ---------------------------

def test_report_only_value_enforces_nothing():
    signals = analyze_csp("default-src * 'unsafe-inline'", report_only=True)
    report = find(signals, "csp.report-only")
    assert report.severity == "low" and "nothing is enforced" in report.title
    others = [s for s in signals if s.kind != "csp.report-only"]
    assert others and all(s.severity == "info" and s.detail["report_only"] for s in others)
    assert all(s.location.startswith("content-security-policy-report-only") for s in signals)


def test_report_only_header_next_to_enforced_policy():
    signals = analyze_csp({
        "Content-Security-Policy": STRICT,
        "Content-Security-Policy-Report-Only": "script-src 'unsafe-inline'",
    })
    report = find(signals, "csp.report-only")
    assert report.severity == "info" and report.detail == {"report_only_policies": 1, "enforced_policies": 1}
    assert find(signals, "csp.unsafe-inline").severity == "info"
    assert find(signals, "csp.multiple-policies").detail["enforced_policies"] == 1
    # Missing-directive checks use the enforced policy only.
    assert not [k for k in kinds(signals) if k.startswith("csp.missing")]


def test_report_only_header_alone_in_mapping():
    signals = analyze_csp({"content-security-policy-report-only": "default-src 'self'"})
    assert "csp.missing" not in kinds(signals)
    assert find(signals, "csp.report-only").detail["enforced_policies"] == 0
    assert find(signals, "csp.missing-base-uri").severity == "info"


def test_meta_report_only_is_called_out():
    signals = analyze_csp("default-src 'self'", report_only=True, meta=True)
    assert find(signals, "csp.meta-report-only").severity == "low"


def test_multiple_policies_state_intersection_and_reduce_confidence():
    single = find(analyze_csp("default-src * 'unsafe-inline'"), "csp.wildcard-source")
    signals = analyze_csp("default-src * 'unsafe-inline', script-src 'self'")
    multi = find(signals, "csp.multiple-policies")
    assert "intersection" in multi.title and multi.detail["enforced_policies"] == 2
    lax = find(signals, "csp.wildcard-source")
    assert lax.confidence < single.confidence
    assert lax.detail["other_enforced_policies"] == 1 and lax.detail["policy_index"] == 0
    assert "script-src-elem" in lax.detail["also_governed_by_other_policy"]
    assert "img-src" not in lax.detail["also_governed_by_other_policy"]


def test_missing_checks_use_all_enforced_policies():
    signals = analyze_csp([
        ("Content-Security-Policy", "script-src 'self'; object-src 'none'"),
        ("Content-Security-Policy", "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"),
    ])
    assert not [k for k in kinds(signals) if k.startswith("csp.missing")]
    assert "csp.multiple-policies" in kinds(signals)
    locations = {s.location for s in signals}
    assert all(loc.startswith("content-security-policy") for loc in locations)


def test_single_policy_has_no_multiple_policy_signal():
    assert "csp.multiple-policies" not in kinds(analyze_csp("default-src 'self'"))


# --- redaction, hostile input, performance ---------------------------------

def test_secrets_never_appear_in_signals():
    nonce = "U0VDUkVUTk9OQ0VWQUxVRTEyMzQ1Njc4OTA="
    value = (
        f"script-src 'nonce-{nonce}' 'unsafe-inline' https://alice:S3cr3tPassw0rd@cdn.example/x "
        f"nonce-{nonce}; "
        "report-uri https://reports.example/csp?api_key=REPORTKEY-0123456789abcdef#frag-TOPSECRETFRAG; "
        "made-up-directive https://h.example/?session=SESSIONTOKEN-ABCDEF"
    )
    signals = analyze_csp(value)
    text = dump(signals)
    for secret in (nonce, "S3cr3tPassw0rd", "REPORTKEY-0123456789abcdef", "TOPSECRETFRAG", "SESSIONTOKEN-ABCDEF"):
        assert secret not in text
    assert "redacted" in text
    assert "csp.unknown-directive" in kinds(signals)


def test_short_nonce_is_fully_masked():
    signals = analyze_csp("script-src 'nonce-hunter2'")
    assert "hunter2" not in dump(signals)
    assert "'nonce-*******'" in find(signals, "csp.nonce-short").evidence


def test_long_path_segment_is_redacted():
    token = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    signals = analyze_csp(f"default-src 'self'; report-uri https://r.example/hook/{token}/csp")
    assert token not in dump(signals)
    assert token not in json.dumps(parse_csp(f"report-uri https://r.example/hook/{token}/csp").to_dict())


def test_evidence_is_single_line_and_bounded():
    value = "script-src 'unsafe-inline' " + " ".join(f"h{i}.example" for i in range(200)) + "\x00\x1b[31m"
    for signal in analyze_csp(value):
        assert len(signal.evidence) <= 300
        assert "\n" not in signal.evidence and "\x1b" not in signal.evidence and "\x00" not in signal.evidence


@pytest.mark.parametrize("value", [
    "\x00\x01\x02",
    "'" * 2000,
    "script-src " + "'" * 999,
    "script-src ((((((((((a+)+)+)+)+)+)+)+)+)+)+!",
    "script-src " + "*." * 300 + "com",
    "script-src " + "[" * 500,
    "script-src ://///:::: @@@ ??? ###",
    "default-src\x00'self'",
    ";" + "," * 50 + ";",
    "script-src 'nonce-' 'sha256-' '' ' ' ':",
    "script-src " + "‮" * 50,
    b"\xff\xfe\xfd script-src *",
    "script-src " + "9" * 400 + "." + "9" * 400,
])
def test_hostile_values_do_not_crash(value):
    signals = analyze_csp(value)
    assert isinstance(signals, list)
    json.dumps([s.to_dict() for s in signals])
    json.dumps(parse_csp(value).to_dict())


def test_signal_count_is_bounded_for_huge_policies():
    value = ",".join("script-src " + " ".join(f"http://10.0.{i % 250}.{j}" for j in range(300)) for i in range(40))
    signals = analyze_csp(value)
    assert len(signals) <= 16 * 256 * 2 + 64


@pytest.mark.parametrize("payload", [
    "a;" * 500_000,
    ";" * 1_000_000,
    "," * 1_000_000,
    "script-src " + "x " * 500_000,
    "script-src " + "'" * 1_000_000,
    "a b," * 250_000,
    "é;" * 500_000,
    "script-src " + "*." * 500_000,
    "script-src 'nonce-" + "A" * 1_000_000 + "'",
    ";".join(f"unknown-directive-number-{i} x" for i in range(40_000)),
])
def test_one_megabyte_hostile_input_is_fast(payload):
    start = time.perf_counter()
    analyze_csp(payload)
    parse_csp(payload)
    parse_csp_header_list(payload)
    assert time.perf_counter() - start < 2.0
