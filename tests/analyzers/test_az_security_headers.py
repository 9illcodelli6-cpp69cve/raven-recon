"""Security-header auditor: parsing, signals, grading, redaction and hostile input."""
import json
import time

import pytest

from raven.analyzers.base import SEVERITIES, Signal
from raven.analyzers.security_headers import (
    ANALYZER,
    HEADER_REFERENCE,
    HstsPolicy,
    PermissionsPolicy,
    analyze_security_headers,
    effective_referrer_policy,
    grade_security_headers,
    parse_hsts,
    parse_permissions_policy,
)

URL = "https://app.example.test/account"

GOOD = [
    ("Content-Type", "text/html; charset=utf-8"),
    ("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload"),
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", 'camera=(), geolocation=(self "https://maps.example.test")'),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Embedder-Policy", "require-corp"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
]


def run(headers, **kw):
    kw.setdefault("url", URL)
    return analyze_security_headers(headers, **kw)


def kinds(signals):
    return {s.kind.removeprefix(ANALYZER + ".") for s in signals}


def one(signals, slug):
    found = [s for s in signals if s.kind == f"{ANALYZER}.{slug}"]
    assert len(found) == 1, f"expected exactly one {slug}, got {sorted(kinds(signals))}"
    return found[0]


def good_with(name, value):
    """The hardened baseline with one header replaced (or removed when value is None)."""
    rest = [(n, v) for n, v in GOOD if n.lower() != name.lower()]
    return rest if value is None else rest + [(name, value)]


def dump(signals):
    return json.dumps([s.to_dict() for s in signals], sort_keys=True)


# ----------------------------------------------------------------- baseline

def test_hardened_response_only_reports_preload_ready():
    signals = run(GOOD)
    assert kinds(signals) == {"hsts.preload-ready"}
    assert all(s.severity == "info" for s in signals)


def test_signals_use_shared_contract_and_modest_severity():
    signals = run({"Date": "Mon, 01 Jan 2029 00:00:00 GMT"})
    assert signals and all(isinstance(s, Signal) for s in signals)
    assert all(s.analyzer == ANALYZER and s.kind.startswith(ANALYZER + ".") for s in signals)
    assert all(s.severity in ("info", "low") for s in signals)
    assert all(s.location.startswith("header:") and s.references for s in signals)


def test_missing_headers_on_html_response():
    signals = run({"Content-Type": "text/html"})
    assert kinds(signals) == {
        "hsts.missing", "csp.missing", "framing.missing", "xcto.missing",
        "referrer-policy.missing", "permissions-policy.missing",
        "coop.missing", "coep.missing", "corp.missing",
    }
    assert one(signals, "hsts.missing").severity == "low"
    assert one(signals, "referrer-policy.missing").severity == "info"


def test_titles_are_factual_not_verdicts():
    signals = run({"Server": "nginx/1.18.0", "X-Frame-Options": "ALLOWALL"})
    for s in signals:
        assert "vulnerab" not in s.title.lower()
        assert "exploit" not in s.title.lower()


def test_non_html_response_skips_document_only_headers():
    signals = run({"Content-Type": "application/json"})
    assert kinds(signals) == {"hsts.missing", "xcto.missing", "corp.missing"}


def test_explicit_is_html_overrides_content_type():
    signals = run({"Content-Type": "application/json"}, is_html=True)
    assert {"csp.missing", "framing.missing"} <= kinds(signals)
    assert "csp.missing" not in kinds(run({"Content-Type": "text/html"}, is_html=False))


def test_unknown_content_type_lowers_confidence():
    unknown = one(run({"Date": "x"}), "csp.missing")
    known = one(run({"Content-Type": "text/html"}), "csp.missing")
    assert unknown.confidence < known.confidence


# ----------------------------------------------------------------- input shapes

def test_dict_and_pair_list_give_identical_output():
    as_list = run(GOOD + [("Server", "Apache/2.4.41")])
    as_dict = run({**dict(GOOD), "Server": "Apache/2.4.41"})
    assert dump(as_list) == dump(as_dict)


def test_header_names_are_case_insensitive_and_accept_bytes():
    signals = run([
        (b"X-CONTENT-TYPE-OPTIONS", b"nosniff"),
        ("  strict-transport-SECURITY ", "max-age=63072000; includeSubDomains"),
    ])
    assert "xcto.missing" not in kinds(signals)
    assert "hsts.missing" not in kinds(signals)


def test_dict_value_list_is_treated_as_repeated_header():
    signals = run({"X-Frame-Options": ["DENY", "SAMEORIGIN"]})
    assert "xfo.conflicting-values" in kinds(signals)


def test_empty_or_none_headers_yield_single_notice():
    for empty in (None, {}, [], ()):
        signals = analyze_security_headers(empty)
        assert kinds(signals) == {"no-headers"}


@pytest.mark.parametrize("bad", ["Server: nginx", b"Server: nginx", 42, object()])
def test_wrong_container_type_raises_type_error(bad):
    with pytest.raises(TypeError):
        analyze_security_headers(bad)


def test_malformed_entries_are_skipped():
    signals = run([
        None, 7, "ab", ("only-one",), ("a", "b", "c"), (None, "x"), (12, "x"),
        ("X-Frame-Options", {"nested": "dict"}), ("X-Frame-Options", None),
        ("", "empty-name"), ("X-Content-Type-Options", "nosniff"),
    ])
    assert "xcto.missing" not in kinds(signals)
    assert "xfo.invalid" in kinds(signals)  # the None value counts as an empty header


def test_control_characters_never_reach_output():
    signals = run({"Server": "Apache/2.4.1\r\nSet-Cookie: injected=1\x00\x1b[31m"})
    text = dump(signals)
    assert "\\r" not in text and "\\n" not in text and "\\u0000" not in text and "\\u001b" not in text


# ----------------------------------------------------------------- HSTS

def test_parse_hsts_full_policy():
    policy = parse_hsts('max-age="31536000" ; INCLUDESUBDOMAINS; preload')
    assert isinstance(policy, HstsPolicy)
    assert policy.valid and policy.max_age == 31_536_000
    assert policy.include_subdomains and policy.preload and policy.preload_eligible
    assert policy.to_dict()["preload_eligible"] is True


@pytest.mark.parametrize("value", [
    "",
    "includeSubDomains",
    "max-age=abc",
    "max-age=-1",
    "max-age=31536000s",
    "max-age=1; max-age=2",
    "max-age=31536000, includeSubDomains",
    "max-age=٣١",
    "max-age=" + "9" * 5000,
    "max-age=1; includeSubDomains=true",
    "=5; max-age=1",
])
def test_parse_hsts_rejects_malformed_values(value):
    policy = parse_hsts(value)
    assert not policy.valid and policy.errors
    signals = run(good_with("Strict-Transport-Security", value))
    assert one(signals, "hsts.invalid").severity == "low"


def test_hsts_comma_separator_gets_a_specific_error():
    policy = parse_hsts("max-age=31536000, includeSubDomains")
    assert any("separated by ';'" in e for e in policy.errors)


def test_hsts_max_age_zero():
    signals = run(good_with("Strict-Transport-Security", "max-age=0"))
    assert "hsts.max-age-zero" in kinds(signals)
    assert "hsts.no-include-subdomains" not in kinds(signals)


@pytest.mark.parametrize("value, expected", [
    ("max-age=300; includeSubDomains", "hsts.short-max-age"),
    ("max-age=15552000; includeSubDomains", "hsts.max-age-below-one-year"),
])
def test_hsts_max_age_thresholds(value, expected):
    signals = run(good_with("Strict-Transport-Security", value))
    assert expected in kinds(signals)


def test_hsts_long_max_age_without_subdomains_is_info_only():
    signals = run(good_with("Strict-Transport-Security", "max-age=31536000"))
    assert one(signals, "hsts.no-include-subdomains").severity == "info"
    assert not {"hsts.short-max-age", "hsts.max-age-below-one-year"} & kinds(signals)


@pytest.mark.parametrize("value, unmet", [
    ("max-age=31536000; preload", "includeSubDomains missing"),
    ("max-age=86400; includeSubDomains; preload", "max-age below 31536000"),
])
def test_hsts_preload_not_eligible(value, unmet):
    signal = one(run(good_with("Strict-Transport-Security", value)), "hsts.preload-not-eligible")
    assert signal.severity == "low" and unmet in signal.detail["unmet"]


def test_hsts_unknown_directive_is_reported_but_policy_stays_valid():
    signals = run(good_with("Strict-Transport-Security", "max-age=63072000; includeSubDomain"))
    assert one(signals, "hsts.unknown-directive").detail["unknown_directives"] == ["includesubdomain"]
    assert "hsts.invalid" not in kinds(signals)


def test_hsts_not_expected_on_plain_http():
    assert "hsts.missing" not in kinds(run({"Content-Type": "text/html"}, url="http://app.example.test/"))
    signals = run({"Strict-Transport-Security": "max-age=1"}, url="HTTP://app.example.test/")
    assert "hsts.over-http" in kinds(signals) and "hsts.short-max-age" not in kinds(signals)


def test_hsts_unknown_scheme_is_info_with_lower_confidence():
    signal = one(analyze_security_headers({"Date": "x"}), "hsts.missing")
    assert signal.severity == "info" and signal.confidence <= 0.5


@pytest.mark.parametrize("url", ["https://192.0.2.10/", "https://user@[2001:db8::1]:8443/x"])
def test_hsts_not_expected_for_ip_literal_hosts(url):
    assert "hsts.missing" not in kinds(run({"Date": "x"}, url=url))
    assert "hsts.ip-host" in kinds(run({"Strict-Transport-Security": "max-age=1"}, url=url))


def test_hsts_repeated_header_uses_first_value():
    signals = run([
        ("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
        ("Strict-Transport-Security", "max-age=0"),
    ])
    multiple = one(signals, "hsts.multiple")
    assert multiple.severity == "low" and multiple.detail["values_differ"] is True
    assert "hsts.max-age-zero" not in kinds(signals)


# ----------------------------------------------------------------- framing

@pytest.mark.parametrize("value", ["DENY", "deny", "SameOrigin", "DENY, DENY"])
def test_xfo_valid_values_without_csp(value):
    headers = [(n, v) for n, v in GOOD if n not in ("X-Frame-Options", "Content-Security-Policy")]
    signals = run(headers + [("Content-Security-Policy", "default-src 'self'"), ("X-Frame-Options", value)])
    assert not {k for k in kinds(signals) if k.startswith(("xfo.", "framing."))}


@pytest.mark.parametrize("value", ["ALLOWALL", "yes", "", "none", "'self'"])
def test_xfo_invalid_value(value):
    headers = [(n, v) for n, v in GOOD if n not in ("X-Frame-Options", "Content-Security-Policy")]
    signals = run(headers + [("Content-Security-Policy", "default-src 'self'"), ("X-Frame-Options", value)])
    assert one(signals, "xfo.invalid").severity == "low"


def test_xfo_allow_from_is_deprecated():
    headers = [(n, v) for n, v in GOOD if n not in ("X-Frame-Options", "Content-Security-Policy")]
    signals = run(headers + [("X-Frame-Options", "ALLOW-FROM https://partner.example.test")])
    assert one(signals, "xfo.allow-from").severity == "low"
    assert "framing.missing" not in kinds(signals)


def test_xfo_allow_from_is_softer_when_frame_ancestors_exists():
    signals = run(good_with("X-Frame-Options", "ALLOW-FROM https://partner.example.test"))
    assert one(signals, "xfo.allow-from").severity == "info"


def test_xfo_conflicting_values():
    signals = run(good_with("Content-Security-Policy", "default-src 'self'")
                  + [("X-Frame-Options", "SAMEORIGIN")])
    conflict = one(signals, "xfo.conflicting-values")
    assert conflict.severity == "low" and conflict.detail["values"] == ["deny", "sameorigin"]


@pytest.mark.parametrize("xfo, ancestors, severity", [
    ("DENY", "frame-ancestors 'self'", "info"),
    ("SAMEORIGIN", "frame-ancestors 'none'", "info"),
    ("DENY", "frame-ancestors https://partner.example.test", "info"),
    ("DENY", "frame-ancestors *", "low"),
    ("SAMEORIGIN", "default-src 'none'; Frame-Ancestors https:", "low"),
])
def test_xfo_disagrees_with_frame_ancestors(xfo, ancestors, severity):
    headers = good_with("Content-Security-Policy", ancestors)
    headers = [(n, v) for n, v in headers if n != "X-Frame-Options"] + [("X-Frame-Options", xfo)]
    signal = one(run(headers), "xfo.frame-ancestors-mismatch")
    assert signal.severity == severity and signal.detail["frame_ancestors"]


@pytest.mark.parametrize("xfo, ancestors", [
    ("DENY", "frame-ancestors 'none'"),
    ("DENY", "frame-ancestors"),
    ("SAMEORIGIN", "script-src 'self'; frame-ancestors 'self'"),
])
def test_xfo_agrees_with_frame_ancestors(xfo, ancestors):
    headers = good_with("Content-Security-Policy", ancestors)
    headers = [(n, v) for n, v in headers if n != "X-Frame-Options"] + [("X-Frame-Options", xfo)]
    assert "xfo.frame-ancestors-mismatch" not in kinds(run(headers))


def test_frame_ancestors_alone_is_enough_framing_protection():
    signals = run(good_with("X-Frame-Options", None))
    assert not {k for k in kinds(signals) if k.startswith(("xfo.", "framing."))}


def test_report_only_frame_ancestors_does_not_count():
    headers = [(n, v) for n, v in GOOD if n not in ("X-Frame-Options", "Content-Security-Policy")]
    signals = run(headers + [("Content-Security-Policy-Report-Only", "frame-ancestors 'none'")])
    assert {"framing.missing", "csp.report-only"} <= kinds(signals)


# ----------------------------------------------------------------- nosniff / referrer

@pytest.mark.parametrize("value, ok", [
    ("nosniff", True), ("NoSniff", True), ("nosniff, nosniff", True),
    ("sniff", False), ("", False), ("none, nosniff", False), ("nosniff;", False),
])
def test_x_content_type_options_first_value_rule(value, ok):
    signals = run(good_with("X-Content-Type-Options", value))
    assert ("xcto.invalid" not in kinds(signals)) is ok


@pytest.mark.parametrize("value, effective", [
    ("no-referrer", "no-referrer"),
    ("NO-REFERRER", "no-referrer"),
    ("no-referrer, strict-origin-when-cross-origin", "strict-origin-when-cross-origin"),
    ("unsafe-url, bogus", "unsafe-url"),
    ("bogus, never", ""),
    ("", ""),
])
def test_effective_referrer_policy_last_recognised_wins(value, effective):
    assert effective_referrer_policy(value)[0] == effective


def test_effective_referrer_policy_spans_repeated_headers():
    effective, recognised, unrecognised = effective_referrer_policy(["same-origin", "origin, what"])
    assert effective == "origin" and recognised == ("same-origin", "origin")
    assert unrecognised == ("what",)


@pytest.mark.parametrize("value, slug, severity", [
    ("unsafe-url", "referrer-policy.unsafe-url", "low"),
    ("no-referrer-when-downgrade", "referrer-policy.no-referrer-when-downgrade", "low"),
    ("origin-when-cross-origin", "referrer-policy.origin-on-downgrade", "info"),
    ("always", "referrer-policy.no-valid-value", "low"),
])
def test_referrer_policy_weak_values(value, slug, severity):
    assert one(run(good_with("Referrer-Policy", value)), slug).severity == severity


def test_referrer_policy_fallback_that_weakens_is_explained():
    signals = run(good_with("Referrer-Policy", "no-referrer, unsafe-url, sometimes"))
    assert {"referrer-policy.unsafe-url", "referrer-policy.fallback-order",
            "referrer-policy.unrecognised-token"} <= kinds(signals)
    order = one(signals, "referrer-policy.fallback-order")
    assert order.detail["effective"] == "unsafe-url"
    assert order.detail["stricter_listed_earlier"] == ["no-referrer"]


def test_referrer_policy_legacy_meta_values_are_named():
    signal = one(run(good_with("Referrer-Policy", "never")), "referrer-policy.no-valid-value")
    assert signal.detail["legacy_meta_only_values"] == ["never"]


# ----------------------------------------------------------------- Permissions-Policy

def test_parse_permissions_policy_allowlists():
    policy = parse_permissions_policy(
        'camera=(), microphone=(self "https://a.example.test"), fullscreen=*, '
        'geolocation=self, autoplay=(self);report-to="x"'
    )
    assert isinstance(policy, PermissionsPolicy) and policy.valid
    assert policy.features["camera"] == ()
    assert policy.features["microphone"] == ("self", "https://a.example.test")
    assert policy.features["fullscreen"] == ("*",)
    assert policy.features["geolocation"] == ("self",)
    assert policy.to_dict()["features"]["autoplay"] == ["self"]


@pytest.mark.parametrize("value", [
    "geolocation 'self'; camera 'none'",
    "camera=('self')",
    "Camera=()",
    "camera=(self",
    'camera=("https://a.example.test)',
    "camera=(), ",
    "camera=() microphone=()",
    "camera=(self,geolocation)",
    "camera==()",
    "=()",
    "camera=(é)",
    'camera=("a\\x")',
])
def test_permissions_policy_syntax_errors(value):
    policy = parse_permissions_policy(value)
    assert not policy.valid and policy.error and policy.error_position >= 0
    signal = one(run(good_with("Permissions-Policy", value)), "permissions-policy.syntax-error")
    assert signal.severity == "low"


def test_permissions_policy_feature_policy_syntax_hint():
    signal = one(run(good_with("Permissions-Policy", "geolocation 'self'; camera 'none'")),
                 "permissions-policy.syntax-error")
    assert "Feature-Policy" in signal.detail["hint"]


def test_permissions_policy_wildcard_for_sensitive_features():
    signals = run(good_with("Permissions-Policy", "camera=*, microphone=(*), fullscreen=*, usb=()"))
    signal = one(signals, "permissions-policy.wildcard-sensitive")
    assert signal.severity == "low"
    assert signal.detail["features"] == ["camera", "microphone"]
    assert signal.detail["all_wildcard_features"] == ["camera", "fullscreen", "microphone"]


def test_permissions_policy_wildcard_for_ordinary_feature_is_quiet():
    signals = run(good_with("Permissions-Policy", "fullscreen=*, picture-in-picture=*"))
    assert not {k for k in kinds(signals) if k.startswith("permissions-policy.")}


def test_permissions_policy_unquoted_origin_and_none_are_ignored_entries():
    signals = run(good_with("Permissions-Policy", "camera=(https://a.example.test), usb=none, midi"))
    signal = one(signals, "permissions-policy.unrecognised-allowlist")
    assert signal.detail["features"] == {
        "camera": ["https://a.example.test"], "midi": ["boolean"], "usb": ["none"],
    }


def test_permissions_policy_duplicate_feature_last_wins():
    policy = parse_permissions_policy("camera=*, camera=()")
    assert policy.features == {"camera": ()} and policy.duplicates == ("camera",)
    signals = run(good_with("Permissions-Policy", "camera=*, camera=()"))
    assert "permissions-policy.duplicate-feature" in kinds(signals)
    assert "permissions-policy.wildcard-sensitive" not in kinds(signals)


def test_permissions_policy_repeated_headers_are_joined():
    signals = run(good_with("Permissions-Policy", None)
                  + [("Permissions-Policy", "camera=()"), ("Permissions-Policy", "geolocation=*")])
    assert one(signals, "permissions-policy.wildcard-sensitive").detail["features"] == ["geolocation"]


def test_permissions_policy_empty_value():
    assert "permissions-policy.empty" in kinds(run(good_with("Permissions-Policy", "")))


# ----------------------------------------------------------------- COOP / COEP / CORP

@pytest.mark.parametrize("header, slug, value", [
    ("Cross-Origin-Opener-Policy", "coop", "Same-Origin"),
    ("Cross-Origin-Opener-Policy", "coop", "same-origin, same-origin"),
    ("Cross-Origin-Embedder-Policy", "coep", "require_corp"),
    ("Cross-Origin-Resource-Policy", "corp", "none"),
    ("Cross-Origin-Resource-Policy", "corp", ""),
])
def test_cross_origin_policy_invalid_values(header, slug, value):
    signal = one(run(good_with(header, value)), f"{slug}.invalid")
    assert signal.severity == "low" and signal.location == f"header:{header}"


def test_cross_origin_policy_case_hint():
    signal = one(run(good_with("Cross-Origin-Opener-Policy", "Same-Origin")), "coop.invalid")
    assert "case" in signal.detail["hint"]


def test_cross_origin_policy_parameters_are_allowed():
    signals = run(good_with("Cross-Origin-Opener-Policy", 'same-origin; report-to="coop"'))
    assert not {k for k in kinds(signals) if k.startswith("coop.")}


def test_unsafe_none_is_reported_as_info():
    signals = run(good_with("Cross-Origin-Opener-Policy", "unsafe-none"))
    assert one(signals, "coop.unsafe-none").severity == "info"


def test_coep_without_coop_same_origin_is_not_isolated():
    signals = run(good_with("Cross-Origin-Opener-Policy", "same-origin-allow-popups"))
    assert one(signals, "coep.without-coop-same-origin").detail["coop"] == "same-origin-allow-popups"


# ----------------------------------------------------------------- CSP presence only

def test_csp_is_not_analysed_in_depth():
    weak = "default-src * 'unsafe-inline' 'unsafe-eval'; frame-ancestors 'none'"
    signals = run(good_with("Content-Security-Policy", weak))
    assert not {k for k in kinds(signals) if k.startswith("csp.")}
    assert "unsafe-inline" not in dump(signals)


def test_csp_report_only_alone_is_noted():
    headers = good_with("Content-Security-Policy", None) + [
        ("Content-Security-Policy-Report-Only", "default-src 'self'")]
    signal = one(run(headers), "csp.report-only")
    assert signal.severity == "info" and "CSP analyzer" in signal.detail["note"]


# ----------------------------------------------------------------- deprecated headers

@pytest.mark.parametrize("value, slug, severity", [
    ("1", "xxp.filter-without-block", "low"),
    ("1; report=https://r.example.test/x", "xxp.filter-without-block", "low"),
    ("1; mode=block", "xxp.enabled", "info"),
    ("1; MODE = BLOCK", "xxp.enabled", "info"),
    ("on", "xxp.invalid", "info"),
])
def test_x_xss_protection_values(value, slug, severity):
    assert one(run(GOOD + [("X-XSS-Protection", value)]), slug).severity == severity


def test_x_xss_protection_zero_is_quiet():
    assert not {k for k in kinds(run(GOOD + [("X-XSS-Protection", "0")])) if k.startswith("xxp.")}


def test_deprecated_headers_are_reported():
    signals = run(GOOD + [
        ("Public-Key-Pins", 'pin-sha256="AAAA"; max-age=5184000'),
        ("Public-Key-Pins-Report-Only", 'pin-sha256="BBBB"; max-age=1'),
        ("Expect-CT", "max-age=86400, enforce"),
        ("Feature-Policy", "camera 'none'"),
        ("X-WebKit-CSP", "default-src 'self'"),
    ])
    pins = sorted(s.severity for s in signals if s.kind.endswith("deprecated.public-key-pins"))
    assert pins == ["info", "low"]
    assert {"deprecated.expect-ct", "deprecated.feature-policy",
            "deprecated.legacy-csp-header"} <= kinds(signals)


# ----------------------------------------------------------------- information disclosure

@pytest.mark.parametrize("value, product, version", [
    ("Apache/2.4.41 (Ubuntu)", "Apache", "2.4.41"),
    ("nginx/1.18.0", "nginx", "1.18.0"),
    ("Microsoft-IIS/10.0", "Microsoft-IIS", "10.0"),
    ("Werkzeug/2.0.1 Python/3.9.5", "Werkzeug", "2.0.1"),
    ("Jetty(9.4.z-SNAPSHOT)", "", "9.4"),
    ("Apache/2", "Apache", "2"),
])
def test_server_version_is_extracted(value, product, version):
    signal = one(run(GOOD + [("Server", value)]), "disclosure.server-version")
    assert signal.severity == "low"
    assert signal.detail["products"][0] == {"product": product, "version": version}


@pytest.mark.parametrize("value", ["nginx", "cloudflare", "AmazonS3", "ECS (dcb/7F84)", "", "gws"])
def test_server_without_version_is_quiet(value):
    assert "disclosure.server-version" not in kinds(run(GOOD + [("Server", value)]))


def test_server_os_hint_without_version_is_info():
    signal = one(run(GOOD + [("Server", "Apache (Debian)")]), "disclosure.server-version")
    assert signal.severity == "info" and signal.detail["os_hint"] == "Debian"


def test_powered_by_and_framework_versions():
    signals = run(GOOD + [
        ("X-Powered-By", "PHP/8.1.2"), ("X-AspNet-Version", "4.0.30319"),
        ("X-AspNetMvc-Version", "5.2"), ("X-Generator", "Drupal 10"),
        ("Via", "1.1 varnish (Varnish/6.0)"),
    ])
    assert one(signals, "disclosure.x-powered-by").severity == "low"
    assert len([s for s in signals if s.kind.endswith("disclosure.framework-version")]) == 2
    assert one(signals, "disclosure.via-version").detail["products"] == [
        {"product": "Varnish", "version": "6.0"}]
    assert one(signals, "disclosure.internal-detail").location == "header:X-Generator"


def test_powered_by_without_version_is_info_and_via_protocol_is_ignored():
    signals = run(GOOD + [("X-Powered-By", "Express"), ("Via", "HTTP/1.1 edge, 1.1 google")])
    assert one(signals, "disclosure.x-powered-by").severity == "info"
    assert "disclosure.via-version" not in kinds(signals)


# ----------------------------------------------------------------- redaction

def test_debug_token_values_are_redacted():
    token = "f3a9c1d27be84c0a9d1e"
    signals = run(GOOD + [
        ("X-Debug-Token", token),
        ("X-Debug-Token-Link", f"https://app.example.test/_profiler/{token}"),
        ("X-ChromeLogger-Data", "eyJ2ZXJzaW9uIjoiNC4wIiwicm93cyI6W1sicGFzc3dvcmQ9aHVudGVyMiJdXX0="),
    ])
    assert len([s for s in signals if s.kind.endswith("disclosure.debug-header")]) == 3
    text = dump(signals)
    assert token not in text
    assert "eyJ2ZXJzaW9uIjoiNC4wIiwicm93cyI6" not in text
    assert "_profiler/" in text  # the non-secret part of the link stays useful


def test_credentials_inside_header_values_are_redacted():
    secret = "Zx9Qv7Lm2Rt5Yp8Kd3Wn6Hs1"
    signals = run(GOOD + [
        ("Public-Key-Pins", f'max-age=5; report-uri="https://r.example.test/hpkp?token={secret}"'),
        ("X-XSS-Protection", f"1; report=https://r.example.test/x?api_key={secret}"),
        ("X-Frame-Options", f"ALLOW-FROM https://p.example.test/?password={secret}"),
        ("Referrer-Policy", f"secret={secret}"),
        ("Cross-Origin-Opener-Policy", f"token={secret}"),
        ("X-Powered-By", f"PHP/8.1 auth:{secret}"),
    ])
    assert len(signals) >= 6
    assert secret not in dump(signals)
    assert secret not in json.dumps(grade_security_headers(signals))


def test_evidence_is_clipped():
    signals = run(GOOD + [("Server", "Apache/2.4.41 " + "A" * 50_000)])
    assert all(len(s.evidence) <= 300 for s in signals)


# ----------------------------------------------------------------- grading

def test_grade_of_hardened_response_is_a():
    grade = grade_security_headers(run(GOOD))
    assert grade["grade"] == "A" and grade["score"] == 100 and grade["reasons"] == []
    assert grade["counts"]["info"] == 1 and "not a vulnerability assessment" in grade["note"]


def test_grade_of_bare_response_is_f_with_ordered_reasons():
    grade = grade_security_headers(run({"Content-Type": "text/html"}))
    assert grade["grade"] == "F" and 0 <= grade["score"] < 40
    penalties = [r["penalty"] for r in grade["reasons"]]
    assert penalties == sorted(penalties, reverse=True)
    assert grade["reasons"][0]["kind"] in (
        f"{ANALYZER}.csp.missing", f"{ANALYZER}.hsts.missing")
    assert all(set(r) == {"kind", "title", "severity", "location", "penalty"} for r in grade["reasons"])


def test_grade_drops_one_band_for_a_single_major_gap():
    grade = grade_security_headers(run(good_with("Content-Security-Policy", None)
                                       + [("X-Frame-Options", "DENY")]))
    assert grade["grade"] == "B"


def test_grade_accepts_dicts_and_ignores_foreign_or_malformed_entries():
    signals = run({"Content-Type": "text/html"})
    foreign = Signal(analyzer="csp", kind="csp.unsafe-inline", title="x", severity="high")
    mixed = [s.to_dict() for s in signals] + [foreign, None, 5, {"analyzer": ANALYZER}, {"kind": 3}]
    assert grade_security_headers(mixed) == grade_security_headers(signals)


def test_grade_counts_duplicates_once_and_caps_repeated_kinds():
    signals = run(GOOD + [
        ("X-Debug-Token", "aaaaaaaaaaaaaaaa"), ("X-Debug-Info", "bbbbbbbbbbbbbbbb"),
        ("X-Debug-Exception", "cccccccccccccccc"), ("X-ChromePhp-Data", "dddddddddddddddd"),
    ])
    grade = grade_security_headers(signals + signals)
    assert grade["considered"] == len(signals)
    assert len([r for r in grade["reasons"] if r["kind"].endswith("debug-header")]) == 2
    assert grade["score"] == 100 - 2 * 8


def test_grade_without_headers_is_not_applicable():
    grade = grade_security_headers(analyze_security_headers({}))
    assert grade["grade"] == "N/A" and grade["score"] is None


def test_grade_of_empty_list_and_bad_input():
    assert grade_security_headers([])["grade"] == "A"
    assert grade_security_headers(None)["grade"] == "A"
    with pytest.raises(TypeError):
        grade_security_headers(42)


def test_grade_is_json_serialisable_and_score_never_negative():
    noisy = run({
        "Content-Type": "text/html", "Server": "Apache/2.4.41 (Ubuntu)", "X-Powered-By": "PHP/8.1.2",
        "X-AspNet-Version": "4.0", "X-Debug-Token": "0123456789abcdef", "X-XSS-Protection": "1",
        "Public-Key-Pins": "max-age=1", "Referrer-Policy": "unsafe-url",
        "Permissions-Policy": "camera=*", "Strict-Transport-Security": "max-age=0",
        "X-Frame-Options": "ALLOWALL", "X-Content-Type-Options": "sniff",
    })
    grade = grade_security_headers(noisy)
    assert grade["grade"] == "F" and grade["score"] == 0
    assert json.loads(json.dumps(grade)) == grade


# ----------------------------------------------------------------- reference table

def test_header_reference_covers_audited_headers():
    for name in (
        "Strict-Transport-Security", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy",
        "Permissions-Policy", "Cross-Origin-Opener-Policy", "Cross-Origin-Embedder-Policy",
        "Cross-Origin-Resource-Policy", "Content-Security-Policy", "X-XSS-Protection",
        "Public-Key-Pins", "Expect-CT", "Server", "X-Powered-By", "X-AspNet-Version", "X-Debug-Token",
    ):
        assert name in HEADER_REFERENCE
    for url in HEADER_REFERENCE.values():
        assert url.startswith(("https://developer.mozilla.org/", "https://owasp.org/",
                               "https://cheatsheetseries.owasp.org/"))


def test_signal_references_point_at_the_header_documentation():
    signal = one(run(good_with("X-Content-Type-Options", None)), "xcto.missing")
    assert signal.references[0] == HEADER_REFERENCE["X-Content-Type-Options"]
    assert any("owasp.org" in ref for ref in signal.references)


# ----------------------------------------------------------------- determinism and hostile input

def test_output_is_deterministic_and_order_independent():
    headers = GOOD + [("Server", "nginx/1.2.3"), ("X-Powered-By", "Express"), ("X-Runtime", "0.01")]
    first = dump(run(headers))
    assert first == dump(run(headers))
    assert first == dump(run(list(reversed(headers))))


def test_signals_are_sorted_by_priority():
    signals = run({"Content-Type": "text/html", "Server": "nginx/1.2.3"})
    ranks = [SEVERITIES.index(s.severity) for s in signals]
    assert ranks == sorted(ranks, reverse=True)


def test_to_dict_is_json_serialisable_for_every_signal():
    signals = run({"Permissions-Policy": "camera=*, usb=none", "X-Frame-Options": "a, b",
                   "Strict-Transport-Security": "max-age=1; preload; x"})
    assert json.loads(dump(signals))


@pytest.mark.parametrize("url", [None, 5, "", "ftp://x", "https://", "https://[", "https://[::zz]/",
                                 "https://" + "a" * 100_000, b"https://app.example.test/"])
def test_hostile_urls_do_not_crash(url):
    assert analyze_security_headers(GOOD, url=url)


def test_repeated_header_flood_is_bounded():
    flood = [("X-Frame-Options", f"value-{i}") for i in range(5_000)]
    signal = one(run(GOOD + flood), "xfo.conflicting-values")
    assert len(signal.detail["values"]) <= 10


def test_truncated_pair_list_lowers_confidence_of_missing_signals():
    filler = [("X-Filler", "1")] * 20_001
    signals = run(filler + [("X-Content-Type-Options", "nosniff")])
    missing = one(signals, "xcto.missing")
    assert missing.confidence <= 0.3 and missing.detail["input_truncated"] is True


def test_deeply_nested_permissions_policy_text_is_handled():
    for value in ("a=(" * 4000, "a=" + "(" * 8000, '"' * 9000, "a;" * 8000, "a=1." * 4000, ":" * 9000):
        assert parse_permissions_policy(value).to_dict()


def test_hostile_megabyte_headers_finish_quickly():
    big = 1_000_000
    headers = [
        ("Strict-Transport-Security", "max-age=" + "9" * big),
        ("Permissions-Policy", "camera=(" * (big // 8)),
        ("Referrer-Policy", "," * big),
        ("X-Frame-Options", "allow-from " * (big // 11)),
        ("Server", "A/1." * (big // 4)),
        ("X-Powered-By", ("a" * 41 + "/") * (big // 42)),
        ("Content-Security-Policy", "frame-ancestors " + "a " * (big // 2)),
        ("X-XSS-Protection", "1;" * (big // 2)),
        ("Public-Key-Pins", "token=" * (big // 6)),
        ("Cross-Origin-Opener-Policy", ";" * big),
        ("X-Debug-Token", "t" * big),
        (b"Via", b"\xff" * big),
        ("N" * big, "v"),
    ]
    start = time.perf_counter()
    signals = run(headers)
    grade_security_headers(signals)
    elapsed = time.perf_counter() - start
    assert elapsed < 2.0
    assert signals and all(len(s.evidence) <= 300 for s in signals)
    assert len(dump(signals)) < 200_000
