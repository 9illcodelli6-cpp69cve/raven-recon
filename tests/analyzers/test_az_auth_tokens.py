"""auth_tokens analyzer: token-hygiene review priorities, redaction, limits, determinism.

Every token value in these tests is assembled from pieces so the source contains
no credential-shaped literal, and every signal is checked to be a review
priority (never a verdict) with the token value redacted.
"""
import ast
import json
from pathlib import Path

import pytest

from raven.analyzers import auth_tokens as mod
from raven.analyzers.auth_tokens import (
    ANALYZER,
    CATEGORIES,
    MAX_OBSERVATIONS,
    MAX_VALUE_SCAN,
    TokenObservation,
    analyze_auth_tokens,
    charset_class,
    shannon_bits_per_char,
)
from raven.analyzers.base import Signal, sort_signals

# Private helpers exercised directly for unit coverage.
from raven.analyzers.auth_tokens import (
    _classify_name,
    _fingerprint,
    _longest_monotonic_run,
    _looks_jwt,
    _looks_sequential,
    _unquote,
    _url_parts,
)


# --------------------------------------------------------------------------- helpers

def mk(url="https://site.test/x", method="GET", **kw):
    return TokenObservation(url=url, method=method, **kw)


def kinds(signals):
    return [s.kind for s in signals]


def by_kind(signals, kind):
    found = [s for s in signals if s.kind == kind]
    assert found, f"{kind} not in {kinds(signals)}"
    return found[0]


def dump(signals):
    return json.dumps([s.to_dict() for s in signals], sort_keys=True)


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from strings(key)
            yield from strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from strings(item)


def assert_no_value(signals, value):
    """The raw token value must never appear anywhere in the serialised signals."""
    assert value not in dump(signals)


# A random-looking, high-entropy token built from pieces (no literal credential).
STRONG = "9f8c2a1b" + "7e6d5c4b" + "3a2f1e0d" + "9c8b7a6f" + "5e4d3c2b"   # 40 hex
# A base32-ish strong session value.
SESSION_VALUE = "KRUGS4ZANFZSA5DINFZSA3TPON2A" + "WXYZ234567"


# --------------------------------------------------------------------------- charset_class

@pytest.mark.parametrize("value,expected", [
    ("123456", "digits"),
    ("0000", "digits"),
    ("0123456789abcdef", "hex"),
    ("DEADBEEF", "hex"),
    ("abcdef", "hex"),            # all-hex letters read as the more specific hex class
    ("ghijkl", "alpha"),
    ("abc123xyz", "alnum"),
    ("KRUGS4ZANFZSA5DI", "base32"),
    ("ab-cd_ef12", "base64url"),
    ("ab+cd/ef12", "base64"),
    ("ab=cd:ef;", "mixed"),
    ("", "empty"),
])
def test_charset_class(value, expected):
    assert charset_class(value) == expected


def test_charset_class_ignores_trailing_padding():
    # Padding is stripped before classification; an all-letter core reads as alpha.
    assert charset_class("YWJjZA==") == "alpha"
    assert charset_class("YWJj9A==") == "alnum"


# --------------------------------------------------------------------------- entropy helper

def test_shannon_empty_and_single_symbol_are_zero():
    assert shannon_bits_per_char("") == 0.0
    assert shannon_bits_per_char("aaaaaa") == 0.0


def test_shannon_uniform_alphabet_is_log2_of_size():
    assert shannon_bits_per_char("abcd") == pytest.approx(2.0)
    assert shannon_bits_per_char("0123456789abcdef") == pytest.approx(4.0)


def test_shannon_is_bounded_and_monotone_sane():
    low = shannon_bits_per_char("aaaab")
    high = shannon_bits_per_char("abcde")
    assert 0.0 < low < high


# --------------------------------------------------------------------------- sequential helper

@pytest.mark.parametrize("value", ["123456", "abcdef", "000000", "987654"])
def test_sequential_runs_are_detected(value):
    assert _looks_sequential(value)


@pytest.mark.parametrize("value", ["9f8c2a1b7e", "xk39qzmp", "a1c3e5g7"])
def test_non_sequential_values_are_not(value):
    assert not _looks_sequential(value)


def test_longest_monotonic_run_counts_constant_and_steps():
    assert _longest_monotonic_run("1234abc") == 4   # "1234"
    assert _longest_monotonic_run("aaaa") == 4
    assert _longest_monotonic_run("zqmx") == 1


# --------------------------------------------------------------------------- classification

@pytest.mark.parametrize("name,category", [
    ("sessionid", "session"),
    ("PHPSESSID", "session"),
    ("sid", "session"),
    ("reset_token", "reset"),
    ("password_reset", "reset"),
    ("verify", "verify"),
    ("email_verification", "verify"),
    ("activation_code", "verify"),
    ("magiclink", "verify"),
    ("otp", "otp"),
    ("one_time_code", "otp"),
    ("access_token", "auth"),
    ("auth_token", "auth"),
])
def test_classify_name_categories(name, category):
    assert _classify_name(name) == category


@pytest.mark.parametrize("name", ["user", "page", "q", "id", "colour", "lang", "next_page_index"])
def test_classify_name_ignores_non_token_names(name):
    assert _classify_name(name) is None


def test_categories_tuple_is_the_precedence_order():
    assert CATEGORIES[0] == "session"
    assert set(CATEGORIES) == {"session", "reset", "verify", "otp", "auth"}


# --------------------------------------------------------------------------- url / unquote helpers

def test_url_parts_splits_host_path_query_without_urllib():
    host, path, query = _url_parts("https://u:p@host.test:8443/a/b?x=1&y=2#frag")
    assert host == "host.test"            # userinfo and port stripped, fragment dropped
    assert path == "/a/b"
    assert query == "x=1&y=2"


def test_url_parts_handles_relative_and_empty():
    assert _url_parts("/only/path?z=9") == ("", "/only/path", "z=9")
    assert _url_parts("") == ("", "", "")


def test_unquote_decodes_percent_and_plus():
    assert _unquote("a%2Fb+c", plus=True) == "a/b c"
    assert _unquote("a+b", plus=False) == "a+b"
    assert _unquote("no-escapes") == "no-escapes"


def test_fingerprint_is_stable_and_differs_by_value():
    assert _fingerprint("one") == _fingerprint("one")
    assert _fingerprint("one") != _fingerprint("two")
    assert len(_fingerprint("one")) == mod.FINGERPRINT_CHARS


# --------------------------------------------------------------------------- session id in URL

def test_session_id_in_url_query_is_medium():
    sig = by_kind(analyze_auth_tokens(mk(url="https://site.test/app?sid=" + SESSION_VALUE)),
                  "auth_tokens.session-id-in-url")
    assert sig.severity == "medium"
    assert sig.analyzer == ANALYZER
    assert sig.detail["category"] == "session"
    assert sig.detail["charset"] in ("base32", "alnum", "base64url")
    assert_no_value([sig], SESSION_VALUE)


def test_session_in_cookie_is_not_flagged_as_url():
    signals = analyze_auth_tokens(mk(
        response_headers={"Set-Cookie": "sessionid=" + SESSION_VALUE + "; Path=/; HttpOnly"}))
    assert "auth_tokens.session-id-in-url" not in kinds(signals)
    assert signals == []   # a lone session cookie is clean


def test_session_cookie_value_is_redacted_even_when_correlated():
    # Same session value in URL and cookie -> reuse-style correlation, still redacted.
    o1 = mk(url="https://site.test/a?sid=" + SESSION_VALUE)
    o2 = mk(url="https://site.test/b", response_headers={"Set-Cookie": "sid=" + SESSION_VALUE})
    signals = analyze_auth_tokens([o1, o2])
    assert_no_value(signals, SESSION_VALUE)


# --------------------------------------------------------------------------- token in URL

def test_reset_token_in_url_query_is_medium():
    sig = by_kind(analyze_auth_tokens(mk(url="https://site.test/r?reset_token=" + STRONG)),
                  "auth_tokens.token-in-url")
    assert sig.severity == "medium"
    assert sig.detail["carrier"] == "query string"
    assert "Referer" in dump([sig])
    assert_no_value([sig], STRONG)


def test_auth_token_in_url_is_low():
    sig = by_kind(analyze_auth_tokens(mk(url="https://site.test/r?access_token=" + STRONG)),
                  "auth_tokens.token-in-url")
    assert sig.severity == "low"


def test_token_in_url_path_segment_pattern():
    sig = by_kind(analyze_auth_tokens(mk(url="https://site.test/verify/" + STRONG)),
                  "auth_tokens.token-in-url")
    assert sig.detail["location"] == "url-path"
    assert sig.detail["carrier"] == "path"


def test_token_in_response_location_header():
    sig = by_kind(analyze_auth_tokens(mk(
        response_headers={"Location": "https://site.test/done?verify_token=" + STRONG})),
        "auth_tokens.token-in-url")
    assert sig.detail["location"] == "response-location"


def test_token_only_in_request_body_is_not_a_url_signal():
    signals = analyze_auth_tokens(mk(
        method="POST",
        request_headers={"Content-Type": "application/json"},
        request_body=json.dumps({"reset_token": STRONG})))
    assert "auth_tokens.token-in-url" not in kinds(signals)


# --------------------------------------------------------------------------- entropy heuristic

def test_short_numeric_reset_token_flagged_low_entropy():
    sig = by_kind(analyze_auth_tokens(mk(url="https://site.test/r?reset_token=" + "1234" + "56")),
                  "auth_tokens.low-entropy-token")
    assert sig.severity in ("low", "medium")
    assert sig.detail["short"] is True
    assert sig.detail["sequential"] is True
    assert any("heuristic" in line.lower() for line in sig.detail["not_established"])


def test_strong_reset_token_is_not_low_entropy():
    signals = analyze_auth_tokens(mk(url="https://site.test/r?reset_token=" + STRONG))
    assert "auth_tokens.low-entropy-token" not in kinds(signals)


def test_entropy_only_applies_to_reset_and_verify():
    # A short session/otp value does not produce the reset/verify entropy signal.
    signals = analyze_auth_tokens(mk(url="https://site.test/r?otp=" + "9" + "99999"))
    assert "auth_tokens.low-entropy-token" not in kinds(signals)


def test_entropy_signal_detail_reports_bits_and_is_heuristic():
    sig = by_kind(analyze_auth_tokens(mk(url="https://site.test/r?verify=" + "abcd12")),
                  "auth_tokens.low-entropy-token")
    assert "bits_per_char" in sig.detail
    assert "estimated_total_bits" in sig.detail
    assert sig.confidence <= 0.6


def test_jwt_shaped_reset_token_is_not_entropy_parsed():
    jwt = "eyJ" + "abc.def." + STRONG     # JWT-shaped
    signals = analyze_auth_tokens(mk(url="https://site.test/r?reset_token=" + jwt))
    assert _looks_jwt(jwt)
    assert "auth_tokens.low-entropy-token" not in kinds(signals)
    # It is still flagged for URL exposure, but never JWT-parsed.
    assert "auth_tokens.token-in-url" in kinds(signals)
    assert "alg" not in dump(signals) and "claims" not in dump(signals)


# --------------------------------------------------------------------------- no-expiry indicator

def test_reset_token_without_expiry_hint_is_info():
    sig = by_kind(analyze_auth_tokens(mk(url="https://site.test/r?reset_token=" + STRONG)),
                  "auth_tokens.no-expiry-indicator")
    assert sig.severity == "info"
    assert sig.confidence < 0.5


def test_expiry_field_in_same_message_suppresses_no_expiry():
    signals = analyze_auth_tokens(mk(url="https://site.test/r?reset_token=" + STRONG + "&expires_at=123"))
    assert "auth_tokens.no-expiry-indicator" not in kinds(signals)


def test_cache_control_max_age_counts_as_expiry_hint():
    signals = analyze_auth_tokens(mk(
        url="https://site.test/r?reset_token=" + STRONG,
        response_headers={"Cache-Control": "private, max-age=120"}))
    assert "auth_tokens.no-expiry-indicator" not in kinds(signals)


def test_no_expiry_only_for_reset_and_verify():
    signals = analyze_auth_tokens(mk(url="https://site.test/a?access_token=" + STRONG))
    assert "auth_tokens.no-expiry-indicator" not in kinds(signals)


# --------------------------------------------------------------------------- reuse

def test_token_reused_across_two_endpoints():
    o1 = mk(url="https://site.test/a?access_token=" + STRONG)
    o2 = mk(url="https://site.test/b?access_token=" + STRONG)
    sig = by_kind(analyze_auth_tokens([o1, o2]), "auth_tokens.token-reused")
    assert sig.detail["occurrences"] >= 2
    assert len(sig.detail["reused_endpoints"]) == 2
    assert sig.detail["fingerprint"] == _fingerprint(STRONG)
    assert_no_value([sig], STRONG)


def test_same_token_same_endpoint_is_not_reuse():
    o1 = mk(url="https://site.test/a?access_token=" + STRONG)
    o2 = mk(url="https://site.test/a?access_token=" + STRONG)
    assert "auth_tokens.token-reused" not in kinds(analyze_auth_tokens([o1, o2]))


def test_distinct_tokens_do_not_trigger_reuse():
    o1 = mk(url="https://site.test/a?access_token=" + STRONG)
    o2 = mk(url="https://site.test/b?access_token=" + STRONG[::-1])
    assert "auth_tokens.token-reused" not in kinds(analyze_auth_tokens([o1, o2]))


def test_reuse_severity_higher_for_session():
    o1 = mk(url="https://site.test/a?sid=" + SESSION_VALUE)
    o2 = mk(url="https://site.test/b?sid=" + SESSION_VALUE)
    sig = by_kind(analyze_auth_tokens([o1, o2]), "auth_tokens.token-reused")
    assert sig.severity == "medium"


# --------------------------------------------------------------------------- clean input

def test_clean_request_produces_no_signals():
    assert analyze_auth_tokens(mk(url="https://site.test/list?user=bob&page=2&sort=asc")) == []


def test_none_input_is_empty():
    assert analyze_auth_tokens(None) == []


def test_empty_iterable_is_empty():
    assert analyze_auth_tokens([]) == []


def test_non_token_json_body_is_clean():
    signals = analyze_auth_tokens(mk(
        method="POST",
        request_headers={"Content-Type": "application/json"},
        request_body=json.dumps({"name": "bob", "age": 30})))
    assert signals == []


# --------------------------------------------------------------------------- redaction (global)

def test_no_signal_ever_contains_a_token_value():
    o = mk(url="https://site.test/r?reset_token=" + STRONG + "&sid=" + SESSION_VALUE,
           method="POST",
           request_headers={"Content-Type": "application/json", "Cookie": "sessionid=" + SESSION_VALUE},
           request_body=json.dumps({"verify_token": STRONG}),
           response_headers={"Set-Cookie": "sid=" + SESSION_VALUE})
    signals = analyze_auth_tokens([o, mk(url="https://site.test/q?reset_token=" + STRONG)])
    blob = dump(signals)
    assert STRONG not in blob
    assert SESSION_VALUE not in blob
    assert signals, "the sample should still produce review signals"


def test_evidence_describes_length_and_charset_not_value():
    sig = analyze_auth_tokens(mk(url="https://site.test/r?reset_token=" + STRONG))[0]
    assert "length" in sig.evidence
    assert STRONG not in sig.evidence


# --------------------------------------------------------------------------- determinism

def test_same_input_identical_output():
    o = mk(url="https://site.test/r?reset_token=" + STRONG)
    assert dump(analyze_auth_tokens(o)) == dump(analyze_auth_tokens(o))


def test_order_independent_output():
    a = mk(url="https://site.test/a?reset_token=" + STRONG)
    b = mk(url="https://site.test/b?verify=" + "abcd12")
    assert dump(analyze_auth_tokens([a, b])) == dump(analyze_auth_tokens([b, a]))


def test_output_is_sorted_by_review_priority():
    signals = analyze_auth_tokens(mk(url="https://site.test/r?reset_token=" + "1234" + "56"))
    assert signals == sort_signals(signals)
    ranks = [s.rank for s in signals]
    assert ranks == sorted(ranks, reverse=True)


# --------------------------------------------------------------------------- input caps / hostile

def test_huge_url_does_not_blow_up():
    url = "https://site.test/r?reset_token=" + ("a" * 5_000_000) + "&sid=" + SESSION_VALUE
    signals = analyze_auth_tokens(mk(url=url))
    assert isinstance(signals, list)
    # Value is scanned only up to the cap.
    for s in signals:
        assert s.detail.get("value_length", 0) <= MAX_VALUE_SCAN


def test_huge_body_does_not_blow_up():
    body = json.dumps({"reset_token": STRONG, "pad": "x" * 2_000_000})
    signals = analyze_auth_tokens(mk(method="POST",
                                     request_headers={"Content-Type": "application/json"},
                                     request_body=body))
    assert isinstance(signals, list)


def test_many_observations_are_truncated_with_an_info_signal():
    obs = [mk(url=f"https://site.test/a{i}?reset_token=" + STRONG) for i in range(MAX_OBSERVATIONS + 5)]
    signals = analyze_auth_tokens(obs)
    trunc = by_kind(signals, "auth_tokens.input-truncated")
    assert trunc.severity == "info"
    assert trunc.detail["ignored"] == 5


def test_binary_and_malformed_values_never_raise():
    o = mk(url="https://site.test/r?reset_token=%ff%00%01%02",
           method="POST",
           request_headers=[("Content-Type", "application/json")],
           request_body=b"\x00\x01\x02 not json",
           response_headers="Set-Cookie: sid=\x00\x01; Path=/")
    assert isinstance(analyze_auth_tokens(o), list)


def test_headers_accepted_as_mapping_pairs_and_block():
    a = analyze_auth_tokens(mk(url="https://site.test/r?reset_token=" + STRONG,
                               response_headers={"Cache-Control": "max-age=10"}))
    b = analyze_auth_tokens(mk(url="https://site.test/r?reset_token=" + STRONG,
                               response_headers=[("Cache-Control", "max-age=10")]))
    c = analyze_auth_tokens(mk(url="https://site.test/r?reset_token=" + STRONG,
                               response_headers="Cache-Control: max-age=10"))
    assert dump(a) == dump(b) == dump(c)


# --------------------------------------------------------------------------- type handling

@pytest.mark.parametrize("bad", ["a string", b"bytes", {"url": "x"}])
def test_rejects_non_observation_inputs(bad):
    with pytest.raises(TypeError):
        analyze_auth_tokens(bad)


def test_rejects_iterable_of_non_observations():
    with pytest.raises(TypeError):
        analyze_auth_tokens([mk(url="https://site.test/r?reset_token=" + STRONG), 123])


def test_observation_to_dict_is_safe_and_has_no_values():
    o = mk(url="https://site.test/r?reset_token=" + STRONG, method="post",
           request_body="x", response_body=None, status=200)
    d = o.to_dict()
    assert d["method"] == "POST"
    assert d["path"] == "/r"
    assert d["status"] == 200
    assert STRONG not in json.dumps(d)


# --------------------------------------------------------------------------- contract / wording

def test_every_signal_is_valid_and_neutral():
    o = mk(url="https://site.test/r?reset_token=" + "1234" + "56" + "&sid=" + SESSION_VALUE)
    signals = analyze_auth_tokens([o, mk(url="https://site.test/b?reset_token=" + "1234" + "56")])
    assert signals
    blob = dump(signals).lower()
    assert "vulnerable" not in blob and "exploitable" not in blob
    for s in signals:
        assert isinstance(s, Signal)
        assert s.analyzer == ANALYZER
        assert s.severity in ("info", "low", "medium", "high")
        assert 0.0 <= s.confidence <= 1.0
        assert s.kind.startswith("auth_tokens.")


def test_module_docstring_states_golden_rule_and_heuristic():
    doc = mod.__doc__
    assert "review priorities, never" in doc
    assert "heuristic" in doc.lower()


def test_module_exports_match_all():
    for name in mod.__all__:
        assert hasattr(mod, name)
    assert {"analyze_auth_tokens", "TokenObservation"} <= set(mod.__all__)


# --------------------------------------------------------------------------- source scan

_FORBIDDEN_MODULES = {
    "socket", "subprocess", "requests", "http", "urllib", "pickle", "ctypes", "os",
    "ssl", "asyncio", "multiprocessing",
}
_FORBIDDEN_CALLS = {"eval", "exec", "open", "compile", "__import__", "input"}


def _module_source():
    return Path(mod.__file__).read_text(encoding="utf-8")


def test_source_is_ascii():
    assert _module_source().isascii()


def test_source_imports_only_stdlib_and_raven():
    tree = ast.parse(_module_source())
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top not in _FORBIDDEN_MODULES, top
        elif isinstance(node, ast.ImportFrom):
            top = (node.module or "").split(".")[0]
            assert top not in _FORBIDDEN_MODULES, node.module


def test_source_has_no_dangerous_calls():
    tree = ast.parse(_module_source())
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in _FORBIDDEN_CALLS, node.func.id


def test_source_contains_the_golden_rule_literally():
    assert "Signals are review priorities, never vulnerability verdicts." in _module_source()


def test_analyzer_id_is_stable():
    assert ANALYZER == "auth_tokens"
