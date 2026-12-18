"""Passive race-condition / TOCTOU analyzer: clustering, guards, hostile input, contract."""
import json
import time

import pytest

from raven.analyzers import race_conditions as rc
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.race_conditions import (
    ANALYZER,
    MAX_CAPTURES,
    MAX_SIGNALS,
    SAFE_METHODS,
    SINGLE_USE_OPERATIONS,
    CapturedRequest,
    analyze_races,
    endpoint_template,
)


def req(method, path, headers=None, body=None, **kw):
    return CapturedRequest(method, path, headers, body, **kw)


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


# ------------------------------------------------------- single-use operations

def test_single_use_withdraw_no_guard_is_medium():
    sig = by_kind(analyze_races(req("POST", "/api/wallet/withdraw", body={"amount": 5})),
                  "race_conditions.single-use-operation")
    assert sig.severity == "medium"
    assert sig.confidence == pytest.approx(0.75)
    assert sig.detail["single_use_operations"] == ["withdraw"]
    assert sig.detail["has_idempotency_key"] is False
    assert any("time-of-check" in line for line in sig.detail["inferred"])


def test_single_use_with_idempotency_header_is_low():
    sig = by_kind(analyze_races(req("POST", "/coupons/redeem",
                                    {"Idempotency-Key": "k-abc"}, {"code": "SAVE"})),
                  "race_conditions.single-use-operation")
    assert sig.severity == "low"
    assert sig.confidence == pytest.approx(0.6)
    assert sig.detail["has_idempotency_key"] is True


def test_single_use_detected_in_body_field_name():
    sig = by_kind(analyze_races(req("POST", "/api/actions", body={"coupon_code": "X", "qty": 1})),
                  "race_conditions.single-use-operation")
    assert "coupon" in sig.detail["single_use_operations"]


def test_single_use_detected_in_query_string():
    sig = by_kind(analyze_races(req("POST", "/do?vote=up&poll=9")),
                  "race_conditions.single-use-operation")
    assert "vote" in sig.detail["single_use_operations"]


@pytest.mark.parametrize("path,category", [
    ("/v1/transfer", "transfer"),
    ("/wallet/withdrawal", "withdraw"),
    ("/promo/redeem", "redeem"),
    ("/gift_card/apply", "gift-card"),
    ("/rewards/claim", "claim"),
    ("/polls/42/vote", "vote"),
    ("/billing/refund", "refund"),
    ("/cart/checkout", "checkout"),
    ("/staking/stake", "stake"),
    ("/referrals/create", "referral"),
])
def test_single_use_categories_from_path(path, category):
    sig = by_kind(analyze_races(req("POST", path)), "race_conditions.single-use-operation")
    assert category in sig.detail["single_use_operations"]


def test_single_use_and_repeated_prefers_single_use_kind():
    sig = by_kind(analyze_races([
        req("POST", "/wallet/withdraw"),
        req("POST", "/wallet/withdraw"),
    ]), "race_conditions.single-use-operation")
    assert sig.detail["repeated"] is True
    assert sig.detail["observation_count"] == 2


def test_single_use_with_sequencing_hint_is_low():
    sig = by_kind(analyze_races(req("PATCH", "/wallet/withdraw", {"If-Match": '"v7"'})),
                  "race_conditions.single-use-operation")
    assert sig.severity == "low"
    assert sig.detail["has_sequencing_hint"] is True


# ------------------------------------------------------- repeated state change

def test_repeated_state_change_no_guard_is_low():
    sig = by_kind(analyze_races([
        req("POST", "/api/orders/1/ship"),
        req("POST", "/api/orders/2/ship"),
    ]), "race_conditions.repeated-state-change")
    assert sig.severity == "low"
    assert sig.confidence == pytest.approx(0.6)
    assert sig.detail["observation_count"] == 2
    assert sig.detail["distinct_captures"] == 2


def test_repeated_via_count_field():
    sig = by_kind(analyze_races(req("DELETE", "/api/items/9", count=4)),
                  "race_conditions.repeated-state-change")
    assert sig.detail["observation_count"] == 4
    assert sig.detail["distinct_captures"] == 1


def test_repeated_with_guard_is_info():
    sig = by_kind(analyze_races([
        req("POST", "/api/posts", {"Idempotency-Key": "a"}),
        req("POST", "/api/posts", {"Idempotency-Key": "b"}),
    ]), "race_conditions.repeated-state-change")
    assert sig.severity == "info"
    assert sig.confidence == pytest.approx(0.45)


# ----------------------------------------------------------- plain state change

def test_plain_state_change_no_guard_is_info():
    sig = by_kind(analyze_races(req("POST", "/api/widgets", body={"name": "a"})),
                  "race_conditions.no-idempotency-guard")
    assert sig.severity == "info"
    assert sig.confidence == pytest.approx(0.5)
    assert sig.detail["repeated"] is False


def test_guarded_single_write_yields_nothing():
    # Not single-use, not repeated, has a guard -> not worth a parallel review.
    assert analyze_races(req("PUT", "/api/profile", {"If-Match": '"v1"'}, {"bio": "x"})) == []
    assert analyze_races(req("POST", "/api/widgets", {"Idempotency-Key": "k"})) == []


# ----------------------------------------------------------------- safe methods

def test_safe_method_action_verb_is_flagged_info():
    sig = by_kind(analyze_races(req("GET", "/account/claim")), "race_conditions.safe-method-action")
    assert sig.severity == "info"
    assert sig.confidence == pytest.approx(0.4)
    assert sig.detail["trailing_action"] == "claim"


def test_safe_method_noun_path_yields_nothing():
    assert analyze_races(req("GET", "/api/coupons")) == []
    assert analyze_races(req("GET", "/api/users/5")) == []
    assert analyze_races(req("HEAD", "/status")) == []


@pytest.mark.parametrize("method", sorted(SAFE_METHODS))
def test_all_safe_methods_only_flag_action_paths(method):
    assert analyze_races(req(method, "/api/list")) == []
    sig = analyze_races(req(method, "/wallet/withdraw"))
    assert kinds(sig) == ["race_conditions.safe-method-action"]


def test_safe_method_action_ignores_trailing_id():
    sig = by_kind(analyze_races(req("GET", "/transfer/123")), "race_conditions.safe-method-action")
    assert sig.detail["trailing_action"] == "transfer"


# ------------------------------------------------------------------ guards

def test_nonce_field_counts_as_idempotency_guard():
    sig = by_kind(analyze_races(req("POST", "/wallet/withdraw", body={"nonce": "n1"})),
                  "race_conditions.single-use-operation")
    assert sig.severity == "low" and sig.detail["has_idempotency_key"] is True


def test_version_field_counts_as_sequencing_hint():
    sig = by_kind(analyze_races(req("POST", "/wallet/withdraw", body={"expected_version": 3})),
                  "race_conditions.single-use-operation")
    assert sig.detail["has_sequencing_hint"] is True and sig.severity == "low"


@pytest.mark.parametrize("header", [
    "Idempotency-Key", "Idempotency-Token", "X-Idempotency-Key", "X-Request-Idempotency-Key",
])
def test_idempotency_headers_recognised(header):
    sig = by_kind(analyze_races(req("POST", "/wallet/withdraw", {header: "v"})),
                  "race_conditions.single-use-operation")
    assert sig.detail["has_idempotency_key"] is True


@pytest.mark.parametrize("header", ["If-Match", "If-Unmodified-Since", "If-None-Match"])
def test_sequencing_headers_recognised(header):
    sig = by_kind(analyze_races(req("POST", "/wallet/withdraw", {header: "x"})),
                  "race_conditions.single-use-operation")
    assert sig.detail["has_sequencing_hint"] is True


def test_request_id_header_is_not_a_guard():
    sig = by_kind(analyze_races(req("POST", "/wallet/withdraw", {"X-Request-Id": "r1"})),
                  "race_conditions.single-use-operation")
    assert sig.severity == "medium"
    assert sig.detail["has_request_id_header"] is True
    assert sig.detail["has_idempotency_key"] is False
    assert any("tracing" in line for line in sig.detail["observed"])


def test_csrf_token_is_noted_but_not_a_guard():
    sig = by_kind(analyze_races(req("POST", "/wallet/withdraw", {"X-CSRF-Token": "t"})),
                  "race_conditions.single-use-operation")
    assert sig.severity == "medium"
    assert sig.detail["has_csrf_token"] is True
    assert any("CSRF" in line for line in sig.detail["observed"])


def test_csrf_body_field_noted_not_guard():
    sig = by_kind(analyze_races(req("POST", "/wallet/withdraw", body={"_token": "t", "amt": 1})),
                  "race_conditions.single-use-operation")
    assert sig.detail["has_csrf_token"] is True and sig.severity == "medium"


# ---------------------------------------------------------------- clustering

def test_distinct_methods_are_distinct_clusters():
    signals = analyze_races([
        req("POST", "/api/items"),
        req("DELETE", "/api/items/5"),
    ])
    locs = sorted(s.location for s in signals)
    assert locs == ["DELETE /api/items/{id}", "POST /api/items"]


def test_same_template_groups_across_ids():
    signals = analyze_races([
        req("POST", "/api/orders/1/pay"),
        req("POST", "/api/orders/abcabcabcabcabcabcabcabc/pay"),
    ])
    assert len(signals) == 1
    assert signals[0].detail["observation_count"] == 2


def test_query_string_does_not_split_a_cluster():
    signals = analyze_races([
        req("POST", "/wallet/withdraw?a=1"),
        req("POST", "/wallet/withdraw?b=2"),
    ])
    assert len(signals) == 1 and signals[0].detail["observation_count"] == 2


def test_host_is_dropped_from_grouping():
    signals = analyze_races([
        req("POST", "https://a.example/wallet/withdraw"),
        req("POST", "https://b.example/wallet/withdraw"),
    ])
    assert len(signals) == 1


# ------------------------------------------------------------ endpoint_template

@pytest.mark.parametrize("path,expected", [
    ("/api/users/123/posts/9", "/api/users/{id}/posts/{id}"),
    ("/a/550e8400-e29b-41d4-a716-446655440000/b", "/a/{id}/b"),
    ("/x/deadbeefdeadbeef/y", "/x/{id}/y"),
    ("/v1/withdraw", "/v1/withdraw"),
    ("https://h.test/p/5?q=1#f", "/p/{id}"),
    ("", "(no path)"),
])
def test_endpoint_template_cases(path, expected):
    assert endpoint_template(path) == expected


def test_endpoint_template_with_method():
    assert endpoint_template("/wallet/withdraw", "post") == "POST /wallet/withdraw"


def test_endpoint_template_never_raises_on_junk():
    for bad in [None, 123, "ht!tp://[", "///", "a b c"]:
        assert isinstance(endpoint_template(bad), str)


def test_method_is_normalised_upper():
    sig = analyze_races(req("post", "/wallet/withdraw"))[0]
    assert sig.detail["method"] == "POST"
    assert sig.location.startswith("POST ")


# ------------------------------------------------------------- input handling

def test_accepts_single_iterable_and_none():
    one = req("POST", "/wallet/withdraw")
    assert kinds(analyze_races(one)) == kinds(analyze_races([one])) == kinds(analyze_races(iter((one,))))
    assert analyze_races(None) == [] and analyze_races([]) == []


@pytest.mark.parametrize("bad", ["POST /x", b"raw", {"method": "POST"}, 42, [object()], [None], ["x"]])
def test_wrong_types_raise_type_error(bad):
    with pytest.raises(TypeError):
        analyze_races(bad)


@pytest.mark.parametrize("headers", ["Idempotency-Key: x", b"raw", 7])
def test_wrong_header_container_raises_type_error(headers):
    with pytest.raises(TypeError):
        analyze_races(CapturedRequest("POST", "/wallet/withdraw", headers))


def test_header_pairs_and_bytes_and_case_insensitive():
    pairs = [(b"IDEMPOTENCY-KEY", b"v"), ("broken",), "junk", None, ("X", None)]
    sig = by_kind(analyze_races(CapturedRequest("POST", "/wallet/withdraw", pairs)),
                  "race_conditions.single-use-operation")
    assert sig.detail["has_idempotency_key"] is True


def test_missing_and_odd_scalars_tolerated():
    weird = CapturedRequest(None, None, None, None, count="many")
    assert analyze_races(weird) == []  # (no path) GET -> safe, no action verb


def test_content_type_from_header_used_for_body_parse():
    sig = by_kind(analyze_races(CapturedRequest(
        "POST", "/wallet/withdraw", {"Content-Type": "application/x-www-form-urlencoded"},
        "nonce=abc&amt=1")), "race_conditions.single-use-operation")
    assert sig.detail["has_idempotency_key"] is True


# -------------------------------------------------------------------- caps

def test_capture_cap_is_reported():
    many = [req("POST", "/wallet/withdraw")] * (MAX_CAPTURES + 3)
    signals = analyze_races(many)
    trunc = by_kind(signals, "race_conditions.input-truncated")
    assert trunc.detail == {"analysed": MAX_CAPTURES, "ignored": 3}


def test_signal_cap_does_not_blow_up():
    many = [req("POST", f"/wallet/withdraw/x{i}") for i in range(MAX_SIGNALS + 50)]
    signals = analyze_races(many)
    assert len(signals) <= MAX_SIGNALS + 1  # + possible input-truncated


def test_huge_single_input_is_bounded_and_quick():
    hostile = CapturedRequest(
        "P" * 100_000,
        "/wallet/withdraw/" + "a" * 500_000 + "?" + "&".join(f"k{i}=v" for i in range(50_000)),
        {("x-h%d" % i): "v" for i in range(5_000)},
        {"nested": [{"k" + str(i): i} for i in range(20_000)]},
    )
    start = time.perf_counter()
    signals = analyze_races([hostile] + [req("POST", f"/o{i}/claim") for i in range(100)])
    assert time.perf_counter() - start < 3.0
    assert signals and len(signals) <= 101 and len(dump(signals)) < 500_000


def test_deeply_nested_body_does_not_recurse_forever():
    node = {"a": 1}
    for _ in range(2000):
        node = {"x": node}
    assert isinstance(analyze_races(req("POST", "/api/x", body=node)), list)


# -------------------------------------------------------------- hostile values

@pytest.mark.parametrize("path", [
    "/wallet/withdraw\x00\r\n", "/a/\u202e/withdraw", "/withdraw/" + "z" * 9000,
    "javascript:/withdraw", "//host/withdraw", "/withdraw%00",
])
def test_hostile_paths_never_crash_and_stay_printable(path):
    signals = analyze_races(req("POST", path, {"x\x00y\r\n": "v" * 4000}))
    for sig in signals:
        assert isinstance(sig, Signal)
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


def test_hostile_header_tokens_are_clipped_and_printable():
    nasty = "x\x00\r\n" + "z" * 5000
    signals = analyze_races(req("POST", "/wallet/withdraw", {nasty: nasty, "If-Match": nasty}))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400


def test_binary_body_does_not_crash():
    signals = analyze_races(req("POST", "/wallet/withdraw", body=b"\x00\x01\x02\xff" * 100))
    assert isinstance(signals, list)


# ------------------------------------------------------------------ redaction

def test_secret_header_value_never_reaches_output():
    secret = "Bearer " + "z9Y8x7W6" * 6
    signals = analyze_races(req("POST", "/wallet/withdraw", {"Authorization": secret}))
    text = dump(signals)
    assert signals and secret not in text and "z9Y8x7W6z9Y8x7W6" not in text


def test_secret_in_path_token_is_collapsed_to_id():
    secret = "s3cr3t" + "A1B2C3D4" * 4
    signals = analyze_races(req("POST", f"/reset/{secret}/confirm"))
    text = dump(signals)
    assert signals and secret not in text
    assert signals[0].location == "POST /reset/{id}/confirm"


def test_query_values_are_not_echoed():
    signals = analyze_races(req("POST", "/wallet/withdraw?token=QUERYSECRET1234567890"))
    assert "QUERYSECRET1234567890" not in dump(signals)


def test_body_values_are_not_echoed_only_names():
    signals = analyze_races(req("POST", "/wallet/withdraw",
                                body={"recipient": "VICTIM_ACCOUNT_99", "amount": 999999}))
    text = dump(signals)
    assert "VICTIM_ACCOUNT_99" not in text and "999999" not in text


# -------------------------------------------------------- determinism / contract

def _mixed():
    return [
        req("POST", "/wallet/withdraw", body={"amount": 10}),
        req("POST", "/wallet/withdraw", body={"amount": 20}),
        req("POST", "/api/posts", {"Idempotency-Key": "a"}),
        req("DELETE", "/api/items/7"),
        req("GET", "/rewards/claim"),
        req("PATCH", "/api/profile", {"If-Match": '"v1"'}, {"bio": "x"}),
        req("POST", "/coupons/redeem", body={"code": "Z"}),
    ]


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze_races(_mixed()))
    assert forward == dump(analyze_races(_mixed()))
    assert forward == dump(analyze_races(list(reversed(_mixed()))))


def test_output_is_sorted_by_review_priority():
    signals = analyze_races(_mixed())
    assert signals == sort_signals(signals)
    assert signals[0].severity in ("high", "medium")


def test_signal_contract_is_followed():
    signals = analyze_races(_mixed())
    text = dump(signals).lower()
    assert "vulnerable" not in text and "exploitable" not in text
    for sig in signals:
        assert sig.analyzer == "race_conditions" and sig.kind.startswith("race_conditions.")
        assert len(sig.evidence) <= 300
        assert "vulnerable" not in sig.title.lower()
        if sig.kind != "race_conditions.input-truncated":
            for key in ("observed", "inferred", "not_established", "next_steps", "endpoint"):
                assert key in sig.detail, (sig.kind, key)
            assert sig.detail["observed"], sig.kind


def test_every_signal_carries_review_only_next_step():
    for sig in analyze_races(_mixed()):
        if sig.kind != "race_conditions.input-truncated":
            assert any("sends nothing" in s and "submits nothing" in s for s in sig.detail["next_steps"])


def test_inputs_are_not_mutated():
    headers = {"Idempotency-Key": "k", "If-Match": ['"v"']}
    body = {"nonce": "n", "items": [{"id": 1}]}
    snap = json.dumps([headers, body], sort_keys=True)
    analyze_races(CapturedRequest("POST", "/wallet/withdraw", headers, body))
    assert json.dumps([headers, body], sort_keys=True) == snap


def test_captured_request_to_dict_is_json_safe_and_hides_values():
    o = CapturedRequest("post", "/wallet/withdraw/abc123def456abc123def456",
                        {"Authorization": "Bearer SECRETzzz12345"}, {"nonce": "N", "amount": 5})
    data = o.to_dict()
    text = json.dumps(data)
    assert "SECRETzzz12345" not in text
    assert data["method"] == "POST" and data["endpoint"] == "/wallet/withdraw/{id}"
    assert data["idempotency_guard"] is True


# --------------------------------------------------------------- module contract

def test_module_contract_and_golden_rule():
    assert rc.ANALYZER == "race_conditions" == ANALYZER
    for name in rc.__all__:
        assert hasattr(rc, name), name
    assert "Signals are review priorities, never verdicts." in (rc.__doc__ or "")
    assert isinstance(SINGLE_USE_OPERATIONS, dict) and "withdraw" in SINGLE_USE_OPERATIONS


def test_source_has_no_forbidden_calls_or_imports():
    with open(rc.__file__, encoding="utf-8") as handle:
        source = handle.read()
    forbidden = (
        "import socket", "import subprocess", "import os", "import pickle", "import ctypes",
        "import requests", "http.client", "urllib.request", "urlopen",
        "eval(", "exec(", "open(", "__import__", "subprocess.", "os.system",
    )
    for token in forbidden:
        assert token not in source, token
