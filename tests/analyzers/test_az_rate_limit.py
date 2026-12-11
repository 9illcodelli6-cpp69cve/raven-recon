"""Passive rate-limit parsing, tracking and pacing."""
import ast
import json
import random
import time
from datetime import datetime, timezone

import pytest

from raven.analyzers import rate_limit
from raven.analyzers.base import Signal
from raven.analyzers.rate_limit import (
    DEFAULT_BUDGET_FRACTION,
    FamilyReport,
    Pacing,
    RateInfo,
    RateTracker,
    analyze_rate_limiting,
    endpoint_family,
    pacing_plan,
    parse_rate_headers,
)

T0 = 1_700_000_000          # 2023-11-14T22:13:20Z
HOST = "api.example.test"

# Credential-shaped values are assembled from pieces on purpose.
FAKE_GH_TOKEN = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
FAKE_STRIPE_KEY = "sk_" + "live_" + "a" * 24
FAKE_AWS_ID = "AK" + "IA" + "1234567890ABCDEF"
PATH_SECRET = "Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0Lm"
QUERY_SECRET = "s3cr3tQueryValue_9f8e7d6c5b4a"


def obs(offset, path, status=200, headers=None, *, host=HOST, method="GET", query=""):
    url = f"https://{host}{path}"
    if query:
        url += "?" + query
    return {"ts": T0 + offset, "url": url, "method": method, "status": status, "headers": headers or {}}


def counter(limit, remaining, reset_epoch=T0 + 60):
    return {
        "X-RateLimit-Limit": str(limit),
        "X-RateLimit-Remaining": str(remaining),
        "X-RateLimit-Reset": str(reset_epoch),
    }


def dump(value):
    return json.dumps(value, sort_keys=True)


# --------------------------------------------------------------------------
# parse_rate_headers: IETF fields
# --------------------------------------------------------------------------

def test_ietf_legacy_triple_with_policy_in_limit():
    info = parse_rate_headers({
        "RateLimit-Limit": "100, 100;w=60, 5000;w=3600",
        "RateLimit-Remaining": "40",
        "RateLimit-Reset": "30",
    })
    assert info.present
    assert (info.limit, info.remaining, info.reset_seconds, info.window_seconds) == (100, 40, 30, 60)
    assert info.reset_epoch is None
    assert any("delta seconds" in note for note in info.notes)
    assert [(p.limit, p.window_seconds) for p in info.policies] == [(100, 60), (5000, 3600)]
    assert info.primary.family == "ietf"


def test_ietf_combined_newer_shape_joins_policy_by_name():
    info = parse_rate_headers({
        "RateLimit": '"burst";r=50;t=30',
        "RateLimit-Policy": '"burst";q=100;w=60;qu="requests";pk=:c2VjcmV0cGFydGl0aW9u:',
    })
    assert (info.limit, info.remaining, info.reset_seconds, info.window_seconds) == (100, 50, 30, 60)
    assert info.primary.name == "burst"
    assert info.policies[0].partitioned is True
    assert info.policies[0].unit == "requests"
    assert "c2VjcmV0cGFydGl0aW9u" not in dump(info.to_dict())
    assert "ietf-draft" in info.vendor_hints


def test_ietf_combined_older_dictionary_shape():
    info = parse_rate_headers({
        "RateLimit": "limit=100, remaining=7, reset=12",
        "RateLimit-Policy": "100;w=60",
    })
    assert (info.limit, info.remaining, info.reset_seconds, info.window_seconds) == (100, 7, 12, 60)
    assert any("limit=/remaining=/reset=" in note for note in info.notes)


def test_ietf_combined_multiple_policies_picks_lowest_remaining():
    info = parse_rate_headers({
        "RateLimit": '"daily";r=900;t=4000, "burst";r=2;t=5',
        "RateLimit-Policy": '"burst";q=10;w=10, "daily";q=1000;w=86400',
    })
    assert info.primary.name == "burst"
    assert (info.limit, info.remaining, info.window_seconds) == (10, 2, 10)
    assert len(info.buckets) == 2
    # burst: min(10/10, 2/5); daily: min(1000/86400, 900/4000)
    assert info.budget_rps() == pytest.approx(1000 / 86400)


def test_ietf_policy_only_is_present_without_counters():
    info = parse_rate_headers({"RateLimit-Policy": "10;w=1, 1000;w=3600"})
    assert info.present and info.limit is None
    assert [(p.limit, p.window_seconds) for p in info.policies] == [(10, 1), (1000, 3600)]


# --------------------------------------------------------------------------
# parse_rate_headers: units
# --------------------------------------------------------------------------

def test_epoch_reset_with_now_becomes_seconds():
    info = parse_rate_headers(counter(5000, 4999, T0 + 600), now=T0)
    assert info.reset_epoch == T0 + 600
    assert info.reset_seconds == 600
    assert any("epoch seconds" in note for note in info.notes)


def test_epoch_reset_without_now_is_not_converted():
    info = parse_rate_headers(counter(5000, 4999, T0 + 600))
    assert info.reset_epoch == T0 + 600
    assert info.reset_seconds is None
    assert any("pass now" in note for note in info.notes)


def test_epoch_milliseconds_by_magnitude():
    info = parse_rate_headers({"X-RateLimit-Reset": str((T0 + 90) * 1000)}, now=T0)
    assert info.reset_seconds == 90
    assert any("epoch milliseconds" in note for note in info.notes)


def test_now_accepts_datetime_and_naive_datetime_is_utc():
    aware = datetime.fromtimestamp(T0, tz=timezone.utc)
    naive = aware.replace(tzinfo=None)
    for moment in (aware, naive):
        assert parse_rate_headers(counter(10, 1, T0 + 45), now=moment).reset_seconds == 45


def test_past_epoch_reset_clamps_to_zero():
    info = parse_rate_headers(counter(10, 0, T0 - 5), now=T0)
    assert info.reset_seconds == 0
    assert info.exhausted


def test_iso_8601_reset_and_near_limit_flag():
    info = parse_rate_headers({
        "X-RateLimit-Limit": "500",
        "X-RateLimit-Remaining": "3",
        "X-RateLimit-Reset": "2023-11-14T22:43:20Z",
        "X-RateLimit-NearLimit": "true",
        "RateLimit-Reason": "jira-quota-tenant-based",
    }, now=T0)
    assert info.reset_seconds == 1800
    assert "near-limit" in info.hints
    assert "reason:jira-quota-tenant-based" in info.hints
    assert info.scope == "tenant" and "header value" in info.scope_source
    assert "atlassian" in info.vendor_hints


def test_go_style_durations_and_token_counters():
    info = parse_rate_headers({
        "x-ratelimit-limit-requests": "60",
        "x-ratelimit-remaining-requests": "59",
        "x-ratelimit-reset-requests": "1m30s",
        "x-ratelimit-limit-tokens": "150000",
        "x-ratelimit-remaining-tokens": "10",
        "x-ratelimit-reset-tokens": "250ms",
    })
    by_name = {bucket.name: bucket for bucket in info.buckets}
    assert by_name["requests"].reset_seconds == 90
    assert by_name["tokens"].reset_seconds == 1
    # The token counter is not a request budget.
    assert by_name["tokens"].sustainable_rps() is None
    assert info.budget_rps() == pytest.approx(59 / 90)


# --------------------------------------------------------------------------
# parse_rate_headers: Retry-After
# --------------------------------------------------------------------------

@pytest.mark.parametrize("value,expected", [("120", 120), ("2.0", 2), ("0.2", 1), ("0", 0)])
def test_retry_after_seconds(value, expected):
    assert parse_rate_headers({"Retry-After": value}).retry_after_seconds == expected


def test_retry_after_http_date_needs_now():
    headers = {"Retry-After": "Tue, 14 Nov 2023 22:15:20 GMT"}
    assert parse_rate_headers(headers, now=T0).retry_after_seconds == 120
    without = parse_rate_headers(headers)
    assert without.retry_after_seconds is None
    assert any("pass now" in note for note in without.notes)


def test_retry_after_past_date_is_zero_and_garbage_is_noted():
    assert parse_rate_headers({"Retry-After": "Tue, 14 Nov 2023 22:00:00 GMT"}, now=T0).retry_after_seconds == 0
    garbage = parse_rate_headers({"Retry-After": "soon-ish; maybe"}, now=T0)
    assert garbage.retry_after_seconds is None
    assert not garbage.present
    assert any("not understood" in note for note in garbage.notes)


def test_retry_after_local_fallback_matches_shared_parser(monkeypatch):
    samples = ["120", "2.5", "Tue, 14 Nov 2023 22:15:20 GMT", "-4", "nonsense"]
    shared = [parse_rate_headers({"Retry-After": value}, now=T0).retry_after_seconds for value in samples]
    monkeypatch.setattr(rate_limit, "_waf_parse_retry_after", None)
    local = [parse_rate_headers({"Retry-After": value}, now=T0).retry_after_seconds for value in samples]
    assert shared == local == [120, 3, 120, None, None]


def test_retry_after_milliseconds_variants():
    assert parse_rate_headers({"x-ms-retry-after-ms": "1500"}).retry_after_seconds == 2
    assert parse_rate_headers({"Retry-After-Ms": "250"}).retry_after_seconds == 1


# --------------------------------------------------------------------------
# parse_rate_headers: vendor variants
# --------------------------------------------------------------------------

def test_github_style():
    headers = counter(5000, 4990, T0 + 3000)
    headers.update({"X-RateLimit-Used": "10", "X-RateLimit-Resource": "core", "X-GitHub-Request-Id": "AB12:CD34"})
    info = parse_rate_headers(headers, now=T0)
    assert (info.limit, info.remaining, info.used, info.reset_seconds) == (5000, 4990, 10, 3000)
    assert info.primary.label == "core"
    assert "github" in info.vendor_hints


def test_twitter_style_epoch_reset():
    info = parse_rate_headers({
        "x-rate-limit-limit": "900",
        "x-rate-limit-remaining": "0",
        "x-rate-limit-reset": str(T0 + 900),
    }, now=T0)
    assert info.primary.family == "x-rate-limit"
    assert (info.limit, info.remaining, info.reset_seconds) == (900, 0, 900)
    assert info.exhausted and info.budget_rps() == 0.0
    assert "twitter-style" in info.vendor_hints


def test_shopify_bucket():
    info = parse_rate_headers({"X-Shopify-Shop-Api-Call-Limit": "32/40", "Retry-After": "2.0"})
    assert (info.used, info.limit, info.remaining) == (32, 40, 8)
    assert info.retry_after_seconds == 2
    assert info.scope == "tenant"
    assert info.budget_rps() is None          # refill rate is not in the header
    assert "shopify" in info.vendor_hints


@pytest.mark.parametrize("value", ["40", "a/b", "32/40/50", "-1/40", "/", ""])
def test_shopify_malformed_is_ignored(value):
    info = parse_rate_headers({"X-Shopify-Shop-Api-Call-Limit": value})
    assert info.limit is None and info.buckets == ()


def test_stripe_reason_gives_route_scope():
    info = parse_rate_headers({"Stripe-Rate-Limited-Reason": "endpoint-rate", "Retry-After": "1"})
    assert "stripe:endpoint-rate" in info.hints
    assert info.scope == "route"
    assert parse_rate_headers({"Stripe-Rate-Limited-Reason": "global-concurrency"}).scope == "global"


def test_discord_bucket_reset_after_and_global_flag():
    bucket_id = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
    info = parse_rate_headers({
        "X-RateLimit-Limit": "5",
        "X-RateLimit-Remaining": "0",
        "X-RateLimit-Reset": f"{T0 + 2}.431",
        "X-RateLimit-Reset-After": "1.431",
        "X-RateLimit-Bucket": bucket_id,
        "X-RateLimit-Global": "true",
        "X-RateLimit-Scope": "user",
    }, now=T0)
    assert info.limit == 5 and info.exhausted
    assert info.reset_seconds == 3            # the later of the two hints, rounded up
    assert info.scope in ("global", "user")
    assert "global-limit-flag" in info.hints
    assert "discord" in info.vendor_hints
    assert bucket_id not in dump(info.to_dict())
    assert info.primary.label.startswith("0f1e")


def test_cloudflare_hints():
    info = parse_rate_headers({
        "CF-RAY": "8a1b2c3d4e5f6a7b-FRA",
        "cf-mitigated": "challenge",
        "Ratelimit": '"default";r=0;t=12',
        "Ratelimit-Policy": '"default";q=1200;w=300',
    })
    assert "cf-mitigated" in info.hints
    assert "cloudflare" in info.vendor_hints
    assert (info.limit, info.remaining, info.window_seconds) == (1200, 0, 300)


def test_kong_window_suffixes_and_twin_window():
    info = parse_rate_headers({
        "X-RateLimit-Limit-Minute": "60",
        "X-RateLimit-Remaining-Minute": "12",
        "X-RateLimit-Limit-Hour": "1000",
        "X-RateLimit-Remaining-Hour": "900",
        "RateLimit-Limit": "60",
        "RateLimit-Remaining": "12",
        "RateLimit-Reset": "41",
    })
    by_key = {(bucket.family, bucket.name): bucket for bucket in info.buckets}
    assert by_key[("x-ratelimit", "minute")].window_seconds == 60
    assert by_key[("x-ratelimit", "hour")].window_seconds == 3600
    assert by_key[("ietf", "")].window_seconds == 60
    assert "kong-style" in info.vendor_hints
    assert info.budget_rps() == pytest.approx(min(60 / 60, 12 / 41, 1000 / 3600))


def test_envoy_structured_limit_and_policy_name_scope():
    info = parse_rate_headers({
        "x-ratelimit-limit": '10, 10;w=1;name="per-ip", 1000;w=3600',
        "x-ratelimit-remaining": "3",
        "x-ratelimit-reset": "1",
        "x-envoy-ratelimited": "true",
    })
    assert (info.limit, info.remaining, info.window_seconds) == (10, 3, 1)
    assert info.scope == "ip" and "policy name" in info.scope_source
    assert "envoy-ratelimited" in info.hints and "envoy" in info.vendor_hints


def test_aws_api_gateway_error_types():
    throttle = parse_rate_headers({"x-amzn-ErrorType": "TooManyRequestsException", "x-amz-apigw-id": "abc"})
    quota = parse_rate_headers({"x-amzn-ErrorType": "LimitExceededException:http://internal.amazon.com/"})
    assert "aws-throttle" in throttle.hints
    assert "aws-usage-plan-quota" in quota.hints
    assert any("usage-plan" in note for note in quota.notes)
    assert "aws-api-gateway" in throttle.vendor_hints and "aws-api-gateway" in quota.vendor_hints
    assert not parse_rate_headers({"x-amzn-ErrorType": "ValidationException"}).present


def test_amazon_fractional_limit_is_requests_per_second():
    info = parse_rate_headers({"x-amzn-RateLimit-Limit": "0.5"})
    assert (info.limit, info.window_seconds) == (1, 2)
    assert info.budget_rps() == pytest.approx(0.5)
    assert any("requests per second" in note for note in info.notes)


def test_azure_resource_manager_counters():
    info = parse_rate_headers({
        "x-ms-ratelimit-remaining-subscription-reads": "11999",
        "x-ms-ratelimit-remaining-tenant-writes": "1199",
    })
    names = sorted(bucket.name for bucket in info.buckets)
    assert names == ["subscription-reads", "tenant-writes"]
    assert info.remaining == 1199
    assert info.scope == "tenant" and "header name" in info.scope_source
    assert "azure" in info.vendor_hints


def test_atlassian_interval_and_fill_rate():
    info = parse_rate_headers({
        "X-RateLimit-Limit": "50",
        "X-RateLimit-Remaining": "49",
        "X-RateLimit-Interval-Seconds": "10",
        "X-RateLimit-FillRate": "5",
    })
    assert info.window_seconds == 10
    assert info.primary.refill_per_window == 5
    assert info.budget_rps() == pytest.approx(0.5)   # refill, not bucket capacity


def test_slack_only_signals_through_retry_after():
    info = parse_rate_headers({"Retry-After": "30", "x-slack-req-id": "abc123"})
    assert info.retry_after_seconds == 30 and info.limit is None
    assert "slack" in info.vendor_hints


def test_gitlab_epoch_reset_in_ietf_names():
    info = parse_rate_headers({
        "RateLimit-Limit": "600",
        "RateLimit-Observed": "1",
        "RateLimit-Remaining": "599",
        "RateLimit-Reset": str(T0 + 60),
        "RateLimit-ResetTime": "Tue, 14 Nov 2023 22:14:20 GMT",
        "RateLimit-Name": "throttle_authenticated_api",
    }, now=T0)
    assert (info.limit, info.remaining, info.used, info.reset_seconds) == (600, 599, 1, 60)
    assert info.primary.label == "throttle_authenticated_api"
    assert "gitlab" in info.vendor_hints


@pytest.mark.parametrize("headers,scope", [
    ({"X-RateLimit-UserLimit": "500", "X-RateLimit-UserRemaining": "499"}, "user"),
    ({"X-RateLimit-Limit-IP": "100"}, "ip"),
    ({"X-RateLimit-Remaining-Endpoint": "4"}, "route"),
    ({"X-RateLimit-ClientLimit": "12500"}, "client"),
    ({"X-RateLimit-Limit": "100"}, "unknown"),
])
def test_scope_hints_come_from_header_names(headers, scope):
    info = parse_rate_headers(headers)
    assert info.scope == scope
    assert info.scope in rate_limit.SCOPES


# --------------------------------------------------------------------------
# parse_rate_headers: input shapes, hostile input, output hygiene
# --------------------------------------------------------------------------

def test_header_input_shapes_agree():
    mapping = {"X-RateLimit-Limit": "100", "x-ratelimit-remaining": "9", "Retry-After": "7"}
    pairs = [("x-ratelimit-limit", "100"), ("X-RATELIMIT-REMAINING", b"9"), (b"retry-after", 7)]
    raw = "HTTP/1.1 429 Too Many Requests\r\nX-RateLimit-Limit: 100\r\nX-RateLimit-Remaining: 9\r\nRetry-After: 7\r\n"
    expected = parse_rate_headers(mapping).to_dict()
    assert parse_rate_headers(pairs).to_dict() == expected
    assert parse_rate_headers(raw).to_dict() == expected
    assert parse_rate_headers(raw.encode()).to_dict() == expected


def test_repeated_headers_keep_the_stricter_value():
    info = parse_rate_headers([
        ("X-RateLimit-Limit", "100"), ("X-RateLimit-Limit", "50"),
        ("X-RateLimit-Remaining", "9"), ("X-RateLimit-Remaining", "2"),
        ("Retry-After", "5"), ("Retry-After", "60"),
    ])
    assert (info.limit, info.remaining, info.retry_after_seconds) == (50, 2, 60)


def test_output_does_not_depend_on_header_order():
    items = [
        ("RateLimit-Limit", "60"), ("X-RateLimit-Limit-Minute", "60"), ("Retry-After", "3"),
        ("RateLimit-Remaining", "1"), ("X-RateLimit-Remaining-Minute", "1"), ("RateLimit-Reset", "9"),
    ]
    assert dump(parse_rate_headers(items).to_dict()) == dump(parse_rate_headers(items[::-1]).to_dict())


@pytest.mark.parametrize("headers", [
    None, 0, 3.5, True, object(), "", b"", [], {}, [1, 2, 3], [("only-one",)], {1: 2}, {"x": object()},
    {"X-RateLimit-Limit": None}, {"X-RateLimit-Limit": ["", None, {}]}, "no colon here",
])
def test_malformed_headers_give_an_empty_result(headers):
    info = parse_rate_headers(headers)
    assert isinstance(info, RateInfo)
    assert not info.present and info.buckets == ()
    json.dumps(info.to_dict())


@pytest.mark.parametrize("value", [
    "-5", "1e9", "NaN", "inf", "0x10", "١٢٣", "9" * 40, "1;2;3", '"unterminated', ";;;;", ",,,,",
    "100;w=-1", "100;w=", "100;w=abc", "\x00\x01", "12 13",
])
def test_hostile_numeric_values_never_raise(value):
    for name in ("X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset", "RateLimit",
                 "RateLimit-Policy", "Retry-After", "X-RateLimit-Reset-After"):
        info = parse_rate_headers({name: value}, now=T0)
        json.dumps(info.to_dict())
        for bucket in info.buckets:
            for number in (bucket.limit, bucket.remaining, bucket.reset_seconds, bucket.window_seconds):
                assert number is None or 0 <= number <= 10 ** 18


def test_unrelated_headers_are_not_rate_information():
    info = parse_rate_headers({
        "Content-Type": "application/json",
        "X-Upload-Size-Limit": "1048576",
        "X-Envoy-Upstream-Service-Time": "12",
        "CF-RAY": "8a1b2c3d4e5f6a7b-FRA",
    })
    assert not info.present
    assert info.vendor_hints == ()


def test_credential_shaped_values_are_never_echoed():
    info = parse_rate_headers({
        "X-RateLimit-Limit": "10",
        "X-RateLimit-Bucket": FAKE_GH_TOKEN,
        "X-RateLimit-Resource": FAKE_AWS_ID,
        "RateLimit-Reason": FAKE_STRIPE_KEY,
        "RateLimit": f'"{FAKE_GH_TOKEN}";r=5;t=10',
        "RateLimit-Policy": f'"{FAKE_STRIPE_KEY}";q=10;w=60;pk=:{FAKE_AWS_ID}:',
        "Retry-After": FAKE_GH_TOKEN,
        "X-RateLimit-Remaining": FAKE_AWS_ID,
        "Set-Cookie": f"session={FAKE_GH_TOKEN}",
        "Authorization": f"Bearer {FAKE_STRIPE_KEY}",
    })
    text = dump(info.to_dict())
    for secret in (FAKE_GH_TOKEN, FAKE_STRIPE_KEY, FAKE_AWS_ID):
        assert secret not in text
    assert "redacted" in text


def test_token_shaped_header_names_are_ignored_not_echoed():
    info = parse_rate_headers({
        f"X-RateLimit-Limit-{FAKE_GH_TOKEN}": "10",
        f"X-{FAKE_AWS_ID}-RateLimit-Remaining": "3",
        "X-RateLimit-Remaining": "7",
    })
    assert info.remaining == 7 and len(info.buckets) == 1
    text = dump(info.to_dict()).lower()
    assert FAKE_GH_TOKEN.lower() not in text and FAKE_AWS_ID.lower() not in text


def test_counts_are_bounded():
    headers = {f"X-RateLimit-Limit-Q{index}": str(index + 1) for index in range(150)}
    headers["RateLimit-Policy"] = ", ".join(f"{index + 1};w={index + 1}" for index in range(100))
    info = parse_rate_headers(headers)
    assert len(info.buckets) <= 16 and len(info.policies) <= 16 and len(info.notes) <= 24


def test_one_megabyte_hostile_values_are_fast():
    blob = ('"' + "a;w=1,q=" * 90_000 + "\\" * 5_000 + ",;=" * 100_000)[:1_000_000]
    assert len(blob) == 1_000_000
    headers = {name: blob for name in (
        "RateLimit", "RateLimit-Policy", "RateLimit-Limit", "X-RateLimit-Limit", "X-RateLimit-Reset",
        "Retry-After", "X-Shopify-Shop-Api-Call-Limit", "X-RateLimit-Bucket", "Stripe-Rate-Limited-Reason")}
    headers["X-" + "a-" * 400_000 + "RateLimit-Limit"] = "5"
    raw_block = ("X-RateLimit-Limit: " + "9" * 500_000 + "\r\n") + "A" * 500_000
    started = time.perf_counter()
    for _ in range(3):
        info = parse_rate_headers(headers, now=T0)
        parse_rate_headers(raw_block, now=T0)
        parse_rate_headers(raw_block.encode(), now=T0)
    assert time.perf_counter() - started < 2.0
    assert len(dump(info.to_dict())) < 20_000


# --------------------------------------------------------------------------
# endpoint_family
# --------------------------------------------------------------------------

@pytest.mark.parametrize("url,family", [
    ("https://api.example.test/", "/"),
    ("https://api.example.test", "/"),
    ("https://api.example.test/api/v1/users/12345/orders?page=2", "/api/v1/users/{id}/orders"),
    ("https://api.example.test/API/V2/Items/7", "/api/v2/items/{id}"),
    ("https://api.example.test/u/3f2504e0-4f89-11d3-9a0c-0305e82c3301", "/u/{id}"),
    ("https://api.example.test/admin/api/2024-01/orders.json", "/admin/api/2024-01/orders.json"),
    ("https://api.example.test/a/b/c/d/e/f/g", "/a/b/c/d/e/*"),
    ("https://api.example.test/files/deadbeef0123", "/files/{id}"),
    ("https://api.example.test/oauth2/token", "/oauth2/token"),
    ("https://api.example.test/caf%C3%A9/x", "/{id}/x"),
])
def test_endpoint_family_templates(url, family):
    assert endpoint_family(url) == family


@pytest.mark.parametrize("url", [
    None, 5, "", "/relative/path", "ftp://example.test/x", "javascript:alert(1)", "https://",
    "https://exa mple.test/x", "https://example.test:99999999/x", "https://[::1/x", "http://ex\\ample.test/",
])
def test_endpoint_family_rejects_unusable_urls(url):
    assert endpoint_family(url) == ""


def test_endpoint_family_hides_opaque_segments_and_query():
    url = f"https://{HOST}/password/reset/{PATH_SECRET}?token={QUERY_SECRET}"
    family = endpoint_family(url)
    assert family == "/password/reset/{id}"
    assert PATH_SECRET.lower() not in family.lower() and QUERY_SECRET not in family


# --------------------------------------------------------------------------
# RateTracker: ingest and reports
# --------------------------------------------------------------------------

def test_ingest_skips_unusable_observations():
    tracker = RateTracker()
    bad = [
        None, "text", 7, [], {}, {"ts": T0}, {"url": f"https://{HOST}/x"},
        {"ts": "yesterday", "url": f"https://{HOST}/x"}, {"ts": -1, "url": f"https://{HOST}/x"},
        {"ts": float("nan"), "url": f"https://{HOST}/x"}, {"ts": True, "url": f"https://{HOST}/x"},
        {"ts": T0, "url": "mailto:someone@example.test"},
    ]
    assert tracker.extend(bad) == 0
    assert tracker.accepted == 0 and tracker.skipped == len(bad)
    assert tracker.ingest({"ts": "2023-11-14T22:13:20Z", "url": f"https://{HOST}/x", "status": "200"})
    assert tracker.ingest({"ts": datetime.fromtimestamp(T0, tz=timezone.utc), "url": f"http://{HOST}:8080/x"})
    assert tracker.hosts() == [HOST, f"{HOST}:8080"]
    assert tracker.extend(None) == 0 and tracker.extend("abc") == 0 and tracker.extend(5) == 0


def test_report_limit_trend_and_first_429():
    tracker = RateTracker()
    for index in range(5):
        tracker.ingest(obs(index, f"/api/v1/items/{100 + index}", headers=counter(5, 4 - index)))
    tracker.ingest(obs(5, "/api/v1/items/999", 429, dict(counter(5, 0), **{"Retry-After": "55"})))
    (report,) = tracker.report()
    assert isinstance(report, FamilyReport)
    assert (report.host, report.family, report.requests) == (HOST, "/api/v1/items/{id}", 6)
    assert report.limit == 5
    assert (report.remaining_trend, report.decrement_per_request) == ("decreasing", 1)
    assert (report.remaining_last, report.remaining_min) == (0, 0)
    assert report.throttled_responses == 1
    assert report.first_429_after_requests == 5 and report.first_429_after_host_requests == 5
    assert report.retry_after_max_seconds == 55 and report.retry_after_missing_on_429 == 0
    assert report.window_seconds is None and report.window_lower_bound_seconds == 60
    assert report.methods == ("GET",)
    json.dumps(report.to_dict())


def test_declared_window_gives_a_steady_budget():
    tracker = RateTracker()
    tracker.ingest(obs(0, "/v1/a", headers={"RateLimit-Limit": "120, 120;w=60", "RateLimit-Remaining": "119",
                                             "RateLimit-Reset": "60"}))
    (report,) = tracker.report()
    assert (report.window_seconds, report.window_basis) == (60, "declared")
    assert report.budget_rps == pytest.approx(2.0)


def test_window_inferred_from_fixed_window_reset_steps():
    tracker = RateTracker()
    offset = 0
    for window_start in (0, 30, 60):
        for step in (1, 11, 21):
            offset = window_start + step
            tracker.ingest(obs(offset, "/v1/a", headers=counter(10, 9, T0 + window_start + 30)))
    (report,) = tracker.report()
    assert report.window_seconds == 30
    assert "inferred" in report.window_basis
    assert report.budget_rps == pytest.approx(10 / 30)


def test_sliding_reset_does_not_produce_a_window_guess():
    tracker = RateTracker()
    for index in range(6):
        # The reset is always "one second from now": steps equal the request gap, not a window.
        tracker.ingest(obs(index * 10, "/v1/a", headers={"X-RateLimit-Limit": "10", "X-RateLimit-Remaining": "9",
                                                          "X-RateLimit-Reset": "1"}))
    (report,) = tracker.report()
    assert report.window_seconds is None and report.budget_rps is None
    assert report.window_lower_bound_seconds == 1
    assert report.remaining_trend == "stable"


def test_sawtooth_trend_and_out_of_order_timestamps():
    remaining = [3, 2, 1, 0, 3, 2]
    rows = [obs(index * 5, "/v1/a", headers=counter(4, value, T0 + 20 + (20 if index >= 4 else 0)))
            for index, value in enumerate(remaining)]
    ordered, shuffled = RateTracker(), RateTracker()
    ordered.extend(rows)
    shuffled.extend([rows[3], rows[0], rows[5], rows[2], rows[1], rows[4]])
    assert ordered.report()[0].remaining_trend == "sawtooth"
    assert dump(ordered.to_dict()) == dump(shuffled.to_dict())


def test_soft_block_and_auth_flag_in_report():
    tracker = RateTracker()
    tracker.ingest(obs(0, "/login", 200, method="post"))
    tracker.ingest(obs(1, "/login", 200, method="POST"))
    tracker.ingest(obs(2, "/login", 503, {"Retry-After": "20"}, method="POST"))
    tracker.ingest(obs(3, "/login", 403))                       # a plain 403 is not a soft block
    (report,) = tracker.report()
    assert report.auth_related
    assert report.soft_blocks == 1 and report.first_soft_block_after_requests == 2
    assert report.throttled_responses == 0
    assert report.methods == ("GET", "POST")


@pytest.mark.parametrize("path,expected", [
    ("/login", True), ("/api/v1/auth/otp/verify", True), ("/account/resetPassword", True),
    ("/users/sign-in", True), ("/oauth/token", True), ("/password_reset", True), ("/2fa/challenge", True),
    ("/authors/list", False), ("/cache/reset", False), ("/tokenizer/run", False), ("/presets", False),
    ("/products", False),
])
def test_auth_related_family_detection(path, expected):
    tracker = RateTracker()
    tracker.ingest(obs(0, path))
    assert tracker.report()[0].auth_related is expected


# --------------------------------------------------------------------------
# RateTracker: per-route or shared
# --------------------------------------------------------------------------

def test_scope_unknown_without_evidence():
    tracker = RateTracker()
    tracker.ingest(obs(0, "/v1/a", headers=counter(10, 9)))
    result = tracker.scope_inference(HOST)
    assert result["scope"] == "unknown" and result["inferred"] is True and result["basis"] == []
    assert tracker.scope_inference("never-seen.example.test")["scope"] == "unknown"


def test_scope_per_route_from_different_limits():
    tracker = RateTracker()
    tracker.ingest(obs(0, "/v1/search", headers=counter(30, 29)))
    tracker.ingest(obs(1, "/v1/items", headers=counter(600, 599)))
    result = tracker.scope_inference(HOST)
    assert result["scope"] == "per-route"
    assert "inferred" in result["label"]
    assert any("different limits" in line for line in result["basis"])


def test_scope_global_from_one_shared_counter():
    tracker = RateTracker()
    for index in range(8):
        path = "/v1/a" if index % 2 == 0 else "/v1/b"
        tracker.ingest(obs(index, path, headers=counter(100, 99 - index)))
    assert tracker.scope_inference(HOST)["scope"] == "global"


def test_scope_per_route_from_independent_counters():
    tracker = RateTracker()
    for index in range(8):
        path = "/v1/a" if index % 2 == 0 else "/v1/b"
        tracker.ingest(obs(index, path, headers=counter(100, 99 - index // 2)))
    assert tracker.scope_inference(HOST)["scope"] == "per-route"


def test_scope_per_route_when_another_family_answers_during_a_429():
    tracker = RateTracker()
    tracker.ingest(obs(0, "/v1/a", 429, {"Retry-After": "30"}))
    tracker.ingest(obs(5, "/v1/b", 200))
    assert tracker.scope_inference(HOST)["scope"] == "per-route"
    shared = RateTracker()
    shared.ingest(obs(0, "/v1/a", 429, {"Retry-After": "30"}))
    shared.ingest(obs(5, "/v1/b", 429, {"Retry-After": "25"}))
    assert shared.scope_inference(HOST)["scope"] == "global"


def test_declared_scope_is_reported_separately_from_the_inference():
    tracker = RateTracker()
    tracker.ingest(obs(0, "/v1/a", 429, {"Stripe-Rate-Limited-Reason": "endpoint-rate"}))
    assert tracker.scope_inference(HOST)["declared_by_headers"] == ["route"]
    assert tracker.report()[0].declared_scope == "route"


# --------------------------------------------------------------------------
# RateTracker.recommended_rps
# --------------------------------------------------------------------------

def steady_tracker(limit=120, window=60, **kwargs):
    tracker = RateTracker(**kwargs)
    for index in range(4):
        tracker.ingest(obs(index, "/v1/a", headers={
            "RateLimit-Limit": f"{limit}, {limit};w={window}",
            "RateLimit-Remaining": str(limit - 1 - index),
            "RateLimit-Reset": str(window - index),
        }))
    return tracker


@pytest.mark.parametrize("current", [0, 0.001, 0.3, 1, 1.0, 2.5, 50, 10_000.0])
def test_recommendation_never_exceeds_current_or_half_the_budget(current):
    tracker = steady_tracker()                       # 120 per 60 s = 2 requests/s
    advice = tracker.recommended_rps(current)
    assert isinstance(advice, Pacing)
    assert advice.recommended_rps <= current
    assert advice.recommended_rps <= DEFAULT_BUDGET_FRACTION * 2.0 + 1e-9
    assert advice.resume_rps <= current
    assert float(advice) == advice.recommended_rps
    assert advice.action == ("slow-down" if current > 1.0 else "continue")
    json.dumps(advice.to_dict())


def test_budget_fraction_is_configurable_and_validated():
    assert steady_tracker(budget_fraction=0.25).recommended_rps(10).recommended_rps == pytest.approx(0.5)
    assert steady_tracker(budget_fraction=1).recommended_rps(10).recommended_rps == pytest.approx(2.0, abs=1e-5)
    for bad in (0, -0.5, 1.5, float("nan"), float("inf"), "0.5", None, True):
        with pytest.raises(ValueError):
            RateTracker(budget_fraction=bad)


@pytest.mark.parametrize("bad", [-1, float("nan"), float("inf"), "5", None, True, [1]])
def test_recommended_rps_rejects_bad_current_rate(bad):
    with pytest.raises(ValueError):
        steady_tracker().recommended_rps(bad)


def test_drain_rate_limits_the_budget_when_little_remains():
    tracker = RateTracker()
    tracker.ingest(obs(0, "/v1/a", headers={"RateLimit-Limit": "100, 100;w=60", "RateLimit-Remaining": "6",
                                             "RateLimit-Reset": "60"}))
    advice = tracker.recommended_rps(5.0)
    assert advice.observed_budget_rps == pytest.approx(0.1)      # 6 left for 60 s
    assert advice.recommended_rps == pytest.approx(0.05)
    assert advice.limiting_factor == "observed-budget"
    # Once the counter has reset, only the steady budget applies.
    later = tracker.recommended_rps(5.0, now=T0 + 120)
    assert later.recommended_rps == pytest.approx(0.5 * 100 / 60, abs=1e-5)


def test_pause_after_429_with_retry_after_then_resume_at_lower_rate():
    tracker = RateTracker()
    for index in range(10):
        tracker.ingest(obs(index * 0.5, "/v1/a"))                # 2 requests/s
    tracker.ingest(obs(5, "/v1/a", 429, {"Retry-After": "40"}))
    paused = tracker.recommended_rps(2.0)
    assert paused.action == "pause"
    assert paused.recommended_rps == 0.0
    assert paused.pause_seconds == 40 and paused.resume_at == T0 + 45
    assert paused.to_dict()["resume_at_utc"] == "2023-11-14T22:14:05Z"
    assert paused.resume_rps == pytest.approx(1.0)               # half the rate that led to the 429
    assert paused.limiting_factor == "post-throttle"
    midway = tracker.recommended_rps(2.0, now=T0 + 25)
    assert midway.action == "pause" and midway.pause_seconds == 20
    after = tracker.recommended_rps(2.0, now=T0 + 46)
    assert after.action == "slow-down" and after.pause_seconds == 0 and after.resume_at is None
    assert after.recommended_rps == pytest.approx(1.0)
    # Feeding the recommendation back does not spiral downwards.
    assert tracker.recommended_rps(after.recommended_rps, now=T0 + 46).recommended_rps == pytest.approx(1.0)


def test_429_without_wait_hint_uses_default_pause_and_halves_unmeasurable_rate():
    tracker = RateTracker()
    tracker.ingest(obs(0, "/v1/a", 429))
    advice = tracker.recommended_rps(4.0)
    assert advice.action == "pause" and advice.pause_seconds == 30
    assert advice.resume_rps == pytest.approx(2.0)
    assert any("default pause" in line for line in advice.basis)


def test_429_with_reset_header_waits_for_the_reset():
    tracker = RateTracker()
    tracker.ingest(obs(0, "/v1/a", 429, counter(10, 0, T0 + 75)))
    advice = tracker.recommended_rps(1.0)
    assert advice.action == "pause" and advice.pause_seconds == 75


def test_retry_after_on_503_pauses_and_soft_block_needs_review():
    tracker = RateTracker()
    tracker.ingest(obs(0, "/v1/a", 503, {"Retry-After": "90"}))
    advice = tracker.recommended_rps(1.0)
    assert advice.action == "pause" and advice.pause_seconds == 90 and advice.review is True
    redirect = RateTracker()
    redirect.ingest(obs(0, "/v1/a", 301, {"Retry-After": "12"}))
    hinted = redirect.recommended_rps(1.0)
    assert hinted.action == "pause" and hinted.pause_seconds == 12 and hinted.review is False


def test_exhausted_counter_pauses_until_reset():
    tracker = RateTracker()
    tracker.ingest(obs(0, "/v1/a", 200, counter(10, 0, T0 + 33)))
    advice = tracker.recommended_rps(1.0)
    assert advice.action == "pause" and advice.pause_seconds == 33
    assert any("exhausted" in line for line in advice.basis)
    refilled = RateTracker()
    refilled.ingest(obs(0, "/v1/a", 200, counter(10, 0, T0 + 33)))
    refilled.ingest(obs(40, "/v1/a", 200, counter(10, 9, T0 + 93)))
    assert refilled.recommended_rps(0.01).action == "continue"


def test_pause_applies_host_wide_and_not_to_other_hosts():
    tracker = RateTracker()
    tracker.ingest(obs(0, "/v1/a", 429, {"Retry-After": "60"}))
    tracker.ingest(obs(1, "/v1/b", 200))
    tracker.ingest(obs(1, "/v1/c", 200, host="other.example.test"))
    assert tracker.recommended_rps(1.0, host=HOST, family="/v1/b").action == "pause"
    assert tracker.recommended_rps(1.0, host="other.example.test").action == "continue"
    combined = tracker.recommended_rps(1.0)
    assert combined.action == "pause" and combined.recommended_rps == 0.0 and combined.pause_seconds == 59


def test_oversized_retry_after_is_capped_and_flagged():
    tracker = RateTracker()
    tracker.ingest(obs(0, "/v1/a", 429, {"Retry-After": "999999999"}))
    advice = tracker.recommended_rps(1.0)
    assert advice.pause_seconds == 86_400 and advice.review is True


def test_unknown_host_and_empty_tracker_keep_the_given_rate():
    tracker = steady_tracker()
    unknown = tracker.recommended_rps(3.0, host="never-seen.example.test")
    assert (unknown.action, unknown.recommended_rps) == ("continue", 3.0)
    empty = RateTracker().recommended_rps(3.0)
    assert (empty.action, empty.recommended_rps) == ("continue", 3.0)
    assert any("no observations" in line for line in empty.basis)


def test_family_without_budget_uses_lowest_budget_on_host():
    tracker = steady_tracker()                                   # /v1/a: 2 requests/s
    tracker.ingest(obs(10, "/v1/quiet"))
    advice = tracker.recommended_rps(10.0, family="/v1/quiet")
    assert advice.recommended_rps <= 1.0
    assert any("lowest budget on the host" in line for line in advice.basis)


def test_tracker_is_deterministic_and_reads_no_clock():
    def build():
        tracker = steady_tracker()
        tracker.ingest(obs(9, "/v1/a", 429, {"Retry-After": "10"}))
        return tracker
    first, second = build(), build()
    assert dump(first.to_dict()) == dump(second.to_dict())
    assert dump(first.recommended_rps(2).to_dict()) == dump(second.recommended_rps(2).to_dict())
    assert dump(pacing_plan(first, program_max_rps=1)) == dump(pacing_plan(second, program_max_rps=1))


def test_now_earlier_than_the_capture_is_not_trusted():
    tracker = RateTracker()
    tracker.ingest(obs(100, "/v1/a", 429, {"Retry-After": "30"}))
    advice = tracker.recommended_rps(1.0, now=T0)
    assert advice.pause_seconds == 30 and advice.resume_at == T0 + 130
    assert any("earlier than the last captured response" in line for line in advice.basis)


def test_seeded_random_series_keep_the_pacing_invariants():
    rng = random.Random(20231114)
    names = ["RateLimit", "RateLimit-Policy", "RateLimit-Limit", "RateLimit-Remaining", "RateLimit-Reset",
             "X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset", "X-RateLimit-Reset-After",
             "Retry-After", "X-Shopify-Shop-Api-Call-Limit", "X-RateLimit-Limit-Minute",
             "X-RateLimit-Interval-Seconds", "X-RateLimit-FillRate", "x-ms-retry-after-ms", "cf-mitigated"]
    atoms = ["0", "1", "5", "60", "100", str(T0 + 30), str((T0 + 30) * 1000), "0.5", '"a"', "limit=",
             "remaining=", "reset=", ";w=", ";q=", ";r=", ";t=", ",", "/", "-", "true", "1m", "30s",
             "Tue, 14 Nov 2023 22:15:20 GMT", " ", "\x00", '"', "\\", "=", ";", "9" * 20]
    for _ in range(300):
        tracker = RateTracker(budget_fraction=rng.choice([0.1, 0.5, 1.0]))
        offset = 0.0
        for _ in range(rng.randint(1, 12)):
            offset += rng.choice([0, 0.1, 1, 5, 60, -3])
            headers = {rng.choice(names): "".join(rng.choice(atoms) for _ in range(rng.randint(1, 5)))
                       for _ in range(rng.randint(0, 5))}
            tracker.ingest(obs(offset, f"/api/v{rng.randint(1, 2)}/{rng.choice(['login', 'items', 'items/5'])}",
                               rng.choice([200, 200, 401, 403, 429, 503, 301]), headers,
                               host=f"h{rng.randint(1, 2)}.example.test"))
        current = rng.choice([0, 0.01, 1, 7.3, 100])
        for host in [None] + tracker.hosts():
            for now in (None, T0 + rng.randint(0, 500)):
                advice = tracker.recommended_rps(current, host=host, now=now)
                assert 0 <= advice.recommended_rps <= current
                assert advice.resume_rps <= current
                if advice.observed_budget_rps is not None:
                    assert advice.resume_rps <= advice.observed_budget_rps * tracker.budget_fraction + 1e-12
                if advice.action == "pause":
                    assert advice.recommended_rps == 0 and 0 < advice.pause_seconds <= 86_400
                    assert advice.resume_at is not None
                else:
                    assert advice.pause_seconds == 0 and advice.resume_at is None
        program_max = rng.choice([0.2, 3])
        plan = pacing_plan(tracker, program_max_rps=program_max)
        assert plan["recommended_rps"] <= program_max
        json.dumps(plan)
        json.dumps(tracker.to_dict())
        json.dumps([signal.to_dict() for signal in analyze_rate_limiting(tracker)])


def test_observation_cap(monkeypatch):
    monkeypatch.setattr(rate_limit, "MAX_OBSERVATIONS", 5)
    tracker = RateTracker()
    assert tracker.extend(obs(index, "/v1/a") for index in range(50)) == 5
    assert tracker.accepted == 5 and tracker.skipped >= 5


def test_family_and_host_caps(monkeypatch):
    monkeypatch.setattr(rate_limit, "MAX_FAMILIES_PER_HOST", 3)
    monkeypatch.setattr(rate_limit, "MAX_HOSTS", 2)
    tracker = RateTracker()
    for index, name in enumerate(["alpha", "beta", "gamma", "delta", "epsilon"]):
        assert tracker.ingest(obs(index, f"/{name}"))
    assert tracker.families(HOST) == ["(other)", "/alpha", "/beta", "/gamma"]
    assert tracker.ingest(obs(9, "/x", host="two.example.test"))
    assert not tracker.ingest(obs(9, "/x", host="three.example.test"))
    assert tracker.hosts() == [HOST, "two.example.test"]


def test_url_credentials_and_fragments_are_dropped():
    tracker = RateTracker()
    assert tracker.ingest({"ts": T0, "status": 200,
                           "url": f"https://researcher:{QUERY_SECRET}@{HOST}/v1/a#{PATH_SECRET}"})
    text = dump(tracker.to_dict())
    assert tracker.hosts() == [HOST]
    assert QUERY_SECRET not in text and PATH_SECRET not in text and "researcher" not in text


def test_worst_case_series_is_bounded_work():
    rows = [obs(index * 0.01, "/v1/a" if index % 2 else "/v1/b", 429, counter(100, 0, T0 + 600))
            for index in range(20_000)]
    started = time.perf_counter()
    tracker = RateTracker()
    assert tracker.extend(rows) == 20_000
    tracker.scope_inference(HOST)
    tracker.recommended_rps(1.0)
    analyze_rate_limiting(tracker)
    pacing_plan(tracker, program_max_rps=1)
    assert time.perf_counter() - started < 10.0


def test_five_thousand_observations_are_fast():
    rows = [obs(index * 0.1, f"/api/v{index % 3 + 1}/items/{index}",
                429 if index % 500 == 499 else 200, counter(1000, 999 - index % 1000, T0 + 600))
            for index in range(5000)]
    started = time.perf_counter()
    tracker = RateTracker()
    assert tracker.extend(rows) == 5000
    tracker.to_dict()
    tracker.recommended_rps(10.0)
    analyze_rate_limiting(tracker)
    assert time.perf_counter() - started < 5.0


# --------------------------------------------------------------------------
# analyze_rate_limiting
# --------------------------------------------------------------------------

def kinds(signals):
    return [signal.kind for signal in signals]


def test_inventory_signal_describes_the_limit():
    signals = analyze_rate_limiting(steady_tracker())
    assert all(isinstance(signal, Signal) for signal in signals)
    (inventory,) = [signal for signal in signals if signal.kind == "rate_limit.inventory"]
    assert inventory.severity == "info" and inventory.analyzer == "rate_limit"
    assert "120 requests per 60 s" in inventory.title
    assert inventory.location == f"{HOST}/v1/a"
    assert inventory.detail["limit"] == 120
    json.dumps([signal.to_dict() for signal in signals])


def auth_series(count=25, path="/api/v1/login", status=401, headers=None, gap=1.0):
    return [obs(index * gap, path, status, headers, method="POST") for index in range(count)]


def test_auth_family_without_headers_is_a_low_priority_candidate_with_caveats():
    signals = analyze_rate_limiting(auth_series())
    (signal,) = [item for item in signals if item.kind == "rate_limit.auth-no-limit-observed"]
    assert signal.severity == "low" and signal.confidence <= 0.35
    assert "vulnerab" not in signal.title.lower()
    caveats = " ".join(signal.detail["caveats"])
    assert "does not prove absence" in caveats
    assert "informational" in caveats
    assert "stated request limits" in caveats
    assert signal.detail["responses"] == 25 and signal.detail["peak_requests_per_minute"] == 25


def test_auth_candidate_confidence_drops_for_a_slow_series():
    fast = analyze_rate_limiting(auth_series())
    slow = analyze_rate_limiting(auth_series(gap=3600.0))
    pick = lambda items: [item for item in items if item.kind == "rate_limit.auth-no-limit-observed"][0]
    assert pick(slow).confidence < pick(fast).confidence


@pytest.mark.parametrize("series", [
    auth_series(count=19),                                             # too few responses
    auth_series(path="/api/v1/products"),                              # not authentication-related
    auth_series(headers={"X-RateLimit-Limit": "5", "X-RateLimit-Remaining": "4"}),
    auth_series() + [obs(30, "/api/v1/login", 429, method="POST")],    # throttling was seen
    auth_series() + [obs(30, "/api/v1/login", 503, {"Retry-After": "5"}, method="POST")],
])
def test_auth_candidate_is_not_raised_without_grounds(series):
    assert "rate_limit.auth-no-limit-observed" not in kinds(analyze_rate_limiting(series))


def test_auth_threshold_is_adjustable_and_validated():
    assert "rate_limit.auth-no-limit-observed" in kinds(analyze_rate_limiting(auth_series(count=6), min_auth_responses=5))
    for bad in (0, -1, 2.5, "20", None, True):
        with pytest.raises(ValueError):
            analyze_rate_limiting([], min_auth_responses=bad)


def test_version_inconsistency_when_limits_differ():
    series = [obs(index, "/api/v1/orders", headers={"RateLimit-Limit": "1000, 1000;w=60", "RateLimit-Remaining": "9"})
              for index in range(3)]
    series += [obs(10 + index, "/api/v2/orders", headers={"RateLimit-Limit": "100, 100;w=60", "RateLimit-Remaining": "9"})
               for index in range(3)]
    (signal,) = [item for item in analyze_rate_limiting(series) if item.kind == "rate_limit.version-inconsistent"]
    assert signal.severity == "low"
    assert signal.location == f"{HOST}/api/{{version}}/orders"
    assert signal.detail["versions"]["v1"]["limit"] == 1000 and signal.detail["versions"]["v2"]["limit"] == 100
    assert "differ" in signal.title


def test_version_inconsistency_when_headers_are_absent_on_one_version():
    series = [obs(index, "/api/v2/orders", headers={"RateLimit-Limit": "100, 100;w=60", "RateLimit-Remaining": "9"})
              for index in range(3)]
    series += [obs(10 + index, "/api/v1/orders") for index in range(6)]
    (signal,) = [item for item in analyze_rate_limiting(series) if item.kind == "rate_limit.version-inconsistent"]
    assert "absent" in signal.title and signal.confidence < 0.6
    few = series[:3] + [obs(10 + index, "/api/v1/orders") for index in range(2)]
    assert "rate_limit.version-inconsistent" not in kinds(analyze_rate_limiting(few))


def test_same_limits_across_versions_raise_nothing():
    headers = {"RateLimit-Limit": "100, 100;w=60", "RateLimit-Remaining": "9"}
    series = [obs(index, f"/api/v{1 + index % 2}/orders", headers=headers) for index in range(8)]
    assert "rate_limit.version-inconsistent" not in kinds(analyze_rate_limiting(series))


def test_retry_after_missing_on_429():
    series = [obs(0, "/v1/a"), obs(1, "/v1/a", 429, counter(10, 0)), obs(2, "/v1/a", 429)]
    signals = analyze_rate_limiting(series)
    (signal,) = [item for item in signals if item.kind == "rate_limit.retry-after-missing"]
    assert signal.severity == "info"
    assert signal.detail["retry_after_missing"] == 2 and signal.detail["reset_header_instead"] == 1
    with_header = [obs(0, "/v1/a", 429, {"Retry-After": "5"})]
    assert "rate_limit.retry-after-missing" not in kinds(analyze_rate_limiting(with_header))


def test_throttled_soft_block_and_scope_signals():
    series = [obs(index, "/v1/a") for index in range(7)]
    series += [obs(7, "/v1/a", 429, {"Retry-After": "30"}), obs(8, "/v1/b", 200),
               obs(9, "/v1/c", 403, {"cf-mitigated": "challenge"})]
    signals = analyze_rate_limiting(series)
    by_kind = {signal.kind: signal for signal in signals}
    assert "after 7 earlier request(s)" in by_kind["rate_limit.throttled"].title
    assert "Possible soft block" in by_kind["rate_limit.soft-block"].title
    assert "(inferred)" in by_kind["rate_limit.scope"].title
    assert all(signal.severity in ("info", "low") for signal in signals)
    assert all("vulnerab" not in signal.title.lower() for signal in signals)
    ranks = [signal.rank for signal in signals]
    assert ranks == sorted(ranks, reverse=True)


def test_analysis_is_deterministic_and_accepts_a_tracker():
    series = auth_series() + [obs(40, "/v1/a", 429), obs(41, "/v2/a", headers=counter(5, 4))]
    tracker = RateTracker()
    tracker.extend(series)
    first = [signal.to_dict() for signal in analyze_rate_limiting(series)]
    second = [signal.to_dict() for signal in analyze_rate_limiting(list(reversed(series)))]
    third = [signal.to_dict() for signal in analyze_rate_limiting(tracker)]
    assert dump(first) == dump(second) == dump(third)


@pytest.mark.parametrize("observations", [None, [], "abc", 5, {}, [None, 1, "x", {"ts": "?"}], [[]], object()])
def test_analysis_of_garbage_is_empty(observations):
    assert analyze_rate_limiting(observations) == []


def test_signal_count_is_bounded_per_kind():
    series = [obs(index, f"/v1/family{chr(97 + index % 26)}{chr(97 + index // 26)}", headers=counter(10, 9))
              for index in range(120)]
    signals = analyze_rate_limiting(series)
    assert kinds(signals).count("rate_limit.inventory") == rate_limit.MAX_SIGNALS_PER_KIND


def test_secrets_never_reach_tracker_output_or_signals():
    hostile_headers = {
        "X-RateLimit-Limit": "5",
        "X-RateLimit-Remaining": "0",
        "X-RateLimit-Bucket": FAKE_GH_TOKEN,
        "X-RateLimit-Resource": FAKE_AWS_ID,
        "RateLimit-Policy": f'"{FAKE_STRIPE_KEY}";q=5;w=60',
        "Set-Cookie": f"sid={FAKE_GH_TOKEN}",
        "Authorization": f"Bearer {FAKE_STRIPE_KEY}",
    }
    series = [obs(index, f"/password/reset/{PATH_SECRET}", 200, method="POST",
                  query=f"token={QUERY_SECRET}&key={FAKE_AWS_ID}") for index in range(25)]
    series.append(obs(30, f"/api/v1/session/{FAKE_GH_TOKEN}", 429, hostile_headers,
                      query=f"access_token={FAKE_STRIPE_KEY}"))
    tracker = RateTracker()
    tracker.extend(series)
    signals = analyze_rate_limiting(tracker)
    assert "rate_limit.auth-no-limit-observed" in kinds(signals)
    text = "\n".join([
        dump(tracker.to_dict()),
        dump([signal.to_dict() for signal in signals]),
        dump(tracker.recommended_rps(1.0).to_dict()),
        dump(pacing_plan(tracker, program_max_rps=2)),
    ])
    for secret in (FAKE_GH_TOKEN, FAKE_STRIPE_KEY, FAKE_AWS_ID, PATH_SECRET, QUERY_SECRET):
        assert secret not in text
        assert secret.lower() not in text.lower()


# --------------------------------------------------------------------------
# pacing_plan
# --------------------------------------------------------------------------

def test_plan_takes_the_programme_maximum_when_it_is_lower():
    plan = pacing_plan(steady_tracker(), program_max_rps=0.2)      # observed budget allows 1.0
    assert plan["recommended_rps"] == pytest.approx(0.2)
    assert plan["hosts"][0]["limiting_factor"] == "program-max"
    assert plan["notes"] == []
    json.dumps(plan)


def test_plan_takes_the_observed_budget_when_it_is_lower():
    plan = pacing_plan(steady_tracker(), program_max_rps=10)
    assert plan["recommended_rps"] == pytest.approx(1.0, abs=1e-5)
    assert plan["hosts"][0]["limiting_factor"] == "observed-budget"
    assert plan["hosts"][0]["scope"]["inferred"] is True


@pytest.mark.parametrize("program_max", [0, 0.01, 0.5, 1, 3, 1000])
@pytest.mark.parametrize("current", [None, 0.05, 2, 500])
def test_plan_is_always_the_minimum(program_max, current):
    plan = pacing_plan(steady_tracker(), program_max_rps=program_max, current_rps=current)
    ceiling = min(value for value in (program_max, current, 1.0) if value is not None)
    assert plan["recommended_rps"] <= ceiling + 1e-9
    assert plan["recommended_rps"] == pytest.approx(ceiling, abs=1e-5)


def test_plan_without_programme_rate_uses_budget_and_says_so():
    plan = pacing_plan(steady_tracker())
    assert plan["recommended_rps"] == pytest.approx(1.0, abs=1e-5)
    assert any("program_max_rps" in note for note in plan["notes"])


def test_plan_invents_no_rate_when_nothing_is_known():
    tracker = RateTracker()
    tracker.ingest(obs(0, "/v1/a"))
    plan = pacing_plan(tracker)
    assert plan["recommended_rps"] is None
    assert plan["hosts"][0]["action"] == "no-data"
    assert any("no rate is recommended" in note for note in plan["notes"])
    assert pacing_plan(RateTracker())["recommended_rps"] is None
    assert pacing_plan(RateTracker(), program_max_rps=2)["recommended_rps"] == 2.0


def test_plan_pauses_hosts_that_asked_for_a_wait():
    tracker = steady_tracker()
    tracker.ingest(obs(5, "/v1/a", 429, {"Retry-After": "120"}))
    tracker.ingest(obs(5, "/v1/a", 200, host="other.example.test"))
    plan = pacing_plan(tracker, program_max_rps=5)
    assert plan["paused_hosts"] == [HOST]
    assert plan["recommended_rps"] == 0.0
    paused = [entry for entry in plan["hosts"] if entry["host"] == HOST][0]
    assert paused["pause_seconds"] == 120 and paused["resume_at"] == T0 + 125
    assert paused["resume_rps"] <= 1.0
    later = pacing_plan(tracker, program_max_rps=5, now=T0 + 500)
    assert later["paused_hosts"] == [] and 0 < later["recommended_rps"] <= 1.0


def test_plan_rejects_bad_arguments():
    with pytest.raises(TypeError):
        pacing_plan([obs(0, "/v1/a")])
    for bad in (-1, float("nan"), float("inf"), "3", True):
        with pytest.raises(ValueError):
            pacing_plan(RateTracker(), program_max_rps=bad)
        with pytest.raises(ValueError):
            pacing_plan(RateTracker(), current_rps=bad)


# --------------------------------------------------------------------------
# Module hygiene
# --------------------------------------------------------------------------

def test_public_names_exist():
    assert rate_limit.__all__ == sorted(rate_limit.__all__)
    for name in rate_limit.__all__:
        assert hasattr(rate_limit, name)


def test_module_is_offline_and_carries_no_evasion_material():
    source = open(rate_limit.__file__, encoding="utf-8").read()
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in ("eval", "exec", "open", "compile", "__import__")
    assert imported <= {"__future__", "bisect", "math", "re", "dataclasses", "datetime", "email", "itertools",
                        "typing", "urllib", "raven"}
    lowered = source.lower()
    for marker in ("x-forwarded-for", "x-real-ip", "x-originating-ip", "x-client-ip", "true-client-ip",
                   "user-agent", "proxy", "bypass", "rotate", "spoof"):
        assert marker not in lowered, marker
