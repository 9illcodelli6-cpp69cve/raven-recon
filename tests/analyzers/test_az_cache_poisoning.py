"""Cache-poisoning review surface: unkeyed-header reflection, cacheable+cookie,
missing Vary, cache hints, redaction and caps.

Every signal is a REVIEW PRIORITY, never a verdict. These tests check that the
analyzer flags the researcher's OWN captured request/response pairs (a sent
header value reflected into the response, a cacheable cookie, a missing Vary,
a shared-cache marker) without inventing payloads, stays quiet on clean input,
bounds hostile input, is deterministic and order-independent, keeps wording
neutral, and never leaks a credential value.
"""
import json

import pytest

from raven.analyzers import cache_poisoning
from raven.analyzers.base import Signal
from raven.analyzers.cache_poisoning import (
    ANALYZER,
    KINDS,
    MAX_RESPONSES,
    MAX_SIGNALS,
    UNKEYED_HEADERS,
    CapturedResponse,
    analyze_cache_poisoning,
)

BASE = "https://shop.example.com/home"

# Researcher's own captured marker values (assembled from pieces so no literal
# looks like a crafted payload). These stand in for values the researcher
# already sent in a request header during authorized testing.
MARKER = "canary" + "marker" + "0" * 6
# A credential-shaped value so we can assert it is never echoed verbatim.
SECRET = "s3cr" + "etCookieValue" + "9" * 12


def resp(**kw):
    return CapturedResponse(**kw)


def kinds(signals):
    return [s.kind for s in signals]


def by_kind(signals, kind):
    full = kind if kind.startswith(ANALYZER) else f"{ANALYZER}.{kind}"
    found = [s for s in signals if s.kind == full]
    assert found, f"{full} not in {kinds(signals)}"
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


def all_text(signals):
    return list(strings([s.to_dict() for s in signals]))


# ------------------------------------------------------------ module contract

def test_module_constants():
    assert ANALYZER == "cache_poisoning"
    assert all(k.startswith("cache_poisoning.") for k in KINDS)
    # every kind id is unique
    assert len(KINDS) == len(set(KINDS))
    assert "x-forwarded-host" in UNKEYED_HEADERS
    assert "forwarded" in UNKEYED_HEADERS


def test_empty_and_none_input_are_clean():
    assert analyze_cache_poisoning(None) == []
    assert analyze_cache_poisoning([]) == []


def test_smoke_import_and_length():
    assert cache_poisoning.ANALYZER == "cache_poisoning"
    assert analyze_cache_poisoning([]) == []


# -------------------------------------------------------- unkeyed reflection

def test_unkeyed_header_reflected_into_body_when_cacheable():
    sigs = analyze_cache_poisoning(
        resp(
            url=BASE,
            headers={"X-Forwarded-Host": MARKER},
            response_headers={"Cache-Control": "public, max-age=600"},
            body=f"<link href='https://{MARKER}/app.css'>",
        )
    )
    sig = by_kind(sigs, "unkeyed-header-reflected")
    assert sig.severity == "medium"
    assert sig.detail["observed"]["request_header"] == "x-forwarded-host"
    assert sig.detail["observed"]["reflected_in"] == "body"
    assert sig.detail["observed"]["response_looks_cacheable"] is True


def test_unkeyed_header_reflected_into_response_header():
    sig = by_kind(
        analyze_cache_poisoning(
            resp(
                url=BASE,
                headers={"X-Forwarded-Host": MARKER},
                response_headers={
                    "Cache-Control": "public, max-age=30",
                    "Location": f"https://{MARKER}/next",
                },
                body="ok",
            )
        ),
        "unkeyed-header-reflected",
    )
    assert sig.detail["observed"]["reflected_in"] == "response-header"


def test_reflection_with_live_hit_is_high_priority():
    sig = by_kind(
        analyze_cache_poisoning(
            resp(
                url=BASE,
                headers={"X-Host": MARKER},
                response_headers={"Cache-Control": "max-age=60", "X-Cache": "HIT"},
                body=f"welcome {MARKER}",
            )
        ),
        "unkeyed-header-reflected",
    )
    assert sig.severity == "high"
    assert sig.detail["observed"]["shared_cache_hit"] is True


def test_reflection_without_cacheability_gives_no_poisoning_signal():
    sigs = analyze_cache_poisoning(
        resp(
            url=BASE,
            headers={"X-Forwarded-Host": MARKER},
            response_headers={"Cache-Control": "no-store"},
            body=f"echo {MARKER}",
        )
    )
    assert "cache_poisoning.unkeyed-header-reflected" not in kinds(sigs)


def test_private_response_is_not_cacheable():
    sigs = analyze_cache_poisoning(
        resp(
            url=BASE,
            headers={"X-Forwarded-Host": MARKER},
            response_headers={"Cache-Control": "private, max-age=100"},
            body=f"hi {MARKER}",
        )
    )
    assert "cache_poisoning.unkeyed-header-reflected" not in kinds(sigs)


@pytest.mark.parametrize("header", list(UNKEYED_HEADERS))
def test_each_unkeyed_header_is_detected(header):
    sigs = analyze_cache_poisoning(
        resp(
            url=BASE,
            headers={header: MARKER},
            response_headers={"Cache-Control": "public, max-age=60"},
            body=f"x {MARKER} y",
        )
    )
    sig = by_kind(sigs, "unkeyed-header-reflected")
    assert sig.detail["observed"]["request_header"] == header


def test_short_reflected_value_is_ignored():
    sigs = analyze_cache_poisoning(
        resp(
            url=BASE,
            headers={"X-Forwarded-Host": "a"},
            response_headers={"Cache-Control": "public, max-age=60"},
            body="a a a a",
        )
    )
    assert "cache_poisoning.unkeyed-header-reflected" not in kinds(sigs)


def test_non_reflected_header_is_quiet():
    sigs = analyze_cache_poisoning(
        resp(
            url=BASE,
            headers={"X-Forwarded-Host": MARKER},
            response_headers={"Cache-Control": "public, max-age=60"},
            body="nothing interesting here",
        )
    )
    assert "cache_poisoning.unkeyed-header-reflected" not in kinds(sigs)


# ------------------------------------------------------------- missing Vary

def test_vary_missing_when_reflected_without_matching_vary():
    sig = by_kind(
        analyze_cache_poisoning(
            resp(
                url=BASE,
                headers={"X-Forwarded-Host": MARKER},
                response_headers={"Cache-Control": "public, max-age=60", "Vary": "Accept-Encoding"},
                body=f"body {MARKER}",
            )
        ),
        "vary-missing",
    )
    assert "accept-encoding" in sig.detail["observed"]["vary_tokens"]
    assert sig.detail["observed"]["reflected_header"] == "x-forwarded-host"


def test_matching_vary_suppresses_vary_missing():
    sigs = analyze_cache_poisoning(
        resp(
            url=BASE,
            headers={"X-Forwarded-Host": MARKER},
            response_headers={
                "Cache-Control": "public, max-age=60",
                "Vary": "X-Forwarded-Host",
            },
            body=f"body {MARKER}",
        )
    )
    assert "cache_poisoning.vary-missing" not in kinds(sigs)


def test_vary_star_suppresses_vary_missing_and_cacheability():
    sigs = analyze_cache_poisoning(
        resp(
            url=BASE,
            headers={"X-Forwarded-Host": MARKER},
            response_headers={"Cache-Control": "public, max-age=60", "Vary": "*"},
            body=f"body {MARKER}",
        )
    )
    assert "cache_poisoning.vary-missing" not in kinds(sigs)
    assert "cache_poisoning.unkeyed-header-reflected" not in kinds(sigs)


# --------------------------------------------------------- cacheable + cookie

def test_cacheable_with_set_cookie():
    sig = by_kind(
        analyze_cache_poisoning(
            resp(
                url=BASE,
                headers={},
                response_headers=[
                    ("Cache-Control", "public, max-age=120"),
                    ("Set-Cookie", f"session={SECRET}; Path=/; HttpOnly"),
                ],
                body="ok",
            )
        ),
        "cacheable-with-set-cookie",
    )
    assert sig.severity == "medium"
    assert sig.detail["observed"]["cookie_names"] == ["session"]


def test_non_cacheable_with_cookie_is_quiet():
    sigs = analyze_cache_poisoning(
        resp(
            url=BASE,
            headers={},
            response_headers={
                "Cache-Control": "no-store",
                "Set-Cookie": f"session={SECRET}",
            },
            body="ok",
        )
    )
    assert "cache_poisoning.cacheable-with-set-cookie" not in kinds(sigs)


def test_cookie_value_is_never_leaked():
    sigs = analyze_cache_poisoning(
        resp(
            url=BASE,
            headers={},
            response_headers={
                "Cache-Control": "public, max-age=120",
                "Set-Cookie": f"session={SECRET}; Path=/",
            },
            body="ok",
        )
    )
    blob = dump(sigs)
    assert SECRET not in blob
    assert "session" in blob  # cookie name is fine


# ------------------------------------------------------------- cache hints

def test_cache_hint_from_age():
    sig = by_kind(
        analyze_cache_poisoning(
            resp(url=BASE, headers={}, response_headers={"Age": "42"}, body="x")
        ),
        "cache-hint",
    )
    assert sig.severity == "info"
    assert sig.detail["observed"]["age_seconds"] == 42


def test_cache_hint_hit_marker():
    sig = by_kind(
        analyze_cache_poisoning(
            resp(
                url=BASE,
                headers={},
                response_headers={"CF-Cache-Status": "HIT"},
                body="x",
            )
        ),
        "cache-hint",
    )
    assert sig.detail["observed"]["shared_cache_hit"] is True


def test_cache_hint_miss_is_not_a_hit():
    sig = by_kind(
        analyze_cache_poisoning(
            resp(url=BASE, headers={}, response_headers={"X-Cache": "MISS"}, body="x")
        ),
        "cache-hint",
    )
    assert sig.detail["observed"]["shared_cache_hit"] is False


def test_live_hit_makes_reflection_cacheable_without_cache_control():
    # Age>0 alone marks the response as served from a shared cache.
    sig = by_kind(
        analyze_cache_poisoning(
            resp(
                url=BASE,
                headers={"X-Forwarded-Host": MARKER},
                response_headers={"Age": "10"},
                body=f"page {MARKER}",
            )
        ),
        "unkeyed-header-reflected",
    )
    assert sig.detail["observed"]["response_looks_cacheable"] is True


# --------------------------------------------------------------- clean input

def test_clean_dynamic_response_has_no_poisoning_signals():
    sigs = analyze_cache_poisoning(
        resp(
            url=BASE,
            headers={"User-Agent": "curl/8.0"},
            response_headers={"Cache-Control": "no-store, private"},
            body="<html>regular page</html>",
        )
    )
    assert "cache_poisoning.unkeyed-header-reflected" not in kinds(sigs)
    assert "cache_poisoning.cacheable-with-set-cookie" not in kinds(sigs)
    assert "cache_poisoning.cache-hint" not in kinds(sigs)


# ------------------------------------------------------------------ redaction

def test_sensitive_request_header_value_redacted_in_evidence():
    # Cookie is a sensitive request header; even if a researcher captured one
    # it must not appear verbatim anywhere in output.
    sigs = analyze_cache_poisoning(
        resp(
            url=BASE,
            headers={"Cookie": f"sid={SECRET}", "X-Forwarded-Host": MARKER},
            response_headers={"Cache-Control": "public, max-age=60"},
            body=f"hi {MARKER}",
        )
    )
    assert SECRET not in dump(sigs)


# -------------------------------------------------------------- neutral tone

def test_no_verdict_language():
    sigs = analyze_cache_poisoning(
        resp(
            url=BASE,
            headers={"X-Forwarded-Host": MARKER},
            response_headers={
                "Cache-Control": "public, max-age=60",
                "X-Cache": "HIT",
                "Set-Cookie": f"s={SECRET}",
            },
            body=f"page {MARKER}",
        )
    )
    assert sigs
    joined = " ".join(all_text(sigs)).lower()
    assert "vulnerable" not in joined
    assert "exploitable" not in joined


def test_signals_carry_references():
    sigs = analyze_cache_poisoning(
        resp(
            url=BASE,
            headers={"X-Forwarded-Host": MARKER},
            response_headers={"Cache-Control": "public, max-age=60"},
            body=f"x {MARKER}",
        )
    )
    for s in sigs:
        assert s.references, f"{s.kind} has no references"


# ------------------------------------------------------- determinism / order

def _mixed_batch():
    return [
        resp(
            url=f"{BASE}/a",
            headers={"X-Forwarded-Host": MARKER},
            response_headers={"Cache-Control": "public, max-age=60", "X-Cache": "HIT"},
            body=f"a {MARKER}",
        ),
        resp(
            url=f"{BASE}/b",
            headers={},
            response_headers={"Cache-Control": "public, max-age=60", "Set-Cookie": f"c={SECRET}"},
            body="b",
        ),
        resp(url=f"{BASE}/c", headers={}, response_headers={"Age": "5"}, body="c"),
    ]


def test_deterministic():
    one = dump(analyze_cache_poisoning(_mixed_batch()))
    two = dump(analyze_cache_poisoning(_mixed_batch()))
    assert one == two


def test_order_independent():
    batch = _mixed_batch()
    forward = {s.kind for s in analyze_cache_poisoning(batch)}
    backward = {s.kind for s in analyze_cache_poisoning(list(reversed(batch)))}
    assert forward == backward


def test_single_object_equals_singleton_list():
    one = resp(
        url=BASE,
        headers={"X-Forwarded-Host": MARKER},
        response_headers={"Cache-Control": "public, max-age=60"},
        body=f"x {MARKER}",
    )
    assert dump(analyze_cache_poisoning(one)) == dump(analyze_cache_poisoning([one]))


# --------------------------------------------------------------- defensive

def test_junk_items_are_counted_not_raised():
    sigs = analyze_cache_poisoning([123, None, "nope", object()])
    sig = by_kind(sigs, "input-ignored")
    assert sig.detail["ignored_items"] >= 1


def test_bare_string_is_ignored():
    sigs = analyze_cache_poisoning("just a string")
    assert "cache_poisoning.input-ignored" in kinds(sigs)


def test_dict_is_coerced():
    sigs = analyze_cache_poisoning(
        {
            "url": BASE,
            "headers": {"X-Forwarded-Host": MARKER},
            "response_headers": {"Cache-Control": "public, max-age=60"},
            "body": f"x {MARKER}",
        }
    )
    assert "cache_poisoning.unkeyed-header-reflected" in kinds(sigs)


def test_pasted_header_block_and_bytes_body():
    sigs = analyze_cache_poisoning(
        resp(
            url=BASE,
            headers="X-Forwarded-Host: " + MARKER + "\nAccept: */*",
            response_headers="Cache-Control: public, max-age=60\nContent-Type: text/html",
            body=(f"<p>{MARKER}</p>").encode("utf-8"),
        )
    )
    assert "cache_poisoning.unkeyed-header-reflected" in kinds(sigs)


def test_hostile_values_do_not_raise():
    sigs = analyze_cache_poisoning(
        resp(
            url="\x00" * 50 + "ht!tp://[",
            headers={"X-Forwarded-Host": "\udce2" * 10, "Cache-Control": "=="},
            response_headers={"Cache-Control": "max-age=" + "9" * 40, "Vary": "," * 50},
            body="\x00\x01" * 100,
        )
    )
    assert isinstance(sigs, list)


def test_every_signal_is_a_signal_instance():
    sigs = analyze_cache_poisoning(_mixed_batch())
    assert sigs and all(isinstance(s, Signal) for s in sigs)


# ------------------------------------------------------------------- caps

def test_response_count_cap_records_truncation():
    # Signal-free responses so only the response-count cap can fire.
    many = [
        resp(
            url=f"{BASE}/{i}",
            headers={"User-Agent": "curl/8.0"},
            response_headers={"Cache-Control": "no-store, private"},
            body="plain",
        )
        for i in range(MAX_RESPONSES + 5)
    ]
    sigs = analyze_cache_poisoning(many)
    sig = by_kind(sigs, "input-truncated")
    assert sig.detail["dropped_responses"] == 5


def test_signal_cap_records_truncation():
    # Each response yields several signals; enough responses trip the signal cap.
    many = [
        resp(
            url=f"{BASE}/{i}",
            headers={"X-Forwarded-Host": MARKER + str(i)},
            response_headers={
                "Cache-Control": "public, max-age=60",
                "X-Cache": "HIT",
                "Set-Cookie": "c=1",
            },
            body=f"x {MARKER}{i} y",
        )
        for i in range(MAX_SIGNALS)
    ]
    sigs = analyze_cache_poisoning(many)
    assert len([s for s in sigs if not s.kind.endswith("input-truncated")]) <= MAX_SIGNALS
    assert "cache_poisoning.input-truncated" in kinds(sigs)


def test_body_is_bounded():
    big = "z" * (cache_poisoning.MAX_BODY_CHARS + 5000) + MARKER
    sigs = analyze_cache_poisoning(
        resp(
            url=BASE,
            headers={"X-Forwarded-Host": MARKER},
            response_headers={"Cache-Control": "public, max-age=60"},
            body=big,
        )
    )
    # MARKER sits past the body cap, so it is not seen as reflected.
    assert "cache_poisoning.unkeyed-header-reflected" not in kinds(sigs)
