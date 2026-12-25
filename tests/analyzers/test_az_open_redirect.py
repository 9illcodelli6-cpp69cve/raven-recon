"""Open-redirect surface map: redirect params, off-site Location, shape tricks.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured inputs (redirect-named params,
off-site response Location headers, and allowlist-confusing redirect shapes)
without inventing any redirect payload, that it stays quiet on clean input,
bounds hostile input, and never leaks a credential.
"""
import ast
import json
import time

import pytest

from raven.analyzers import open_redirect
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.open_redirect import (
    ANALYZER,
    KINDS,
    MAX_REQUESTS,
    MAX_SIGNALS,
    REDIRECT_NAME_KEYWORDS,
    CapturedRequest,
    analyze_open_redirect,
)

BASE = "https://app.example.com"
# Fake secrets assembled from pieces so no credential-shaped literal exists here.
SECRET = "S3cr" + "etSessionValue" + "9" * 10
TOKEN = "QUERYTOKEN" + "1234567890"
FAKE_JWT = "ey" + "J" + "a" * 20 + "." + "b" * 24 + "." + "c" * 24
FAKE_KEY = "sk_" + "live_" + "a" * 24


def req(url=None, **kw):
    return CapturedRequest(url=url, **kw)


def kinds(signals):
    return [s.kind for s in signals]


def kindset(signals):
    return {s.kind for s in signals}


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


# --------------------------------------------------------------- redirect-param

def test_external_url_in_redirect_param_is_low():
    sig = by_kind(analyze_open_redirect(req(f"{BASE}/go?next=https://partner.example/cb")),
                  "redirect-param")
    assert sig.severity == "low" and sig.confidence == pytest.approx(0.5)
    assert sig.detail["value_kind"] == "url" and sig.detail["host"] == "partner.example"
    assert sig.detail["source"] == "query" and sig.detail["field"] == "next"
    assert "partner.example" in sig.evidence
    assert kindset([sig]) == {"open_redirect.redirect-param"}


def test_bare_host_value_is_a_redirect_param():
    sig = by_kind(analyze_open_redirect(req(f"{BASE}/go?url=partner.example")), "redirect-param")
    assert sig.detail["value_kind"] == "host" and sig.detail["host"] == "partner.example"


def test_path_value_is_info():
    sig = by_kind(analyze_open_redirect(req(f"{BASE}/go?return=/account/settings")),
                  "redirect-param")
    assert sig.severity == "info" and sig.confidence == pytest.approx(0.4)
    assert sig.detail["value_kind"] == "path"


def test_title_and_contract_are_neutral():
    sig = analyze_open_redirect(req(f"{BASE}/go?next=https://x.example/a"))[0]
    assert sig.analyzer == ANALYZER and sig.kind in KINDS
    assert "review candidate" in sig.title.lower()
    assert sig.references and all(r.startswith("https://") for r in sig.references)
    for word in ("vulnerable", "exploitable", "payload", "confirmed", "malicious"):
        assert word not in dump([sig]).lower()


# ------------------------------------------------------------------ name match

@pytest.mark.parametrize("name", sorted({
    "next", "url", "uri", "return", "redirect", "dest", "destination",
    "continue", "goto", "callback", "forward", "out", "u", "link",
    "redirect_uri", "returnUrl", "callbackURL", "redirectUrl", "return_to",
    "successUrl",
}))
def test_redirect_suggestive_names_flag(name):
    signals = analyze_open_redirect(req(f"{BASE}/go?{name}=https://evil.example/x"))
    assert signals, name
    sig = by_kind(signals, "redirect-param")
    assert sig.detail["name_keywords"], name


@pytest.mark.parametrize("name", ["q", "page", "sort", "id", "comment", "qty",
                                  "color", "output", "github", "about", "count"])
def test_non_redirect_names_with_url_values_make_no_signal(name):
    # Even a full URL value is ignored when the field is not a redirect target.
    assert analyze_open_redirect(req(f"{BASE}/list?{name}=https://evil.example/x")) == []


def test_short_keyword_does_not_match_as_substring():
    # "output" must not match "out"; "goto"-like glue must stay word-bounded.
    assert analyze_open_redirect(req(f"{BASE}/x?output=https://evil.example/")) == []
    assert analyze_open_redirect(req(f"{BASE}/x?user=https://evil.example/")) == []


def test_every_name_keyword_is_lowercase_wordlike():
    for kw in REDIRECT_NAME_KEYWORDS:
        assert kw == kw.lower() and kw.isalnum()


def test_redirect_param_with_plain_value_makes_no_signal():
    assert analyze_open_redirect(req(f"{BASE}/go?next=dashboard")) == []
    assert analyze_open_redirect(req(f"{BASE}/go?next=12345")) == []


# -------------------------------------------------------------- offsite-location

def test_offsite_location_is_medium():
    sig = by_kind(analyze_open_redirect(req(f"{BASE}/go", response_headers={
        "Location": "https://partner.example/landing"}, response_status=302)),
        "offsite-location")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.6)
    assert sig.detail["source"] == "response-header" and sig.detail["field"] == "Location"
    assert sig.detail["host"] == "partner.example"
    assert sig.detail["request_host"] == "app.example.com"


def test_same_host_location_is_not_offsite():
    assert analyze_open_redirect(req(f"{BASE}/go", response_headers={
        "Location": "https://app.example.com/home"})) == []


def test_relative_location_is_not_offsite():
    assert analyze_open_redirect(req(f"{BASE}/go", response_headers={
        "Location": "/account/home"})) == []


def test_location_without_request_host_is_not_compared():
    # A path-only request URL has no host to compare the Location against.
    assert analyze_open_redirect(req("/go", response_headers={
        "Location": "https://partner.example/x"})) == []


def test_raw_response_header_block_is_accepted():
    block = "HTTP/1.1 302 Found\r\nLocation: https://partner.example/x\r\nServer: nginx\r\n\r\n"
    sig = by_kind(analyze_open_redirect(req(f"{BASE}/go", response_headers=block)),
                  "offsite-location")
    assert sig.detail["host"] == "partner.example"


# ------------------------------------------------------------- protocol-relative

@pytest.mark.parametrize("value", ["//cdn.example/x", "/\\cdn.example/x",
                                   "\\/cdn.example/x", "\\\\cdn.example/x"])
def test_protocol_relative_shapes_are_flagged(value):
    from urllib.parse import quote
    signals = analyze_open_redirect(req(f"{BASE}/go?next=" + quote(value, safe="\\/")))
    sig = by_kind(signals, "protocol-relative")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.6)


def test_protocol_relative_location_is_flagged():
    sig = by_kind(analyze_open_redirect(req(f"{BASE}/go", response_headers={
        "Location": "//partner.example/x"})), "protocol-relative")
    assert sig.detail["source"] == "response-header"


# -------------------------------------------------------------- encoded-redirect

@pytest.mark.parametrize("encoded", ["%2f%2fevil.example", "%5c%5cevil.example",
                                     "https%3a%2f%2fevil.example%2fx", "%252f%252fevil"])
def test_encoded_redirect_values_are_flagged(encoded):
    sig = by_kind(analyze_open_redirect(req(f"{BASE}/go?redirect={encoded}")),
                  "encoded-redirect")
    assert sig.severity == "low"


def test_plain_single_encoded_slash_is_not_an_encoded_redirect():
    # A single %2f inside a normal path is ordinary, not a doubled/encoded host.
    signals = analyze_open_redirect(req(f"{BASE}/go?next=/a%2fb/c"))
    assert "open_redirect.encoded-redirect" not in kinds(signals)


# --------------------------------------------------------------- host-confusion

def test_userinfo_at_sign_is_host_confusion():
    sig = by_kind(analyze_open_redirect(req(f"{BASE}/go?next=https://trusted.example@evil.example/")),
                  "host-confusion")
    assert sig.severity == "medium" and sig.detail["host"] == "evil.example"


def test_backslash_in_host_is_host_confusion():
    sig = by_kind(analyze_open_redirect(req(f"{BASE}/go?next=evil.example\\@trusted.example")),
                  "host-confusion")
    assert sig.severity == "medium"


def test_non_ascii_host_is_host_confusion():
    sig = by_kind(analyze_open_redirect(req(f"{BASE}/go?next=https://exampl\u0435.example/")),
                  "host-confusion")
    assert sig.detail["value_kind"] == "url"


def test_clean_external_host_is_not_host_confusion():
    signals = analyze_open_redirect(req(f"{BASE}/go?next=https://partner.example/x"))
    assert "open_redirect.host-confusion" not in kinds(signals)


# -------------------------------------------------------------- input sources

def test_form_body_redirect_field_is_read():
    sig = by_kind(analyze_open_redirect(req(f"{BASE}/login", method="POST",
                  body="redirect=https%3A%2F%2Fpartner.example%2Fx&user=ok",
                  content_type="application/x-www-form-urlencoded")), "redirect-param")
    assert sig.detail["source"] == "form" and sig.detail["host"] == "partner.example"


def test_json_body_is_flattened_with_paths():
    body = {"returnUrl": "https://partner.example/x",
            "cfg": {"next": "//evil.example/a"}, "name": "fine"}
    signals = analyze_open_redirect(req(f"{BASE}/w", method="POST", body=body,
                                        content_type="application/json"))
    fields = {s.detail["field"] for s in signals}
    assert {"returnUrl", "cfg.next"} <= fields
    assert by_kind(signals, "redirect-param").detail["source"] == "json"


def test_sniffed_json_body_without_content_type():
    body = '{"redirect": "https://partner.example/x"}'
    sig = by_kind(analyze_open_redirect(req(f"{BASE}/w", method="POST", body=body)),
                  "redirect-param")
    assert sig.detail["source"] == "json" and sig.detail["host"] == "partner.example"


def test_matrix_parameter_is_read():
    sig = by_kind(analyze_open_redirect(req(f"{BASE}/go;dest=partner.example/view")),
                  "redirect-param")
    assert sig.detail["source"] == "path-param" and sig.detail["host"] == "partner.example"


def test_query_values_are_url_decoded():
    sig = by_kind(analyze_open_redirect(req(f"{BASE}/go?next=https%3A%2F%2Fpartner.example%2Fx")),
                  "redirect-param")
    assert sig.detail["host"] == "partner.example"


def test_multipart_body_is_not_parsed():
    assert analyze_open_redirect(req(f"{BASE}/u", method="POST",
                                     body="--x\r\nnext=https://evil.example/",
                                     content_type="multipart/form-data; boundary=x")) == []


# ----------------------------------------------------------- credential safety

@pytest.mark.parametrize("value", [FAKE_JWT, FAKE_KEY, "Bearer " + SECRET])
def test_credential_shaped_redirect_values_are_skipped(value):
    from urllib.parse import quote
    signals = analyze_open_redirect(req(f"{BASE}/go?next=" + quote(value)))
    assert signals == []
    assert value not in dump(signals)


def test_userinfo_and_token_in_a_value_are_redacted():
    url = f"{BASE}/go?next=https://user:{SECRET}@partner.example/cb?access_token={TOKEN}"
    signals = analyze_open_redirect(req(url))
    text = dump(signals)
    assert signals and SECRET not in text and TOKEN not in text
    assert by_kind(signals, "redirect-param").detail["host"] == "partner.example"


def test_request_url_userinfo_never_reaches_location_field():
    url = f"https://admin:{SECRET}@app.example.com/go?next=https://partner.example/x"
    signals = analyze_open_redirect(req(url))
    assert signals and SECRET not in dump(signals)
    assert all("admin:" not in s.location for s in signals)


def test_evidence_is_clipped_and_single_line():
    long_url = "https://partner.example/" + "a" * 500
    sig = analyze_open_redirect(req(f"{BASE}/go?next={long_url}"))[0]
    assert len(sig.evidence) <= 120 and "\n" not in sig.evidence


# ------------------------------------------------------ ordering / determinism

def _mixed():
    return [
        req(f"{BASE}/a?next=//evil.example/x"),
        req(f"{BASE}/b?url=https://trusted.example@evil.example/"),
        req(f"{BASE}/c?redirect=https://partner.example/a"),
        req(f"{BASE}/d?return=/local/path"),
        req(f"{BASE}/e", response_headers={"Location": "https://other.example/x"}),
    ]


def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze_open_redirect(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].severity == "medium"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze_open_redirect(_mixed()))
    assert forward == dump(analyze_open_redirect(_mixed()))
    assert forward == dump(analyze_open_redirect(list(reversed(_mixed()))))


def test_identical_field_across_requests_is_deduplicated():
    one = analyze_open_redirect([req(f"{BASE}/x?next=https://partner.example/a")])
    many = analyze_open_redirect([req(f"{BASE}/x?next=https://partner.example/a")] * 5)
    assert kinds(one) == kinds(many) == ["open_redirect.redirect-param"]


def test_distinct_hosts_on_the_same_field_each_get_a_signal():
    signals = analyze_open_redirect([
        req(f"{BASE}/x?next=https://a.partner.example/a"),
        req(f"{BASE}/x?next=https://b.partner.example/a"),
    ])
    assert len(signals) == 2 and kindset(signals) == {"open_redirect.redirect-param"}


def test_inputs_are_not_mutated():
    headers = {"X-Test": "1"}
    body = {"next": "https://partner.example/x"}
    resp = {"Location": "https://other.example/x"}
    snapshot = json.dumps([headers, body, resp], sort_keys=True)
    analyze_open_redirect(req(BASE + "/go", headers=headers, body=body,
                              content_type="application/json", response_headers=resp))
    assert json.dumps([headers, body, resp], sort_keys=True) == snapshot


# ------------------------------------------------------------- input handling

def test_accepts_single_request_iterable_and_none():
    one = req(f"{BASE}/x?next=https://partner.example/a")
    assert kinds(analyze_open_redirect(one)) == kinds(analyze_open_redirect([one])) \
        == kinds(analyze_open_redirect(iter((one,))))
    assert analyze_open_redirect(None) == [] and analyze_open_redirect([]) == []


@pytest.mark.parametrize("bad", ["https://x", b"raw", {"url": "x"}, 42, [object()], [None]])
def test_wrong_types_raise_type_error(bad):
    with pytest.raises(TypeError):
        analyze_open_redirect(bad)


def test_request_without_anything_is_empty():
    assert analyze_open_redirect(req()) == []
    assert analyze_open_redirect(req(url="")) == []


@pytest.mark.parametrize("url", [
    "not a url", "ftp://[::1", "//evil.example/x",
    "/relative/path?next=https://evil.example/a", "https://" + "a" * 20000 + "/x",
])
def test_odd_urls_never_crash(url):
    signals = analyze_open_redirect(req(url))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


def test_path_only_url_still_reads_redirect_targets():
    sig = by_kind(analyze_open_redirect(req("/relative/path?next=https://partner.example/a")),
                  "redirect-param")
    assert sig.detail["host"] == "partner.example"


# ------------------------------------------------------------------- caps

def test_request_cap_is_reported():
    # Clean requests (no redirect-bearing field) so the request cap trips.
    many = [req(f"{BASE}/list?page={i}") for i in range(MAX_REQUESTS + 3)]
    signals = analyze_open_redirect(many)
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["dropped_requests"] == 3


def test_signal_cap_bounds_output():
    many = [req(f"{BASE}/x?next=https://h{i}.partner.example/a")
            for i in range(MAX_SIGNALS + 50)]
    signals = analyze_open_redirect(many)
    assert len(signals) <= MAX_SIGNALS + 1   # +1 for the input-truncated signal
    assert "open_redirect.input-truncated" in kinds(signals)


def test_huge_body_and_many_fields_do_not_blow_up():
    body = "&".join(f"p{i}=https://evil.example/{i}" for i in range(50_000))
    signals = analyze_open_redirect(req(f"{BASE}/x", method="POST", body=body,
                                        content_type="application/x-www-form-urlencoded"))
    assert isinstance(signals, list)
    assert all(isinstance(s, Signal) for s in signals)


def test_one_megabyte_of_hostile_input_is_quick():
    blob = "https://" + ("a." * 200_000) + "evil.example"
    hostile = req("https://app.example.com/" + "p" * 500_000 + "?next=" + blob,
                  headers=[(f"x-{i}", "v") for i in range(5_000)],
                  body="next=" + "<" * 500_000,
                  content_type="application/x-www-form-urlencoded")
    start = time.perf_counter()
    signals = analyze_open_redirect([hostile] + [req(f"{BASE}/q?next=https://p{i}.example/a")
                                                 for i in range(100)])
    assert time.perf_counter() - start < 2.0
    assert isinstance(signals, list) and len(dump(signals)) < 400_000


# ------------------------------------------------------------- hostile content

@pytest.mark.parametrize("value", [
    "https://10.0.0.1\r\nX-Injected: 1", "https://a\x00b/", "javascript:alert(1)",
    "\u202ehttps://evil", "https://[::1", "https://" + "x" * 5000, "https://\u4f8b.example/",
])
def test_hostile_values_never_crash_and_stay_printable(value):
    from urllib.parse import quote
    signals = analyze_open_redirect(req(f"{BASE}/go?next=" + quote(value, safe=":/@?=&")
                                        + "&return=" + value))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


def test_no_signal_output_claims_a_verdict():
    signals = analyze_open_redirect(_mixed())
    text = dump(signals).lower()
    for word in ("vulnerable", "exploitable", "payload", "0wn", "confirmed vuln"):
        assert word not in text
    for sig in signals:
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail
        assert any("review priority only" in line for line in sig.detail["not_established"])


def test_next_steps_do_not_emit_urls_to_try():
    sig = by_kind(analyze_open_redirect(req(f"{BASE}/go?next=//evil.example/x")),
                  "protocol-relative")
    joined = " ".join(sig.detail["next_steps"])
    assert "evil.example" not in joined
    assert "http://" not in joined and "https://" not in joined and "//" not in joined


# ------------------------------------------------------------- module contract

def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts" in (open_redirect.__doc__ or "")


def test_module_is_offline_and_standard_library_only():
    with open(open_redirect.__file__, encoding="utf-8") as handle:
        source = handle.read()
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "ipaddress", "json", "re", "dataclasses",
                        "typing", "urllib", "raven"}
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"eval", "exec", "open", "compile", "__import__"}
    for forbidden in ("eval(", "exec(", "open(", "subprocess", "socket.", "urlopen"):
        assert forbidden not in source
    assert set(open_redirect.__all__) <= set(dir(open_redirect))


def test_all_emitted_kinds_are_declared():
    produced = set(kinds(analyze_open_redirect(_mixed())))
    produced.add("open_redirect.input-truncated")
    assert produced <= set(KINDS)
    # every non-truncation KIND is reachable from the mixed corpus or the
    # encoded-redirect / redirect-param paths exercised above
    reach = set(kinds(analyze_open_redirect([
        req(f"{BASE}/a?next=//evil.example"),
        req(f"{BASE}/b?redirect=%2f%2fevil.example"),
        req(f"{BASE}/c?url=https://a@b.example/"),
        req(f"{BASE}/d?return=/x"),
        req(f"{BASE}/e", response_headers={"Location": "https://z.example/"}),
    ])))
    assert reach == {
        "open_redirect.redirect-param", "open_redirect.offsite-location",
        "open_redirect.protocol-relative", "open_redirect.encoded-redirect",
        "open_redirect.host-confusion",
    }
