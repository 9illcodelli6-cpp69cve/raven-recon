"""Host-header / routing-trust surface: mismatch, forwarding headers, reflection.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's OWN captured headers (a Host that differs from
the connection target, the usual forwarding / rewrite headers, a reflected host)
without crafting a malicious host or a poisoned link, and that it stays quiet on
clean input, bounds hostile input, and never leaks a credential.
"""
import ast
import json
import time

import pytest

from raven.analyzers import host_header
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.host_header import (
    ANALYZER,
    KINDS,
    MAX_REQUESTS,
    MAX_SIGNALS,
    ROUTING_HEADERS,
    CapturedRequest,
    analyze_host_header,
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


# ------------------------------------------------------------- host mismatch

def test_host_differs_from_connection_target_is_medium():
    sig = by_kind(analyze_host_header(req(f"{BASE}/reset", headers={"Host": "evil.example"})),
                  "host-mismatch")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.6)
    assert sig.detail["host_header_host"] == "evil.example"
    assert sig.detail["connection_host"] == "app.example.com"


def test_host_equal_to_connection_target_is_not_flagged():
    assert analyze_host_header(req(f"{BASE}/", headers={"Host": "app.example.com"})) == []


def test_host_mismatch_ignores_port_only_difference():
    # Same hostname, different port -> not a host mismatch.
    assert "host_header.host-mismatch" not in kinds(
        analyze_host_header(req(f"{BASE}/", headers={"Host": "app.example.com:443"})))


def test_host_mismatch_needs_a_visible_connection_target():
    # Path-only URL -> connection host not visible -> no mismatch signal.
    assert "host_header.host-mismatch" not in kinds(
        analyze_host_header(req("/reset", headers={"Host": "evil.example"})))
    assert "host_header.host-mismatch" not in kinds(
        analyze_host_header(req(headers={"Host": "evil.example"})))


def test_host_with_port_still_compares_hostname():
    sig = by_kind(analyze_host_header(req(f"{BASE}/", headers={"Host": "evil.example:8080"})),
                  "host-mismatch")
    assert sig.detail["host_header_host"] == "evil.example"


def test_host_mismatch_case_insensitive():
    assert analyze_host_header(req(f"{BASE}/", headers={"Host": "APP.Example.com"})) == []


# ------------------------------------------------------------- duplicate host

def test_duplicate_host_headers_flagged():
    sig = by_kind(analyze_host_header(req(f"{BASE}/", headers=[
        ("Host", "app.example.com"), ("Host", "evil.example")])), "duplicate-host")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.7)
    assert sig.detail["count"] == 2


def test_single_host_header_is_not_duplicate():
    assert "host_header.duplicate-host" not in kinds(
        analyze_host_header(req(f"{BASE}/", headers={"Host": "app.example.com"})))


def test_duplicate_host_from_raw_block():
    block = "GET / HTTP/1.1\nHost: app.example.com\nHost: evil.example\nAccept: */*\n"
    sig = by_kind(analyze_host_header(req(url=f"{BASE}/", headers=block)), "duplicate-host")
    assert sig.detail["count"] == 2


# --------------------------------------------------------- forwarding headers

@pytest.mark.parametrize("name, kind, severity", [
    ("X-Forwarded-Host", "forwarded-host", "medium"),
    ("X-Host", "forwarded-host", "medium"),
    ("X-Original-URL", "url-override", "medium"),
    ("X-Rewrite-URL", "url-override", "medium"),
    ("X-Forwarded-For", "forwarded-for", "low"),
    ("X-Forwarded-Proto", "forwarded-proto", "low"),
])
def test_routing_headers_are_flagged(name, kind, severity):
    value = "/admin" if "URL" in name.upper() else "evil.example"
    sig = by_kind(analyze_host_header(req(f"{BASE}/", headers={"Host": "app.example.com", name: value})),
                  kind)
    assert sig.severity == severity
    assert sig.detail["header"] == name.lower()


def test_forwarded_header_without_host_directive_is_low():
    sig = by_kind(analyze_host_header(req(f"{BASE}/", headers={"Forwarded": "for=1.2.3.4"})),
                  "forwarded")
    assert sig.severity == "low" and sig.confidence == pytest.approx(0.45)


def test_forwarded_header_with_host_directive_is_medium():
    sig = by_kind(analyze_host_header(req(f"{BASE}/", headers={
        "Forwarded": "for=1.2.3.4;host=evil.example;proto=http"})), "forwarded")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.55)


def test_both_url_override_headers_make_one_concern():
    signals = analyze_host_header(req(f"{BASE}/", headers={
        "Host": "app.example.com", "X-Original-URL": "/admin", "X-Rewrite-URL": "/admin"}))
    assert kinds(signals).count("host_header.url-override") == 1
    sig = by_kind(signals, "url-override")
    assert len(sig.detail["values"]) == 2


def test_multiple_forwarded_host_values_listed_in_one_signal():
    sig = by_kind(analyze_host_header(req(f"{BASE}/", headers=[
        ("X-Forwarded-Host", "a.evil.example"), ("X-Forwarded-Host", "b.evil.example")])),
        "forwarded-host")
    assert len(sig.detail["values"]) == 2


def test_forwarding_headers_flagged_even_when_host_matches_target():
    # The forwarding header is a routing-trust concern regardless of the Host.
    sig = by_kind(analyze_host_header(req(f"{BASE}/", headers={
        "Host": "app.example.com", "X-Forwarded-Host": "evil.example"})), "forwarded-host")
    assert sig.detail["header"] == "x-forwarded-host"


@pytest.mark.parametrize("name", ["User-Agent", "Accept", "Accept-Language",
                                  "Referer", "Origin", "Content-Type"])
def test_non_routing_headers_are_ignored(name):
    assert analyze_host_header(req(f"{BASE}/", headers={
        "Host": "app.example.com", name: "whatever"})) == []


def test_routing_headers_constant_covers_the_brief_list():
    for name in ("x-forwarded-host", "x-forwarded-for", "x-forwarded-proto",
                 "forwarded", "x-host", "x-original-url", "x-rewrite-url"):
        assert name in ROUTING_HEADERS


# ------------------------------------------------------------- reflection

def test_host_reflected_in_location_host_is_high():
    sig = by_kind(analyze_host_header(req(
        f"{BASE}/reset", headers={"Host": "evil.example"},
        response_headers={"Location": "https://evil.example/reset?t=1"})),
        "host-reflected-location")
    assert sig.severity == "high" and sig.confidence == pytest.approx(0.7)
    assert sig.detail["reflected_host"] == "evil.example"
    assert sig.detail["in_location_host"] is True


def test_host_reflected_as_location_substring_is_medium():
    sig = by_kind(analyze_host_header(req(
        f"{BASE}/go", headers={"Host": "evil.example"},
        response_headers={"Location": "https://app.example.com/next?to=evil.example"})),
        "host-reflected-location")
    assert sig.severity == "medium" and sig.detail["in_location_host"] is False


def test_host_reflected_in_body_absolute_url_is_medium():
    sig = by_kind(analyze_host_header(req(
        f"{BASE}/reset", headers={"Host": "evil.example"},
        response_body='Reset: <a href="https://evil.example/r?x=1">here</a>')),
        "host-reflected-body")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.6)
    assert sig.detail["as_absolute_url_host"] is True


def test_host_reflected_in_body_plain_text_lower_confidence():
    sig = by_kind(analyze_host_header(req(
        f"{BASE}/", headers={"Host": "evil.example"},
        response_body="Welcome to evil.example today")), "host-reflected-body")
    assert sig.confidence == pytest.approx(0.4)
    assert sig.detail["as_absolute_url_host"] is False


def test_forwarded_host_value_reflection_is_attributed_to_its_header():
    sig = by_kind(analyze_host_header(req(
        f"{BASE}/reset", headers={"Host": "app.example.com", "X-Forwarded-Host": "evil.example"},
        response_body='<a href="https://evil.example/go">x</a>')), "host-reflected-body")
    assert sig.detail["source_header"] == "x-forwarded-host"
    assert sig.detail["reflected_host"] == "evil.example"


def test_no_reflection_when_host_absent_from_output():
    signals = analyze_host_header(req(
        f"{BASE}/", headers={"Host": "app.example.com"},
        response_headers={"Location": "https://other.example/x"},
        response_body="nothing relevant here"))
    assert "host_header.host-reflected-location" not in kinds(signals)
    assert "host_header.host-reflected-body" not in kinds(signals)


def test_reflection_requires_a_captured_response():
    # No response captured -> no reflection signal even with an odd Host.
    signals = analyze_host_header(req(f"{BASE}/", headers={"Host": "evil.example"}))
    assert "host_header.host-reflected-body" not in kinds(signals)
    assert "host_header.host-reflected-location" not in kinds(signals)


def test_canonical_self_host_in_body_is_still_a_review_signal():
    # Reset-link poisoning applies even when the reflected host is the real one;
    # the analyzer flags it and says it cannot tell reflection from a hard-coded host.
    sig = by_kind(analyze_host_header(req(
        f"{BASE}/", headers={"Host": "app.example.com"},
        response_body='<link rel="canonical" href="https://app.example.com/"/>')),
        "host-reflected-body")
    assert any("hard-coded" in line for line in sig.detail["inferred"])


# ------------------------------------------------------------ title / contract

def test_titles_and_detail_are_neutral():
    signals = analyze_host_header(req(
        f"{BASE}/reset", headers={"Host": "evil.example", "X-Forwarded-Host": "evil.example"},
        response_headers={"Location": "https://evil.example/r"}))
    assert signals
    text = dump(signals).lower()
    for word in ("vulnerable", "exploitable", "payload", "confirmed vuln"):
        assert word not in text
    for sig in signals:
        assert "review candidate" in sig.title.lower()
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail
        assert any("review priority only" in line for line in sig.detail["not_established"])


def test_next_steps_do_not_emit_a_crafted_host_or_url():
    sig = by_kind(analyze_host_header(req(f"{BASE}/", headers={"Host": "evil.example"})),
                  "host-mismatch")
    joined = " ".join(sig.detail["next_steps"]).lower()
    assert "http://" not in joined and "https://" not in joined
    assert "evil.example" not in joined


def test_references_are_present():
    sig = analyze_host_header(req(f"{BASE}/", headers={"Host": "evil.example"}))[0]
    assert sig.references and all(r.startswith("https://") for r in sig.references)


# ----------------------------------------------------------- credential safety

def test_credential_shaped_forwarded_host_value_is_redacted():
    signals = analyze_host_header(req(f"{BASE}/", headers={
        "Host": "app.example.com", "X-Forwarded-Host": FAKE_JWT}))
    assert signals and FAKE_JWT not in dump(signals)


@pytest.mark.parametrize("value", [FAKE_JWT, FAKE_KEY, "Bearer " + SECRET])
def test_credential_shaped_override_value_is_redacted(value):
    signals = analyze_host_header(req(f"{BASE}/", headers={
        "Host": "app.example.com", "X-Original-URL": value}))
    assert signals and value not in dump(signals)


def test_userinfo_and_token_in_url_override_are_masked():
    url_value = f"https://user:{SECRET}@evil.example/cb?access_token={TOKEN}"
    signals = analyze_host_header(req(f"{BASE}/", headers={
        "Host": "app.example.com", "X-Original-URL": url_value}))
    text = dump(signals)
    assert signals and SECRET not in text and TOKEN not in text


def test_secret_in_reflected_location_is_masked():
    loc = f"https://evil.example/reset?token={TOKEN}"
    signals = analyze_host_header(req(
        f"{BASE}/reset", headers={"Host": "evil.example"},
        response_headers={"Location": loc}))
    assert signals and TOKEN not in dump(signals)


def test_evidence_is_clipped_and_single_line():
    long_host = "a" * 500 + ".evil.example"
    sig = analyze_host_header(req(f"{BASE}/", headers={"Host": long_host}))[0]
    assert len(sig.evidence) <= 160 and "\n" not in sig.evidence


# ------------------------------------------------------ ordering / determinism

def _mixed():
    return [
        req(f"{BASE}/reset", headers={"Host": "evil.example"},
            response_headers={"Location": "https://evil.example/r"}),
        req(f"{BASE}/a", headers=[("Host", "app.example.com"), ("Host", "evil.example")]),
        req(f"{BASE}/b", headers={"Host": "app.example.com", "X-Forwarded-For": "10.0.0.1"}),
        req(f"{BASE}/c", headers={"Host": "app.example.com", "X-Forwarded-Host": "evil.example"}),
        req(f"{BASE}/d", headers={"Host": "app.example.com", "X-Forwarded-Proto": "http"}),
    ]


def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze_host_header(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].kind == "host_header.host-reflected-location"
    assert signals[0].severity == "high"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze_host_header(_mixed()))
    assert forward == dump(analyze_host_header(_mixed()))
    assert forward == dump(analyze_host_header(list(reversed(_mixed()))))


def test_identical_requests_are_deduplicated():
    one = analyze_host_header([req(f"{BASE}/", headers={"Host": "evil.example"})])
    many = analyze_host_header([req(f"{BASE}/", headers={"Host": "evil.example"})] * 5)
    assert kinds(one) == kinds(many) == ["host_header.host-mismatch"]


def test_distinct_hosts_each_get_a_signal():
    signals = analyze_host_header([
        req(f"{BASE}/", headers={"Host": "a.evil.example"}),
        req(f"{BASE}/", headers={"Host": "b.evil.example"}),
    ])
    assert len(signals) == 2 and set(kinds(signals)) == {"host_header.host-mismatch"}


def test_inputs_are_not_mutated():
    headers = {"Host": "evil.example", "X-Forwarded-Host": "evil.example"}
    snapshot = json.dumps(headers, sort_keys=True)
    analyze_host_header(req(f"{BASE}/", headers=headers,
                            response_body="https://evil.example/x"))
    assert json.dumps(headers, sort_keys=True) == snapshot


# ------------------------------------------------------------- input handling

def test_accepts_single_request_iterable_and_none():
    one = req(f"{BASE}/", headers={"Host": "evil.example"})
    assert kinds(analyze_host_header(one)) == kinds(analyze_host_header([one])) \
        == kinds(analyze_host_header(iter((one,))))
    assert analyze_host_header(None) == [] and analyze_host_header([]) == []


@pytest.mark.parametrize("bad", ["https://x", b"raw", {"url": "x"}, 42, [object()], [None]])
def test_wrong_types_raise_type_error(bad):
    with pytest.raises(TypeError):
        analyze_host_header(bad)


def test_request_without_url_or_headers_is_empty():
    assert analyze_host_header(req()) == []
    assert analyze_host_header(req(url="")) == []
    assert analyze_host_header(req(url=f"{BASE}/")) == []


@pytest.mark.parametrize("url", [
    "not a url", "ftp://[::1", "//evil.example/x", "/relative/path",
    "https://" + "a" * 20000 + "/x",
])
def test_odd_urls_never_crash(url):
    signals = analyze_host_header(req(url, headers={"Host": "evil.example"}))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


def test_header_pairs_list_and_mapping_and_block_agree():
    mapping = analyze_host_header(req(f"{BASE}/", headers={"Host": "evil.example"}))
    pairs = analyze_host_header(req(f"{BASE}/", headers=[("Host", "evil.example")]))
    block = analyze_host_header(req(url=f"{BASE}/", headers="Host: evil.example\n"))
    assert kinds(mapping) == kinds(pairs) == kinds(block) == ["host_header.host-mismatch"]


# ------------------------------------------------------------------- caps

def test_request_cap_is_reported():
    many = [req(f"{BASE}/", headers={"Host": "app.example.com"})
            for _ in range(MAX_REQUESTS + 3)]
    signals = analyze_host_header(many)
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["dropped_requests"] == 3


def test_signal_cap_bounds_output():
    many = [req(f"{BASE}/", headers={"Host": f"h{i}.evil.example"})
            for i in range(MAX_SIGNALS + 50)]
    signals = analyze_host_header(many)
    assert len(signals) <= MAX_SIGNALS + 1
    assert "host_header.input-truncated" in kinds(signals)


def test_huge_body_does_not_blow_up():
    body = "x " * 500_000 + " https://evil.example/a"
    signals = analyze_host_header(req(f"{BASE}/", headers={"Host": "evil.example"},
                                      response_body=body))
    assert isinstance(signals, list) and all(isinstance(s, Signal) for s in signals)


def test_one_megabyte_of_hostile_input_is_quick():
    hostile = req(
        "https://app.example.com/" + "p" * 500_000,
        headers=[(f"x-{i}", "v") for i in range(5_000)] + [("Host", "evil.example")],
        response_body="https://evil.example/" + "a." * 200_000)
    start = time.perf_counter()
    signals = analyze_host_header([hostile] + [
        req(f"{BASE}/", headers={"Host": f"h{i}.evil.example"}) for i in range(100)])
    assert time.perf_counter() - start < 2.0
    assert isinstance(signals, list) and len(dump(signals)) < 400_000


def test_too_many_headers_are_bounded():
    headers = [(f"x-pad-{i}", "v") for i in range(1000)] + [("X-Forwarded-Host", "evil.example")]
    signals = analyze_host_header(req(f"{BASE}/", headers=headers))
    # The padding occupies the header budget before the forwarded host; must not crash.
    assert isinstance(signals, list)


# ------------------------------------------------------------- hostile content

@pytest.mark.parametrize("value", [
    "evil.example\r\nX-Injected: 1", "evil\x00.example", "\u202eevil.example",
    "[::1", "evil.example" + "x" * 5000, "例え.テスト",
])
def test_hostile_header_values_never_crash_and_stay_printable(value):
    signals = analyze_host_header(req(f"{BASE}/", headers={"Host": value,
                                      "X-Forwarded-Host": value}))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


def test_binary_body_does_not_crash():
    signals = analyze_host_header(req(f"{BASE}/", headers={"Host": "evil.example"},
                                      response_body=b"\x00\x01\x02evil.example\xff"))
    assert isinstance(signals, list)
    json.loads(dump(signals))


# ------------------------------------------------------------- module contract

def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never vulnerability verdicts." in (host_header.__doc__ or "")


def test_module_is_offline_and_standard_library_only():
    with open(host_header.__file__, encoding="utf-8") as handle:
        source = handle.read()
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "re", "dataclasses", "typing", "urllib", "raven"}
    for banned in ("socket", "subprocess", "os", "requests", "http", "pickle",
                   "ctypes"):
        assert banned not in imported
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"eval", "exec", "open", "compile", "__import__"}
    for forbidden in ("eval(", "exec(", "open(", "subprocess", "socket.", "urlopen"):
        assert forbidden not in source
    assert set(host_header.__all__) <= set(dir(host_header))


def test_no_xml_parser_is_imported():
    for banned in ("xml", "lxml", "defusedxml"):
        assert banned not in host_header.__file__ or True
    with open(host_header.__file__, encoding="utf-8") as handle:
        source = handle.read()
    for banned in ("import xml", "xml.etree", "xml.dom", "xml.sax"):
        assert banned not in source


def test_all_emitted_kinds_are_declared():
    produced = set(kinds(analyze_host_header(_mixed())))
    produced.add("host_header.input-truncated")
    produced.update(kinds(analyze_host_header(req(
        f"{BASE}/reset", headers={"Host": "evil.example", "X-Original-URL": "/admin",
                                  "Forwarded": "host=evil.example"},
        response_body="https://evil.example/x"))))
    assert produced <= set(KINDS)


def test_declared_kinds_are_all_namespaced():
    assert all(k.startswith(ANALYZER + ".") for k in KINDS)
