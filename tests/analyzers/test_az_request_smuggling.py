"""Passive request-smuggling (HTTP desync) framing review: detections, limits, redaction."""
import ast
import json
from pathlib import Path

import pytest

from raven.analyzers.base import SEVERITIES, Signal, sort_signals
from raven.analyzers import request_smuggling as rs
from raven.analyzers.request_smuggling import (
    ANALYZER,
    FRAMING_SIGNALS,
    MAX_REQUESTS,
    MAX_SHOWN_HEADERS,
    REVIEW_NOTE,
    analyze_request_smuggling,
)

# --------------------------------------------------------------------------- helpers

HOST = "shop.example"


def build(header_lines=(), body="", method="POST", target="/cart", version="HTTP/1.1",
          host=HOST):
    """Assemble a raw HTTP/1.x request from parts (never a crafted smuggling payload)."""
    lines = [f"{method} {target} {version}"]
    if host is not None:
        lines.append(f"Host: {host}")
    lines.extend(header_lines)
    return "\r\n".join(lines) + "\r\n\r\n" + body


def kinds(signals):
    return sorted(s.kind for s in signals)


def one(raw, kind):
    found = [s for s in analyze_request_smuggling(raw) if s.kind == kind]
    assert found, f"{kind} not in {kinds(analyze_request_smuggling(raw))}"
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


# Canonical raw requests, one per framing anomaly. Each is a request a researcher
# has already captured; nothing here is a constructed attack string.
CL_TE = build(["Content-Length: 0", "Transfer-Encoding: chunked"], body="0\r\n\r\n")
CONFLICT_CL = build(["Content-Length: 5", "Content-Length: 6"], body="hello")
DUP_CL = build(["Content-Length: 5", "Content-Length: 5"], body="hello")
INVALID_CL = build(["Content-Length: abc"])
MISMATCH_CL = build(["Content-Length: 100"], body="hi")
TE_OBF = build(["Transfer-Encoding: xchunked"])
CHUNK_BAD = build(["Transfer-Encoding: chunked"], body="zz")
DATA_AFTER = build(["Transfer-Encoding: chunked"], body="0\r\n\r\nQ")
CHUNK_FRAME = build(["Transfer-Encoding: chunked"], body="3 ;a=b\r\nabc\r\n0\r\n\r\n")
FOLDED = build(["X-Note: aa", " bb", "Content-Length: 0"])
WS_COLON = build(["X-Thing : v", "Content-Length: 0"])
CTRL = build(["X-Note: a\x01b", "Content-Length: 0"])
MULTI_HOST = "GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n"
TE_NAME = build(["Transfer_Encoding: chunked", "Content-Length: 0"])
CL_NAME = build(["Content_Length: 5"], body="hello")

CLEAN_GET = "GET /home HTTP/1.1\r\nHost: shop.example\r\n\r\n"
CLEAN_POST = build(["Content-Length: 5"], body="hello")


# --------------------------------------------------------------------------- detections

@pytest.mark.parametrize("raw,kind", [
    (CL_TE, "request_smuggling.cl-te-both-present"),
    (CONFLICT_CL, "request_smuggling.content-length-conflicting"),
    (DUP_CL, "request_smuggling.content-length-duplicate"),
    (INVALID_CL, "request_smuggling.content-length-invalid"),
    (MISMATCH_CL, "request_smuggling.content-length-mismatch"),
    (TE_OBF, "request_smuggling.transfer-encoding-obfuscated"),
    (CHUNK_BAD, "request_smuggling.chunked-body-malformed"),
    (DATA_AFTER, "request_smuggling.data-after-chunked-body"),
    (CHUNK_FRAME, "request_smuggling.chunked-framing-ambiguous"),
    (FOLDED, "request_smuggling.header-line-folding"),
    (WS_COLON, "request_smuggling.whitespace-before-colon"),
    (CTRL, "request_smuggling.control-chars-in-header"),
    (MULTI_HOST, "request_smuggling.multiple-host-headers"),
    (TE_NAME, "request_smuggling.transfer-encoding-name-obfuscated"),
    (CL_NAME, "request_smuggling.content-length-name-obfuscated"),
])
def test_each_framing_anomaly_is_flagged(raw, kind):
    assert kind in kinds(analyze_request_smuggling(raw))


def test_cl_te_is_the_only_signal_on_a_clean_cl_te_message():
    assert kinds(analyze_request_smuggling(CL_TE)) == ["request_smuggling.cl-te-both-present"]


@pytest.mark.parametrize("name", [
    "Transfer_Encoding", "X-Transfer-Encoding", "Transfer.Encoding",
    "TransferEncoding", "Transfer-Encoding-x", "Transfer-Encodingx",
])
def test_transfer_encoding_name_obfuscation(name):
    raw = build([f"{name}: chunked", "Content-Length: 0"])
    assert "request_smuggling.transfer-encoding-name-obfuscated" in kinds(analyze_request_smuggling(raw))


@pytest.mark.parametrize("name", [
    "Content_Length", "ContentLength", "Content.Length", "X-Content-Length",
])
def test_content_length_name_obfuscation(name):
    raw = build([f"{name}: 5"], body="hello")
    assert "request_smuggling.content-length-name-obfuscated" in kinds(analyze_request_smuggling(raw))


@pytest.mark.parametrize("te", [
    "xchunked", "chunkedx", "cow", "identity", "gzip",
])
def test_unregistered_or_non_final_transfer_encoding_values(te):
    raw = build([f"Transfer-Encoding: {te}"])
    assert "request_smuggling.transfer-encoding-obfuscated" in kinds(analyze_request_smuggling(raw))


def test_chunked_not_last_is_flagged():
    raw = build(["Transfer-Encoding: chunked, gzip"])
    assert "request_smuggling.transfer-encoding-obfuscated" in kinds(analyze_request_smuggling(raw))


def test_empty_transfer_encoding_value_is_flagged():
    raw = build(["Transfer-Encoding:"])
    assert "request_smuggling.transfer-encoding-obfuscated" in kinds(analyze_request_smuggling(raw))


def test_duplicate_transfer_encoding_headers_are_flagged():
    raw = build(["Transfer-Encoding: chunked", "Transfer-Encoding: chunked"], body="0\r\n\r\n")
    assert "request_smuggling.transfer-encoding-obfuscated" in kinds(analyze_request_smuggling(raw))


def test_name_obfuscation_alongside_canonical_content_length():
    # An obfuscated TE name + a real CL is the classic "hidden TE" desync shape.
    raw = build(["Transfer_Encoding: chunked", "Content-Length: 0"])
    got = kinds(analyze_request_smuggling(raw))
    assert "request_smuggling.transfer-encoding-name-obfuscated" in got


def test_canonical_transfer_encoding_is_not_a_name_obfuscation():
    raw = build(["Transfer-Encoding: chunked"], body="0\r\n\r\n")
    assert "request_smuggling.transfer-encoding-name-obfuscated" not in kinds(analyze_request_smuggling(raw))


def test_data_after_chunked_body_detail_does_not_echo_the_trailing_bytes():
    sig = one(DATA_AFTER, "request_smuggling.data-after-chunked-body")
    assert "Q" not in sig.evidence  # the trailing byte is never reproduced


# --------------------------------------------------------------------------- clean inputs

@pytest.mark.parametrize("raw", [
    CLEAN_GET,
    CLEAN_POST,
    "GET /a HTTP/1.1\r\nHost: shop.example\r\nAccept: */*\r\n\r\n",
    build(["Content-Length: 11", "Content-Type: text/plain"], body="hello world"),
    build(["Transfer-Encoding: chunked"], body="5\r\nhello\r\n0\r\n\r\n"),
    "HEAD / HTTP/1.1\r\nHost: shop.example\r\n\r\n",
])
def test_clean_requests_produce_no_signals(raw):
    assert analyze_request_smuggling(raw) == []


def test_false_positive_guard_on_unrelated_header_names():
    raw = build(["X-Content-Length-Limit: 5", "X-Transfer-Encoding-Policy-Name: strict"])
    assert analyze_request_smuggling(raw) == []


def test_well_formed_single_content_length_is_clean():
    assert analyze_request_smuggling(build(["Content-Length: 4"], body="abcd")) == []


# --------------------------------------------------------------------------- unparseable

@pytest.mark.parametrize("raw", ["", "   ", "\x00\x00", "HTTP/1.1"])
def test_unparseable_input_yields_one_info_signal(raw):
    signals = analyze_request_smuggling(raw)
    assert [s.kind for s in signals] == ["request_smuggling.unparseable"]
    assert signals[0].severity == "info"


def test_unparseable_reason_is_neutral_and_clipped():
    sig = analyze_request_smuggling("")[0]
    assert sig.detail["reason"]
    assert len(sig.evidence) <= 300


def test_too_many_headers_is_unparseable_not_a_crash():
    raw = build([f"X-H-{i}: v" for i in range(300)])
    assert kinds(analyze_request_smuggling(raw)) == ["request_smuggling.unparseable"]


def test_overlong_header_line_is_unparseable_not_a_crash():
    raw = build([f"X-Big: {'A' * 70000}"])
    assert "request_smuggling.unparseable" in kinds(analyze_request_smuggling(raw))


# --------------------------------------------------------------------------- input caps

def test_large_body_within_caps_does_not_blow_up():
    big = "x" * 2_000_000
    raw = build([f"Content-Length: {len(big)}"], body=big)
    signals = analyze_request_smuggling(raw)
    assert isinstance(signals, list)  # correct CL => clean, but must not raise
    assert signals == []


def test_more_than_max_requests_is_truncated():
    many = [CLEAN_GET] * (MAX_REQUESTS + 5)
    signals = analyze_request_smuggling(many)
    trunc = [s for s in signals if s.kind == "request_smuggling.input-truncated"]
    assert trunc and trunc[0].detail["ignored"] == 5
    assert trunc[0].detail["analysed"] == MAX_REQUESTS


def test_evidence_shows_at_most_max_shown_headers():
    raw = build(["Content-Length: 1"] * 20, body="x")
    sig = [s for s in analyze_request_smuggling(raw)
           if s.kind == "request_smuggling.content-length-duplicate"]
    assert sig
    assert sig[0].evidence.count("Content-Length") <= MAX_SHOWN_HEADERS


# --------------------------------------------------------------------------- redaction

SECRET = "s3cr3t-cookie-" + "value" * 5


def test_credentials_never_appear_in_output():
    raw = ("POST /cart HTTP/1.1\r\nHost: shop.example\r\n"
           f"Cookie: session={SECRET}\r\nAuthorization: Bearer {SECRET}\r\n"
           "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
    assert SECRET not in dump(analyze_request_smuggling(raw))


def test_framing_header_values_are_redacted_in_evidence():
    sig = one(CL_TE, "request_smuggling.cl-te-both-present")
    assert "Content-Length" in sig.evidence
    assert "Transfer-Encoding" in sig.evidence
    assert "chunked" not in sig.evidence  # the value is masked, not shown


def test_body_content_is_never_reproduced_in_output():
    marker = "BODYMARKER12345"
    raw = build(["Content-Length: 999"], body="hi " + marker)
    assert marker not in dump(analyze_request_smuggling(raw))


def test_only_framing_headers_are_ever_shown():
    raw = ("POST /cart HTTP/1.1\r\nHost: shop.example\r\n"
           f"X-Api-Key: {SECRET}\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello")
    sig = one(raw, "request_smuggling.content-length-conflicting")
    assert "X-Api-Key" not in sig.evidence
    assert SECRET not in dump([sig])


# --------------------------------------------------------------------------- determinism

def test_determinism_same_input_same_output():
    assert dump(analyze_request_smuggling(CL_TE)) == dump(analyze_request_smuggling(CL_TE))


def test_determinism_across_a_battery():
    battery = [CONFLICT_CL, TE_OBF, DATA_AFTER, MULTI_HOST, TE_NAME]
    assert dump(analyze_request_smuggling(battery)) == dump(analyze_request_smuggling(battery))


def test_result_independent_of_arrival_order_for_distinct_requests():
    a = analyze_request_smuggling([CL_TE, MULTI_HOST])
    b = analyze_request_smuggling([MULTI_HOST, CL_TE])
    # Same set of (kind, severity) pairs regardless of order.
    assert sorted((s.kind, s.severity) for s in a) == sorted((s.kind, s.severity) for s in b)


# --------------------------------------------------------------------------- API surface

def test_none_input_is_empty():
    assert analyze_request_smuggling(None) == []


def test_single_request_location_is_request():
    sig = one(MULTI_HOST, "request_smuggling.multiple-host-headers")
    assert sig.location.startswith("request ")


def test_iterable_locations_are_indexed():
    signals = analyze_request_smuggling([CL_TE, MULTI_HOST])
    assert any(s.location.startswith("request[0]") for s in signals)
    assert any(s.location.startswith("request[1]") for s in signals)


def test_bytes_input_is_accepted():
    assert "request_smuggling.multiple-host-headers" in kinds(
        analyze_request_smuggling(MULTI_HOST.encode()))


def test_non_iterable_type_raises():
    with pytest.raises(TypeError):
        analyze_request_smuggling(12345)


def test_non_string_items_are_skipped_with_an_info_signal():
    signals = analyze_request_smuggling([MULTI_HOST, 42, None])
    assert any(s.kind == "request_smuggling.input-skipped" for s in signals)
    assert any(s.kind == "request_smuggling.multiple-host-headers" for s in signals)


def test_empty_iterable_is_empty():
    assert analyze_request_smuggling([]) == []


# --------------------------------------------------------------------------- signal shape

ALL_SAMPLES = [CL_TE, CONFLICT_CL, DUP_CL, INVALID_CL, MISMATCH_CL, TE_OBF, CHUNK_BAD,
               DATA_AFTER, CHUNK_FRAME, FOLDED, WS_COLON, CTRL, MULTI_HOST, TE_NAME, CL_NAME]


def all_signals():
    out = []
    for raw in ALL_SAMPLES:
        out.extend(analyze_request_smuggling(raw))
    return out


def test_every_signal_has_the_analyzer_id():
    assert all(s.analyzer == ANALYZER for s in all_signals())


def test_every_severity_is_valid():
    assert all(s.severity in SEVERITIES for s in all_signals())


def test_every_confidence_is_in_range():
    assert all(0.0 <= s.confidence <= 1.0 for s in all_signals())


def test_every_signal_carries_references():
    for s in all_signals():
        assert s.references and all(r.startswith("https://") for r in s.references)


def test_every_signal_has_a_location():
    assert all(s.location for s in all_signals())


def test_every_signal_is_json_serialisable():
    assert json.loads(dump(all_signals()))


def test_framing_signal_detail_has_review_note_and_not_established():
    for raw in ALL_SAMPLES:
        for s in analyze_request_smuggling(raw):
            assert s.detail.get("review") == REVIEW_NOTE
            assert s.detail.get("not_established")


def test_name_obfuscation_detail_lists_offending_names():
    sig = one(TE_NAME, "request_smuggling.transfer-encoding-name-obfuscated")
    assert sig.detail["offending_header_names"]


def test_results_are_sorted_highest_priority_first():
    signals = analyze_request_smuggling([CL_TE, DUP_CL, MULTI_HOST])
    ranks = [s.rank for s in signals]
    assert ranks == sorted(ranks, reverse=True)
    assert sort_signals(signals) == signals


# --------------------------------------------------------------------------- neutral wording / no payloads

def test_output_never_calls_anything_vulnerable_or_exploitable():
    text = dump(all_signals()).lower()
    assert "vulnerable" not in text
    assert "exploitable" not in text


def test_golden_rule_is_in_the_module_docstring():
    assert "Signals are review priorities, never vulnerability verdicts." in rs.__doc__


def test_every_framing_kind_has_a_spec_and_a_review_phrase():
    assert FRAMING_SIGNALS
    for spec in FRAMING_SIGNALS.values():
        sig_kind, title, severity, confidence, show, explanation = spec
        assert sig_kind.startswith("request_smuggling.")
        assert severity in SEVERITIES
        assert 0.0 <= confidence <= 1.0
        assert explanation


# --------------------------------------------------------------------------- source scan (offline, pure)

SOURCE = Path(rs.__file__).read_text(encoding="utf-8")


def test_module_imports_only_safe_modules():
    tree = ast.parse(SOURCE)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "re", "typing", "raven"}


def test_module_uses_no_dangerous_builtins_or_io():
    tree = ast.parse(SOURCE)
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    forbidden = {"eval", "exec", "open", "compile", "__import__",
                 "socket", "subprocess", "requests", "pickle", "ctypes"}
    assert not (names & forbidden)


def test_module_imports_no_network_or_filesystem_module():
    # AST-based (prose in the docstring that names what the module avoids is fine).
    tree = ast.parse(SOURCE)
    dotted = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            dotted.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            dotted.add(node.module or "")
    banned = {"os", "socket", "subprocess", "urllib", "http", "http.client",
              "requests", "pickle", "ctypes"}
    assert not any(name.split(".")[0] in banned or name in banned for name in dotted)


def test_module_makes_no_call_to_a_dangerous_builtin():
    tree = ast.parse(SOURCE)
    called = {node.func.id for node in ast.walk(tree)
              if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    assert not (called & {"eval", "exec", "open", "compile", "__import__"})


def test_public_api_is_exported():
    for name in ("ANALYZER", "FRAMING_SIGNALS", "MAX_REQUESTS", "MAX_SHOWN_HEADERS",
                 "REVIEW_NOTE", "analyze_request_smuggling"):
        assert name in rs.__all__
        assert hasattr(rs, name)


def test_analyze_runs_on_a_small_sample_and_returns_signals():
    signals = analyze_request_smuggling(CL_TE)
    assert signals and isinstance(signals[0], Signal)
