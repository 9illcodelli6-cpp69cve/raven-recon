"""Tests for raven.reqlab.http_raw: raw HTTP/1.x parsing and serialisation."""
import gzip
import json
import time
import zlib

import pytest

from raven.reqlab import http_raw as hr
from raven.reqlab.http_raw import (
    HttpRawError,
    MultipartPart,
    RawRequest,
    RawResponse,
    build_multipart,
    build_urlencoded,
    decode_body,
    decode_chunked,
    detect_charset,
    diff_requests,
    encode_chunked,
    get_header,
    get_headers,
    parse_multipart,
    parse_request,
    parse_response,
    parse_urlencoded,
    remove_header,
    replace_header,
    serialize_request,
    serialize_response,
)

# Fake credentials are assembled from pieces so no literal looks like a real one.
BEARER = "tok" + "en" + "Z9" * 14
COOKIE = "sid=" + "c0ffee" * 6
API_KEY = "sk_" + "live_" + "a1B2" * 6
PASSWORD = "hunter" + "2-" + "correct-horse"

BASIC_REQUEST = (
    b"POST /login?next=%2Fhome HTTP/1.1\r\n"
    b"Host: app.example.test\r\n"
    b"User-Agent: raven-tests\r\n"
    b"Content-Type: application/x-www-form-urlencoded\r\n"
    b"Content-Length: 9\r\n"
    b"\r\n"
    b"a=1&b=two"
)


def kinds(message):
    return set(message.anomaly_kinds)


# ----------------------------------------------------------------- parse_request

def test_parse_request_basic_fields():
    req = parse_request(BASIC_REQUEST)
    assert req.method == "POST"
    assert req.target == "/login?next=%2Fhome"
    assert req.http_version == "HTTP/1.1"
    assert req.body == b"a=1&b=two"
    assert req.url == "https://app.example.test/login?next=%2Fhome"
    assert req.anomalies == []
    assert req.line_endings_normalised is False


def test_parse_request_accepts_str_and_bytes_alike():
    from_bytes = parse_request(BASIC_REQUEST)
    from_text = parse_request(BASIC_REQUEST.decode("ascii"))
    assert from_text == from_bytes


def test_parse_request_accepts_bytearray_and_memoryview():
    assert parse_request(bytearray(BASIC_REQUEST)).method == "POST"
    assert parse_request(memoryview(BASIC_REQUEST)).target.startswith("/login")


def test_headers_keep_order_case_and_duplicates():
    raw = b"GET / HTTP/1.1\r\nhOsT: a.test\r\nX-Dup: 1\r\nAccept: */*\r\nx-dup: 2\r\n\r\n"
    req = parse_request(raw)
    assert req.headers == [("hOsT", "a.test"), ("X-Dup", "1"), ("Accept", "*/*"), ("x-dup", "2")]
    assert req.header_values("X-DUP") == ["1", "2"]


def test_default_scheme_http_and_invalid_scheme():
    req = parse_request(b"GET /x HTTP/1.1\r\nHost: a.test:8080\r\n\r\n", default_scheme="http")
    assert req.url == "http://a.test:8080/x"
    with pytest.raises(HttpRawError):
        parse_request(b"GET /x HTTP/1.1\r\nHost: a.test\r\n\r\n", default_scheme="file")


def test_absolute_form_target_is_used_as_url():
    req = parse_request(b"GET http://proxy.test/a?b=1 HTTP/1.1\r\nHost: proxy.test\r\n\r\n")
    assert req.target == "http://proxy.test/a?b=1"
    assert req.url == "http://proxy.test/a?b=1"
    assert "host-mismatch" not in kinds(req)


def test_absolute_form_host_mismatch_is_recorded():
    req = parse_request(b"GET http://one.test/ HTTP/1.1\r\nHost: two.test\r\n\r\n")
    assert req.url == "http://one.test/"
    assert req.has_anomaly("host-mismatch")


def test_missing_host_gives_empty_url_and_anomaly():
    req = parse_request(b"GET /only-path HTTP/1.1\r\nAccept: */*\r\n\r\n")
    assert req.url == ""
    assert req.has_anomaly("missing-host")


def test_hostile_host_header_never_reaches_the_url():
    req = parse_request(b"GET / HTTP/1.1\r\nHost: evil.test/@good.test\r\n\r\n")
    assert req.url == ""
    assert req.has_anomaly("invalid-host-header")


def test_multiple_host_headers_recorded_first_used():
    req = parse_request(b"GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n")
    assert req.url == "https://a.test/"
    assert req.has_anomaly("multiple-host-headers")


def test_asterisk_and_connect_targets():
    options = parse_request(b"OPTIONS * HTTP/1.1\r\nHost: a.test\r\n\r\n")
    assert options.url == "https://a.test"
    connect = parse_request(b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n")
    assert connect.url == ""
    assert connect.anomalies == []


def test_unusual_and_invalid_targets():
    odd = parse_request(b"GET relative/path HTTP/1.1\r\nHost: a.test\r\n\r\n")
    assert odd.url == "" and odd.has_anomaly("unusual-target-form")
    for target in (b"http://[::1/x", b"http://a.test:99999/x", b"http:///x"):
        req = parse_request(b"GET " + target + b" HTTP/1.1\r\nHost: a.test\r\n\r\n")
        assert req.url == "" and req.has_anomaly("invalid-absolute-target")


def test_ipv6_host_header():
    req = parse_request(b"GET /p HTTP/1.1\r\nHost: [::1]:8443\r\n\r\n")
    assert req.url == "https://[::1]:8443/p"


def test_lf_only_line_endings_are_tolerated_and_recorded():
    req = parse_request("GET /a HTTP/1.1\nHost: a.test\nAccept: */*\n\n")
    assert req.headers == [("Host", "a.test"), ("Accept", "*/*")]
    assert req.line_endings_normalised is True
    assert req.has_anomaly("line-endings-normalised")
    assert not req.has_anomaly("mixed-line-endings")


def test_mixed_line_endings_are_recorded():
    req = parse_request(b"GET /a HTTP/1.1\r\nHost: a.test\nAccept: */*\r\n\r\n")
    assert req.line_endings_normalised is True
    assert {"line-endings-normalised", "mixed-line-endings"} <= kinds(req)
    assert serialize_request(req) == b"GET /a HTTP/1.1\r\nHost: a.test\r\nAccept: */*\r\n\r\n"


def test_body_line_endings_are_not_touched():
    req = parse_request("POST / HTTP/1.1\nHost: a.test\n\nline1\nline2\r\nline3")
    assert req.body == b"line1\nline2\r\nline3"


def test_obsolete_line_folding_is_joined_and_recorded():
    raw = b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Long: first\r\n second\r\n\tthird\r\n\r\n"
    req = parse_request(raw)
    assert req.header("x-long") == "first second third"
    assert req.has_anomaly("obsolete-line-folding")
    assert b"\r\n second" not in serialize_request(req)


def test_whitespace_led_line_before_first_header_is_ignored():
    req = parse_request(b"GET / HTTP/1.1\r\n X-Smuggled: 1\r\nHost: a.test\r\n\r\n")
    assert req.headers == [("Host", "a.test")]
    assert req.has_anomaly("whitespace-before-first-header")


def test_whitespace_before_colon_is_recorded_and_removed():
    req = parse_request(b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n")
    assert req.headers[1] == ("Transfer-Encoding", "chunked")
    assert req.has_anomaly("whitespace-before-colon")
    assert b"Transfer-Encoding: chunked\r\n" in serialize_request(req)


def test_invalid_header_name_is_recorded_and_blocks_serialising():
    req = parse_request(b"GET / HTTP/1.1\r\nHost: a.test\r\nBad Name: 1\r\n\r\n")
    assert ("Bad Name", "1") in req.headers
    assert req.has_anomaly("invalid-header-name")
    with pytest.raises(HttpRawError):
        serialize_request(req)


def test_header_line_without_colon_is_dropped_and_recorded():
    req = parse_request(b"GET / HTTP/1.1\r\nHost: a.test\r\nthis is not a header\r\nAccept: */*\r\n\r\n")
    assert req.headers == [("Host", "a.test"), ("Accept", "*/*")]
    assert req.has_anomaly("header-line-without-colon")
    assert "line 3" in " ".join(req.anomalies)


def test_bare_cr_is_replaced_and_recorded():
    req = parse_request(b"GET / HTTP/1.1\r\nHost: a.test\r\nX-A: one\rtwo\r\n\r\n")
    assert req.header("X-A") == "one two"
    assert req.has_anomaly("bare-cr")
    serialize_request(req)


def test_leading_empty_lines_are_skipped():
    req = parse_request(b"\r\n\nGET / HTTP/1.1\r\nHost: a.test\r\n\r\n")
    assert req.method == "GET"
    assert req.has_anomaly("leading-empty-lines")


def test_missing_terminator_and_missing_version_are_tolerated():
    req = parse_request("GET /paste\nHost: a.test")
    assert (req.method, req.target, req.http_version) == ("GET", "/paste", "HTTP/1.1")
    assert req.body == b""
    assert {"missing-http-version", "headers-not-terminated"} <= kinds(req)


def test_http2_start_line_is_accepted_and_noted():
    req = parse_request("GET / HTTP/2\r\nHost: a.test\r\n\r\n")
    assert req.http_version == "HTTP/2"
    assert req.has_anomaly("http-version-not-1x")


def test_request_line_extra_whitespace_is_normalised():
    req = parse_request(b"GET  /a\tHTTP/1.1\r\nHost: a.test\r\n\r\n")
    assert (req.method, req.target, req.http_version) == ("GET", "/a", "HTTP/1.1")
    assert req.has_anomaly("request-line-whitespace")


def test_whitespace_in_target_gives_no_url():
    req = parse_request(b"GET /a b HTTP/1.1\r\nHost: a.test\r\n\r\n")
    assert req.target == "/a b"
    assert req.url == ""
    assert {"whitespace-in-target", "target-not-url-safe"} <= kinds(req)


@pytest.mark.parametrize("raw", [
    b"",
    b"\r\n\r\n",
    b"GET\r\n\r\n",
    b"GET HTTP/1.1\r\nHost: a.test\r\n\r\n",
    b"G@T / HTTP/1.1\r\n\r\n",
    b"HTTP/1.1 200 OK\r\n\r\n",
    b"\x00\x01\x02\xff\xfe",
    "\n" * 500,
], ids=["empty", "blank-lines", "method-only", "no-target", "bad-method", "status-line", "binary", "newlines"])
def test_unusable_request_lines_raise_documented_error(raw):
    with pytest.raises(HttpRawError):
        parse_request(raw)


@pytest.mark.parametrize("value", [None, 42, ["GET / HTTP/1.1"], {"a": 1}])
def test_parse_rejects_non_text_input(value):
    with pytest.raises(HttpRawError):
        parse_request(value)
    with pytest.raises(HttpRawError):
        parse_response(value)


def test_non_latin1_text_in_pasted_headers_and_utf8_body():
    req = parse_request("POST /x HTTP/1.1\nHost: a.test\nX-Note: café\nX-Wide: 中\n\n{\"n\": \"é\"}")
    assert req.header("X-Note") == "café"
    assert req.body == "{\"n\": \"é\"}".encode("utf-8")
    assert req.has_anomaly("non-latin1-header-text")
    wire = serialize_request(req)
    assert "café".encode("latin-1") in wire
    assert "中".encode("utf-8") in wire


def test_control_characters_in_header_value_are_recorded():
    req = parse_request(b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Ctl: a\x00b\r\n\r\n")
    assert req.has_anomaly("control-characters-in-header-value")
    with pytest.raises(HttpRawError):
        serialize_request(req)


# ----------------------------------------------------------------- size caps

def test_header_count_cap():
    raw = b"GET / HTTP/1.1\r\n" + b"".join(b"X-%d: v\r\n" % i for i in range(hr.MAX_HEADERS + 1)) + b"\r\n"
    with pytest.raises(HttpRawError, match="header fields"):
        parse_request(raw)
    ok = b"GET / HTTP/1.1\r\n" + b"".join(b"X-%d: v\r\n" % i for i in range(hr.MAX_HEADERS)) + b"\r\n"
    assert len(parse_request(ok).headers) == hr.MAX_HEADERS


def test_header_count_cap_is_configurable():
    raw = b"GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\nC: 3\r\n\r\n"
    with pytest.raises(HttpRawError):
        parse_request(raw, max_headers=2)


def test_header_line_length_cap():
    raw = b"GET / HTTP/1.1\r\nX-Big: " + b"a" * (hr.MAX_HEADER_LINE + 1) + b"\r\n\r\n"
    with pytest.raises(HttpRawError, match="longer than"):
        parse_request(raw)
    with pytest.raises(HttpRawError, match="longer than"):
        parse_request(b"GET / HTTP/1.1\r\nX: " + b"a" * 200 + b"\r\n\r\n", max_header_line=100)


def test_body_cap():
    raw = b"POST / HTTP/1.1\r\nHost: a.test\r\n\r\n" + b"x" * 101
    with pytest.raises(HttpRawError, match="body is larger"):
        parse_request(raw, max_body=100)
    assert len(parse_request(raw, max_body=101).body) == 101


def test_serialise_enforces_caps():
    req = RawRequest("GET", "/", headers=[("X-%d" % i, "v") for i in range(hr.MAX_HEADERS + 1)])
    with pytest.raises(HttpRawError):
        serialize_request(req)
    with pytest.raises(HttpRawError):
        serialize_request(RawRequest("GET", "/", headers=[("X", "a" * hr.MAX_HEADER_LINE)]))


# ----------------------------------------------------------------- framing anomalies

def test_content_length_and_transfer_encoding_both_present():
    raw = (b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\n"
           b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
    req = parse_request(raw)
    assert req.has_anomaly("content-length-and-transfer-encoding")
    assert not req.has_anomaly("content-length-mismatch")


def test_conflicting_content_length_headers():
    req = parse_request(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 3\r\nContent-Length: 5\r\n\r\nabc")
    assert req.has_anomaly("conflicting-content-length")
    assert "3, 5" in " ".join(req.anomalies)


def test_conflicting_content_length_in_one_list_value():
    req = parse_request(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 3, 4\r\n\r\nabc")
    assert req.has_anomaly("conflicting-content-length")


def test_duplicate_identical_content_length_is_a_separate_note():
    req = parse_request(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc")
    assert req.has_anomaly("duplicate-content-length")
    assert not req.has_anomaly("conflicting-content-length")
    assert not req.has_anomaly("content-length-mismatch")


@pytest.mark.parametrize("value", [b"+3", b"0x3", b"3 3", b"-1", b"3.0", b"\x0b3", b"abc"])
def test_invalid_content_length_values(value):
    req = parse_request(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: " + value + b"\r\n\r\nabc")
    assert req.has_anomaly("invalid-content-length")


def test_content_length_mismatch():
    req = parse_request(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 10\r\n\r\nabc")
    assert req.has_anomaly("content-length-mismatch")
    assert "10" in req.anomalies[0] and "3 byte" in req.anomalies[0]


def test_body_without_framing_headers():
    req = parse_request(b"POST / HTTP/1.1\r\nHost: a.test\r\n\r\nabc")
    assert req.has_anomaly("body-without-framing")


@pytest.mark.parametrize("value", [
    b"xchunked", b"chunked, identity", b"identity", b"chunked, chunked", b"\x0bchunked", b"gzip", b",",
])
def test_non_standard_transfer_encoding_values(value):
    req = parse_request(b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: " + value + b"\r\n\r\n0\r\n\r\n")
    assert req.has_anomaly("non-standard-transfer-encoding")


@pytest.mark.parametrize("value", [b"chunked", b"Chunked", b"gzip, chunked", b"CHUNKED"])
def test_standard_transfer_encoding_values_are_not_flagged(value):
    req = parse_request(b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: " + value + b"\r\n\r\n0\r\n\r\n")
    assert not req.has_anomaly("non-standard-transfer-encoding")


def test_two_transfer_encoding_headers_are_flagged():
    raw = (b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: gzip\r\n"
           b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
    assert parse_request(raw).has_anomaly("non-standard-transfer-encoding")


def test_chunked_body_that_does_not_parse_is_recorded():
    req = parse_request(b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\nnot chunked")
    assert req.has_anomaly("chunked-body-malformed")


def test_data_after_terminating_chunk_is_recorded():
    raw = b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\nGET /x HTTP/1.1\r\n"
    req = parse_request(raw)
    assert req.has_anomaly("data-after-chunked-body")
    assert "17 byte" in " ".join(req.anomalies)


def test_anomaly_wording_is_neutral():
    raw = (b"POST / HTTP/1.1\nHost: a.test\r\nContent-Length: 1\r\nContent-Length: 2\r\n"
           b"Transfer-Encoding : xchunked\r\n fold\r\n\r\nabc")
    text = " ".join(parse_request(raw).anomalies).lower()
    assert text
    for word in ("vulnerab", "exploit", "attack", "smuggl"):
        assert word not in text


def test_every_recorded_kind_is_a_documented_kind():
    samples = [
        b"\nPOST  /a b HTTP/1.1\nHost: a.test\r\nHost: b.test\r\n lead\r\nBad Name: 1\r\nno colon\r\n"
        b"X : y\r\nX-C: a\x01b\rc\r\nContent-Length: 1, 2\r\nTransfer-Encoding: xchunked\r\n fold\r\n\r\nabc",
        b"GET http://one.test/ http/1.1\r\nHost: two.test\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nab",
        b"POST /x\r\nHost: bad host\r\nTransfer-Encoding: chunked\r\n\r\n1\na\n0\n\nrest",
        b"GET rel HTTP/2\r\nX: 1",
        b"POST / HTTP/1.1\r\nContent-Length: x\r\n\r\nabc",
    ]
    seen = set()
    for raw in samples:
        seen |= kinds(parse_request(raw))
    seen |= kinds(parse_response(b"HTTP/1.1  200 OK\nContent-Length: 9\n\nabc"))
    assert seen <= hr.ANOMALY_KINDS
    assert len(seen) >= 25


def test_documented_kinds_match_the_kinds_the_module_can_record():
    import re
    with open(hr.__file__, encoding="utf-8") as handle:
        emitted = set(re.findall(r'notes\.add\(\s*"([a-z0-9-]+)"', handle.read()))
    assert emitted == set(hr.ANOMALY_KINDS)


def test_anomalies_are_bounded_and_do_not_echo_long_names():
    lines = b"".join(b"Bad Name %d: v\r\n" % i for i in range(200))
    req = parse_request(b"GET / HTTP/1.1\r\nHost: a.test\r\n" + lines + b"\r\n")
    assert len(req.anomalies) <= 64
    assert all(len(item) < 600 for item in req.anomalies)
    assert "and 195 more" in " ".join(req.anomalies)


# ----------------------------------------------------------------- parse_response

def test_parse_response_basic():
    resp = parse_response(b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nnope")
    assert (resp.http_version, resp.status, resp.reason) == ("HTTP/1.1", 404, "Not Found")
    assert resp.headers == [("Content-Type", "text/plain"), ("Content-Length", "4")]
    assert resp.body == b"nope"
    assert resp.anomalies == []


def test_parse_response_without_reason_and_http2():
    resp = parse_response("HTTP/2 204\nServer: x\n\n")
    assert (resp.status, resp.reason) == (204, "")
    assert resp.has_anomaly("http-version-not-1x")
    assert resp.line_endings_normalised is True


@pytest.mark.parametrize("raw", [
    b"", b"HTTP/1.1\r\n\r\n", b"HTTP/1.1 20 OK\r\n\r\n", b"HTTP/1.1 2000 OK\r\n\r\n",
    b"HTTP/1.1 abc OK\r\n\r\n", b"GET / HTTP/1.1\r\n\r\n", b"ICY 200 OK\r\n\r\n",
    "HTTP/1.1 ٢٠٠ OK\r\n\r\n",
])
def test_unusable_status_lines_raise_documented_error(raw):
    with pytest.raises(HttpRawError):
        parse_response(raw)


def test_response_framing_anomalies():
    resp = parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 9\r\n"
                          b"Transfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n")
    assert {"content-length-and-transfer-encoding", "conflicting-content-length"} <= kinds(resp)


def test_response_304_with_content_length_is_not_a_mismatch():
    resp = parse_response(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 120\r\n\r\n")
    assert not resp.has_anomaly("content-length-mismatch")
    truncated = parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 120\r\n\r\nshort")
    assert truncated.has_anomaly("content-length-mismatch")


# ----------------------------------------------------------------- serialising

def test_request_round_trip_is_byte_identical():
    assert serialize_request(parse_request(BASIC_REQUEST)) == BASIC_REQUEST


def test_response_round_trip_is_byte_identical():
    raw = b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nContent-Length: 2\r\n\r\nok"
    assert serialize_response(parse_response(raw)) == raw


def test_serialise_updates_content_length_after_edit():
    req = parse_request(BASIC_REQUEST)
    req.body = b"a=1&b=two&c=three"
    wire = serialize_request(req)
    assert b"Content-Length: 17\r\n" in wire
    assert wire.count(b"Content-Length") == 1
    assert req.header("Content-Length") == "9"  # the request object is not modified


def test_serialise_adds_content_length_when_body_present():
    req = RawRequest("POST", "/x", headers=[("Host", "a.test")], body=b"hello")
    assert serialize_request(req) == b"POST /x HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\n\r\nhello"
    empty = RawRequest("GET", "/x", headers=[("Host", "a.test")])
    assert b"Content-Length" not in serialize_request(empty)


def test_serialise_collapses_duplicate_content_length_when_updating():
    req = RawRequest("POST", "/", headers=[("content-length", "1"), ("X", "y"), ("Content-Length", "2")], body=b"abc")
    assert serialize_request(req) == b"POST / HTTP/1.1\r\ncontent-length: 3\r\nX: y\r\n\r\nabc"


def test_serialise_leaves_content_length_alone_when_asked_or_chunked():
    req = RawRequest("POST", "/", headers=[("Content-Length", "99")], body=b"abc")
    assert b"Content-Length: 99\r\n" in serialize_request(req, update_content_length=False)
    chunked = RawRequest("POST", "/", headers=[("Transfer-Encoding", "chunked"), ("Content-Length", "99")],
                         body=b"3\r\nabc\r\n0\r\n\r\n")
    wire = serialize_request(chunked)
    assert b"Content-Length: 99\r\n" in wire and wire.endswith(b"0\r\n\r\n")


def test_serialise_accepts_text_body():
    req = RawRequest("POST", "/", headers=[("Host", "a.test")], body="café")
    assert serialize_request(req).endswith(b"Content-Length: 5\r\n\r\ncaf\xc3\xa9")


@pytest.mark.parametrize("value", ["ok\r\nX-Injected: 1", "ok\nX-Injected: 1", "ok\rX", "nul\x00byte"])
def test_serialise_rejects_crlf_in_header_value(value):
    req = RawRequest("GET", "/", headers=[("Host", "a.test"), ("X-Test", value)])
    with pytest.raises(HttpRawError):
        serialize_request(req)
    with pytest.raises(HttpRawError):
        serialize_response(RawResponse("HTTP/1.1", 200, "OK", headers=[("X-Test", value)]))


@pytest.mark.parametrize("target", ["/a\r\nX-Injected: 1", "/a\nHost: evil.test", "/a\rb", "/a\x00b", ""])
def test_serialise_rejects_crlf_in_request_target(target):
    with pytest.raises(HttpRawError):
        serialize_request(RawRequest("GET", target, headers=[("Host", "a.test")]))


@pytest.mark.parametrize("name", ["Bad Name", "X:Y", "", "X\r\nY", "Naïve", "(paren)"])
def test_serialise_rejects_invalid_header_names(name):
    with pytest.raises(HttpRawError):
        serialize_request(RawRequest("GET", "/", headers=[(name, "v")]))


@pytest.mark.parametrize("method,version", [("GE T", "HTTP/1.1"), ("GET\r\n", "HTTP/1.1"), ("GET", "HTTP/1.1\r\nX: y"),
                                            ("GET", "FTP/1.1"), ("", "HTTP/1.1")])
def test_serialise_rejects_bad_method_or_version(method, version):
    with pytest.raises(HttpRawError):
        serialize_request(RawRequest(method, "/", http_version=version))


@pytest.mark.parametrize("status,reason", [(99, "x"), (1000, "x"), ("200", "x"), (True, "x"), (200, "OK\r\nX: y")])
def test_serialise_response_rejects_bad_status_line(status, reason):
    with pytest.raises(HttpRawError):
        serialize_response(RawResponse("HTTP/1.1", status, reason))


def test_serialised_output_reparses_to_the_same_structure():
    messy = "POST  /a HTTP/1.1\nHost: a.test\nX-Fold: a\n b\nContent-Length : 3\n\nabc"
    first = parse_request(messy)
    second = parse_request(serialize_request(first))
    assert second.anomalies == []
    assert (second.method, second.target, second.headers, second.body) == (
        first.method, first.target, first.headers, first.body)


# ----------------------------------------------------------------- header helpers

def test_get_header_is_case_insensitive_and_accepts_messages_and_mappings():
    headers = [("Content-Type", "text/html"), ("X-A", "1"), ("x-a", "2")]
    assert get_header(headers, "content-type") == "text/html"
    assert get_header(headers, "X-A") == "1"
    assert get_headers(headers, "x-A") == ["1", "2"]
    assert get_header(headers, "missing") is None
    assert get_header(headers, "missing", "dflt") == "dflt"
    assert get_header({"Accept": "*/*"}, "ACCEPT") == "*/*"
    assert get_header(parse_request(BASIC_REQUEST), "host") == "app.example.test"


def test_replace_header_keeps_position_and_drops_duplicates():
    headers = [("Host", "a.test"), ("x-token", "1"), ("Accept", "*/*"), ("X-Token", "2")]
    assert replace_header(headers, "X-TOKEN", "new") == [("Host", "a.test"), ("x-token", "new"), ("Accept", "*/*")]
    assert replace_header(headers, "X-New", "v")[-1] == ("X-New", "v")
    assert len(headers) == 4  # input is not modified


def test_replace_header_rejects_injection():
    with pytest.raises(HttpRawError):
        replace_header([], "X-A", "v\r\nX-B: 1")
    with pytest.raises(HttpRawError):
        replace_header([], "X A", "v")


def test_remove_header_is_case_insensitive():
    headers = [("Cookie", "a=1"), ("Accept", "*/*"), ("COOKIE", "b=2")]
    assert remove_header(headers, "cookie") == [("Accept", "*/*")]
    assert remove_header(headers, "absent") == headers


def test_message_methods_edit_in_place():
    req = parse_request(BASIC_REQUEST)
    req.replace_header("user-agent", "edited")
    req.remove_header("CONTENT-TYPE")
    assert req.header("User-Agent") == "edited"
    assert req.header("Content-Type") is None


@pytest.mark.parametrize("headers", ["abc", [("a",)], [1, 2], 5])
def test_header_helpers_reject_malformed_header_collections(headers):
    with pytest.raises(HttpRawError):
        get_header(headers, "a")


# ----------------------------------------------------------------- redaction and to_dict

def secret_request():
    return parse_request(
        "POST /api?api_key=" + API_KEY + "&page=2 HTTP/1.1\r\n"
        "Host: a.test\r\n"
        "Authorization: Bearer " + BEARER + "\r\n"
        "Cookie: " + COOKIE + "\r\n"
        "X-Api-Key: " + API_KEY + "\r\n"
        "X-Custom-Session-Token: " + BEARER + "\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "Content-Length: " + str(len("user=bob&password=" + PASSWORD)) + "\r\n"
        "\r\n"
        "user=bob&password=" + PASSWORD
    )


def test_to_dict_redacts_sensitive_headers_by_default():
    dumped = json.dumps(secret_request().to_dict(include_body=True))
    for secret in (BEARER, COOKIE, API_KEY, PASSWORD):
        assert secret not in dumped
    assert "a.test" in dumped and "user=bob" in dumped and "page=2" in dumped


def test_to_dict_keeps_authorization_scheme_and_structure():
    data = secret_request().to_dict()
    by_name = {h["name"]: h["value"] for h in data["headers"]}
    assert by_name["Authorization"].startswith("Bearer ")
    assert "redacted" in by_name["Cookie"]
    assert by_name["Host"] == "a.test"
    assert [h["name"] for h in data["headers"]][:3] == ["Host", "Authorization", "Cookie"]
    assert data["body_size"] == len("user=bob&password=" + PASSWORD)
    assert len(data["body_sha256"]) == 64
    assert "body_text" not in data


def test_to_dict_without_redaction_returns_raw_values():
    data = secret_request().to_dict(redact=False, include_body=True)
    by_name = {h["name"]: h["value"] for h in data["headers"]}
    assert by_name["Authorization"] == "Bearer " + BEARER
    assert API_KEY in data["target"] and PASSWORD in data["body_text"]


def test_response_to_dict_redacts_set_cookie():
    resp = parse_response("HTTP/1.1 200 OK\r\nSet-Cookie: " + COOKIE + "; HttpOnly\r\nContent-Length: 0\r\n\r\n")
    data = resp.to_dict()
    assert COOKIE not in json.dumps(data)
    assert data["status"] == 200 and data["reason"] == "OK"
    assert COOKIE in json.dumps(resp.to_dict(redact=False))


def test_to_dict_leaves_urls_inside_query_values_alone():
    req = parse_request(b"GET /go?r=a://b@c&page=1 HTTP/1.1\r\nHost: a.test\r\n\r\n")
    assert req.to_dict()["target"] == "/go?r=a://b@c&page=1"


def test_to_dict_redacts_userinfo_in_absolute_target():
    req = parse_request("GET http://admin:" + PASSWORD + "@a.test/x HTTP/1.1\r\nHost: a.test\r\n\r\n")
    dumped = json.dumps(req.to_dict())
    assert PASSWORD not in dumped
    assert "a.test/x" in dumped


def test_anomalies_do_not_leak_header_values():
    req = parse_request("GET / HTTP/1.1\nHost: a.test\nAuthorization : Bearer " + BEARER + "\n fold\n\n")
    assert req.anomalies
    assert BEARER not in " ".join(req.anomalies)


def test_is_sensitive_header():
    for name in ("Authorization", "cookie", "SET-COOKIE", "X-Api-Key", "X-Amz-Security-Token", "X-Upstream-Auth"):
        assert hr.is_sensitive_header(name)
    for name in ("Host", "Accept", "Content-Type", "WWW-Authenticate", "User-Agent"):
        assert not hr.is_sensitive_header(name)


# ----------------------------------------------------------------- chunked coding

def test_decode_chunked_simple():
    result = decode_chunked(b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n")
    assert result.data == b"Wikipedia"
    assert result.chunk_count == 2
    assert result.trailers == [] and result.extensions == [] and result.remainder == b"" and result.notes == []


def test_decode_chunked_extensions_trailers_and_remainder():
    body = b"3;name=value\r\nabc\r\nA;other\r\n0123456789\r\n0\r\nX-Checksum: 1f\r\nX-B: 2\r\n\r\nEXTRA"
    result = decode_chunked(body)
    assert result.data == b"abc0123456789"
    assert result.extensions == ["name", "other"]
    assert result.trailers == [("X-Checksum", "1f"), ("X-B", "2")]
    assert result.remainder == b"EXTRA"
    assert result.to_dict()["remainder_size"] == 5


@pytest.mark.parametrize("body", [
    b"0x3\r\nabc\r\n0\r\n\r\n",
    b"+3\r\nabc\r\n0\r\n\r\n",
    b"-3\r\nabc\r\n0\r\n\r\n",
    b" 3\r\nabc\r\n0\r\n\r\n",
    b"3 \r\nabc\r\n0\r\n\r\n",
    b"\r\nabc\r\n0\r\n\r\n",
    b"g\r\nabc\r\n0\r\n\r\n",
    b"3_0\r\nabc\r\n0\r\n\r\n",
    b"11111111111111111\r\nabc\r\n0\r\n\r\n",
    b"3\r\nabcd\r\n0\r\n\r\n",
    b"3\r\nabc\r\n",
    b"3\r\nab",
    b"3\r\nabc\r\n0\r\n",
    b"0\r\nno-colon-trailer\r\n\r\n",
    b"",
])
def test_decode_chunked_is_strict(body):
    with pytest.raises(HttpRawError):
        decode_chunked(body)


def test_decode_chunked_output_cap():
    with pytest.raises(HttpRawError, match="larger than"):
        decode_chunked(encode_chunked(b"a" * 1000, 100), max_output=999)
    assert len(decode_chunked(encode_chunked(b"a" * 1000, 100), max_output=1000).data) == 1000


def test_decode_chunked_huge_declared_size_is_rejected_without_allocation():
    with pytest.raises(HttpRawError):
        decode_chunked(b"FFFFFFFFFFFFFFFF\r\nabc\r\n0\r\n\r\n")
    with pytest.raises(HttpRawError, match="truncated"):
        decode_chunked(b"FFFF\r\nabc\r\n0\r\n\r\n")


def test_decode_chunked_tolerates_and_notes_bare_lf():
    result = decode_chunked(b"3\nabc\n0\n\n")
    assert result.data == b"abc"
    assert any("bare LF" in note for note in result.notes)


def test_decode_chunked_caps_trailers_and_line_length():
    many = b"0\r\n" + b"X: 1\r\n" * 100 + b"\r\n"
    with pytest.raises(HttpRawError, match="trailer"):
        decode_chunked(many)
    with pytest.raises(HttpRawError, match="longer than"):
        decode_chunked(b"3;" + b"e" * 5000 + b"\r\nabc\r\n0\r\n\r\n")


@pytest.mark.parametrize("size", [1, 2, 7, 4096, 100_000])
def test_encode_chunked_round_trip(size):
    body = bytes(range(256)) * 20
    encoded = encode_chunked(body, size)
    assert encoded.endswith(b"0\r\n\r\n")
    assert decode_chunked(encoded).data == body


def test_encode_chunked_layout_and_empty_body():
    assert encode_chunked(b"hello world", 5) == b"5\r\nhello\r\n5\r\n worl\r\n1\r\nd\r\n0\r\n\r\n"
    assert encode_chunked(b"") == b"0\r\n\r\n"
    assert encode_chunked("hi", 16) == b"2\r\nhi\r\n0\r\n\r\n"


@pytest.mark.parametrize("size", [0, -1, 1.5, "4", None, True])
def test_encode_chunked_rejects_bad_chunk_size(size):
    with pytest.raises(HttpRawError):
        encode_chunked(b"abc", size)


def test_encode_chunked_bounds_chunk_count():
    with pytest.raises(HttpRawError, match="chunks"):
        encode_chunked(b"a" * 1_000_001, 1)


# ----------------------------------------------------------------- decode_body

def test_decode_body_without_codings_is_identity():
    assert decode_body([("Content-Type", "text/plain")], b"plain") == (b"plain", [])
    assert decode_body([("Content-Encoding", "identity")], b"plain") == (b"plain", [])


def test_decode_body_chunked_with_trailers_and_extensions():
    data, notes = decode_body({"Transfer-Encoding": "chunked"}, b"3;x=1\r\nabc\r\n0\r\nX-T: 1\r\n\r\n")
    assert data == b"abc"
    text = " | ".join(notes)
    assert "decoded 1 chunk(s), 3 byte(s)" in text
    assert "chunk extensions present" in text and "trailer fields present ('X-T')" in text


def test_decode_body_gzip():
    data, notes = decode_body([("Content-Encoding", "gzip")], gzip.compress(b"hello gzip" * 10, mtime=0))
    assert data == b"hello gzip" * 10
    assert len(notes) == 1 and "decoded" in notes[0]


def test_decode_body_deflate_zlib_and_raw():
    payload = b"deflate me " * 50
    assert decode_body([("Content-Encoding", "deflate")], zlib.compress(payload))[0] == payload
    raw = zlib.compressobj(wbits=-15)
    stream = raw.compress(payload) + raw.flush()
    data, notes = decode_body([("Content-Encoding", "DEFLATE")], stream)
    assert data == payload
    assert "decoded" in notes[0]


def test_decode_body_chunked_then_gzip():
    payload = b"<html>" + b"x" * 500 + b"</html>"
    wire = encode_chunked(gzip.compress(payload, mtime=0), 64)
    data, notes = decode_body([("Transfer-Encoding", "chunked"), ("Content-Encoding", "gzip")], wire)
    assert data == payload
    assert notes[0].startswith("transfer-encoding chunked") and notes[1].startswith("content-encoding gzip")


def test_decode_body_stacked_content_codings_are_undone_in_reverse():
    payload = b"layered " * 40
    wire = gzip.compress(zlib.compress(payload), mtime=0)
    assert decode_body([("Content-Encoding", "deflate, gzip")], wire)[0] == payload
    assert decode_body([("Content-Encoding", "deflate"), ("Content-Encoding", "gzip")], wire)[0] == payload


def test_decode_body_multi_member_gzip_and_trailing_bytes():
    wire = gzip.compress(b"one", mtime=0) + gzip.compress(b"two", mtime=0)
    assert decode_body([("Content-Encoding", "gzip")], wire)[0] == b"onetwo"
    data, notes = decode_body([("Content-Encoding", "gzip")], gzip.compress(b"one", mtime=0) + b"JUNK")
    assert data == b"one"
    assert any("4 trailing byte(s)" in note for note in notes)


@pytest.mark.parametrize("coding", ["br", "zstd", "BR"])
def test_decode_body_reports_br_and_zstd_as_not_decoded(coding):
    data, notes = decode_body([("Content-Encoding", coding)], b"\x1b\x03\x00opaque")
    assert data == b"\x1b\x03\x00opaque"
    assert notes == [f"content-encoding {coding.lower()}: not decoded (no standard-library decoder)"]


def test_decode_body_unknown_and_compress_codings():
    assert "unknown coding" in decode_body([("Content-Encoding", "snappy")], b"x")[1][0]
    assert "not supported" in decode_body([("Content-Encoding", "compress")], b"x")[1][0]
    assert "unknown coding" in decode_body([("Content-Encoding", "chunked")], b"0\r\n\r\n")[1][0]


def test_decode_body_stops_at_first_undecodable_layer():
    inner = gzip.compress(b"inner", mtime=0)
    data, notes = decode_body([("Content-Encoding", "gzip, br")], inner)
    assert data == inner
    assert len(notes) == 1 and "br" in notes[0]


@pytest.mark.parametrize("coding", ["gzip", "deflate"])
def test_decode_body_invalid_stream_returns_body_unchanged(coding):
    data, notes = decode_body([("Content-Encoding", coding)], b"this is not compressed at all")
    assert data == b"this is not compressed at all"
    assert "not decoded" in notes[0]
    assert decode_body([("Content-Encoding", coding)], b"")[0] == b""


def test_decode_body_truncated_gzip_returns_partial_output():
    payload = bytes(range(256)) * 400
    wire = gzip.compress(payload, mtime=0)
    data, notes = decode_body([("Content-Encoding", "gzip")], wire[: len(wire) // 2])
    assert 0 < len(data) < len(payload)
    assert payload.startswith(data)
    assert "truncated" in notes[0]


def test_decode_body_malformed_chunked_is_reported_not_raised():
    data, notes = decode_body([("Transfer-Encoding", "chunked")], b"zz\r\nnope")
    assert data == b"zz\r\nnope"
    assert "not decoded" in notes[0]


def test_decode_body_already_dechunked_capture_is_still_decompressed():
    wire = gzip.compress(b"stored without chunk framing", mtime=0)
    data, notes = decode_body([("Transfer-Encoding", "chunked"), ("Content-Encoding", "gzip")], wire)
    assert data == b"stored without chunk framing"
    assert "used as received" in notes[0] and "decoded" in notes[1]


def test_decompression_bomb_output_cap():
    bomb = gzip.compress(b"\x00" * (8 * 1024 * 1024), mtime=0)
    assert len(bomb) < 20_000
    started = time.perf_counter()
    data, notes = decode_body([("Content-Encoding", "gzip")], bomb, max_output=100_000, max_ratio=10_000)
    assert time.perf_counter() - started < 2.0
    assert len(data) == 100_000
    assert "output cap of 100000 bytes" in notes[0]


def test_decompression_bomb_ratio_cap():
    bomb = zlib.compress(b"\x00" * (8 * 1024 * 1024), 9)
    data, notes = decode_body([("Content-Encoding", "deflate")], bomb, max_ratio=50)
    assert len(data) == 1024 * 1024  # floor below which the ratio is not applied
    assert "ratio cap of 50:1" in notes[0]


def test_default_caps_stop_a_large_bomb():
    bomb = gzip.compress(b"\x00" * (48 * 1024 * 1024), mtime=0)
    data, notes = decode_body([("Content-Encoding", "gzip")], bomb)
    assert len(data) <= hr.MAX_DECODED_BYTES
    assert len(data) < 48 * 1024 * 1024
    assert "cap" in notes[0]


def test_nested_bomb_is_bounded_per_layer():
    inner = gzip.compress(b"\x00" * (4 * 1024 * 1024), mtime=0)
    outer = gzip.compress(inner, mtime=0)
    data, notes = decode_body([("Content-Encoding", "gzip, gzip")], outer, max_output=200_000)
    assert len(data) <= 200_000
    assert any("cap" in note for note in notes)


def test_decode_body_rejects_too_many_codings_and_bad_arguments():
    data, notes = decode_body([("Content-Encoding", ", ".join(["gzip"] * 9))], b"abc")
    assert data == b"abc" and "not decoded" in notes[0]
    with pytest.raises(HttpRawError):
        decode_body([], b"abc", max_output=0)
    with pytest.raises(HttpRawError):
        decode_body([], 12345)


def test_small_high_ratio_body_is_decoded_fully():
    wire = gzip.compress(b"a" * 100_000, mtime=0)
    assert len(wire) * hr.MAX_DECOMPRESSION_RATIO < 100_000
    data, notes = decode_body([("Content-Encoding", "gzip")], wire)
    assert data == b"a" * 100_000
    assert "decoded" in notes[0]


# ----------------------------------------------------------------- charset and text

def test_text_uses_declared_charset():
    resp = parse_response(b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=ISO-8859-1\r\n\r\ncaf\xe9")
    assert resp.text() == "café"
    quoted = parse_response(b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=\"windows-1252\"\r\n\r\n\x80")
    assert quoted.text() == "€"


def test_text_defaults_to_utf8_then_latin1():
    utf8 = parse_response(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + "é中".encode("utf-8"))
    assert utf8.text() == "é中"
    binary = parse_response(b"HTTP/1.1 200 OK\r\n\r\n\xfe\x00bad\xe9")
    assert binary.text() == "þ\x00badé"


def test_text_with_declared_charset_replaces_invalid_bytes():
    resp = parse_response(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nok\xff")
    assert resp.text() == "ok�"


@pytest.mark.parametrize("label", [
    "no-such-charset", "zlib", "hex", "rot13", "base64", "unicode_escape", "undefined", "idna",
    "../../etc/passwd", "a" * 500, "utf-8\r\nX: y", "",
], ids=["unknown", "zlib", "hex", "rot13", "base64", "unicode-escape", "undefined", "idna",
        "path", "long", "crlf", "empty"])
def test_hostile_or_unknown_charset_labels_fall_back_safely(label):
    headers = [("Content-Type", f"text/plain; charset={label}")]
    assert detect_charset(headers) == "utf_8"
    assert hr.body_text(headers, b"plain \\x41 text") == "plain \\x41 text"


def test_detect_charset_values_and_bom():
    assert detect_charset([("Content-Type", "text/html; charset=UTF-8")]) == "utf_8"
    assert detect_charset([("Content-Type", "text/html;charset=Shift_JIS")]) == "shift_jis"
    assert detect_charset([]) == "utf_8"
    assert detect_charset([("Content-Type", "text/html; charset=latin1")], b"\xef\xbb\xbfhi") == "utf_8_sig"
    assert hr.body_text([], b"\xef\xbb\xbfhi") == "hi"
    assert hr.body_text([], "hi".encode("utf-16")) == "hi"


def test_text_decodes_transfer_and_content_codings_first():
    body = encode_chunked(gzip.compress("grüße".encode("utf-8"), mtime=0), 8)
    resp = parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n" + body)
    assert resp.text() == "grüße"
    assert resp.text(decode=False).startswith("14\r\n") or resp.text(decode=False)[0] in "0123456789abcdef"
    assert resp.decoded_body()[0] == "grüße".encode("utf-8")


def test_parse_content_type():
    assert hr.parse_content_type("Text/HTML; Charset=utf-8; x=\"a;b\"") == ("text/html", {"charset": "utf-8", "x": "a;b"})
    assert hr.parse_content_type(None) == ("", {})
    assert hr.parse_content_type("multipart/form-data; boundary=\"a\\\"b\"")[1]["boundary"] == "a\"b"
    assert hr.parse_content_type(";;;=;") == ("", {})


# ----------------------------------------------------------------- multipart

MULTIPART_BODY = (
    b"--XBOUND\r\n"
    b"Content-Disposition: form-data; name=\"field1\"\r\n"
    b"\r\n"
    b"value one\r\n"
    b"--XBOUND\r\n"
    b"Content-Disposition: form-data; name=\"upload\"; filename=\"report.pdf\"\r\n"
    b"Content-Type: application/pdf\r\n"
    b"\r\n"
    b"%PDF-1.7\r\n\x00\x01binary\r\n"
    b"--XBOUND--\r\n"
)
MULTIPART_TYPE = "multipart/form-data; boundary=XBOUND"


def test_parse_multipart_parts():
    form = parse_multipart(MULTIPART_BODY, MULTIPART_TYPE)
    assert form.closed is True and form.notes == [] and form.boundary == "XBOUND"
    first, second = form.parts
    assert (first.name, first.filename, first.content_type, first.body) == ("field1", None, "", b"value one")
    assert (second.name, second.filename, second.content_type) == ("upload", "report.pdf", "application/pdf")
    assert second.body == b"%PDF-1.7\r\n\x00\x01binary"
    assert second.size == len(second.body) and second.truncated is False
    assert form.to_dict()["parts"][1] == {
        "name": "upload", "filename": "report.pdf", "content_type": "application/pdf",
        "size": 18, "truncated": False,
    }


def test_parse_multipart_caps_part_bodies():
    body, ctype = build_multipart([("big", b"z" * 5000, "big.bin", "application/octet-stream"), ("small", "ok")])
    form = parse_multipart(body, ctype, max_part_body=100)
    assert form.parts[0].size == 5000 and len(form.parts[0].body) == 100 and form.parts[0].truncated is True
    assert form.parts[1].body == b"ok" and form.parts[1].truncated is False
    with pytest.raises(HttpRawError):
        build_multipart(form.parts)


def test_parse_multipart_part_count_cap():
    body, ctype = build_multipart([("f%d" % i, "v") for i in range(11)])
    with pytest.raises(HttpRawError, match="more than 10 parts"):
        parse_multipart(body, ctype, max_parts=10)
    assert len(parse_multipart(body, ctype, max_parts=11).parts) == 11


def test_parse_multipart_tolerates_preamble_lf_and_missing_close():
    body = (b"preamble text\n--B1\nContent-Disposition: form-data; name=\"a\"\n\nalpha\n--B1\n"
            b"Content-Disposition: form-data; name=\"b\"\n\nbeta without close")
    form = parse_multipart(body, "multipart/form-data; boundary=B1")
    assert [(p.name, p.body) for p in form.parts] == [("a", b"alpha"), ("b", b"beta without close")]
    assert form.closed is False
    text = " | ".join(form.notes)
    assert "preamble" in text and "closing delimiter is missing" in text and "bare LF" in text


def test_parse_multipart_boundary_lookalike_inside_part_is_content():
    body = (b"--AB\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n"
            b"line\r\n--ABC not a delimiter\r\nmore\r\n--AB--\r\n")
    form = parse_multipart(body, "multipart/form-data; boundary=AB")
    assert len(form.parts) == 1
    assert form.parts[0].body == b"line\r\n--ABC not a delimiter\r\nmore"


def test_parse_multipart_empty_parts_and_epilogue():
    body = b"--Q\r\n--Q\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\n\r\n--Q--\r\ntrailing junk"
    form = parse_multipart(body, "multipart/form-data; boundary=Q")
    assert len(form.parts) == 2
    assert form.parts[0].name is None and form.parts[0].size == 0
    assert (form.parts[1].name, form.parts[1].body) == ("x", b"")
    assert any("follow the closing delimiter" in note for note in form.notes)


def test_parse_multipart_filename_variants_are_data_only():
    body = (
        b"--Z\r\nContent-Disposition: form-data; name=\"f\"; filename=\"..\\..\\etc\\passwd\"\r\n\r\n1\r\n"
        b"--Z\r\nContent-Disposition: form-data; name=\"g\"; filename=\"a\\\"b.txt\"\r\n\r\n2\r\n"
        b"--Z\r\nContent-Disposition: form-data; name=\"h\"; filename*=UTF-8''%e2%82%ac%20rates.txt\r\n\r\n3\r\n"
        b"--Z\r\nContent-Disposition: form-data; name=\"n\xc3\xa9\"; filename=\"\xc3\xbc.txt\"\r\n\r\n4\r\n"
        b"--Z--\r\n"
    )
    names = [(p.name, p.filename) for p in parse_multipart(body, "multipart/form-data; boundary=Z").parts]
    assert names == [
        ("f", "..\\..\\etc\\passwd"),
        ("g", "a\"b.txt"),
        ("h", "€ rates.txt"),
        ("né", "ü.txt"),
    ]


@pytest.mark.parametrize("body,ctype", [
    (MULTIPART_BODY, "application/json"),
    (MULTIPART_BODY, "multipart/form-data"),
    (MULTIPART_BODY, "multipart/form-data; boundary="),
    (MULTIPART_BODY, "multipart/form-data; boundary=OTHER"),
    (MULTIPART_BODY, "multipart/form-data; boundary=" + "b" * 300),
    (b"", MULTIPART_TYPE),
    (b"--XBOUND\r\n" + b"H: v\r\n" * 100 + b"\r\nbody\r\n--XBOUND--\r\n", MULTIPART_TYPE),
], ids=["not-multipart", "no-boundary", "empty-boundary", "absent-boundary", "long-boundary", "empty-body",
        "too-many-part-headers"])
def test_parse_multipart_documented_errors(body, ctype):
    with pytest.raises(HttpRawError):
        parse_multipart(body, ctype)


def test_parse_multipart_body_ending_at_open_delimiter():
    form = parse_multipart(b"--XBOUND\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--XBOUND",
                           MULTIPART_TYPE)
    assert [p.body for p in form.parts] == [b"1"]
    assert form.closed is False


def test_build_multipart_layout_and_round_trip():
    parts = [("title", "café"), ("file", b"\x00\x01\x02", "a \"b\".bin", "application/octet-stream")]
    body, ctype = build_multipart(parts, boundary="BOUND42")
    assert ctype == "multipart/form-data; boundary=BOUND42"
    assert body.startswith(b"--BOUND42\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\ncaf\xc3\xa9\r\n")
    assert b"filename=\"a %22b%22.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n\x00\x01\x02\r\n" in body
    assert body.endswith(b"--BOUND42--\r\n")
    form = parse_multipart(body, ctype)
    assert [(p.name, p.body) for p in form.parts] == [("title", "café".encode("utf-8")), ("file", b"\x00\x01\x02")]
    rebuilt, _ = build_multipart(form.parts, boundary="BOUND42")
    assert rebuilt == body


def test_build_multipart_default_boundary_is_deterministic_and_content_free():
    parts = [("a", "1"), ("b", b"--RavenFormBoundary inside the value")]
    first = build_multipart(parts)
    second = build_multipart(parts)
    assert first == second
    boundary = hr.parse_content_type(first[1])[1]["boundary"]
    assert first[0].count(b"--" + boundary.encode()) == 3
    assert build_multipart([("a", "2")])[1] != first[1]


@pytest.mark.parametrize("parts,boundary", [
    ([("a\r\nX-Injected: 1", "v")], None),
    ([("a", "v", "f\nname")], None),
    ([("a", "v", "f", "text/plain\r\nX: y")], None),
    ([("a", "contains --CLASH here")], "CLASH"),
    ([("a", "v")], "bad\r\nboundary"),
    ([("a", "v")], ""),
    ([("a", "v")], "x" * 71),
    ([("only-name",)], None),
    ("not-a-list", None),
    ([("a", 12345)], None),
])
def test_build_multipart_rejects_injection_and_bad_input(parts, boundary):
    with pytest.raises(HttpRawError):
        build_multipart(parts, boundary=boundary)


def test_multipart_part_defaults():
    part = MultipartPart(name="n", body="text")
    assert part.body == b"text" and part.size == 4 and part.truncated is False
    assert part.to_dict() == {"name": "n", "filename": None, "content_type": "", "size": 4, "truncated": False}


# ----------------------------------------------------------------- urlencoded

def test_parse_urlencoded_preserves_order_and_duplicates():
    pairs = parse_urlencoded(b"b=2&a=1&b=3&empty=&flag&sp=a+b%20c&u=%C3%A9&pct=100%25&bad=%zz%4")
    assert pairs == [
        ("b", "2"), ("a", "1"), ("b", "3"), ("empty", ""), ("flag", ""),
        ("sp", "a b c"), ("u", "é"), ("pct", "100%"), ("bad", "%zz%4"),
    ]


def test_parse_urlencoded_edge_cases():
    assert parse_urlencoded(b"") == []
    assert parse_urlencoded("&&a=1&&") == [("a", "1")]
    assert parse_urlencoded("a=b=c&=v") == [("a", "b=c"), ("", "v")]
    assert parse_urlencoded(b"x=%E9", charset="latin-1") == [("x", "é")]
    assert parse_urlencoded(b"x=%E9") == [("x", "�")]
    assert parse_urlencoded("ké=v") == [("ké", "v")]


def test_parse_urlencoded_caps_and_bad_charset():
    with pytest.raises(HttpRawError, match="more than 3 fields"):
        parse_urlencoded(b"a=1&b=2&c=3&d=4", max_pairs=3)
    assert len(parse_urlencoded(b"a=1&b=2&c=3", max_pairs=3)) == 3
    with pytest.raises(HttpRawError):
        parse_urlencoded(b"a=1", charset="rot13")
    with pytest.raises(HttpRawError):
        build_urlencoded([("a", "1")], charset="nope")


def test_build_urlencoded_round_trip():
    pairs = [("b", "2"), ("a", "x y&z=w"), ("b", "é+%"), ("", ""), ("n", "line\r\nbreak")]
    body = build_urlencoded(pairs)
    assert body == b"b=2&a=x+y%26z%3Dw&b=%C3%A9%2B%25&=&n=line%0D%0Abreak"
    assert parse_urlencoded(body) == pairs


def test_build_urlencoded_accepts_mapping_bytes_and_other_scalars():
    assert build_urlencoded({"a": 1, "b": None, "c": b"\xff"}) == b"a=1&b=&c=%FF"
    with pytest.raises(HttpRawError):
        build_urlencoded([("only-one",)])
    with pytest.raises(HttpRawError):
        build_urlencoded(5)


# ----------------------------------------------------------------- diff_requests

def test_diff_identical_requests():
    diff = diff_requests(parse_request(BASIC_REQUEST), parse_request(BASIC_REQUEST))
    assert diff["identical"] is True
    assert diff["method"] is None and diff["target"] is None and diff["http_version"] is None
    assert diff["headers"] == {"added": [], "removed": [], "changed": [], "reordered": False}
    assert diff["body"]["equal"] is True and diff["body"]["first_difference"] is None


def test_diff_reports_method_target_header_and_body_changes():
    a = parse_request(BASIC_REQUEST)
    b = parse_request(BASIC_REQUEST)
    b.method = "PUT"
    b.target = "/login?next=%2Fadmin"
    b.replace_header("user-agent", "other")
    b.remove_header("Content-Type")
    b.headers.append(("X-New", "1"))
    b.body = b"a=1&b=TWO!"
    diff = diff_requests(a, b)
    assert diff["identical"] is False
    assert diff["method"] == {"a": "POST", "b": "PUT"}
    assert diff["target"] == {"a": "/login?next=%2Fhome", "b": "/login?next=%2Fadmin"}
    assert diff["headers"]["added"] == [{"name": "X-New", "values": ["1"]}]
    assert diff["headers"]["removed"] == [{"name": "Content-Type", "values": ["application/x-www-form-urlencoded"]}]
    assert diff["headers"]["changed"] == [{"name": "User-Agent", "a": ["raven-tests"], "b": ["other"]}]
    assert diff["body"]["equal"] is False
    assert (diff["body"]["a_size"], diff["body"]["b_size"], diff["body"]["first_difference"]) == (9, 10, 6)


def test_diff_header_names_are_case_insensitive_and_order_is_reported():
    a = RawRequest("GET", "/", headers=[("Host", "a.test"), ("Accept", "*/*"), ("X-A", "1"), ("X-A", "2")])
    b = RawRequest("GET", "/", headers=[("accept", "*/*"), ("HOST", "a.test"), ("x-a", "1"), ("x-a", "2")])
    diff = diff_requests(a, b)
    assert diff["headers"]["changed"] == [] and diff["headers"]["added"] == [] and diff["headers"]["removed"] == []
    assert diff["headers"]["reordered"] is True
    assert diff["identical"] is False
    c = RawRequest("GET", "/", headers=[("Host", "a.test"), ("Accept", "*/*"), ("X-A", "2"), ("X-A", "1")])
    assert diff_requests(a, c)["headers"]["changed"] == [{"name": "X-A", "a": ["1", "2"], "b": ["2", "1"]}]


def test_diff_redacts_sensitive_values_by_default():
    a = secret_request()
    b = secret_request()
    other = "tok" + "en" + "Q7" * 14
    b.replace_header("Authorization", "Bearer " + other)
    b.target = "/api?api_key=" + other + "&page=3"
    dumped = json.dumps(diff_requests(a, b))
    for secret in (BEARER, other, API_KEY, COOKIE, PASSWORD):
        assert secret not in dumped
    assert "page=3" in dumped
    changed = diff_requests(a, b)["headers"]["changed"]
    assert [entry["name"] for entry in changed] == ["Authorization"]
    raw = json.dumps(diff_requests(a, b, redact=False))
    assert BEARER in raw and other in raw


def test_diff_body_first_difference_offsets():
    base = RawRequest("POST", "/", body=b"a" * 10_000)
    assert diff_requests(base, RawRequest("POST", "/", body=b"a" * 9_999 + b"b"))["body"]["first_difference"] == 9_999
    assert diff_requests(base, RawRequest("POST", "/", body=b"a" * 5_000))["body"]["first_difference"] == 5_000
    assert diff_requests(base, RawRequest("POST", "/", body=b"b" + b"a" * 9_999))["body"]["first_difference"] == 0


# ----------------------------------------------------------------- determinism, purity, performance

def test_output_is_deterministic():
    raw = (b"POST /x?token=abc HTTP/1.1\nHost: a.test\r\nContent-Length: 1\r\nContent-Length: 2\r\n"
           b"Transfer-Encoding : xchunked\r\nCookie: a=b\r\n fold\r\n\r\nabc")
    first = parse_request(raw)
    second = parse_request(raw)
    assert first == second
    assert json.dumps(first.to_dict(include_body=True), sort_keys=True) == json.dumps(
        second.to_dict(include_body=True), sort_keys=True)
    assert first.anomaly_kinds == tuple(sorted(first.anomaly_kinds))
    assert json.dumps(diff_requests(first, second), sort_keys=True) == json.dumps(
        diff_requests(second, first), sort_keys=True)


def test_to_dict_is_json_serialisable_for_binary_messages():
    req = parse_request(b"POST /\xff HTTP/1.1\r\nHost: a.test\r\nX-Bin: \xfe\xff\r\nContent-Length: 4\r\n\r\n\x00\xff\x10\x80")
    json.dumps(req.to_dict(include_body=True))
    resp = parse_response(b"HTTP/1.1 200 \xe9\r\nX: \xff\r\n\r\n\x00\x01")
    json.dumps(resp.to_dict(include_body=True))


def test_to_dict_body_text_is_capped():
    req = RawRequest("POST", "/", headers=[("Content-Type", "text/plain")], body=b"a" * 200_000)
    data = req.to_dict(include_body=True)
    assert len(data["body_text"]) == 65_536 and data["body_truncated"] is True
    assert data["body_size"] == 200_000


def test_module_has_no_network_process_or_file_access():
    with open(hr.__file__, encoding="utf-8") as handle:
        source = handle.read()
    for needle in ("import socket", "import subprocess", "import os", "urlopen", "open(", "eval(", "exec(", "pickle"):
        assert needle not in source
    assert sorted(hr.__all__) == sorted(set(hr.__all__))
    assert all(hasattr(hr, name) for name in hr.__all__)


HOSTILE_MESSAGES = {
    "one-endless-line": b"GET / HTTP/1.1\r\n" + b"A" * 1_000_000,
    "many-headers": b"GET / HTTP/1.1\r\n" + b"a: b\r\n" * 170_000,
    "many-folds": b"GET / HTTP/1.1\r\nHost: a.test\r\nX: 1\r\n" + b" f\r\n" * 250_000 + b"\r\n",
    "bare-cr-flood": b"GET / HTTP/1.1\r\nHost: a.test\r\n" + b"\r" * 1_000_000,
    "padded-request-line": b"GET /" + b" " * 1_000_000 + b"HTTP/1.1\r\n\r\n",
    "only-newlines": b"\n" * 1_000_000,
    "only-colons": b":" * 1_000_000,
    "tiny-chunks": b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n" + b"1\r\na\r\n" * 160_000,
    "huge-content-length": (b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: " + b"9" * 60_000
                            + b"\r\n\r\n" + b"x" * 900_000),
    "many-codings": (b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: " + b"chunked," * 7_000
                     + b"\r\n\r\n" + b"0" * 900_000),
}


@pytest.mark.parametrize("case", sorted(HOSTILE_MESSAGES))
def test_one_megabyte_hostile_messages_finish_quickly(case):
    raw = HOSTILE_MESSAGES[case]
    assert len(raw) >= 900_000
    started = time.perf_counter()
    try:
        message = parse_request(raw)
    except HttpRawError:
        message = None
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0
    if message is not None:
        assert len(message.anomalies) <= 64
        json.dumps(message.to_dict())


def test_one_megabyte_hostile_bodies_finish_quickly():
    started = time.perf_counter()
    hostile_multipart = b"--B\r\n" + b"\r\n--Bx" * 150_000 + b"\r\n--B--\r\n"
    form = parse_multipart(hostile_multipart, "multipart/form-data; boundary=B")
    assert len(form.parts) == 1
    with pytest.raises(HttpRawError):
        parse_multipart(b"--B\r\n" * 200_000, "multipart/form-data; boundary=B")
    with pytest.raises(HttpRawError):
        parse_urlencoded(b"&a=%" * 250_000)
    assert len(parse_urlencoded(b"%" * 1_000_000)[0][0]) == 1_000_000
    hr.parse_content_type("text/plain" + "; a=\"" * 300_000)
    decode_body([("Content-Encoding", "gzip, " * 3 + "gzip")], b"\x1f\x8b" * 500_000)
    with pytest.raises(HttpRawError):
        decode_chunked(b"1;" + b"x=y;" * 250_000)
    hr.body_text([("Content-Type", "text/html; charset=utf-7")], b"+" * 1_000_000)
    assert time.perf_counter() - started < 2.0
