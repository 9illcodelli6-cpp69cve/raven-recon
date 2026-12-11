"""Decoder backend: codec registry, chains, detection, smart decode, hash identification."""
import base64
import gzip
import hashlib
import hmac
import json
import time
import zlib

import pytest

from raven.reqlab import encoders
from raven.reqlab.encoders import (
    CODECS,
    ChainResult,
    Codec,
    CodecError,
    Guess,
    MAX_CHAIN_STEPS,
    MAX_INPUT,
    MAX_LAYERS,
    MAX_OUTPUT,
    apply,
    chain,
    detect,
    identify_hash,
    list_codecs,
    smart_decode,
    to_bytes,
    to_text,
)


# --- helpers ---------------------------------------------------------------

# Built from pieces so the file never contains a credential-shaped literal.
FAKE_KEY = "sk_" "live_" + "a1B2" * 6
TEXT_SAMPLES = ["hello world", "h\u00e9llo w\u00f6rld \u2713 \U0001F600", "", "a", "<b>'x' & \"y\"</b>", "tab\there\nline"]
BINARY_SAMPLE = bytes(range(256))
# Reversible codecs that accept arbitrary bytes and restore them exactly.
BYTE_CODECS = [
    "url_component", "url_full", "url_all", "url_form", "url_double",
    "base64", "base64_nopad", "base64url", "base64url_nopad", "base32", "base32hex",
    "base58", "base85", "ascii85", "hex", "hex_0x", "hex_escaped", "hex_spaced",
    "hex_colon", "hex_c_array", "binary", "octal", "decimal", "gzip", "zlib",
    "deflate", "quoted_printable", "rot13", "rot47",
]
# Reversible codecs that work on text.
TEXT_CODECS = [
    "html_named", "html_decimal", "html_hex", "js_unicode", "js_codepoint", "js_hex",
    "js_octal", "json_string", "codepoints", "utf16le", "utf16be", "utf7",
]


def b64u(value):
    if isinstance(value, (dict, list)):
        value = json.dumps(value, separators=(",", ":")).encode("utf-8")
    elif isinstance(value, str):
        value = value.encode("utf-8")
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def make_jwt(header=None, payload=None, signature="c2lnbmF0dXJl"):
    header = {"alg": "HS256", "typ": "JWT"} if header is None else header
    payload = {"sub": "42", "admin": False} if payload is None else payload
    return ".".join((b64u(header), b64u(payload), signature))


def kinds(value, minimum=0.0):
    return [guess.kind for guess in detect(value) if guess.confidence >= minimum]


def confidence(value, kind):
    for guess in detect(value):
        if guess.kind == kind:
            return guess.confidence
    return 0.0


# --- registry --------------------------------------------------------------

def test_registry_has_at_least_forty_well_formed_codecs():
    assert len(CODECS) >= 40
    for codec_id, codec in CODECS.items():
        assert isinstance(codec, Codec) and codec.id == codec_id
        assert codec.title and codec.category and codec.description
        assert callable(codec.encode)
        assert codec.decode is None or callable(codec.decode)
        assert codec.reversible is (codec.decode is not None)


def test_registry_covers_every_requested_family():
    wanted = set(BYTE_CODECS) | set(TEXT_CODECS) | {
        "nfc", "nfd", "nfkc", "nfkd", "punycode", "idna", "upper", "lower", "swapcase",
        "title", "reverse", "jwt", "epoch_seconds", "epoch_millis", "query_to_json",
        "json_to_query", "json_pretty", "json_minify", "md5", "sha1", "sha256", "sha512",
        "crc32", "hmac", "stats",
    }
    assert wanted <= set(CODECS)


def test_codec_to_dict_is_json_serialisable_and_one_way_is_flagged():
    listing = [codec.to_dict() for codec in list_codecs()]
    assert json.loads(json.dumps(listing)) == listing
    by_id = {entry["id"]: entry for entry in listing}
    assert by_id["sha256"]["reversible"] is False
    assert by_id["base64"]["reversible"] is True
    assert by_id["hmac"]["params"] == ["key", "algorithm"]
    assert [codec.id for codec in list_codecs("hash")] == ["md5", "sha1", "sha256", "sha512", "crc32", "hmac"]


# --- round trips -----------------------------------------------------------

@pytest.mark.parametrize("codec_id", BYTE_CODECS + TEXT_CODECS)
def test_text_round_trips_through_every_reversible_codec(codec_id):
    for sample in TEXT_SAMPLES:
        encoded = apply(codec_id, sample)
        assert apply(codec_id, encoded, direction="decode") == sample


@pytest.mark.parametrize("codec_id", BYTE_CODECS)
def test_arbitrary_bytes_round_trip_through_byte_codecs(codec_id):
    encoded = apply(codec_id, BINARY_SAMPLE)
    assert apply(codec_id, encoded, direction="decode") == BINARY_SAMPLE


def test_result_is_text_when_utf8_and_bytes_otherwise():
    assert apply("hex", "68690a", direction="decode") == "hi\n"
    assert apply("hex", "fffe", direction="decode") == b"\xff\xfe"
    assert isinstance(apply("gzip", "hello"), bytes)
    assert to_bytes("h\u00e9") == b"h\xc3\xa9" and to_text(b"h\xc3\xa9\xff") == "h\u00e9\ufffd"


# --- URL -------------------------------------------------------------------

def test_url_variants_encode_as_documented():
    value = "a b/c?d=\u00e9&e~f"
    assert apply("url_component", value) == "a%20b%2Fc%3Fd%3D%C3%A9%26e~f"
    assert apply("url_full", "http://x/a b?q=\u00e9&r=1#f") == "http://x/a%20b?q=%C3%A9&r=1#f"
    assert apply("url_all", "a b") == "%61%20%62"
    assert apply("url_form", "a b+c") == "a+b%2Bc"
    assert apply("url_double", "a/b") == "a%252Fb"


def test_url_decode_is_tolerant_and_form_variant_maps_plus_to_space():
    assert apply("url_component", "100%zz%41%", direction="decode") == "100%zzA%"
    assert apply("url_component", "a+b%20c", direction="decode") == "a+b c"
    assert apply("url_form", "a+b%2Bc", direction="decode") == "a b+c"
    assert apply("url_double", "a%252Fb", direction="decode") == "a/b"
    assert apply("url_component", "%ff%fe", direction="decode") == b"\xff\xfe"


# --- HTML ------------------------------------------------------------------

def test_html_entity_forms():
    assert apply("html_named", "<a href='x'>\u00e9 & \u00a9</a>") == (
        "&lt;a href=&#x27;x&#x27;&gt;&eacute; &amp; &copy;&lt;/a&gt;")
    assert apply("html_decimal", "<\u00e9") == "&#60;&#233;"
    assert apply("html_hex", "<\u00e9") == "&#x3C;&#xE9;"


def test_html_decode_tolerates_missing_semicolons_and_peels_one_layer_only():
    assert apply("html_named", "&lt&#60&#x3c;&LT;", direction="decode") == "<<<<"
    assert apply("html_named", "&amp;lt;", direction="decode") == "&lt;"
    assert apply("html_named", "AT&T &unknown; &", direction="decode") == "AT&T &unknown; &"


def test_html_decode_survives_absurd_numeric_references():
    hostile = "x&#" + "9" * 6000 + ";y&#x" + "f" * 6000 + ";z&amp;"
    decoded = apply("html_named", hostile, direction="decode")
    assert decoded.startswith("x") and decoded.endswith("z&")
    assert "&amp;" not in decoded


# --- Base-N ----------------------------------------------------------------

def test_base64_variants_and_tolerant_decode():
    raw = b"\xfb\xff\xfe?"
    assert apply("base64", raw) == "+//+Pw=="
    assert apply("base64_nopad", raw) == "+//+Pw"
    assert apply("base64url", raw) == "-__-Pw=="
    assert apply("base64url_nopad", raw) == "-__-Pw"
    for spelling in ("+//+Pw==", "+//+Pw", "-__-Pw", " -__-\nPw= ="):
        assert apply("base64", spelling, direction="decode") == raw


@pytest.mark.parametrize("bad", ["a", "abc$", "ab=cd", "h\u00e9llo", "a" * 5])
def test_base64_rejects_invalid_input_cleanly(bad):
    with pytest.raises(CodecError):
        apply("base64", bad, direction="decode")


def test_base32_decode_ignores_case_and_missing_padding():
    assert apply("base32", "hello") == "NBSWY3DP"
    assert apply("base32", "Hello world") == "JBSWY3DPEB3W64TMMQ======"
    assert apply("base32", "jbswy3dpeb3w64tmmq", direction="decode") == "Hello world"
    assert apply("base32hex", "hello") == "D1IMOR3F"
    with pytest.raises(CodecError):
        apply("base32", "JBSWY3D1", direction="decode")
    with pytest.raises(CodecError):
        apply("base32", "ABC", direction="decode")


def test_base58_vectors_leading_zeros_and_limits():
    assert apply("base58", "hello world") == "StV1DL6CwTryKyV"
    assert apply("base58", b"\x00\x00ab") == "118Qq"
    assert apply("base58", "118Qq", direction="decode") == "\x00\x00ab"
    with pytest.raises(CodecError):
        apply("base58", "0OIl", direction="decode")
    with pytest.raises(CodecError) as info:
        apply("base58", b"\x01" * 9000)
    assert "limited" in str(info.value)


def test_base85_and_ascii85_including_adobe_frame():
    assert apply("base85", "hello") == base64.b85encode(b"hello").decode()
    assert apply("ascii85", "hello") == "BOu!rDZ"
    assert apply("ascii85", "hello", adobe=True) == "<~BOu!rDZ~>"
    assert apply("ascii85", "<~BOu!rDZ~>", direction="decode") == "hello"
    with pytest.raises(CodecError):
        apply("base85", "\u00e9\u00e9\u00e9\u00e9\u00e9", direction="decode")


# --- hex / binary / octal --------------------------------------------------

def test_hex_spellings():
    assert apply("hex", "hi!") == "686921"
    assert apply("hex", "\xff", upper=True) == "C3BF"
    assert apply("hex_0x", "hi!") == "0x686921"
    assert apply("hex_escaped", "hi!") == "\\x68\\x69\\x21"
    assert apply("hex_spaced", "hi!") == "68 69 21"
    assert apply("hex_colon", "hi!") == "68:69:21"
    assert apply("hex_c_array", "hi!") == "0x68, 0x69, 0x21"
    assert apply("hex_0x", "") == "" and apply("hex_escaped", "") == ""


@pytest.mark.parametrize("spelling", [
    "686921", "0x686921", "0X686921", "\\x68\\x69\\x21", "68 69 21", "68:69:21",
    "68-69-21", "0x68, 0x69, 0x21", " 68\n69\t21 ",
])
def test_any_hex_decoder_accepts_every_spelling(spelling):
    assert apply("hex", spelling, direction="decode") == "hi!"
    assert apply("hex_colon", spelling, direction="decode") == "hi!"


@pytest.mark.parametrize("bad", ["abc", "zz", "68 6", "0x", "6g"])
def test_hex_rejects_invalid_input(bad):
    if bad == "0x":
        assert apply("hex", bad, direction="decode") == ""
        return
    with pytest.raises(CodecError):
        apply("hex", bad, direction="decode")


def test_binary_octal_decimal_strings():
    assert apply("binary", "hi") == "01101000 01101001"
    assert apply("binary", "0110100001101001", direction="decode") == "hi"
    assert apply("octal", "hi") == "150 151"
    assert apply("octal", "150151", direction="decode") == "hi"
    assert apply("decimal", "hi") == "104 105"
    assert apply("decimal", "104, 105", direction="decode") == "hi"
    for codec_id, bad in (("binary", "0110100"), ("binary", "01101002"), ("octal", "400"),
                          ("octal", "18"), ("decimal", "256"), ("decimal", "1234"), ("decimal", "1 x")):
        with pytest.raises(CodecError):
            apply(codec_id, bad, direction="decode")


# --- JavaScript / JSON escapes ---------------------------------------------

def test_javascript_escape_spellings():
    value = "h\u00e9\U0001F600"
    assert apply("js_unicode", value) == "\\u0068\\u00e9\\ud83d\\ude00"
    assert apply("js_codepoint", value) == "\\u{68}\\u{e9}\\u{1f600}"
    assert apply("js_hex", value) == "\\x68\\xe9\\ud83d\\ude00"
    assert apply("js_octal", "h\u00e9") == "\\150\\351"


def test_javascript_decode_handles_every_form_and_malformed_escapes():
    mixed = "\\u0041\\u{1F600}\\x42\\103\\n\\t\\\\\\q\\0"
    assert apply("js_unicode", mixed, direction="decode") == "A\U0001F600BC\n\t\\q\x00"
    assert apply("js_unicode", "\\ud83d\\ude00", direction="decode") == "\U0001F600"
    assert apply("js_unicode", "a\\ud83dz", direction="decode") == "a\ufffdz"
    assert apply("js_unicode", "\\u12 \\xZ \\u{110000} \\", direction="decode") == "\\u12 \\xZ \\u{110000} \\"


def test_json_string_escaping():
    assert apply("json_string", 'a"b\n\u00e9') == '"a\\"b\\n\\u00e9"'
    assert apply("json_string", "\u00e9", ensure_ascii=False) == '"\u00e9"'
    assert apply("json_string", "a\\u0041\\n", direction="decode") == "aA\n"
    with pytest.raises(CodecError):
        apply("json_string", 'bad " quote', direction="decode")


# --- Unicode ---------------------------------------------------------------

def test_unicode_normalisation_forms_are_one_way():
    assert apply("nfc", "e\u0301") == "\u00e9"
    assert apply("nfd", "\u00e9") == "e\u0301"
    assert apply("nfkc", "\ufb01 \uff21") == "fi A"
    assert apply("nfkd", "\u00e9\ufb01") == "e\u0301fi"
    with pytest.raises(CodecError) as info:
        apply("nfc", "x", direction="decode")
    assert "one-way" in str(info.value)


def test_code_point_listing_round_trip_and_validation():
    assert apply("codepoints", "h\u00e9\U0001F600") == "U+0068 U+00E9 U+1F600"
    assert apply("codepoints", "U+0068 0x69, \\u0021", direction="decode") == "hi!"
    for bad in ("U+110000", "U+D800", "U+ZZ", "4" * 40 + "z"):
        with pytest.raises(CodecError):
            apply("codepoints", bad, direction="decode")


def test_utf16_and_utf7_conversions():
    assert to_bytes(apply("utf16le", "hi")) == b"h\x00i\x00"
    assert to_bytes(apply("utf16be", "hi")) == b"\x00h\x00i"
    assert apply("utf16le", b"\xff\xfeh\x00\xe9\x00", direction="decode") == "h\u00e9"
    assert apply("utf16be", b"\xfe\xff\x00h", direction="decode") == "h"
    assert apply("utf7", "a+\u00e9") == "a+-+AOk-"
    assert apply("utf7", "+AOk-", direction="decode") == "\u00e9"
    with pytest.raises(CodecError):
        apply("utf16le", b"abc", direction="decode")


# --- compression -----------------------------------------------------------

def test_gzip_output_is_deterministic_and_standard():
    packed = apply("gzip", "hello hello hello")
    assert packed == apply("gzip", "hello hello hello")
    assert packed[:4] == b"\x1f\x8b\x08\x00" and packed[4:8] == b"\x00\x00\x00\x00" and packed[9] == 0xFF
    assert gzip.decompress(packed) == b"hello hello hello"
    assert apply("gzip", gzip.compress(b"abc") + gzip.compress(b"def"), direction="decode") == "abcdef"
    assert apply("zlib", zlib.compress(b"abc"), direction="decode") == "abc"
    raw = zlib.compressobj(9, zlib.DEFLATED, -15)
    assert apply("deflate", raw.compress(b"abc") + raw.flush(), direction="decode") == "abc"


@pytest.mark.parametrize("codec_id", ["gzip", "zlib", "deflate"])
def test_decompression_bomb_is_capped(codec_id):
    wbits = {"gzip": 31, "zlib": 15, "deflate": -15}[codec_id]
    packer = zlib.compressobj(9, zlib.DEFLATED, wbits)
    bomb = packer.compress(b"\x00" * (MAX_OUTPUT + 1_000_000)) + packer.flush()
    assert len(bomb) < 20_000
    started = time.perf_counter()
    with pytest.raises(CodecError) as info:
        apply(codec_id, bomb, direction="decode")
    assert "cap" in str(info.value)
    assert time.perf_counter() - started < 2.0


@pytest.mark.parametrize("payload", [b"", b"not compressed at all", b"\x1f\x8b\x08\x00", b"\x78\x9c\x01"])
def test_broken_compressed_streams_raise_codec_error(payload):
    for codec_id in ("gzip", "zlib", "deflate"):
        with pytest.raises(CodecError):
            apply(codec_id, payload, direction="decode")
    truncated = apply("gzip", "hello world " * 50)[:-12]
    with pytest.raises(CodecError):
        apply("gzip", truncated, direction="decode")


# --- MIME / names ----------------------------------------------------------

def test_quoted_printable_punycode_and_idna():
    assert apply("quoted_printable", "caf\u00e9 = ok") == "caf=C3=A9 =3D ok"
    assert apply("quoted_printable", "caf=C3=A9 =3D ok", direction="decode") == "caf\u00e9 = ok"
    assert apply("punycode", "m\u00fcnchen") == "mnchen-3ya"
    assert apply("punycode", "mnchen-3ya", direction="decode") == "m\u00fcnchen"
    assert apply("idna", "m\u00fcnchen.de") == "xn--mnchen-3ya.de"
    assert apply("idna", "xn--mnchen-3ya.de", direction="decode") == "m\u00fcnchen.de"
    for codec_id, bad in (("idna", "a" * 2000), ("punycode", "\u00e9" * 2000), ("idna", "a..b"), ("idna", "x" * 70 + ".de")):
        with pytest.raises(CodecError):
            apply(codec_id, bad)


# --- text transforms -------------------------------------------------------

def test_rotations_case_and_reverse():
    assert apply("rot13", "Hello, World!") == "Uryyb, Jbeyq!"
    assert apply("rot13", apply("rot13", "Hello")) == "Hello"
    assert apply("rot47", "Hello") == "w6==@" and apply("rot47", "w6==@", direction="decode") == "Hello"
    assert apply("upper", "stra\u00dfe") == "STRASSE"
    assert apply("lower", "ABC") == "abc" and apply("swapcase", "aBc") == "AbC"
    assert apply("title", "hello world") == "Hello World"
    assert apply("reverse", "ab\u00e9") == "\u00e9ba"
    assert apply("reverse", b"\xff\x00a") == b"a\x00\xff"
    with pytest.raises(CodecError):
        apply("upper", b"\xff\xfe")


# --- JWT -------------------------------------------------------------------

def test_jwt_is_split_pretty_printed_and_signature_left_alone():
    token = make_jwt()
    document = json.loads(apply("jwt", token, direction="decode"))
    assert document == {
        "header": {"alg": "HS256", "typ": "JWT"},
        "payload": {"sub": "42", "admin": False},
        "signature": "c2lnbmF0dXJl",
    }
    assert apply("jwt", "Bearer " + token, direction="decode") == apply("jwt", token, direction="decode")
    assert "\n  " in apply("jwt", token, direction="decode")


def test_jwt_rejoin_keeps_signature_and_never_signs():
    token = make_jwt()
    pretty = apply("jwt", token, direction="decode")
    assert apply("jwt", pretty) == token
    edited = json.loads(pretty)
    edited["payload"]["admin"] = True
    rejoined = apply("jwt", json.dumps(edited))
    assert rejoined.split(".")[2] == "c2lnbmF0dXJl"
    assert json.loads(apply("jwt", rejoined, direction="decode"))["payload"]["admin"] is True
    opaque = b64u({"alg": "none"}) + "." + b64u("not json") + "."
    document = json.loads(apply("jwt", opaque, direction="decode"))
    assert document["payload_text"] == "not json" and document["signature"] == ""
    assert apply("jwt", json.dumps(document)) == opaque


@pytest.mark.parametrize("bad", [
    "", "abc", "a.b", "a.b.c.d", "a.b.c.d.e", "!!!.e30.sig", b64u("plain") + ".e30.sig",
    b64u([1, 2]) + ".e30.sig", "." * 1000, b64u({"alg": "x"}) + ".e30.s!g",
])
def test_jwt_rejects_malformed_tokens(bad):
    with pytest.raises(CodecError):
        apply("jwt", bad, direction="decode")
    with pytest.raises(CodecError):
        apply("jwt", json.dumps({"payload": {}, "signature": bad}))


# --- timestamps ------------------------------------------------------------

def test_epoch_to_iso_and_back():
    assert apply("epoch_seconds", "1700000000", direction="decode") == "2023-11-14T22:13:20Z"
    assert apply("epoch_seconds", " 1700000000.5 ", direction="decode") == "2023-11-14T22:13:20.500Z"
    assert apply("epoch_seconds", "-1", direction="decode") == "1969-12-31T23:59:59Z"
    assert apply("epoch_millis", "1700000000123", direction="decode") == "2023-11-14T22:13:20.123Z"
    assert apply("epoch_millis", "0", direction="decode") == "1970-01-01T00:00:00.000Z"
    assert apply("epoch_seconds", "2023-11-14T22:13:20Z") == "1700000000"
    assert apply("epoch_seconds", "2023-11-15 00:13:20+02:00") == "1700000000"
    assert apply("epoch_seconds", "2023-11-14") == "1699920000"
    assert apply("epoch_millis", "2023-11-14T22:13:20.123456Z") == "1700000000123"


@pytest.mark.parametrize("codec_id,direction,bad", [
    ("epoch_seconds", "decode", "soon"), ("epoch_seconds", "decode", "9" * 12),
    ("epoch_seconds", "decode", "1e9"), ("epoch_seconds", "decode", "1" * 400),
    ("epoch_millis", "decode", "12.5"), ("epoch_millis", "decode", "9" * 15),
    ("epoch_seconds", "encode", "2023-13-40T00:00:00Z"), ("epoch_seconds", "encode", "yesterday"),
    ("epoch_millis", "encode", "2023-11-14T25:00:00Z"), ("epoch_millis", "encode", ""),
])
def test_timestamp_errors_are_clean(codec_id, direction, bad):
    with pytest.raises(CodecError):
        apply(codec_id, bad, direction=direction)


# --- query strings / JSON --------------------------------------------------

def test_query_string_to_json_and_back():
    as_json = apply("query_to_json", "?a=1&b=x+y&a=2&c=&d=%C3%A9")
    assert json.loads(as_json) == {"a": ["1", "2"], "b": "x y", "c": "", "d": "\u00e9"}
    assert apply("query_to_json", as_json, direction="decode") == "a=1&a=2&b=x+y&c=&d=%C3%A9"
    assert apply("json_to_query", '{"a":[1,2],"b":"x y","c":null,"d":{"k":true},"e":false}') == (
        "a=1&a=2&b=x+y&c=&d=%7B%22k%22%3Atrue%7D&e=false")
    assert apply("query_to_json", "") == "{}"
    with pytest.raises(CodecError):
        apply("json_to_query", "[1, 2]")
    with pytest.raises(CodecError) as info:
        apply("query_to_json", "a=1&" * 20_000)
    assert "fields" in str(info.value)


def test_json_pretty_and_minify():
    assert apply("json_pretty", '{"b":1,"a":[1,2]}') == '{\n  "b": 1,\n  "a": [\n    1,\n    2\n  ]\n}'
    assert apply("json_pretty", '{"b":1,"a":2}', indent=0, sort_keys=True) == '{\n"a": 2,\n"b": 1\n}'
    assert apply("json_minify", '{ "b" : 1,\n "a" : "\u00e9" }') == '{"b":1,"a":"\u00e9"}'
    assert apply("json_pretty", '{\n "a": 1\n}', direction="decode") == '{"a":1}'
    assert apply("json_minify", '{"a":1}', direction="decode") == '{\n  "a": 1\n}'


@pytest.mark.parametrize("bad", ["", "{", "{'a': 1}", "[NaN]", "[Infinity]", "[1e999]", "[" * 50_000 + "]" * 50_000,
                                 "[" + "9" * 6000 + "]"])
def test_json_errors_are_clean(bad):
    with pytest.raises(CodecError):
        apply("json_pretty", bad)
    with pytest.raises(CodecError):
        apply("json_minify", bad)
    with pytest.raises(CodecError):
        apply("json_pretty", "{}", indent=99)


# --- hashes / stats --------------------------------------------------------

def test_digests_match_known_vectors_and_are_one_way():
    assert apply("md5", "hello") == "5d41402abc4b2a76b9719d911017c592"
    assert apply("sha1", "hello") == "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"
    assert apply("sha256", "hello") == hashlib.sha256(b"hello").hexdigest()
    assert apply("sha512", b"\xff") == hashlib.sha512(b"\xff").hexdigest()
    assert apply("crc32", "hello") == "3610a686"
    for codec_id in ("md5", "sha1", "sha256", "sha512", "crc32", "hmac", "stats"):
        with pytest.raises(CodecError):
            apply(codec_id, "x", direction="decode")


def test_hmac_uses_caller_key_and_validates_parameters():
    expected = hmac.new(b"unit-test-key", b"data", "sha256").hexdigest()
    assert apply("hmac", "data", key="unit-test-key") == expected
    assert apply("hmac", "data", key=b"unit-test-key", algorithm="SHA-1") == (
        hmac.new(b"unit-test-key", b"data", "sha1").hexdigest())
    for params in ({}, {"key": ""}, {"key": 5}, {"key": "k", "algorithm": "crc"}, {"key": "k" * 5000}):
        with pytest.raises(CodecError):
            apply("hmac", "data", **params)


def test_statistics_report():
    report = json.loads(apply("stats", "hello world\nfoo"))
    assert report == {
        "ascii": True, "bytes": 15, "characters": 15, "distinct_bytes": 10,
        "entropy_bits_per_byte": 3.0566, "lines": 2, "null_bytes": 0,
        "printable_ascii_ratio": 1.0, "utf8": True, "words": 3,
    }
    binary = json.loads(apply("stats", b"\x00\xff\x00\xff"))
    assert binary["utf8"] is False and binary["characters"] is None and binary["null_bytes"] == 2
    assert binary["entropy_bits_per_byte"] == 1.0
    assert json.loads(apply("stats", ""))["bytes"] == 0


# --- apply: errors and limits ----------------------------------------------

def test_apply_rejects_bad_calls_with_codec_error():
    cases = [
        lambda: apply("nope", "x"),
        lambda: apply(None, "x"),
        lambda: apply("base64", "x", direction="sideways"),
        lambda: apply("base64", 123),
        lambda: apply("base64", None),
        lambda: apply("base64", "x", upper=True),
        lambda: apply("hex", "x", colour="red"),
    ]
    for call in cases:
        with pytest.raises(CodecError):
            call()
    assert issubclass(CodecError, ValueError)
    with pytest.raises(CodecError) as info:
        apply("base64", "!", direction="decode")
    assert info.value.codec_id == "base64" and info.value.direction == "decode"


def test_input_and_output_caps_are_enforced():
    with pytest.raises(CodecError) as info:
        apply("upper", "a" * (MAX_INPUT + 1))
    assert "cap" in str(info.value)
    with pytest.raises(CodecError) as info:
        apply("binary", "a" * 1_000_000)
    assert "output exceeds" in str(info.value)
    assert len(apply("hex", "a" * MAX_INPUT)) == 2 * MAX_INPUT


def test_error_messages_never_echo_the_input():
    marker = FAKE_KEY
    attempts = [
        ("base64", marker + "!!", "decode"), ("hex", marker, "decode"), ("jwt", marker, "decode"),
        ("json_pretty", '{"k": "' + marker, "encode"), ("epoch_seconds", marker, "decode"),
        ("codepoints", marker, "decode"), ("gzip", marker, "decode"), ("idna", marker * 4, "encode"),
        ("base85", marker + "\u00e9", "decode"), ("utf7", "+" + marker, "decode"),
    ]
    for codec_id, value, direction in attempts:
        with pytest.raises(CodecError) as info:
            apply(codec_id, value, direction=direction)
        assert marker not in str(info.value)
        assert info.value.__cause__ is None and info.value.__suppress_context__


# --- chain -----------------------------------------------------------------

def test_chain_records_every_intermediate_output():
    result = chain("hello", [
        "base64",
        ("hex", "encode", {"upper": True}),
        "hex:decode",
        {"codec": "base64", "direction": "decode"},
    ])
    assert isinstance(result, ChainResult) and result.ok and result.stopped == "completed"
    assert [step.output for step in result.steps] == ["aGVsbG8=", "614756736247383D", "aGVsbG8=", "hello"]
    assert [step.index for step in result.steps] == [0, 1, 2, 3]
    assert [step.input_size for step in result.steps] == [5, 8, 16, 8]
    assert result.output == "hello" and result.input == "hello"
    assert chain("same", []).output == "same"


def test_chain_stops_at_a_failing_step_without_raising():
    result = chain("hello", ["base64", "gzip:decode", "hex"])
    assert not result.ok and result.stopped == "error"
    assert len(result.steps) == 2
    assert result.steps[1].ok is False and result.steps[1].output is None
    assert "gzip decode" in result.error and result.error == result.steps[1].error
    assert result.output == "aGVsbG8="


@pytest.mark.parametrize("steps", [
    ["nope"], [("base64", "sideways")], [42], [("base64", "encode", "notadict")], [()],
    [{"direction": "encode"}], "base64", ["base64"] * (MAX_CHAIN_STEPS + 1), 7,
    [("hex", "encode", {1: 2})],
])
def test_chain_rejects_malformed_plans_before_running(steps):
    with pytest.raises(CodecError):
        chain("hello", steps)


def test_chain_serialises_and_redacts_secret_parameters():
    result = chain("message body", [("hmac", "encode", {"key": FAKE_KEY, "algorithm": "sha256"}), "hex"])
    assert result.ok
    assert result.steps[0].output == hmac.new(FAKE_KEY.encode(), b"message body", "sha256").hexdigest()
    assert result.steps[0].params["algorithm"] == "sha256"
    assert FAKE_KEY not in repr(result)
    as_dict = result.to_dict()
    dumped = json.dumps(as_dict)
    assert FAKE_KEY not in dumped and FAKE_KEY[:12] not in dumped
    assert as_dict["steps"][0]["params"]["key"].startswith("sk_l") and "redacted" in as_dict["steps"][0]["params"]["key"]
    assert as_dict["layers"] == 2 and as_dict["output"]["type"] == "text"


def test_to_dict_previews_steps_but_keeps_the_final_output_whole():
    result = chain("a" * 10_000, ["hex", "hex:decode"])
    as_dict = result.to_dict(preview_chars=64)
    assert as_dict["steps"][0]["output"] == {"type": "text", "size": 20_000, "text": "61" * 32, "truncated": True}
    assert as_dict["input"]["truncated"] is True and len(as_dict["input"]["text"]) == 64
    assert as_dict["output"]["text"] == "a" * 10_000 and as_dict["output"]["truncated"] is False
    binary = chain("fffe00", ["hex:decode"]).to_dict()
    assert binary["output"]["type"] == "bytes" and binary["output"]["hex"] == "fffe00"
    assert json.dumps(binary)


# --- detect ----------------------------------------------------------------

def test_detect_ranks_the_obvious_encodings_first():
    expectations = {
        "aGVsbG8gd29ybGQ=": "base64",
        "eyJ1c2VyIjoiYWRtaW4ifQ": "base64",
        "aGVsbG8-d29ybGQ_Pz8_Pz8": "base64url",
        "68656c6c6f20776f726c64": "hex",
        "0x68656c6c6f": "hex_0x",
        "\\x68\\x69\\x21": "hex_escaped",
        "68 65 6c 6c 6f": "hex_spaced",
        "hello%20world%21": "url_component",
        "&lt;b&gt;bold&lt;/b&gt;": "html_named",
        "\\u0068\\u0069": "js_unicode",
        "JBSWY3DPEB3W64TMMQ======": "base32",
        "01101000 01101001": "binary",
        "xn--mnchen-3ya.de": "idna",
        "caf=C3=A9 =3D ok": "quoted_printable",
        "<~BOu!rDZ~>": "ascii85",
        '{"a": [1, 2]}': "json",
        '"a\\u0041"': "json_string",
        "1700000000": "epoch_seconds",
        "1700000000000": "epoch_millis",
    }
    for value, kind in expectations.items():
        guesses = detect(value)
        assert guesses and guesses[0].kind == kind, (value, guesses)
        assert all(isinstance(guess, Guess) and 0.0 < guess.confidence <= 1.0 and guess.reasons for guess in guesses)
        assert [guess.confidence for guess in guesses] == sorted((g.confidence for g in guesses), reverse=True)


def test_detect_recognises_jwt_and_compressed_bytes():
    token = make_jwt()
    top = detect(token)[0]
    assert (top.kind, top.codec_id, top.direction) == ("jwt", "jwt", "decode") and top.confidence >= 0.95
    assert any("HS256" in reason for reason in top.reasons)
    assert detect("Bearer " + token)[0].kind == "jwt"
    assert detect(gzip.compress(b"hello world"))[0].kind == "gzip"
    assert detect(zlib.compress(b"hello world"))[0].kind == "zlib"
    raw = zlib.compressobj(9, zlib.DEFLATED, -15)
    assert detect(raw.compress(b"\xff\xfehello world hello world") + raw.flush())[0].kind == "deflate"
    assert detect(base64.b64encode(gzip.compress(b"hello")).decode())[0].kind == "base64"
    assert detect("p\x00o\x00w\x00e\x00r\x00")[0].kind == "utf16le"
    assert confidence(b"\x1f\x8b\x08\x00garbage-not-a-stream", "gzip") < 0.5


@pytest.mark.parametrize("word", [
    "password", "administrator", "Authorization", "username", "testtest", "userName1234",
    "SessionToken", "hello world", "The quick brown fox jumps", "ContentType", "application",
    "AAAAAAAA", "ABCDEFGH", "true", "null", "12345678", "London", "MONDAYTUESDAY", "user@example.com",
    "https://example.com/a?b=c", "2024-01-31T12:00:00Z", "x=1", "a=12&b=34", "100% sure", "AT&T",
    "getElementById", "ACCESSTOKENVALUE", "refreshTokenValue",
])
def test_detect_does_not_call_ordinary_words_encoded(word):
    assert kinds(word, 0.5) == []
    for kind in ("base64", "base64url", "base32", "base58"):
        assert confidence(word, kind) < 0.5


def test_detect_keeps_ambiguous_values_below_the_auto_decode_threshold():
    assert confidence("deadbeef", "hex") < 0.5 and confidence("facade", "hex") < 0.5
    assert confidence("aGVsbG8h", "base64") < encoders.SMART_MIN_CONFIDENCE      # short, unpadded
    assert confidence("00:1a:2b:3c:4d:5e", "hex_colon") < 0.5                    # MAC-address shape
    assert any("MAC" in reason for reason in detect("00:1a:2b:3c:4d:5e")[0].reasons)
    assert confidence("3q2+7w==", "base64") < 0.5                                # padded but binary
    digest = hashlib.md5(b"x").hexdigest()
    ranked = detect(digest)
    assert ranked[0].kind == "hash" and ranked[0].codec_id == "" and "MD5" in ranked[0].reasons[0]
    assert confidence(digest, "hex") < 0.5
    assert detect("$2b$" + "12$" + "N" * 53)[0].kind == "hash"


def test_detect_reasons_never_quote_the_value():
    secret_values = [
        base64.b64encode(FAKE_KEY.encode()).decode(),
        FAKE_KEY.encode().hex(),
        "token%3D" + FAKE_KEY + "%26x%3D1",
        make_jwt(payload={"api_key": FAKE_KEY}),
    ]
    for value in secret_values:
        guesses = detect(value)
        assert guesses
        dumped = json.dumps([guess.to_dict() for guess in guesses])
        assert value not in dumped and FAKE_KEY not in dumped and value[:16] not in dumped


def test_detect_handles_empty_oversized_and_unsupported_input():
    assert detect("") == [] and detect(b"") == [] and detect("   ") == []
    assert detect(None) == [] and detect(12345) == [] and detect(["x"]) == []
    assert detect("A" * (MAX_INPUT + 1)) == []
    assert detect(b"\xff\xfe\x00\x01\x80") == []
    assert detect(bytearray(b"aGVsbG8gd29ybGQ="))[0].kind == "base64"


def test_detect_is_deterministic():
    values = ["aGVsbG8gd29ybGQ=", make_jwt(), "68656c6c6f20776f726c64", "a%20b%2Bc+d", "5d41402abc4b2a76b9719d911017c592"]
    first = [[guess.to_dict() for guess in detect(value)] for value in values]
    for _ in range(3):
        assert [[guess.to_dict() for guess in detect(value)] for value in values] == first
    plus = detect("a%20b%2Bc+d")
    assert [guess.kind for guess in plus] == ["url_component", "url_form"]


# --- smart decode ----------------------------------------------------------

def test_smart_decode_peels_mixed_layers_down_to_json():
    document = json.dumps({"user": "admin", "note": "x" * 40})
    wrapped = apply("url_component", apply("base64", apply("gzip", document)))
    result = smart_decode(wrapped)
    assert [step.codec_id for step in result.steps] == ["url_component", "base64", "gzip"]
    assert result.output == document and result.stopped == "json" and result.ok
    assert all(step.direction == "decode" and step.ok and step.reasons for step in result.steps)
    assert result.steps[0].output == apply("base64", apply("gzip", document))
    assert json.dumps(result.to_dict())


def test_smart_decode_handles_nested_same_encoding_and_layer_cap():
    value = "plain text here!"
    for _ in range(8):
        value = apply("base64", value)
    full = smart_decode(value)
    assert full.output == "plain text here!" and len(full.steps) == 8 and full.stopped == "plain-text"
    capped = smart_decode(value, max_layers=3)
    assert len(capped.steps) == 3 and capped.stopped == "layer-cap"
    assert smart_decode(value, max_layers=0).steps == ()
    for _ in range(MAX_LAYERS):
        value = apply("base64", value)
    clamped = smart_decode(value[:MAX_INPUT], max_layers=10_000)
    assert len(clamped.steps) == MAX_LAYERS and clamped.stopped == "layer-cap"


@pytest.mark.parametrize("plain", [
    "hello world", "password", "", "12345", "1700000000", "The price is 100% fair",
    '{"already": "json"}', "[1, 2, 3]", "5d41402abc4b2a76b9719d911017c592", "deadbeef",
    "00:1a:2b:3c:4d:5e", "user@example.com",
])
def test_smart_decode_leaves_plain_values_alone(plain):
    result = smart_decode(plain)
    assert result.steps == () and result.output == plain and result.ok
    assert result.stopped in ("plain-text", "json")


def test_smart_decode_unwraps_jwt_html_hex_and_utf16():
    token = make_jwt()
    from_hex = smart_decode(token.encode().hex())
    assert [step.codec_id for step in from_hex.steps] == ["hex", "jwt"] and from_hex.stopped == "json"
    assert json.loads(from_hex.output)["payload"] == {"sub": "42", "admin": False}
    html_layers = smart_decode("&amp;lt;script&amp;gt;alert(1)&amp;lt;/script&amp;gt;")
    assert html_layers.output == "<script>alert(1)</script>" and len(html_layers.steps) == 2
    command = base64.b64encode("Write-Output hello".encode("utf-16-le")).decode()
    unwrapped = smart_decode(command)
    assert [step.codec_id for step in unwrapped.steps] == ["base64", "utf16le"]
    assert unwrapped.output == "Write-Output hello"


def test_smart_decode_stops_on_binary_and_validates_arguments():
    opaque = base64.b64encode(gzip.compress(bytes(range(256)) * 4)).decode()
    result = smart_decode(opaque)
    assert [step.codec_id for step in result.steps] == ["base64", "gzip"]
    assert result.stopped == "binary" and result.output == bytes(range(256)) * 4
    for bad in ("3", None, 2.5, True):
        with pytest.raises(CodecError):
            smart_decode("aGVsbG8=", max_layers=bad)
    with pytest.raises(CodecError):
        smart_decode(12345)
    assert smart_decode("aGVsbG8gd29ybGQ=", max_layers=-5).steps == ()


def test_smart_decode_size_guard():
    oversized = smart_decode("A" * (MAX_INPUT + 1))
    assert not oversized.ok and oversized.stopped == "size-cap" and oversized.steps == ()
    grows = base64.b64encode(gzip.compress(b"A" * (MAX_INPUT + 500_000))).decode()
    assert len(grows) < 20_000
    result = smart_decode(grows)
    assert [step.codec_id for step in result.steps] == ["base64", "gzip"]
    assert result.stopped == "size-cap" and len(result.output) == MAX_INPUT + 500_000
    bomb = base64.b64encode(gzip.compress(b"\x00" * (MAX_OUTPUT + 100_000))).decode()
    stuck = smart_decode(bomb)
    assert [step.codec_id for step in stuck.steps] == ["base64"] and stuck.stopped == "decode-failed"


def test_smart_decode_loop_and_unchanged_guards(monkeypatch):
    monkeypatch.setattr(encoders, "_SMART_CODECS", frozenset({"reverse"}))
    monkeypatch.setattr(encoders, "detect", lambda value: [Guess("reverse", 0.9, ("forced",), "reverse", "decode")])
    looping = smart_decode("abc")
    assert [step.output for step in looping.steps] == ["cba"] and looping.stopped == "loop"
    palindrome = smart_decode("abcba")
    assert palindrome.steps == () and palindrome.stopped == "unchanged"


# --- identify_hash ---------------------------------------------------------

def test_identify_hash_by_hex_length():
    assert identify_hash(hashlib.md5(b"x").hexdigest()) == ["MD5", "NTLM", "MD4"]
    assert identify_hash(hashlib.sha1(b"x").hexdigest().upper())[0] == "SHA-1"
    assert identify_hash(hashlib.sha224(b"x").hexdigest())[0] == "SHA-224"
    assert identify_hash(hashlib.sha256(b"x").hexdigest())[0] == "SHA-256"
    assert identify_hash(hashlib.sha384(b"x").hexdigest())[0] == "SHA-384"
    assert identify_hash(hashlib.sha512(b"x").hexdigest().encode())[0] == "SHA-512"
    assert identify_hash("  3610a686\n") == ["CRC-32", "Adler-32"]


def test_identify_hash_by_prefix_and_structure():
    salt = "c29tZXNhbHQ"
    assert identify_hash("$2b$" + "12$" + "N" * 53) == ["bcrypt"]
    assert identify_hash("$2y$" + "10$" + "./" * 26 + "a") == ["bcrypt"]
    assert identify_hash("$argon2id$v=19$m=65536,t=3,p=4$" + salt + "$" + "A" * 43) == ["Argon2id"]
    assert identify_hash("$argon2i$m=4096,t=3,p=1$" + salt + "$" + "A" * 43) == ["Argon2i"]
    assert identify_hash("$1$" + "saltsalt$" + "a" * 22) == ["md5crypt"]
    assert identify_hash("$5$" + "rounds=5000$" + "salt$" + "a" * 43) == ["sha256crypt"]
    assert identify_hash("$6$" + "salt$" + "a" * 86) == ["sha512crypt"]
    assert identify_hash("$P$" + "B" + "a" * 30) == ["phpass (WordPress, phpBB)"]
    assert identify_hash("*" + "A" * 40) == ["MySQL 4.1+ (mysql_native_password)"]
    assert identify_hash("a" * 32 + ":" + "b" * 32) == ["LM:NTLM pair"]
    assert identify_hash("pbkdf2_sha256$" + "600000$" + "salt$" + "A" * 43 + "=") == ["Django PBKDF2-SHA256"]


@pytest.mark.parametrize("value", [
    "", "hello", "password123", "g" * 32, "a" * 31, "a" * 33, "$2b$" + "12$" + "short", "$argon2id$",
    "$9$" + "x" * 40, "a" * 5000, None, 42, "\x00" * 32, "$" * 1000, "=" * 64,
])
def test_identify_hash_returns_nothing_for_non_hashes(value):
    assert identify_hash(value) == []


# --- performance and determinism -------------------------------------------

def test_hostile_megabyte_inputs_stay_fast():
    size = 1_000_000
    hostile = [
        "%" * size, "%41" * (size // 3), "A" * size, "&#" * (size // 2), "&amp;" * (size // 5),
        "\\u" * (size // 2), "=" * size, "[" * size, "." * size, "ab" * (size // 2),
        "01" * (size // 2), "41 " * (size // 3), "&#" + "9" * (size - 3) + ";",
        '"' + "\\" * (size - 2) + '"', "aa:" * (size // 3), bytes(range(256)) * (size // 256),
        "a\x00" * (size // 2), "xn--" * (size // 4), "4" * (size - 1) + "z",
    ]
    for value in hostile:
        started = time.perf_counter()
        detect(value)
        smart_decode(value)
        identify_hash(value)
        assert time.perf_counter() - started < 2.0, repr(value[:8])
    decoders = ["url_component", "html_named", "base64", "hex", "js_unicode", "jwt", "json_pretty",
                "codepoints", "quoted_printable", "binary", "octal", "gzip"]
    for value in hostile[:14]:
        for codec_id in decoders:
            started = time.perf_counter()
            try:
                apply(codec_id, value, direction="decode")
            except CodecError:
                pass
            assert time.perf_counter() - started < 2.0, (codec_id, repr(value[:8]))


def test_every_codec_survives_awkward_input_with_only_codec_error():
    awkward = ["", " ", "\x00", "%", "&#;", "\\", "\\u", "=", "==", ".", "..", "0x", "<~~>", "+", "-",
               "\ud800", "\U0010FFFF", b"\xff", b"\x00" * 7, "9" * 5000, "[" * 3000, "a" * 257, "\n\r\t"]
    for codec in list_codecs():
        params = {"key": "k"} if codec.id == "hmac" else {}
        for value in awkward:
            for direction in ("encode", "decode"):
                if direction == "decode" and not codec.reversible:
                    continue
                try:
                    result = apply(codec.id, value, direction=direction, **params)
                except CodecError:
                    continue
                assert isinstance(result, (bytes, str))
    for value in awkward:
        assert isinstance(detect(value), list)
        assert isinstance(smart_decode(value), ChainResult)
        assert isinstance(identify_hash(value), list)


def test_repeated_runs_give_identical_results():
    plan = ["gzip", "base64", "url_all", ("hmac", "encode", {"key": "unit-test-key"})]
    first = chain("determinism", plan).to_dict()
    assert all(chain("determinism", plan).to_dict() == first for _ in range(3))
    wrapped = apply("base64", apply("zlib", '{"k": "v", "n": [1, 2, 3], "pad": "' + "z" * 30 + '"}'))
    assert smart_decode(wrapped).to_dict() == smart_decode(wrapped).to_dict()
    assert [codec.id for codec in list_codecs()] == list(CODECS)
