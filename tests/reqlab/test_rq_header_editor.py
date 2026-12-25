"""Tests for raven.reqlab.header_editor: the offline HTTP header workbench."""
import pytest

from raven.reqlab import header_editor as he
from raven.reqlab.header_editor import (
    BuildResult,
    HeaderBlock,
    HeaderChange,
    HeaderDiff,
    HeaderField,
    MAX_HEADERS,
    MAX_NAME_CHARS,
    MAX_VALUE_CHARS,
    NOTE_KINDS,
    OBSOLETE_HEADERS,
    SINGLETON_HEADERS,
    build,
    diff,
    is_sensitive_header,
    parse,
)

# Credential-shaped values are assembled from pieces so no literal looks real.
SECRET_BEARER = "Bearer " + "ey" + "J0eXAiOiJK" + "V1QiL" * 6
SECRET_TOKEN = "tok" + "en_" + "Z9y8" * 10
SECRET_COOKIE = "sid=" + "abcd1234" * 6
SECRET_APIKEY = "ak_" + "live_" + "Qw3rTy" * 8


def note_kinds(result):
    return {item.split(":", 1)[0] for item in result.notes}


# --------------------------------------------------------------------------- parse: happy path

def test_parse_basic_fields():
    r = parse("Host: example.com\r\nAccept: */*\r\nContent-Length: 12")
    assert isinstance(r, HeaderBlock)
    assert r.fields == (
        HeaderField("Host", "example.com"),
        HeaderField("Accept", "*/*"),
        HeaderField("Content-Length", "12"),
    )
    assert r.names == ("Host", "Accept", "Content-Length")


def test_parse_keeps_name_case_and_value_verbatim():
    r = parse("X-Custom-Header:   Some  Spaced   Value  ")
    assert r.fields[0].name == "X-Custom-Header"
    # leading/trailing OWS trimmed, interior kept exactly
    assert r.fields[0].value == "Some  Spaced   Value"


def test_parse_accepts_bytes():
    r = parse(b"Host: example.com\r\nAccept: text/html")
    assert r.get("host") == "example.com"
    assert r.get("accept") == "text/html"


def test_parse_accepts_sequence_of_lines():
    r = parse(["Host: a.example", "X-Trace: 1"])
    assert r.names == ("Host", "X-Trace")


def test_parse_lf_only_line_endings():
    r = parse("Host: a\nAccept: b")
    assert r.get("Host") == "a" and r.get("Accept") == "b"


def test_parse_case_insensitive_accessors():
    r = parse("Set-Cookie: a=b")
    assert r.get("SET-COOKIE") == "a=b"
    assert r.get_all("set-cookie") == ["a=b"]
    assert r.has("Set-Cookie") is True
    assert r.has("missing") is False
    assert r.get("missing", "d") == "d"


def test_parse_value_with_colons_split_once():
    r = parse("Date: Mon, 01 Jan 2024 00:00:00 GMT")
    assert r.get("Date") == "Mon, 01 Jan 2024 00:00:00 GMT"


def test_parse_leading_colon_pseudo_header():
    r = parse(":authority: example.com")
    assert r.fields[0].name == ":authority"
    assert r.fields[0].value == "example.com"


def test_parse_empty_value():
    r = parse("X-Empty:")
    assert r.fields[0] == HeaderField("X-Empty", "")


# --------------------------------------------------------------------------- parse: clean input → no review signals

def test_parse_clean_block_has_no_notes():
    r = parse("Host: example.com\r\nAccept: */*\r\nUser-Agent: curl")
    assert r.notes == ()


# --------------------------------------------------------------------------- parse: review notes

def test_parse_duplicate_header_note():
    r = parse("X-Dup: 1\r\nX-Dup: 2")
    assert "duplicate-header" in note_kinds(r)
    assert len(r.fields) == 2


def test_parse_unsafe_duplicate_singleton():
    r = parse("Content-Length: 10\r\nContent-Length: 20")
    kinds = note_kinds(r)
    assert "duplicate-header" in kinds
    assert "unsafe-duplicate" in kinds


def test_parse_singleton_header_once_is_clean():
    r = parse("Content-Length: 10")
    assert "unsafe-duplicate" not in note_kinds(r)


def test_parse_obsolete_header_note():
    r = parse("Pragma: no-cache")
    assert "obsolete-header" in note_kinds(r)


@pytest.mark.parametrize("name", sorted(OBSOLETE_HEADERS))
def test_parse_every_obsolete_header_flagged(name):
    r = parse(f"{name}: x")
    assert "obsolete-header" in note_kinds(r)


def test_parse_line_without_colon_dropped():
    r = parse("Host: a\r\nthis-is-not-a-header\r\nAccept: b")
    assert "line-without-colon" in note_kinds(r)
    assert r.names == ("Host", "Accept")


def test_parse_whitespace_before_colon():
    r = parse("Host : example.com")
    assert "whitespace-before-colon" in note_kinds(r)
    assert r.fields[0].name == "Host"


def test_parse_empty_name_dropped():
    r = parse(": orphan-value")
    assert "empty-name" in note_kinds(r)
    assert r.fields == ()


def test_parse_invalid_header_name_noted_but_kept():
    r = parse("Bad Name: value")
    assert "invalid-header-name" in note_kinds(r)
    assert r.fields[0].name == "Bad Name"


def test_parse_obsolete_line_folding():
    r = parse("X-Long: part-one\r\n  part-two")
    assert "obsolete-line-folding" in note_kinds(r)
    assert r.fields[0].value == "part-one part-two"
    assert len(r.fields) == 1


def test_parse_leading_whitespace_line_ignored():
    r = parse("   stray\r\nHost: a")
    assert "leading-whitespace" in note_kinds(r)
    assert r.names == ("Host",)


def test_parse_blank_line_ends_block():
    r = parse("Host: a\r\nAccept: b\r\n\r\nbody-bytes-here")
    assert r.names == ("Host", "Accept")
    assert "data-after-block" in note_kinds(r)


def test_parse_trailing_blank_line_no_data_note():
    r = parse("Host: a\r\n\r\n")
    assert r.names == ("Host",)
    assert "data-after-block" not in note_kinds(r)


def test_parse_control_characters_noted():
    r = parse("X-Ctl: value\x01with-ctl")
    assert "control-characters" in note_kinds(r)


# --------------------------------------------------------------------------- parse: defensive / bounds

def test_parse_empty_input():
    r = parse("")
    assert r.fields == ()
    assert "empty-input" in note_kinds(r)


def test_parse_none_input():
    r = parse(None)
    assert r.fields == ()
    assert "empty-input" in note_kinds(r)


def test_parse_mapping_input_ignored():
    r = parse({"Host": "a"})
    assert r.fields == ()
    assert "input-ignored" in note_kinds(r)


@pytest.mark.parametrize("junk", [123, 4.5, object(), b"\xff\xfe\xfdHost: a"])
def test_parse_junk_never_raises(junk):
    r = parse(junk)
    assert isinstance(r, HeaderBlock)


def test_parse_header_count_cap():
    block = "\r\n".join(f"X-H{i}: {i}" for i in range(MAX_HEADERS + 50))
    r = parse(block)
    assert len(r.fields) == MAX_HEADERS
    assert "headers-truncated" in note_kinds(r)


def test_parse_name_byte_cap():
    r = parse("X" * (MAX_NAME_CHARS + 10) + ": v")
    assert len(r.fields[0].name) == MAX_NAME_CHARS
    assert "name-truncated" in note_kinds(r)


def test_parse_value_byte_cap():
    r = parse("X-Big: " + "v" * (MAX_VALUE_CHARS + 10))
    assert len(r.fields[0].value) == MAX_VALUE_CHARS
    assert "value-truncated" in note_kinds(r)


def test_parse_input_char_cap():
    # Many single-char-named headers so the input blows the char cap.
    big = "\n".join(f"a: {'x' * 50}" for _ in range(he.MAX_INPUT // 10))
    r = parse(big)
    assert "input-truncated" in note_kinds(r)


# --------------------------------------------------------------------------- parse notes stay in the declared set

def test_parse_notes_use_declared_kinds():
    samples = [
        "Host: a\r\nHost: b",
        "Content-Length: 1\r\nContent-Length: 2",
        "Pragma: x",
        "no-colon-line",
        "Bad Name: v",
        " : empty",
        "X-A: p\r\n  q",
        "",
        {"a": "b"},
    ]
    for s in samples:
        for item in parse(s).notes:
            assert item.split(":", 1)[0] in NOTE_KINDS


# --------------------------------------------------------------------------- build

def test_build_from_pairs():
    r = build([("Host", "example.com"), ("Accept", "*/*")])
    assert isinstance(r, BuildResult)
    assert r.block == "Host: example.com\r\nAccept: */*"


def test_build_from_header_fields():
    r = build([HeaderField("Host", "a"), HeaderField("X-N", "1")])
    assert r.block == "Host: a\r\nX-N: 1"


def test_build_from_mapping():
    r = build({"Host": "a", "Accept": "b"})
    assert r.block == "Host: a\r\nAccept: b"


def test_build_from_header_block():
    hb = parse("Host: a\r\nAccept: b")
    assert build(hb).block == "Host: a\r\nAccept: b"


def test_build_empty_value_no_space():
    r = build([("X-Empty", "")])
    assert r.block == "X-Empty:"


def test_build_strips_crlf_nul_no_injection():
    r = build([("X-Inject", "val\r\nEvil-Header: 1\x00")])
    assert "\r" not in r.block and "\n" not in r.block and "\x00" not in r.block
    assert r.block == "X-Inject: valEvil-Header: 1"
    assert "control-characters" in note_kinds(r)


def test_build_crlf_in_name_stripped():
    r = build([("X-A\r\nX-B", "v")])
    assert r.block == "X-AX-B: v"
    assert "\n" not in r.block


def test_build_empty_name_skipped():
    r = build([("", "v"), ("Host", "a")])
    assert r.block == "Host: a"
    assert "empty-name" in note_kinds(r)


def test_build_invalid_name_noted():
    r = build([("Bad Name", "v")])
    assert "field-name-invalid" in note_kinds(r)


def test_build_bounds_field_count():
    rows = [(f"X-{i}", str(i)) for i in range(MAX_HEADERS + 20)]
    r = build(rows)
    assert r.block.count("\r\n") == MAX_HEADERS - 1
    assert "input-truncated" in note_kinds(r)


@pytest.mark.parametrize("junk", [None, "a string is not pairs", 42, object()])
def test_build_junk_never_raises(junk):
    assert isinstance(build(junk), BuildResult)


def test_build_notes_use_declared_kinds():
    for src in [[("", "v")], [("Bad Name", "v")], "str", [("X", "a\r\nb")]]:
        for item in build(src).notes:
            assert item.split(":", 1)[0] in NOTE_KINDS


# --------------------------------------------------------------------------- round trip

def test_round_trip_parse_build_parse():
    original = "Host: example.com\r\nAccept: */*\r\nX-Empty:\r\nUser-Agent: curl/8.0"
    hb = parse(original)
    rebuilt = build(hb.fields).block
    assert rebuilt == original
    # parse(build(parse(x))) reproduces the same fields
    assert parse(rebuilt).fields == hb.fields


def test_round_trip_preserves_duplicates_order():
    original = "A: 1\r\nB: 2\r\nA: 3"
    hb = parse(original)
    assert build(hb).block == original
    assert [(f.name, f.value) for f in parse(build(hb).block).fields] == [("A", "1"), ("B", "2"), ("A", "3")]


# --------------------------------------------------------------------------- diff

def test_diff_added_removed_changed():
    a = "Host: a.example\r\nAccept: */*\r\nX-Old: gone"
    b = "Host: b.example\r\nAccept: */*\r\nX-New: here"
    d = diff(a, b)
    assert isinstance(d, HeaderDiff)
    assert [(f.name, f.value) for f in d.added] == [("X-New", "here")]
    assert [(f.name, f.value) for f in d.removed] == [("X-Old", "gone")]
    assert [(c.name, c.old, c.new) for c in d.changed] == [("Host", ("a.example",), ("b.example",))]


def test_diff_identical_blocks_no_changes():
    block = "Host: a\r\nAccept: b"
    d = diff(block, block)
    assert d.added == () and d.removed == () and d.changed == ()


def test_diff_name_match_is_case_insensitive():
    d = diff("Host: a", "host: a")
    assert d.added == () and d.removed == () and d.changed == ()


def test_diff_multivalue_change():
    d = diff("Set-Cookie: a=1", "Set-Cookie: a=1\r\nSet-Cookie: b=2")
    # the Set-Cookie header value set differs -> changed, with both ordered values
    assert len(d.changed) == 1
    assert d.changed[0].new == ("a=1", "b=2")


def test_diff_accepts_header_blocks_and_fields():
    d = diff(parse("Host: a"), [HeaderField("Host", "b")])
    assert [(c.name, c.old, c.new) for c in d.changed] == [("Host", ("a",), ("b",))]


@pytest.mark.parametrize("junk", [None, 42, object()])
def test_diff_junk_never_raises(junk):
    assert isinstance(diff(junk, junk), HeaderDiff)


# --------------------------------------------------------------------------- redaction

@pytest.mark.parametrize("name,value", [
    ("Authorization", SECRET_BEARER),
    ("X-Api-Key", SECRET_APIKEY),
    ("Cookie", SECRET_COOKIE),
    ("X-Auth-Token", SECRET_TOKEN),
])
def test_sensitive_header_detected(name, value):
    assert is_sensitive_header(name) is True


def test_non_sensitive_header_not_flagged():
    assert is_sensitive_header("Accept") is False
    assert is_sensitive_header("Host") is False


def test_field_to_dict_masks_credential_value():
    f = HeaderField("Authorization", SECRET_BEARER)
    masked = f.to_dict()["value"]
    assert SECRET_BEARER not in masked
    assert "redacted" in masked or set(masked) <= {"*"}
    # non-redacted keeps the real value for editing
    assert f.to_dict(redact=False)["value"] == SECRET_BEARER


def test_field_dict_keeps_non_sensitive_verbatim():
    f = HeaderField("Accept", "application/json")
    assert f.to_dict()["value"] == "application/json"


def test_parse_result_dict_masks_and_value_never_in_notes():
    block = f"Authorization: {SECRET_BEARER}\r\nCookie: {SECRET_COOKIE}\r\nAuthorization: x"
    r = parse(block)
    out = r.to_dict()
    blob = repr(out["fields"]) + repr(out["notes"])
    assert SECRET_BEARER not in repr(out["notes"])
    assert SECRET_COOKIE not in repr(out["notes"])
    # the masked display must not leak the secret
    shown = [f["value"] for f in out["fields"] if f["name"] == "Authorization"]
    assert all(SECRET_BEARER not in v for v in shown)


def test_diff_masks_credential_values():
    d = diff(f"Authorization: {SECRET_BEARER}", f"Authorization: {SECRET_TOKEN}")
    out = d.to_dict()
    blob = repr(out)
    assert SECRET_BEARER not in blob
    assert SECRET_TOKEN not in blob
    # with redact off the real values are available
    raw = d.to_dict(redact=False)
    assert SECRET_TOKEN in repr(raw)


def test_build_block_is_not_redacted_deliverable():
    # build output is the researcher's own pasteable block, kept verbatim
    r = build([("Authorization", SECRET_BEARER)])
    assert SECRET_BEARER in r.block


# --------------------------------------------------------------------------- neutral wording

def test_no_verdict_language_in_notes():
    samples = [
        "Content-Length: 1\r\nContent-Length: 2",
        "Pragma: x",
        "Host: a\r\nHost: b",
        "Bad Name: v",
        "no-colon",
    ]
    for s in samples:
        for item in parse(s).notes:
            low = item.lower()
            assert "vulnerable" not in low
            assert "exploitable" not in low


# --------------------------------------------------------------------------- determinism / order independence

def test_parse_is_deterministic():
    block = "Host: a\r\nHost: b\r\nPragma: x\r\nAccept: */*"
    assert parse(block).to_dict() == parse(block).to_dict()


def test_diff_order_independent_for_mapping_inputs():
    d1 = diff({"Host": "a", "Accept": "b"}, {"Host": "a", "Accept": "b"})
    d2 = diff({"Accept": "b", "Host": "a"}, {"Accept": "b", "Host": "a"})
    assert d1.added == () == d2.added
    assert d1.removed == () == d2.removed
    assert d1.changed == () == d2.changed
