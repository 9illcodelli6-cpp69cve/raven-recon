"""Tests for raven.reqlab.multipart_builder: the offline multipart/form-data workbench."""
import re

import pytest

from raven.reqlab import multipart_builder as mb
from raven.reqlab.multipart_builder import (
    BOUNDARY_PREFIX,
    BuildResult,
    MAX_PARTS,
    MAX_VALUE_CHARS,
    MultipartPart,
    NOTE_KINDS,
    ParseResult,
    build,
    parse,
)

# Credential-shaped values are assembled from pieces so no literal looks real.
SECRET_TOKEN = "tok" + "en_" + "A1b2" * 8
SECRET_COOKIE = "sid=" + "c0ffee" * 6
SECRET_KEY = "sk_" + "live_" + "9Z8y" * 6

B = "RavenTestBoundary123"   # a fixed, deterministic boundary for most tests


def note_kinds(result):
    return {item.split(":", 1)[0] for item in result.notes}


# --------------------------------------------------------------------------- build: happy path

def test_build_basic_body_and_content_type():
    r = build([("user", "alice"), ("role", "admin")], boundary=B)
    assert isinstance(r, BuildResult)
    assert r.boundary == B
    assert r.content_type == f"multipart/form-data; boundary={B}"
    assert r.body.startswith(f"--{B}\r\n")
    assert r.body.endswith(f"--{B}--\r\n")
    assert '\r\nContent-Disposition: form-data; name="user"\r\n\r\nalice\r\n' in "\r\n" + r.body
    assert r.notes == ()


def test_build_file_part_carries_text_only():
    # A "file" part's content is just text the researcher supplies; nothing is read from disk.
    r = build([("upload", "the file body text", "report.txt", "text/plain")], boundary=B)
    assert 'filename="report.txt"' in r.body
    assert "Content-Type: text/plain" in r.body
    assert "the file body text" in r.body


def test_build_omits_filename_and_content_type_when_absent():
    r = build([("field", "value")], boundary=B)
    assert "filename=" not in r.body
    assert "Content-Type:" not in r.body


def test_build_crlf_line_endings_only():
    r = build([("a", "1"), ("b", "2")], boundary=B)
    # Every LF is part of a CRLF pair; no bare LF is emitted.
    assert "\n" in r.body
    assert re.search(r"(?<!\r)\n", r.body) is None


# --------------------------------------------------------------------------- build: input shapes

@pytest.mark.parametrize("item", [
    MultipartPart(name="f", value="v", filename="n.bin", content_type="application/octet-stream"),
    {"name": "f", "value": "v", "filename": "n.bin", "content_type": "application/octet-stream"},
    {"name": "f", "value": "v", "filename": "n.bin", "content-type": "application/octet-stream"},
    ("f", "v", "n.bin", "application/octet-stream"),
    ["f", "v", "n.bin", "application/octet-stream"],
])
def test_build_accepts_every_part_shape(item):
    r = build([item], boundary=B)
    assert r.parts == (MultipartPart(name="f", value="v", filename="n.bin",
                                     content_type="application/octet-stream"),)
    assert note_kinds(r) <= NOTE_KINDS


@pytest.mark.parametrize("row,expected", [
    (("only_name",), MultipartPart(name="only_name", value="")),
    (("n", "v"), MultipartPart(name="n", value="v")),
    (("n", "v", "f.txt"), MultipartPart(name="n", value="v", filename="f.txt")),
])
def test_build_short_rows(row, expected):
    r = build([row], boundary=B)
    assert r.parts == (expected,)


def test_build_empty_parts_still_well_formed():
    r = build([], boundary=B)
    assert r.body == f"--{B}--\r\n"
    assert r.parts == ()


# --------------------------------------------------------------------------- build: boundary

def test_build_generates_random_boundary_absent_from_body():
    r = build([("a", "1")])
    assert r.boundary.startswith(BOUNDARY_PREFIX)
    # The generated boundary never appears inside a part value / head beyond its own delimiters.
    assert r.body.count(f"--{r.boundary}") == 2  # one opener, one closer
    assert r.content_type == f"multipart/form-data; boundary={r.boundary}"


def test_build_generated_boundary_varies_between_calls():
    first = build([("a", "1")]).boundary
    second = build([("a", "1")]).boundary
    assert first != second   # secrets-backed randomness


def test_build_invalid_boundary_is_replaced_and_noted():
    r = build([("a", "1")], boundary="bad boundary\r\nwith-newline")
    assert "boundary-invalid" in note_kinds(r)
    assert r.boundary.startswith(BOUNDARY_PREFIX)


def test_build_supplied_boundary_colliding_with_content_is_noted():
    # The value contains the delimiter text; determinism is kept, the ambiguity is flagged.
    r = build([("a", f"--{B} lives here")], boundary=B)
    assert r.boundary == B
    assert "boundary-collision" in note_kinds(r)


def test_build_non_token_boundary_is_quoted_in_content_type():
    r = build([("a", "1")], boundary="has:colon and space")
    assert r.content_type == 'multipart/form-data; boundary="has:colon and space"'


# --------------------------------------------------------------------------- build: defensive / caps

@pytest.mark.parametrize("junk", ["a string", b"bytes", {"name": "x"}])
def test_build_non_sequence_input_is_ignored(junk):
    r = build(junk, boundary=B)
    assert r.parts == ()
    assert "input-ignored" in note_kinds(r)
    assert r.body == f"--{B}--\r\n"


def test_build_skips_unrecognisable_items():
    r = build([("ok", "1"), 42, None, ("ok2", "2")], boundary=B)
    assert tuple(p.name for p in r.parts) == ("ok", "ok2")
    assert "part-ignored" in note_kinds(r)


def test_build_truncates_too_many_parts():
    r = build([("f", "v")] * (MAX_PARTS + 25), boundary=B)
    assert len(r.parts) == MAX_PARTS
    assert "input-truncated" in note_kinds(r)


def test_build_truncates_oversized_value():
    r = build([("f", "x" * (MAX_VALUE_CHARS + 50))], boundary=B)
    assert len(r.parts[0].value) == MAX_VALUE_CHARS
    assert "value-truncated" in note_kinds(r)


def test_build_sanitises_control_characters_in_fields():
    r = build([("na\r\nme", "val", "fi\x00le", "text/pl\x01ain")], boundary=B)
    assert r.parts[0].name == "name"
    assert r.parts[0].filename == "file"
    assert r.parts[0].content_type == "text/plain"
    kinds = note_kinds(r)
    assert {"name-sanitised", "filename-sanitised", "content-type-sanitised"} <= kinds
    # The injected CR/LF never reaches the body as a raw line break in the headers.
    assert "na\r\nme" not in r.body


def test_build_decodes_bytes_value_and_notes_it():
    r = build([("f", "héllo".encode("utf-8"))], boundary=B)
    assert r.parts[0].value == "héllo"
    assert "value-decoded" in note_kinds(r)


# --------------------------------------------------------------------------- parse: happy path

def test_parse_via_boundary():
    r = build([("user", "alice"), ("file", "data", "a.bin", "application/octet-stream")], boundary=B)
    p = parse(r.body, boundary=B)
    assert isinstance(p, ParseResult)
    assert p.boundary == B
    assert p.closed is True
    assert p.notes == ()
    assert [x.to_dict() for x in p.parts] == [
        {"name": "user", "value": "alice", "filename": None, "content_type": ""},
        {"name": "file", "value": "data", "filename": "a.bin", "content_type": "application/octet-stream"},
    ]


def test_parse_via_full_content_type_header():
    r = build([("k", "v")], boundary="plainTokenBoundary")
    p = parse(r.body, content_type=r.content_type)
    assert p.boundary == "plainTokenBoundary"
    assert tuple(x.name for x in p.parts) == ("k",)


def test_parse_reads_quoted_boundary_from_content_type():
    r = build([("k", "v")], boundary="has space")
    p = parse(r.body, content_type=r.content_type)
    assert p.boundary == "has space"
    assert tuple(x.name for x in p.parts) == ("k",)


def test_parse_sniffs_boundary_when_none_given():
    r = build([("k", "v")], boundary=B)
    p = parse(r.body)
    assert p.boundary == B
    assert "no-boundary" in note_kinds(p)
    assert tuple(x.name for x in p.parts) == ("k",)


# --------------------------------------------------------------------------- parse: defensive

def test_parse_without_any_boundary_is_empty():
    p = parse("nothing here that looks like a form")
    assert p.parts == ()
    assert "no-boundary" in note_kinds(p)


def test_parse_boundary_not_in_body():
    p = parse("just some text\r\nwith lines\r\n", boundary="NOPE")
    assert p.parts == ()
    assert "boundary-not-found" in note_kinds(p)


def test_parse_missing_closing_delimiter():
    body = (f"--{B}\r\n"
            'Content-Disposition: form-data; name="a"\r\n\r\n'
            "value with no closing delimiter\r\n")
    p = parse(body, boundary=B)
    assert p.closed is False
    assert "closing-delimiter-missing" in note_kinds(p)
    assert p.parts[0].value.startswith("value with no closing")


def test_parse_ignores_preamble():
    r = build([("a", "1")], boundary=B)
    p = parse("preamble junk before the first delimiter\r\n" + r.body, boundary=B)
    assert "preamble-ignored" in note_kinds(p)
    assert tuple(x.name for x in p.parts) == ("a",)


def test_parse_notes_trailing_data_after_close():
    r = build([("a", "1")], boundary=B)
    p = parse(r.body + "epilogue bytes here", boundary=B)
    assert p.closed is True
    assert "trailing-data" in note_kinds(p)


def test_parse_tolerates_bare_lf_framing():
    body = (f"--{B}\n"
            'Content-Disposition: form-data; name="a"\n\n'
            "v\n"
            f"--{B}--\n")
    p = parse(body, boundary=B)
    assert tuple(x.name for x in p.parts) == ("a",)
    assert "bare-lf" in note_kinds(p)


def test_parse_part_without_name_or_disposition():
    body = (f"--{B}\r\n"
            "Content-Type: text/plain\r\n\r\n"
            "orphan value\r\n"
            f"--{B}--\r\n")
    p = parse(body, boundary=B)
    assert p.parts[0].name == ""
    assert p.parts[0].value == "orphan value"
    assert {"part-without-name", "part-without-disposition"} <= note_kinds(p)


@pytest.mark.parametrize("junk", [
    b"\x00\x01\x02\xff\xfe binary garbage",
    "random unicode ☃ text with -- dashes --",
    f"--{B}",                       # a lone opener, no headers, no body
    f"--{B}\r\n\r\n\r\n--{B}--\r\n",  # empty headers and body
])
def test_parse_never_raises_on_junk(junk):
    p = parse(junk, boundary=B)        # must return a result, not raise
    assert isinstance(p, ParseResult)
    assert note_kinds(p) <= NOTE_KINDS


def test_build_never_raises_on_junk_items():
    r = build([object(), ("ok", "1"), 3.14, b"x", MultipartPart(name="y", value="z")], boundary=B)
    assert isinstance(r, BuildResult)
    assert tuple(p.name for p in r.parts) == ("ok", "y")


# --------------------------------------------------------------------------- round trip

ROUND_TRIP_CASES = [
    [("single", "value")],
    [("a", "1"), ("b", "2"), ("c", "3")],
    [("empty", "")],
    [("file", "binary-ish text \t with tabs", "f.dat", "application/octet-stream")],
    [("multi", "line\r\nvalue\r\nwith breaks")],
    [("unicode", "naïve café ☃"), ("name", "José")],
    [("f1", "v1", "a.txt", "text/plain"), ("f2", "v2"), ("f3", "", None, "image/png")],
    [("value-with-dashes", "-- not a boundary -- just text")],
    [],
]


@pytest.mark.parametrize("parts", ROUND_TRIP_CASES)
def test_round_trip_via_boundary(parts):
    r = build(parts, boundary=B)
    p = parse(r.body, boundary=B)
    assert p.parts == r.parts
    assert p.closed is True


@pytest.mark.parametrize("parts", ROUND_TRIP_CASES)
def test_round_trip_via_content_type(parts):
    r = build(parts)   # generated boundary
    p = parse(r.body, content_type=r.content_type)
    assert p.parts == r.parts


@pytest.mark.parametrize("parts", ROUND_TRIP_CASES)
def test_round_trip_via_sniff(parts):
    r = build(parts, boundary=B)
    p = parse(r.body)
    assert p.parts == r.parts


def test_round_trip_preserves_empty_vs_absent_filename():
    r = build([("a", "1", "", None), ("b", "2", None, None)], boundary=B)
    p = parse(r.body, boundary=B)
    assert p.parts[0].filename == ""     # present but empty
    assert p.parts[1].filename is None   # absent
    assert p.parts == r.parts


# --------------------------------------------------------------------------- determinism / order

def test_build_is_deterministic_for_a_fixed_boundary():
    parts = [("a", "1"), ("b", "2"), ("c", "3")]
    assert build(parts, boundary=B).body == build(parts, boundary=B).body


def test_parse_is_deterministic():
    r = build([("a", "1"), ("b", "2")], boundary=B)
    assert parse(r.body, boundary=B).to_dict() == parse(r.body, boundary=B).to_dict()


def test_parse_preserves_part_order_independent_of_names():
    r = build([("zeta", "1"), ("alpha", "2"), ("mid", "3")], boundary=B)
    p = parse(r.body, boundary=B)
    assert [x.name for x in p.parts] == ["zeta", "alpha", "mid"]


# --------------------------------------------------------------------------- neutral wording / no value logging

def test_notes_use_neutral_wording():
    results = [
        build("not a list"),
        build([object()], boundary="bad boundary\r\n"),
        build([("a", f"--{B}")], boundary=B),
        parse("no boundary here"),
        parse(f"--{B}\r\nContent-Type: x\r\n\r\nv\r\n", boundary=B),
    ]
    for res in results:
        for note in res.notes:
            low = note.lower()
            assert "vulnerable" not in low
            assert "exploitable" not in low


def test_credential_shaped_value_never_appears_in_notes():
    # The bench formats the researcher's own value into the body (expected),
    # but a value is never written into a note.
    parts = [("token", SECRET_TOKEN), ("cookie", SECRET_COOKIE), ("key", SECRET_KEY, "creds.txt", "text/plain")]
    r = build(parts, boundary=B)
    assert SECRET_TOKEN in r.body and SECRET_COOKIE in r.body and SECRET_KEY in r.body
    for note in r.notes:
        assert SECRET_TOKEN not in note and SECRET_COOKIE not in note and SECRET_KEY not in note
    p = parse(r.body, boundary=B)
    assert p.parts[0].value == SECRET_TOKEN   # preserved for the researcher
    for note in p.notes:
        assert SECRET_TOKEN not in note and SECRET_COOKIE not in note and SECRET_KEY not in note


def test_parse_notes_do_not_echo_values_on_malformed_input():
    body = f"--{B}\r\nContent-Type: text/plain\r\n\r\n{SECRET_KEY}\r\n{SECRET_KEY} trailing"
    p = parse(body, boundary=B)
    for note in p.notes:
        assert SECRET_KEY not in note


# --------------------------------------------------------------------------- note-kind inventory / to_dict

def test_every_emitted_note_kind_is_declared():
    seen = set()
    seen |= note_kinds(build("str"))
    seen |= note_kinds(build([object()], boundary="x\r\ny"))
    seen |= note_kinds(build([("a", f"--{B}")], boundary=B))
    seen |= note_kinds(build([("n\r\n", "v\x00", "f\x01", "t\x02")], boundary=B))
    seen |= note_kinds(build([("f", b"bytes")], boundary=B))
    seen |= note_kinds(build([("f", "v")] * (MAX_PARTS + 1), boundary=B))
    seen |= note_kinds(build([("f", "x" * (MAX_VALUE_CHARS + 1))], boundary=B))
    seen |= note_kinds(parse("nope"))
    seen |= note_kinds(parse("xx", boundary="NONE"))
    seen |= note_kinds(parse(f"--{B}\r\nContent-Type: x\r\n\r\nv\r\n", boundary=B))
    seen |= note_kinds(parse("pre\r\n" + build([("a", "1")], boundary=B).body + "tail", boundary=B))
    seen |= note_kinds(parse(f"--{B}\nContent-Disposition: form-data; name=\"a\"\n\nv\n--{B}--\n", boundary=B))
    assert seen <= NOTE_KINDS
    assert seen   # at least some kinds were exercised


def test_result_to_dict_shapes():
    r = build([("a", "1", "f.txt", "text/plain")], boundary=B)
    d = r.to_dict()
    assert set(d) == {"body", "content_type", "boundary", "parts", "notes"}
    assert d["parts"][0] == {"name": "a", "value": "1", "filename": "f.txt", "content_type": "text/plain"}
    p = parse(r.body, boundary=B)
    pd = p.to_dict()
    assert set(pd) == {"boundary", "parts", "closed", "notes"}
    assert pd["closed"] is True


def test_body_truncation_cap_on_parse():
    big = "a" * (mb.MAX_BODY_CHARS + 100)
    p = parse(big, boundary="NONE")
    assert "body-truncated" in note_kinds(p)
