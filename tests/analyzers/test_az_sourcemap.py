"""Source map toolkit: reference discovery, parsing, VLQ, safe tree, signals."""
import base64
import builtins
import json
import ntpath
import posixpath
import socket
import time

import pytest

from raven.analyzers import sourcemap as sm_mod
from raven.analyzers.base import Signal
from raven.analyzers.sourcemap import (
    OriginalPosition,
    Segment,
    SourceMap,
    SourceMapError,
    SourceMapRef,
    analyze_sourcemap,
    decode_mappings,
    find_sourcemap_reference,
    original_position,
    parse_sourcemap,
    safe_source_tree,
    sanitize_source_path,
)

B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

# Reference example used by the Mozilla source-map test-suite.
MOZILLA = {
    "version": 3,
    "file": "min.js",
    "names": ["bar", "baz", "n"],
    "sources": ["one.js", "two.js"],
    "sourceRoot": "http://example.com/www/js/",
    "mappings": "CAAC,IAAI,IAAM,SAAUA,GAClB,OAAOC,IAAID;CCDb,IAAI,IAAM,SAAUE,GAClB,OAAOA",
}


def vlq(value):
    """Independent Base64-VLQ encoder used to build test mappings."""
    raw = (-value << 1) | 1 if value < 0 else value << 1
    out = ""
    while True:
        digit = raw & 31
        raw >>= 5
        out += B64[digit | (32 if raw else 0)]
        if not raw:
            return out


def encode(segments):
    """Encode absolute ``Segment`` tuples into a mappings string."""
    lines = {}
    for seg in segments:
        lines.setdefault(seg[0], []).append(seg)
    prev = [0, 0, 0, 0]  # source, orig_line, orig_column, name
    out = []
    for line in range(max(lines) + 1 if lines else 0):
        column = 0
        parts = []
        for seg in lines.get(line, []):
            text = vlq(seg[1] - column)
            column = seg[1]
            if seg[2] is not None:
                for slot, value in enumerate(seg[2:5]):
                    text += vlq(value - prev[slot])
                    prev[slot] = value
                if seg[5] is not None:
                    text += vlq(seg[5] - prev[3])
                    prev[3] = seg[5]
            parts.append(text)
        out.append(",".join(parts))
    return ";".join(out)


def simple_map(sources, content=None, **extra):
    data = {"version": 3, "sources": list(sources), "names": [], "mappings": ""}
    if content is not None:
        data["sourcesContent"] = list(content)
    data.update(extra)
    return data


def dump(signals):
    return json.dumps([s.to_dict() for s in signals], ensure_ascii=False)


def kinds(signals):
    return {s.kind: s for s in signals}


# --------------------------------------------------------------------------- #
# find_sourcemap_reference
# --------------------------------------------------------------------------- #

def test_line_comment_reference_is_found_and_resolved_for_display():
    js = "console.log(1);\n//# sourceMappingURL=app.js.map\n"
    ref = find_sourcemap_reference(js, script_url="https://example.test/static/js/app.js?v=3")
    assert isinstance(ref, SourceMapRef)
    assert ref.url == "app.js.map"
    assert ref.origin == "comment" and ref.style == "line"
    assert not ref.inline and not ref.legacy and ref.trailing
    assert ref.resolved_url == "https://example.test/static/js/app.js.map"
    assert js[ref.offset:].startswith("//# sourceMappingURL=")


def test_last_comment_wins():
    js = "a();\n//# sourceMappingURL=first.map\nb();\n//# sourceMappingURL=second.map"
    ref = find_sourcemap_reference(js)
    assert ref.url == "second.map"
    assert ref.resolved_url == ""  # nothing to resolve against


def test_block_comment_reference_with_and_without_space():
    assert find_sourcemap_reference("a{}\n/*# sourceMappingURL=style.css.map */").url == "style.css.map"
    ref = find_sourcemap_reference("a{}\n/*# sourceMappingURL=tight.map*/\n")
    assert ref.url == "tight.map" and ref.style == "block" and ref.trailing


def test_legacy_at_comment_is_flagged():
    ref = find_sourcemap_reference("x=1\n//@ sourceMappingURL=old.map")
    assert ref.url == "old.map" and ref.legacy


def test_comment_followed_by_code_is_not_trailing():
    ref = find_sourcemap_reference("//# sourceMappingURL=a.map\nvar later = 1;")
    assert ref.url == "a.map" and not ref.trailing


def test_header_takes_precedence_over_comment():
    js = "//# sourceMappingURL=comment.map"
    ref = find_sourcemap_reference(js, script_url="https://example.test/a/b.js",
                                   headers={"SourceMap": "/maps/b.js.map"})
    assert ref.origin == "header" and ref.header == "SourceMap" and not ref.legacy
    assert ref.url == "/maps/b.js.map"
    assert ref.resolved_url == "https://example.test/maps/b.js.map"
    assert ref.offset == -1


def test_x_sourcemap_header_is_legacy_and_case_insensitive():
    ref = find_sourcemap_reference("", headers=[("Content-Type", "text/javascript"),
                                                ("x-sourcemap", "legacy.map")])
    assert ref.header == "X-SourceMap" and ref.legacy and ref.url == "legacy.map"


def test_sourcemap_header_beats_x_sourcemap():
    ref = find_sourcemap_reference("", headers=[("X-SourceMap", "old.map"), ("sourcemap", "new.map")])
    assert ref.url == "new.map" and ref.header == "SourceMap"


@pytest.mark.parametrize("headers", [
    {}, None, {"SourceMap": ""}, {"SourceMap": "   "}, [("only-one",)], 42, [None, "x", 3],
    {"SourceMap": []},
])
def test_unusable_headers_fall_back_to_comment(headers):
    ref = find_sourcemap_reference("//# sourceMappingURL=c.map", headers=headers)
    assert ref.origin == "comment" and ref.url == "c.map"


@pytest.mark.parametrize("js", ["", None, "var a = 1;", "// sourceMappingURL=a.map",
                                "//# sourceMappingURL=", "sourceMappingURL=a.map", b""])
def test_no_reference_returns_none(js):
    assert find_sourcemap_reference(js) is None


def test_marker_inside_string_literal_is_skipped():
    js = (
        "//# sourceMappingURL=real.map\n"
        'var s = "\\n//# sourceMappingURL=" + url + "\\n";\n'
        "var t = '//# sourceMappingURL=data:application/json;base64,' + btoa(x);"
    )
    assert find_sourcemap_reference(js).url == "real.map"


def test_inline_base64_map_is_decoded():
    payload = json.dumps(MOZILLA)
    encoded = base64.b64encode(payload.encode()).decode()
    js = "f();\n//# sourceMappingURL=data:application/json;charset=utf-8;base64," + encoded
    ref = find_sourcemap_reference(js, script_url="https://example.test/a.js")
    assert ref.inline and ref.error == "" and ref.resolved_url == ""
    assert json.loads(ref.inline_json) == MOZILLA
    assert encoded not in ref.url and len(ref.url) < 200
    assert parse_sourcemap(ref.inline_json).sources == ("one.js", "two.js")


def test_inline_base64_without_padding_is_accepted():
    encoded = base64.b64encode(b'{"version":3,"sources":[],"mappings":""}').decode().rstrip("=")
    ref = find_sourcemap_reference("//# sourceMappingURL=data:application/json;base64," + encoded)
    assert ref.error == "" and json.loads(ref.inline_json)["version"] == 3


def test_inline_percent_encoded_map_is_decoded():
    ref = find_sourcemap_reference(
        "//# sourceMappingURL=data:application/json,%7B%22version%22%3A3%2C%22sources%22%3A%5B%5D%2C"
        "%22mappings%22%3A%22%22%7D")
    assert ref.inline and parse_sourcemap(ref.inline_json).version == 3


def test_inline_map_over_size_cap_is_not_decoded():
    encoded = base64.b64encode(b"{" + b" " * 5000 + b"}").decode()
    ref = find_sourcemap_reference("//# sourceMappingURL=data:application/json;base64," + encoded,
                                   max_inline_bytes=1000)
    assert ref.inline and ref.inline_json is None
    assert "size cap" in ref.error


@pytest.mark.parametrize("data_url, fragment", [
    ("data:application/json;base64,!!!not-base64!!!", "base64"),
    ("data:application/json;base64,/w==", "UTF-8"),
    ("data:text/html;base64,PGI+", "media type"),
    ("data:application/json;base64", "malformed"),
    ("data:application/json;base64,\u00e9\u00e9\u00e9\u00e9", "base64"),
])
def test_broken_inline_maps_report_an_error_instead_of_raising(data_url, fragment):
    ref = find_sourcemap_reference("//# sourceMappingURL=" + data_url)
    assert ref.inline and ref.inline_json is None
    assert fragment in ref.error


@pytest.mark.parametrize("script_url, reference, expected", [
    ("https://example.test/js/app.js", "../maps/app.map", "https://example.test/maps/app.map"),
    ("https://example.test/js/app.js", "//cdn.example.test/m.map", "https://cdn.example.test/m.map"),
    ("https://example.test/js/app.js", "http://other.test/m.map#frag", "http://other.test/m.map"),
    ("https://user:hunter2pass@example.test/js/app.js", "app.map", "https://example.test/js/app.map"),
    ("https://example.test/js/app.js", "file:///etc/passwd", ""),
    ("https://example.test/js/app.js", "javascript:alert(1)", ""),
    ("", "relative.map", ""),
    ("not a url", "relative.map", ""),
    ("http://[::1/app.js", "x.map", ""),
])
def test_reference_resolution_is_display_only(script_url, reference, expected):
    ref = find_sourcemap_reference("//# sourceMappingURL=" + reference, script_url=script_url)
    assert ref.url == reference
    assert ref.resolved_url == expected
    assert "hunter2pass" not in json.dumps(ref.to_dict())


def test_bytes_input_and_to_dict_shape():
    payload = base64.b64encode(json.dumps(simple_map(["a.js"], ["SECRET_BODY"])).encode()).decode()
    ref = find_sourcemap_reference(("x();\n//# sourceMappingURL=data:application/json;base64," + payload).encode())
    data = ref.to_dict()
    assert data["inline"] is True and data["inline_chars"] == len(ref.inline_json)
    assert "inline_json" not in data
    assert "SECRET_BODY" not in json.dumps(data) and "SECRET_BODY" not in repr(ref)


def test_overlong_reference_is_cut_and_flagged():
    ref = find_sourcemap_reference("//# sourceMappingURL=" + "a" * 20_000)
    assert len(ref.url) == sm_mod.MAX_REF_CHARS and "cut" in ref.error


def test_only_the_tail_of_an_oversized_script_is_scanned(monkeypatch):
    monkeypatch.setattr(sm_mod, "MAX_JS_CHARS", 64)
    js = "//# sourceMappingURL=head.map\n" + "x" * 500 + "\n//# sourceMappingURL=tail.map"
    ref = find_sourcemap_reference(js)
    assert ref.url == "tail.map"
    assert js[ref.offset:] == "//# sourceMappingURL=tail.map"


# --------------------------------------------------------------------------- #
# parse_sourcemap
# --------------------------------------------------------------------------- #

def test_parse_basic_fields_from_text():
    parsed = parse_sourcemap(json.dumps(MOZILLA))
    assert isinstance(parsed, SourceMap)
    assert parsed.version == 3 and parsed.file == "min.js"
    assert parsed.source_root == "http://example.com/www/js/"
    assert parsed.sources == ("one.js", "two.js")
    assert parsed.sources_content == (None, None)
    assert parsed.names == ("bar", "baz", "n")
    assert parsed.mappings == MOZILLA["mappings"]
    assert not parsed.is_indexed and not parsed.truncated and parsed.notes == ()
    assert parsed.source_paths == ("http://example.com/www/js/one.js", "http://example.com/www/js/two.js")


def test_parse_accepts_object_bytes_and_bom():
    assert parse_sourcemap(MOZILLA) == parse_sourcemap(json.dumps(MOZILLA))
    assert parse_sourcemap(b"\xef\xbb\xbf" + json.dumps(MOZILLA).encode()).file == "min.js"


@pytest.mark.parametrize("prefix", [")]}'\n", ")]}'", ")]}\n", ")]}' \t", ")]}', ignored junk\n", "\ufeff)]}'\r\n"])
def test_xssi_prefix_is_stripped(prefix):
    assert parse_sourcemap(prefix + json.dumps(MOZILLA)).sources == ("one.js", "two.js")


def test_source_root_is_only_joined_to_relative_sources():
    parsed = parse_sourcemap(simple_map(["a.js", "/abs/b.js", "webpack:///c.js", "C:\\d.js", ""],
                                        sourceRoot="root"))
    assert parsed.source_paths == ("root/a.js", "/abs/b.js", "webpack:///c.js", "C:\\d.js", "")


@pytest.mark.parametrize("version", [None, 2, 4, "three", True, 3.5, [3], {}])
def test_unsupported_version_is_rejected(version):
    data = dict(MOZILLA, version=version)
    with pytest.raises(SourceMapError, match="version"):
        parse_sourcemap(data)


def test_missing_version_is_rejected_and_string_three_is_tolerated():
    data = dict(MOZILLA)
    del data["version"]
    with pytest.raises(SourceMapError, match="version is missing"):
        parse_sourcemap(data)
    assert parse_sourcemap(dict(MOZILLA, version="3")).version == 3


MALFORMED_MAPS = [
    "", "   ", "not json", "{", "[1, 2, 3]", "null", "3", '"text"', ")]}'", ")]}'\n",
    "[" * 100_000, '{"version": ' + "9" * 10_000 + "}", None, 3, 4.5, object(), ["x"],
]


# Explicit ids keep megabyte-sized payloads out of test names and reports.
@pytest.mark.parametrize("data", MALFORMED_MAPS, ids=[f"m{i}" for i in range(len(MALFORMED_MAPS))])
def test_malformed_input_raises_sourcemap_error(data):
    with pytest.raises(SourceMapError):
        parse_sourcemap(data)


@pytest.mark.parametrize("patch", [
    {"mappings": None}, {"mappings": 7}, {"mappings": ["AAAA"]},
    {"sources": None}, {"sources": "one.js"}, {"sources": [1]}, {"sources": [["a"]]},
    {"sourcesContent": "x"}, {"sourcesContent": [5, None]}, {"sourcesContent": [{}]},
    {"names": "bar"}, {"names": [None]}, {"names": [1]},
    {"file": 3}, {"sourceRoot": ["x"]},
])
def test_wrong_field_types_are_rejected(patch):
    with pytest.raises(SourceMapError):
        parse_sourcemap(dict(MOZILLA, **patch))


def test_sourcemap_error_is_a_value_error_with_short_message():
    with pytest.raises(ValueError) as info:
        parse_sourcemap("{" + "x" * 100_000)
    assert len(str(info.value)) < 300


def test_null_sources_and_misaligned_content_are_normalised():
    parsed = parse_sourcemap(simple_map(["a.js", None, "c.js"], ["A", None]))
    assert parsed.sources == ("a.js", "", "c.js")
    assert parsed.sources_content == ("A", None, None)
    assert any("sourcesContent" in note for note in parsed.notes)
    longer = parse_sourcemap(simple_map(["a.js"], ["A", "B", "C"]))
    assert longer.sources_content == ("A",)


def test_source_count_cap_truncates_and_flags():
    parsed = parse_sourcemap(simple_map([f"s{i}.js" for i in range(10)], ["x"] * 10), max_sources=4)
    assert parsed.sources == ("s0.js", "s1.js", "s2.js", "s3.js")
    assert len(parsed.sources_content) == 4
    assert parsed.truncated and any("sources cut" in note for note in parsed.notes)


def test_total_content_cap_drops_content_not_sources():
    parsed = parse_sourcemap(simple_map(["a", "b", "c", "d"], ["1234", "5678", "9", "0"]), max_content_chars=6)
    assert parsed.sources == ("a", "b", "c", "d")
    assert parsed.sources_content == ("1234", None, "9", "0")
    assert parsed.content_chars == 6 and parsed.content_count == 3
    assert parsed.truncated


def test_oversized_map_text_is_rejected(monkeypatch):
    monkeypatch.setattr(sm_mod, "MAX_MAP_CHARS", 50)
    with pytest.raises(SourceMapError, match="size cap"):
        parse_sourcemap(json.dumps(MOZILLA))
    with pytest.raises(SourceMapError, match="size cap"):
        parse_sourcemap(json.dumps(MOZILLA).encode())


def test_oversized_mappings_are_rejected(monkeypatch):
    monkeypatch.setattr(sm_mod, "MAX_MAPPINGS_CHARS", 10)
    with pytest.raises(SourceMapError, match="size cap"):
        parse_sourcemap(MOZILLA)
    with pytest.raises(SourceMapError, match="size cap"):
        decode_mappings("A" * 11)


def test_to_dict_is_json_serialisable_and_hides_content_by_default():
    parsed = parse_sourcemap(simple_map(["a.js"], ["BODY_TEXT"], mappings="AAAA"))
    plain = json.dumps(parsed.to_dict())
    assert "BODY_TEXT" not in plain
    assert json.loads(plain)["content_chars"] == 9
    assert parsed.to_dict(include_content=True)["sources_content"] == ["BODY_TEXT"]
    assert "BODY_TEXT" not in repr(parsed)


def _indexed():
    first = {"version": 3, "sources": ["a.js"], "sourcesContent": ["A"], "names": ["x"],
             "sourceRoot": "one", "mappings": "AAAAA,EAAE"}
    second = {"version": 3, "sources": ["b.js", "c.js"], "sourcesContent": [None, "C"], "names": ["y", "z"],
              "mappings": "AAAAA;ACAAC"}
    return {"version": 3, "file": "bundle.js", "sections": [
        {"offset": {"line": 0, "column": 0}, "map": first},
        {"offset": {"line": 10, "column": 100}, "map": second},
    ]}


def test_indexed_map_is_flattened():
    parsed = parse_sourcemap(json.dumps(_indexed()))
    assert parsed.is_indexed and len(parsed.sections) == 2 and parsed.mappings == ""
    assert parsed.file == "bundle.js"
    assert parsed.sources == ("one/a.js", "b.js", "c.js")
    assert parsed.sources_content == ("A", None, "C")
    assert parsed.names == ("x", "y", "z")
    assert [(s.line, s.column, s.source_base, s.name_base) for s in parsed.sections] == [(0, 0, 0, 0), (10, 100, 1, 1)]
    assert json.loads(json.dumps(parsed.to_dict()))["sections"][1]["sources"] == 2


def test_indexed_map_section_url_is_noted_and_never_fetched():
    data = _indexed()
    data["sections"].append({"offset": {"line": 50, "column": 0}, "url": "https://example.test/part.map"})
    parsed = parse_sourcemap(data)
    assert len(parsed.sections) == 2
    assert any("not fetched" in note for note in parsed.notes)


def test_indexed_map_unsorted_sections_are_sorted_with_a_note():
    data = _indexed()
    data["sections"].reverse()
    parsed = parse_sourcemap(data)
    assert [s.line for s in parsed.sections] == [0, 10]
    assert parsed.sources == ("one/a.js", "b.js", "c.js")
    assert any("sorted" in note for note in parsed.notes)


@pytest.mark.parametrize("sections", [
    "x", [1], [{}], [{"offset": {"line": 0, "column": 0}}], [{"offset": {"line": -1, "column": 0}, "map": {}}],
    [{"offset": {"line": 0, "column": "0"}, "map": {}}], [{"offset": {"line": True, "column": 0}, "map": {}}],
    [{"offset": {"line": 0, "column": 0}, "map": "x"}],
    [{"offset": {"line": 0, "column": 0}, "map": {"version": 3, "sections": []}}],
    [{"offset": {"line": 0, "column": 0}, "map": {"version": 2, "sources": [], "mappings": ""}}],
])
def test_malformed_sections_are_rejected(sections):
    with pytest.raises(SourceMapError):
        parse_sourcemap({"version": 3, "sections": sections})


def test_caps_are_shared_across_sections():
    parsed = parse_sourcemap(_indexed(), max_sources=2)
    assert parsed.sources == ("one/a.js", "b.js") and parsed.truncated


# --------------------------------------------------------------------------- #
# decode_mappings
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("text, expected", [
    ("A", 0), ("C", 1), ("D", -1), ("E", 2), ("e", 15), ("f", -15), ("gB", 16), ("hB", -16),
    ("2H", 123), ("3H", -123), ("+/////D", 2147483647), ("B", 0),
])
def test_vlq_known_values(text, expected):
    # Checked as a delta from column 1000, because a negative first column is invalid.
    assert decode_mappings("w+B," + text) == [Segment(0, 1000), Segment(0, 1000 + expected)]
    if expected >= 0:
        assert decode_mappings(text) == [Segment(0, expected)]


def test_test_encoder_agrees_with_known_values():
    assert [vlq(v) for v in (0, 1, -1, 16, 123, -123)] == ["A", "C", "D", "gB", "2H", "3H"]


def test_mozilla_reference_map_decodes_exactly():
    assert [tuple(s) for s in decode_mappings(MOZILLA["mappings"])] == [
        (0, 1, 0, 0, 1, None), (0, 5, 0, 0, 5, None), (0, 9, 0, 0, 11, None), (0, 18, 0, 0, 21, 0),
        (0, 21, 0, 1, 3, None), (0, 28, 0, 1, 10, 1), (0, 32, 0, 1, 14, 0),
        (1, 1, 1, 0, 1, None), (1, 5, 1, 0, 5, None), (1, 9, 1, 0, 11, None), (1, 18, 1, 0, 21, 2),
        (1, 21, 1, 1, 3, None), (1, 28, 1, 1, 10, 2),
    ]


def test_roundtrip_against_independent_encoder():
    segments = []
    for line in range(0, 40, 3):
        column = 0
        for k in range(12):
            column += (line * 7 + k * 13) % 50 + 1
            pick = (line + k) % 3
            if pick == 0:
                segments.append(Segment(line, column))
            elif pick == 1:
                segments.append(Segment(line, column, (k * 5) % 9, (line * 31 + k) % 5000, (k * 977) % 300))
            else:
                segments.append(Segment(line, column, (k * 3) % 9, (line * 17) % 4000, (k * 61) % 200, (k * 11) % 70))
    assert decode_mappings(encode(segments)) == segments


def test_empty_lines_and_empty_segments_are_skipped():
    assert decode_mappings("") == []
    assert decode_mappings(";;;") == []
    assert decode_mappings(",,;,") == []
    assert decode_mappings(";;AAAA,,C;") == [Segment(2, 0, 0, 0, 0), Segment(2, 1)]


def test_generated_column_resets_per_line_but_other_fields_carry_over():
    decoded = decode_mappings("KACEA;KACEA")
    assert decoded == [Segment(0, 5, 0, 1, 2, 0), Segment(1, 5, 0, 2, 4, 0)]


def test_segment_limit_is_honoured():
    mappings = ",".join(["CAAC"] * 100)
    assert len(decode_mappings(mappings, limit=7)) == 7
    assert decode_mappings(mappings, limit=0) == []
    assert decode_mappings(mappings, limit=-5) == []
    assert len(decode_mappings(mappings)) == 100


@pytest.mark.parametrize("mappings", [
    "AA", "AAA", "AAAAAA", "AAAAAAAAAAAA",      # wrong field counts
    "g", "AAAg", "gggg,AAAA", "g;AAAA",          # unfinished VLQ
    "!", "AAAA AAAA", "AAAA\n", "AAAA=", "AA*A", "\u00e9", "AAAA,\x00",  # outside the alphabet
    "D", "AADA", "AAAD", "AAAAD", "C;D,D,D",     # negative positions
    "gggggggg", "ggggggggggggggggA", "+/////H",  # too large
])
def test_malformed_mappings_raise_sourcemap_error(mappings):
    with pytest.raises(SourceMapError):
        decode_mappings(mappings)


@pytest.mark.parametrize("value", [None, 5, b"AAAA", ["AAAA"], {}])
def test_non_string_mappings_raise_sourcemap_error(value):
    with pytest.raises(SourceMapError):
        decode_mappings(value)


def test_segment_to_dict():
    assert Segment(1, 2, 3, 4, 5, 6).to_dict() == {
        "gen_line": 1, "gen_column": 2, "source": 3, "orig_line": 4, "orig_column": 5, "name": 6}
    assert Segment(1, 2).to_dict()["source"] is None


# --------------------------------------------------------------------------- #
# original_position
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("line, column, source, orig_line, orig_column, name", [
    (0, 1, "one.js", 0, 1, None),
    (0, 18, "one.js", 0, 21, "bar"),
    (0, 28, "one.js", 1, 10, "baz"),
    (0, 32, "one.js", 1, 14, "bar"),
    (1, 1, "two.js", 0, 1, None),
    (1, 18, "two.js", 0, 21, "n"),
    (1, 28, "two.js", 1, 10, "n"),
])
def test_original_position_on_reference_map(line, column, source, orig_line, orig_column, name):
    pos = original_position(parse_sourcemap(MOZILLA), line, column)
    assert isinstance(pos, OriginalPosition)
    assert pos.source == "http://example.com/www/js/" + source
    assert (pos.line, pos.column, pos.name) == (orig_line, orig_column, name)
    assert (pos.generated_line, pos.generated_column) == (line, column)
    assert json.loads(json.dumps(pos.to_dict()))["source_index"] in (0, 1)


def test_original_position_uses_nearest_preceding_segment():
    parsed = parse_sourcemap(MOZILLA)
    pos = original_position(parsed, 0, 20)
    assert (pos.generated_column, pos.column, pos.name) == (18, 21, "bar")
    assert original_position(parsed, 0, 10_000).generated_column == 32
    assert original_position(parsed, 0, 0) is None          # before the first segment
    assert original_position(parsed, 2, 5) is None          # line without mappings
    assert original_position(parsed, -1, 0) is None and original_position(parsed, 0, -1) is None


def test_original_position_unmapped_and_out_of_range_segments():
    mappings = encode([Segment(0, 0, 0, 3, 4), Segment(0, 10), Segment(0, 20, 7, 1, 1), Segment(0, 30, 0, 5, 6, 9)])
    parsed = parse_sourcemap(simple_map(["only.js"], mappings=mappings))
    assert original_position(parsed, 0, 5).line == 3
    assert original_position(parsed, 0, 15) is None          # one-field segment
    assert original_position(parsed, 0, 25) is None          # source index 7 does not exist
    last = original_position(parsed, 0, 35)
    assert (last.line, last.column, last.name) == (5, 6, None)  # name index 9 does not exist


def test_original_position_sorts_unordered_segments():
    parsed = parse_sourcemap(simple_map(["a.js"], mappings="UAAU,LAAL"))  # columns 10 then 5
    assert original_position(parsed, 0, 7).generated_column == 5
    assert original_position(parsed, 0, 12).generated_column == 10


def test_original_position_on_indexed_map_applies_offsets():
    parsed = parse_sourcemap(_indexed())
    first = original_position(parsed, 0, 1)
    assert (first.source, first.line, first.column, first.name) == ("one/a.js", 0, 0, "x")
    assert original_position(parsed, 0, 3).column == 2
    # Section two starts at line 10, column 100; the column offset applies to its first line only.
    assert original_position(parsed, 10, 99) is None
    second = original_position(parsed, 10, 100)
    assert (second.source, second.source_index, second.name) == ("b.js", 1, "y")
    third = original_position(parsed, 11, 0)
    assert (third.source, third.source_index, third.line, third.name) == ("c.js", 2, 0, "z")


def test_indexed_section_cannot_alias_into_the_next_sections_sources():
    data = _indexed()
    data["sections"][0]["map"]["mappings"] = "ACAA"   # source index 1, but section one has one source
    assert original_position(parse_sourcemap(data), 0, 0) is None


def test_original_position_accepts_raw_json_and_rejects_bad_arguments():
    assert original_position(json.dumps(MOZILLA), 0, 1).line == 0
    with pytest.raises(TypeError):
        original_position(parse_sourcemap(MOZILLA), "0", 1)
    with pytest.raises(TypeError):
        original_position(parse_sourcemap(MOZILLA), 0, True)
    with pytest.raises(SourceMapError):
        original_position(simple_map(["a.js"], mappings="AA"), 0, 0)


# --------------------------------------------------------------------------- #
# sanitize_source_path / safe_source_tree
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("raw, expected", [
    ("webpack:///./src/app.js", "src/app.js"),
    ("webpack://my-app/./src/index.ts", "my-app/src/index.ts"),
    ("ng:///AppModule/app.component.html", "AppModule/app.component.html"),
    ("file:///C:/proj/src/a.js", "proj/src/a.js"),
    ("../../../etc/passwd", "etc/passwd"),
    ("a/./b/../c.js", "a/b/c.js"),
    ("/etc/passwd", "etc/passwd"),
    ("////a//b///c.js", "a/b/c.js"),
    ("C:\\Users\\dev\\src\\a.js", "Users/dev/src/a.js"),
    ("c:relative.js", "relative.js"),
    ("\\\\server\\share\\x.js", "server/share/x.js"),
    ("a\\..\\..\\b.js", "a/b.js"),
    ("src/a\x00.js", "src/a.js"),
    ("src/\x07\x1b[31mred.js", "src/[31mred.js"),
    ("src/evil\u202egnp.js", "src/evilgnp.js"),
    ("%2e%2e%2f%2e%2e%2fetc/shadow", "etc/shadow"),
    ("%252e%252e%252fx", "_2e_2e_2fx"),
    ("\uff0e\uff0e\uff0f\uff0e\uff0e\uff0fwin.ini", "win.ini"),
    ("\u2025/\u2025/x.js", "x.js"),
    (".\x00./.\x00./x.js", "x.js"),
    ("..  /.. ./x.js", "x.js"),
    ("src/file.txt:stream", "src/file.txt_stream"),
    ("src/CON", "src/_CON"),
    ("nul.txt", "_nul.txt"),
    ("COM1.js", "_COM1.js"),
    ("src/a<b>|c?.js", "src/a_b__c_.js"),
    ("~/.ssh/id_rsa", "_~/.ssh/id_rsa"),
    ("src/.env", "src/.env"),
    ("trailing.dot./x", "trailing.dot/x"),
    ("", "unnamed"),
    ("../..", "unnamed"),
    ("webpack:///", "unnamed"),
    (None, "unnamed"),
])
def test_sanitize_source_path(raw, expected):
    assert sanitize_source_path(raw) == expected


HOSTILE_PATHS = [
    "../../../../etc/passwd", "..\\..\\..\\windows\\system32\\config\\sam", "/etc/shadow", "\\\\?\\C:\\x",
    "C:\\Windows\\win.ini", "C:/Windows/win.ini", "c:..\\..\\x", "//host/share/x", "\\\\host\\share\\x",
    "a/../../../../b", "a/..\\..\\b", "....//....//etc/passwd", "..%2f..%2f..%2fetc%2fpasswd",
    "%2e%2e/%2e%2e/x", "..%5c..%5cx", "%00../x", "..\x00/..\x00/x", "\uff0e\uff0e/\uff0e\uff0e/x",
    "\u2025\u2025/x", "..\u200b/x", "\u202e../x", ".. /.. /x", ". ./. ./x", "../", "..", ".", "/", "\\",
    "webpack:///../../../../../x", "webpack://../../x", "file:///../../x", "file://C:/../../x",
    "ng://../x", "a:b:../../x", "x/~/../../y", "~root/.bashrc", "~/x", "CON", "NUL.txt", "a/PRN/b",
    "COM\u00b9", "aux .txt", "\t../\n../x", "a\r\n../../b", "..../..../x", "..;/..;/x", "D:", "D:..",
    "/" * 5000, "../" * 3000 + "x", "a/" * 3000 + "x", "A" * 10_000, "\x00" * 100, "%" * 500,
    "\ud800../x", "\ufeff../\ufeff../x", "x" + "/.." * 100, b"../../bytes".decode(), "C:\\..\\..\\x:y",
]


@pytest.mark.parametrize("raw", HOSTILE_PATHS, ids=[f"p{i}" for i in range(len(HOSTILE_PATHS))])
def test_sanitised_path_can_never_escape_a_root(raw):
    path = sanitize_source_path(raw)
    assert path and not path.startswith(("/", "\\", "~")) and not path.endswith("/")
    assert "\\" not in path and ":" not in path and "\x00" not in path
    assert all(c.isprintable() for c in path)
    parts = path.split("/")
    assert all(p and p not in (".", "..") and not p.endswith((".", " ")) for p in parts)
    assert len(path) <= 240 or len(parts) == 1
    assert all(len(p) <= 101 for p in parts)
    posix_root = "/srv/out"
    assert posixpath.normpath(posixpath.join(posix_root, path)).startswith(posix_root + "/")
    win_root = "C:\\out"
    joined = ntpath.normpath(ntpath.join(win_root, path.replace("/", "\\")))
    assert joined.startswith(win_root + "\\")
    assert not ntpath.isabs(path) and not ntpath.splitdrive(path)[0]
    assert sanitize_source_path(path) == path   # idempotent


def test_safe_source_tree_maps_sanitised_paths_to_content():
    tree = safe_source_tree(simple_map(
        ["webpack:///./src/a.js", "webpack:///../../../etc/passwd", "webpack:///./src/no-content.js"],
        ["A", "root:x:0:0", None]))
    assert tree == {"src/a.js": "A", "etc/passwd": "root:x:0:0"}
    assert list(tree) == ["src/a.js", "etc/passwd"]


def test_safe_source_tree_applies_source_root_and_handles_indexed_maps():
    assert list(safe_source_tree(_indexed())) == ["one/a.js", "c.js"]


def test_safe_source_tree_deduplicates_collisions():
    tree = safe_source_tree(simple_map(
        ["src/a.js", "./src/a.js", "webpack:///src/a.js", "SRC/A.JS", "src/.env", "x/../src/.env",
         "Makefile", "/Makefile", "", ".."],
        list("0123456789")))
    assert tree == {
        "src/a.js": "0", "src/a~2.js": "1", "src/a~3.js": "2", "SRC/A~4.JS": "3",
        "src/.env": "4", "x/src/.env": "5", "Makefile": "6", "Makefile~2": "7",
        "unnamed": "8", "unnamed~2": "9",
    }
    assert len({k.casefold() for k in tree}) == len(tree)


def test_safe_source_tree_resolves_file_versus_directory_conflicts():
    tree = safe_source_tree(simple_map(["a", "a/b.js", "c/d.js", "c", "a~2"], ["1", "2", "3", "4", "5"]))
    assert tree == {"a": "1", "a_b.js": "2", "c/d.js": "3", "c~2": "4", "a~2": "5"}
    files = {k.casefold() for k in tree}
    for key in files:
        segs = key.split("/")
        assert not any("/".join(segs[:n]) in files for n in range(1, len(segs)))


def test_safe_source_tree_with_precolliding_suffix_names_stays_unique():
    sources = ["a.js", "a~2.js", "a.js", "a.js", "a~2.js"]
    tree = safe_source_tree(simple_map(sources, [str(i) for i in range(5)]))
    assert len(tree) == 5 and sorted(tree.values()) == ["0", "1", "2", "3", "4"]


def test_safe_source_tree_returns_a_dict_and_touches_no_file(monkeypatch, tmp_path):
    def forbidden(*args, **kwargs):
        raise AssertionError("filesystem access attempted")

    monkeypatch.setattr(builtins, "open", forbidden)
    monkeypatch.chdir(tmp_path)
    tree = safe_source_tree(simple_map(["../../escape.txt", "/abs/x.js"], ["one", "two"]))
    assert type(tree) is dict and tree == {"escape.txt": "one", "abs/x.js": "two"}
    monkeypatch.undo()
    assert list(tmp_path.iterdir()) == []


# --------------------------------------------------------------------------- #
# analyze_sourcemap
# --------------------------------------------------------------------------- #

def test_sources_exposed_with_content_is_low_priority():
    signals = analyze_sourcemap(simple_map(["webpack:///./src/a.ts", "webpack:///./src/b.ts"], ["aa", None]),
                                source="https://example.test/app.js.map")
    assert all(isinstance(s, Signal) and s.analyzer == "sourcemap" for s in signals)
    exposed = kinds(signals)["sourcemap.sources-exposed"]
    assert exposed.severity == "low"
    assert exposed.detail["sources"] == 2 and exposed.detail["with_content"] == 1
    assert exposed.location == "https://example.test/app.js.map"
    assert "src/a.ts" in exposed.evidence


def test_sources_exposed_without_content_is_informational():
    signals = kinds(analyze_sourcemap(simple_map(["src/a.ts"])))
    assert signals["sourcemap.sources-exposed"].severity == "info"
    assert signals["sourcemap.sources-exposed"].detail["with_content"] == 0
    assert "sourcemap.recovered-size" not in signals


def test_third_party_only_content_does_not_raise_priority():
    signals = kinds(analyze_sourcemap(simple_map(["webpack:///./node_modules/react/index.js"], ["x"])))
    assert signals["sourcemap.sources-exposed"].severity == "info"
    assert signals["sourcemap.sources-exposed"].detail["first_party_with_content"] == 0


@pytest.mark.parametrize("path, category", [
    ("webpack:///./.env", "env-file"),
    ("webpack:///./config/.env.production.local", "env-file"),
    ("webpack:///./deploy/server.pem", "credential-file"),
    ("src/.npmrc", "credential-file"),
    ("webpack:///./src/secrets.json", "credential-file"),
    ("webpack:///./src/environments/environment.prod.ts", "config"),
    ("webpack:///./webpack.config.js", "config"),
    ("webpack:///./docker-compose.yml", "config"),
    ("webpack:///./src/config/index.js", "config"),
    ("webpack:///./server/routes/users.js", "server-side"),
    ("webpack:///./scripts/deploy.sh", "server-side"),
    ("webpack:///./src/pages/api/login.ts", "server-side"),
    ("webpack:///./app/db.server.ts", "server-side"),
    ("C:\\proj\\backend\\Main.java", "server-side"),
    ("webpack:///./src/admin/Users.vue?vue&type=script", "internal-area"),
    ("webpack:///./src/__tests__/login.test.tsx", "test-fixture"),
    ("webpack:///./src/fixtures/users.json", "test-fixture"),
    ("webpack:///./src/Button.stories.tsx", "test-fixture"),
    ("webpack:///./node_modules/css-loader/dist/cjs.js!./src/config/theme.css", "config"),
])
def test_interesting_paths_are_classified(path, category):
    signals = kinds(analyze_sourcemap(simple_map([path, "webpack:///./src/plain.js"], ["x", "y"])))
    hit = signals[f"sourcemap.interesting.{category}"]
    assert hit.detail["count"] == 1 and hit.detail["with_content"] == 1
    assert len(hit.detail["examples"]) == 1


@pytest.mark.parametrize("path", [
    "webpack:///./src/components/Button.tsx",
    "webpack:///./src/environment-banner/index.tsx",
    "webpack:///./node_modules/dotenv/.env",
    "webpack:///./node_modules/foo/server/index.js",
    "webpack:///./node_modules/foo/__tests__/a.test.js",
    "webpack:///./src/keyboard.js",
    "webpack:///./src/home/components/Hero.vue",
])
def test_ordinary_and_third_party_paths_are_not_flagged(path):
    signals = analyze_sourcemap(simple_map([path]))
    assert not [s for s in signals if s.kind.startswith("sourcemap.interesting.")]
    assert "sourcemap.build-path-accounts" not in kinds(signals)


def test_env_file_signal_outranks_informational_ones():
    signals = analyze_sourcemap(simple_map(["src/.env", "src/a.test.js", "src/a.js"], ["K=V", "t", "a"]))
    assert signals[0].kind == "sourcemap.interesting.env-file" and signals[0].severity == "medium"
    ranks = [s.rank for s in signals]
    assert ranks == sorted(ranks, reverse=True)


def test_node_modules_ratio_and_package_names():
    sources = [
        "webpack:///./src/a.js",
        "webpack:///./node_modules/react/index.js",
        "webpack:///./node_modules/@acme/ui-kit/dist/index.js",
        "webpack:///./node_modules/@acme-internal/billing-core/lib/x.js",
        "webpack:///./node_modules/.pnpm/@scope+pkg@1.0.0/node_modules/@scope/pkg/index.js",
    ]
    signals = kinds(analyze_sourcemap(simple_map(sources)))
    ratio = signals["sourcemap.node-modules-ratio"]
    assert ratio.detail == {"third_party": 4, "first_party": 1, "ratio": 0.8, "packages": 4}
    assert "80%" in ratio.title
    assert signals["sourcemap.scoped-packages"].detail["packages"] == [
        "@acme-internal/billing-core", "@acme/ui-kit", "@scope/pkg"]
    internal = signals["sourcemap.internal-package-names"]
    assert internal.detail["packages"] == ["@acme-internal/billing-core"] and internal.severity == "low"


@pytest.mark.parametrize("path", [
    "/Users/jdoe-secretname/work/app/src/index.ts",
    "/home/jdoe-secretname/app/src/index.ts",
    "C:\\Users\\jdoe-secretname\\source\\repos\\app\\src\\index.ts",
    "c:/users/jdoe-secretname/app/src/index.ts",
    "file:///Users/jdoe-secretname/app/src/index.ts",
    "file:///C:/Users/jdoe-secretname/app/src/index.ts",
    "webpack:///C:/Users/jdoe-secretname/app/src/index.ts",
    "webpack:////home/jdoe-secretname/app/src/index.ts",
    "webpack://app//Users/jdoe-secretname/app/src/index.ts",
    "../../../../Users/jdoe-secretname/app/node_modules/x/index.js",
    "webpack:///../../home/jdoe-secretname/shared/lib.ts",
    "/mnt/c/Users/jdoe-secretname/app/src/index.ts",
    "/Users/jdoe-secretname/.env",
    "/home/jdoe-secretname/app/server/__tests__/config/secrets.json",
])
def test_build_path_account_names_are_redacted_everywhere(path):
    signals = analyze_sourcemap(simple_map([path], ["content"], file=path), source="m.map")
    accounts = kinds(signals)["sourcemap.build-path-accounts"]
    assert accounts.severity == "low"
    assert accounts.detail["accounts"] == 1 and accounts.detail["ci_like_accounts"] == 0
    assert "sourcemap.absolute-build-paths" in kinds(signals)
    output = dump(signals) + " ".join(s.evidence + s.title for s in signals)
    assert "jdoe-secretname" not in output
    assert "secretname" not in output
    assert "redacted" in accounts.evidence


def test_short_account_names_are_fully_masked_and_ci_accounts_lower_priority():
    signals = analyze_sourcemap(simple_map(["/home/runner/work/app/src/a.ts", "/Users/zoe/app/b.ts"]))
    accounts = kinds(signals)["sourcemap.build-path-accounts"]
    assert accounts.detail["accounts"] == 2 and accounts.detail["ci_like_accounts"] == 1
    assert "/zoe/" not in dump(signals) and "/Users/***/" in dump(signals)
    only_ci = kinds(analyze_sourcemap(simple_map(["/home/runner/work/app/src/a.ts"])))
    assert only_ci["sourcemap.build-path-accounts"].severity == "info"


def test_account_name_in_source_root_and_file_is_redacted():
    data = simple_map(["src/a.ts"], ["x"], sourceRoot="/Users/topsecretuser", file="/home/otherhiddenuser/dist/app.js")
    signals = analyze_sourcemap(data)
    assert kinds(signals)["sourcemap.build-path-accounts"].detail["accounts"] == 2
    output = dump(signals)
    assert "topsecretuser" not in output and "otherhiddenuser" not in output
    bare = analyze_sourcemap(simple_map(["a.ts"], file="C:\\Users\\barehiddenuser"))
    assert kinds(bare)["sourcemap.build-path-accounts"].detail["accounts"] == 1
    assert "barehiddenuser" not in dump(bare)


def test_credentials_in_source_label_are_redacted():
    signals = analyze_sourcemap(simple_map(["a.ts"]), source="https://ci:Pa55w0rdValue@example.test/app.js.map")
    assert signals and "Pa55w0rdValue" not in dump(signals)
    assert all(s.location == "https://[redacted]@example.test/app.js.map" for s in signals)


def test_url_credentials_in_source_paths_are_redacted():
    signals = analyze_sourcemap(simple_map(["https://deploy:S3cr3tT0ken@git.example.test/src/a.js"], ["x"]))
    output = dump(signals)
    assert "S3cr3tT0ken" not in output and "[redacted]@git.example.test" in output


def test_absolute_paths_without_account_are_reported_separately():
    signals = kinds(analyze_sourcemap(simple_map(["/builds/group/project/src/a.ts", "D:\\a\\1\\s\\src\\b.ts", "src/c.ts"])))
    assert signals["sourcemap.absolute-build-paths"].detail["count"] == 2
    assert "sourcemap.build-path-accounts" not in signals


def test_recovered_size_totals():
    signals = kinds(analyze_sourcemap(simple_map(
        ["src/a.js", "node_modules/big/index.js", "src/none.js"], ["12345", "x" * 100, None])))
    size = signals["sourcemap.recovered-size"]
    assert size.detail["chars"] == 105 and size.detail["files"] == 2
    assert size.detail["first_party_chars"] == 5
    assert size.detail["largest"] == {"path": "node_modules/big/index.js", "chars": 100}
    assert "105" in size.title


def test_truncated_map_is_signalled():
    parsed = parse_sourcemap(simple_map(["a.js", "b.js", "c.js"]), max_sources=1)
    signals = kinds(analyze_sourcemap(parsed))
    assert "sourcemap.truncated" in signals
    assert signals["sourcemap.sources-exposed"].detail["sources"] == 1


def test_empty_map_produces_no_signals():
    assert analyze_sourcemap(simple_map([])) == []
    assert analyze_sourcemap('{"version":3,"sources":[],"mappings":""}') == []


def test_analyze_rejects_malformed_input_cleanly():
    with pytest.raises(SourceMapError):
        analyze_sourcemap("not a map")
    with pytest.raises(SourceMapError):
        safe_source_tree({"version": 1})


def test_signals_are_deterministic_factual_and_serialisable():
    data = simple_map(
        ["/Users/someone/app/src/.env", "webpack:///./src/server/api.ts", "webpack:///./node_modules/@x/y/i.js",
         "webpack:///./src/a.test.ts", "webpack:///./src/a.ts"],
        ["A=1", "b", "c", "d", "e"])
    first = analyze_sourcemap(data, source="s")
    second = analyze_sourcemap(json.dumps(data), source="s")
    assert dump(first) == dump(second)
    assert len({(s.kind, s.location) for s in first}) == len(first)
    for signal in first:
        lowered = signal.title.lower()
        assert "vulnerab" not in lowered and "exploit" not in lowered
        assert signal.kind.startswith("sourcemap.") and len(signal.evidence) <= 300
        assert signal.references


def test_hostile_path_text_cannot_break_evidence():
    nasty = "src/\x1b[2J\r\n<script>alert(1)</script>/" + "A" * 5000 + "/.env"
    signals = analyze_sourcemap(simple_map([nasty], ["x"]), source="m\r\nInjected: header" + "z" * 1000)
    for signal in signals:
        assert "\n" not in signal.evidence and "\x1b" not in signal.evidence
        assert "\n" not in signal.location and len(signal.location) <= 200
        for example in signal.detail.get("examples", []):
            assert len(example) <= 160 and "\n" not in example


# --------------------------------------------------------------------------- #
# Offline and performance guards
# --------------------------------------------------------------------------- #

def test_full_pipeline_never_opens_a_socket(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    data = dict(_indexed())
    data["sections"] = data["sections"] + [{"offset": {"line": 99, "column": 0}, "url": "http://example.test/x.map"}]
    encoded = base64.b64encode(json.dumps(data).encode()).decode()
    ref = find_sourcemap_reference("//# sourceMappingURL=data:application/json;base64," + encoded,
                                   script_url="https://example.test/a.js",
                                   headers={"X-Other": "http://example.test/ignored.map"})
    parsed = parse_sourcemap(ref.inline_json)
    assert original_position(parsed, 0, 0) is not None
    assert safe_source_tree(parsed) and analyze_sourcemap(parsed, source=ref.url)
    remote = find_sourcemap_reference("//# sourceMappingURL=http://example.test/remote.map")
    assert remote.resolved_url == "http://example.test/remote.map" and remote.inline_json is None


@pytest.mark.parametrize("mappings", [
    pytest.param(",".join(["CAAC"] * 200_000), id="valid-segments"),
    pytest.param(";" * 1_000_000, id="empty-lines"),
    pytest.param("," * 1_000_000, id="empty-segments"),
    pytest.param("g" * 1_000_000, id="endless-continuation"),
    pytest.param("A" * 1_000_000, id="endless-segment"),
    pytest.param("ggggggA," * 125_000, id="wide-values"),
])
def test_one_megabyte_of_hostile_mappings_is_fast(mappings):
    started = time.perf_counter()
    try:
        decoded = decode_mappings(mappings)
    except SourceMapError:
        decoded = []
    assert time.perf_counter() - started < 2.0
    assert len(decoded) <= sm_mod.MAX_SEGMENTS


def test_one_megabyte_hostile_script_is_fast():
    hostile = [
        "//# sourceMappingURL=" * 50_000,
        "/*# sourceMappingURL=" + "a" * 1_000_000,
        '"//# sourceMappingURL="+x;' * 40_000,
        "//#" + " " * 1_000_000 + "sourceMappingURL=x",
        "//# sourceMappingURL=data:application/json;base64," + "A" * 1_000_000,
        "//# sourceMappingURL=data:" + ";" * 1_000_000,
    ]
    started = time.perf_counter()
    for js in hostile:
        find_sourcemap_reference(js, script_url="https://example.test/a.js")
    assert time.perf_counter() - started < 2.0


def test_hostile_source_lists_are_analysed_quickly():
    sources = (
        ["/" * 2000 + ".env"] * 2000
        + ["a/" * 1000 + "x" * 3000 + ".pem"] * 2000
        + ["../" * 600 + "Users/" + "u" * 200 + "/x"] * 2000
        + ["webpack:///" + "node_modules/" * 150 + "@a/b/c.js"] * 2000
        + ["same/name.js"] * 5000
    )
    data = simple_map(sources, ["x"] * len(sources))
    started = time.perf_counter()
    parsed = parse_sourcemap(data)
    tree = safe_source_tree(parsed)
    signals = analyze_sourcemap(parsed)
    assert time.perf_counter() - started < 5.0
    assert len(tree) == len(sources) and signals
    assert "same/name~5000.js" in tree
