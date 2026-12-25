"""Tests for raven.reqlab.query_builder — offline URL query-string workbench."""
from __future__ import annotations

import pytest

from raven.reqlab import query_builder as qb
from raven.reqlab.query_builder import (
    BuildResult,
    NOTE_KINDS,
    ParamDiff,
    ParseResult,
    QueryParam,
    build,
    diff,
    parse,
)


# --------------------------------------------------------------------------- helpers

def _note_kinds(notes) -> list:
    return [item.split(":", 1)[0] for item in notes]


def _assert_notes_known(notes) -> None:
    for kind in _note_kinds(notes):
        assert kind in NOTE_KINDS, f"note kind {kind!r} is not declared in NOTE_KINDS"


# A value that is clearly credential-shaped by its own value (benign name).
SECRET_VALUE = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0"
# A 28-char opaque value under a secret-reading name.
NAMED_SECRET = "OpaqueTokenValue012345678901"


# --------------------------------------------------------------------------- parse: happy path

def test_parse_full_url_decomposes_and_keeps_order_and_duplicates():
    result = parse("https://ex.ample/p/q?a=1&b=two&a=2")
    assert isinstance(result, ParseResult)
    assert result.is_url is True
    assert (result.scheme, result.host, result.path) == ("https", "ex.ample", "/p/q")
    assert [(p.name, p.value) for p in result.params] == [("a", "1"), ("b", "two"), ("a", "2")]
    _assert_notes_known(result.notes)


def test_parse_percent_and_plus_are_decoded():
    result = parse("https://h.tld/?q=hello%20world&r=a%2Bb&s=x+y")
    assert dict((p.name, p.value) for p in result.params) == {
        "q": "hello world", "r": "a+b", "s": "x y"}


@pytest.mark.parametrize("text,is_url", [
    ("a=1&b=2", False),
    ("?a=1&b=2", False),
    ("/path?a=1", True),
    ("https://host/x?a=1", True),
])
def test_parse_url_vs_bare_query_classification(text, is_url):
    result = parse(text)
    assert result.is_url is is_url
    assert [(p.name, p.value) for p in result.params] == [("a", "1")] + ([("b", "2")] if "b=2" in text else [])


def test_parse_drops_userinfo_credentials_from_host():
    result = parse("https://user:s3cr3t@host.tld/x?z=9")
    assert result.host == "host.tld"
    assert "user" not in result.host and "s3cr3t" not in result.host
    assert "userinfo-removed" in _note_kinds(result.notes)


def test_parse_relative_query_path():
    result = parse("/search?term=cat&page=2")
    assert result.path == "/search"
    assert [(p.name, p.value) for p in result.params] == [("term", "cat"), ("page", "2")]


# --------------------------------------------------------------------------- parse: clean / empty

def test_parse_no_parameters_notes_but_no_params():
    result = parse("https://host.tld/path")
    assert result.params == ()
    assert result.is_url is True


def test_parse_bare_flag_token_is_kept_as_empty_value():
    # keep_blank_values preserves a valueless flag for round-tripping
    result = parse("https://h.tld/?debug&a=1")
    assert [(p.name, p.value) for p in result.params] == [("debug", ""), ("a", "1")]


def test_parse_query_without_pairs_is_noted():
    result = parse("https://h.tld/?&&")
    assert result.params == ()
    assert "no-parameters" in _note_kinds(result.notes)


# --------------------------------------------------------------------------- parse: defensive

@pytest.mark.parametrize("junk", [None, 123, 4.5, True, {"a": "1"}, object()])
def test_parse_junk_never_raises(junk):
    result = parse(junk)
    assert isinstance(result, ParseResult)
    assert result.params == ()
    _assert_notes_known(result.notes)


def test_parse_accepts_bytes():
    result = parse(b"https://h.tld/?a=1&b=2")
    assert [(p.name, p.value) for p in result.params] == [("a", "1"), ("b", "2")]


# --------------------------------------------------------------------------- parse: caps

def test_parse_value_byte_cap():
    oversized = "a=" + "x" * (qb.MAX_VALUE_CHARS + 50)
    result = parse(oversized)
    assert len(result.params[0].value) == qb.MAX_VALUE_CHARS
    assert "value-truncated" in _note_kinds(result.notes)


def test_parse_name_byte_cap():
    oversized = ("n" * (qb.MAX_NAME_CHARS + 50)) + "=1"
    result = parse(oversized)
    assert len(result.params[0].name) == qb.MAX_NAME_CHARS
    assert "name-truncated" in _note_kinds(result.notes)


def test_parse_parameter_count_cap():
    query = "&".join(f"p{i}=1" for i in range(qb.MAX_PARAMS + 25))
    result = parse(query)
    assert len(result.params) <= qb.MAX_PARAMS
    assert "input-truncated" in _note_kinds(result.notes)


def test_parse_input_char_cap():
    huge = "a=" + "x" * (qb.MAX_INPUT + 10)
    result = parse(huge)
    assert "input-truncated" in _note_kinds(result.notes)


# --------------------------------------------------------------------------- build

def test_build_from_pairs_encodes_fields():
    result = build([("a", "1"), ("b", "hello world"), ("a", "2")])
    assert isinstance(result, BuildResult)
    assert result.query == "a=1&b=hello+world&a=2"
    assert result.url == ""


def test_build_percent_encodes_reserved_characters():
    result = build([("q", "a&b=c/d?e")])
    # none of the raw delimiters survive into the query
    assert "&" not in result.query.replace("q=", "")
    assert "=" not in result.query[2:]
    assert "/" not in result.query and "?" not in result.query


def test_build_strips_control_characters():
    result = build([("a", "line1\r\nline2\x00")])
    assert "\r" not in result.query and "\n" not in result.query and "\x00" not in result.query


@pytest.mark.parametrize("rows", [
    {"a": "1", "b": "2"},
    [QueryParam("a", "1"), QueryParam("b", "2")],
    [{"name": "a", "value": "1"}, {"name": "b", "value": "2"}],
    [("a", "1"), ("b", "2")],
])
def test_build_accepts_pair_shapes(rows):
    assert build(rows).query == "a=1&b=2"


def test_build_skips_empty_name():
    result = build([("", "1"), ("b", "2")])
    assert result.query == "b=2"
    assert "empty-input" in _note_kinds(result.notes)


def test_build_with_base_returns_full_url_and_keeps_fragment():
    result = build({"q": "x y"}, base="https://ex.ample/search#frag")
    assert result.url == "https://ex.ample/search?q=x+y#frag"
    assert result.query == "q=x+y"


def test_build_with_malformed_base_type():
    result = build({"q": "1"}, base=12345)
    assert result.url == ""
    assert "malformed-base" in _note_kinds(result.notes)


@pytest.mark.parametrize("junk", [None, "a=1", b"a=1", 42])
def test_build_junk_never_raises(junk):
    result = build(junk)
    assert isinstance(result, BuildResult)
    _assert_notes_known(result.notes)


def test_build_parameter_count_cap():
    rows = [(f"p{i}", "1") for i in range(qb.MAX_PARAMS + 10)]
    result = build(rows)
    assert result.query.count("=") <= qb.MAX_PARAMS
    assert "input-truncated" in _note_kinds(result.notes)


# --------------------------------------------------------------------------- round trip

@pytest.mark.parametrize("query", [
    "a=1&b=2",
    "a=hello+world&b=a%2Bb",
    "x=1&x=2&x=3",
    "empty=&q=value",
    "u=%E2%9C%93&p=%2Fpath%2F",
])
def test_round_trip_parse_build_parse_is_stable(query):
    first = [(p.name, p.value) for p in parse(query).params]
    rebuilt = build(first).query
    second = [(p.name, p.value) for p in parse(rebuilt).params]
    assert first == second


# --------------------------------------------------------------------------- diff

def test_diff_detects_added_removed_changed_unchanged():
    result = diff("a=1&b=2&d=keep", "a=9&c=3&d=keep")
    assert isinstance(result, ParamDiff)
    assert [(c.name, c.old, c.new) for c in result.changed] == [("a", ("1",), ("9",))]
    assert [(c.name, c.old) for c in result.removed] == [("b", ("2",))]
    assert [(c.name, c.new) for c in result.added] == [("c", ("3",))]
    assert result.unchanged == 1
    assert result.identical is False
    assert result.total == 3


def test_diff_identical_inputs():
    result = diff("a=1&b=2", "b=2&a=1")
    # same name/value pairs (per-name value lists equal) -> no changes
    assert result.identical is True
    assert result.total == 0
    assert result.unchanged == 2


def test_diff_multivalued_grouping():
    result = diff("id=1&id=2", "id=1&id=2&id=3")
    assert [(c.name, c.old, c.new) for c in result.changed] == [("id", ("1", "2"), ("1", "2", "3"))]


def test_diff_full_urls_compare_query_only():
    result = diff("https://h.tld/a?x=1", "https://h.tld/b?x=2")
    assert [(c.name, c.old, c.new) for c in result.changed] == [("x", ("1",), ("2",))]


def test_diff_is_deterministic():
    a, b = "a=1&b=2&c=3", "a=1&b=9&z=0"
    assert diff(a, b).to_dict() == diff(a, b).to_dict()


@pytest.mark.parametrize("a,b", [(None, None), (123, {"x": 1}), ("a=1", object())])
def test_diff_junk_never_raises(a, b):
    result = diff(a, b)
    assert isinstance(result, ParamDiff)
    _assert_notes_known(result.notes)


def test_diff_carries_disclaimer():
    result = diff("a=1", "a=2")
    assert result.disclaimer == qb.DISCLAIMER
    assert result.to_dict()["disclaimer"] == qb.DISCLAIMER


# --------------------------------------------------------------------------- redaction

def test_parse_masks_credential_shaped_value_in_dict_but_keeps_field():
    result = parse(f"https://h.tld/?next={SECRET_VALUE}")
    param = result.params[0]
    # the real value is kept for editing
    assert param.value == SECRET_VALUE
    # but it is masked in the display dict
    shown = param.to_dict()["value"]
    assert SECRET_VALUE not in shown
    assert param.to_dict(redact=False)["value"] == SECRET_VALUE


def test_parse_masks_secret_named_value():
    result = parse(f"https://h.tld/?token={NAMED_SECRET}")
    shown = result.params[0].to_dict()["value"]
    assert NAMED_SECRET not in shown


def test_parse_keeps_ordinary_values_visible():
    result = parse("https://h.tld/?page=2&lang=en-US")
    shown = {p.name: p.to_dict()["value"] for p in result.params}
    assert shown == {"page": "2", "lang": "en-US"}


def test_diff_masks_credential_values_in_output():
    old = f"token={NAMED_SECRET}"
    new = f"token={NAMED_SECRET}9"
    dumped = diff(old, new).to_dict()
    text = repr(dumped)
    assert NAMED_SECRET not in text
    assert "token" in text  # the name is still visible


def test_build_output_is_not_redacted():
    # build produces the deliverable the researcher pastes; it is kept verbatim
    result = build([("token", NAMED_SECRET)])
    assert NAMED_SECRET in result.query


# --------------------------------------------------------------------------- neutral wording

def test_no_verdict_language_anywhere():
    banned = ("vulnerable", "exploitable", "vulnerability", "exploit")
    samples = [
        qb.DISCLAIMER.lower(),
        parse(f"https://u:p@h.tld/?token={NAMED_SECRET}&a=1").to_dict().__repr__().lower(),
        build([("a", "1")], base="x").to_dict().__repr__().lower(),
        diff("a=1&b=2", "a=2&c=3").to_dict().__repr__().lower(),
    ]
    for sample in samples:
        for word in banned:
            assert word not in sample


def test_all_declared_note_kinds_are_strings():
    assert all(isinstance(k, str) and k for k in NOTE_KINDS)
