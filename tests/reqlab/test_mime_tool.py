"""Tests for raven.reqlab.mime_tool: the offline media-type / Content-Type inspector."""
from __future__ import annotations

import pytest

from raven.reqlab import mime_tool as mt
from raven.reqlab.mime_tool import (
    DISCLAIMER,
    MAX_INPUT,
    MAX_PARAMS,
    MAX_PARAM_CHARS,
    MAX_RAW_CHARS,
    MediaType,
    NOTE_KINDS,
    parse,
)


def note_kinds(result):
    return {item.split(":", 1)[0] for item in result.notes}


# --------------------------------------------------------------------------- parse: type/subtype

def test_parse_application_json():
    m = parse("application/json")
    assert isinstance(m, MediaType)
    assert m.valid is True
    assert m.full_type == "application/json"
    assert m.top_type == "application"
    assert m.subtype == "json"
    assert m.suffix == ""
    assert m.params == ()
    assert m.is_text is False
    assert m.is_multipart is False
    assert m.has_suffix is False


def test_parse_lowercases_the_type():
    m = parse("Application/JSON")
    assert m.full_type == "application/json"
    assert m.top_type == "application"
    assert m.subtype == "json"


def test_parse_accepts_bytes():
    m = parse(b"application/json")
    assert m.valid is True
    assert m.full_type == "application/json"


@pytest.mark.parametrize("full,top,sub", [
    ("text/html", "text", "html"),
    ("text/plain", "text", "plain"),
    ("image/png", "image", "png"),
    ("multipart/form-data", "multipart", "form-data"),
    ("application/octet-stream", "application", "octet-stream"),
])
def test_parse_various_types(full, top, sub):
    m = parse(full)
    assert (m.top_type, m.subtype) == (top, sub)
    assert m.full_type == full


# --------------------------------------------------------------------------- charset parameter

def test_parse_charset_param():
    m = parse("text/html; charset=utf-8")
    assert m.valid is True
    assert m.top_type == "text"
    assert m.subtype == "html"
    assert m.parameters == {"charset": "utf-8"}
    assert m.charset == "utf-8"
    assert m.get("CHARSET") == "utf-8"          # case-insensitive lookup
    # charset present on a text/* type => NOT flagged as absent
    assert "charset-absent" not in note_kinds(m)


def test_text_type_without_charset_is_noted():
    m = parse("text/plain")
    assert m.charset is None
    assert "charset-absent" in note_kinds(m)
    # the note must read as a neutral review prompt, not a verdict
    joined = " ".join(m.notes).lower()
    assert "to be confirmed" in joined


def test_non_text_type_without_charset_is_not_noted():
    m = parse("application/json")
    assert "charset-absent" not in note_kinds(m)


# --------------------------------------------------------------------------- boundary parameter

def test_parse_multipart_boundary_present():
    m = parse("multipart/form-data; boundary=----X")
    assert m.is_multipart is True
    assert m.boundary == "----X"
    assert m.parameters == {"boundary": "----X"}
    assert "boundary-present" in note_kinds(m)


def test_multipart_without_boundary_is_noted():
    m = parse("multipart/mixed")
    assert m.is_multipart is True
    assert m.boundary is None
    assert "boundary-absent" in note_kinds(m)


# --------------------------------------------------------------------------- structured-syntax suffix

def test_parse_json_suffix_detected():
    m = parse("application/vnd.api+json")
    assert m.valid is True
    assert m.top_type == "application"
    assert m.subtype == "vnd.api+json"
    assert m.suffix == "+json"
    assert m.has_suffix is True
    assert "suffix-present" in note_kinds(m)


def test_parse_xml_suffix_detected():
    m = parse("image/svg+xml")
    assert m.subtype == "svg+xml"
    assert m.suffix == "+xml"
    assert m.has_suffix is True
    assert "suffix-present" in note_kinds(m)


def test_plain_subtype_has_no_suffix():
    m = parse("application/xml")
    assert m.suffix == ""
    assert m.has_suffix is False
    assert "suffix-present" not in note_kinds(m)


# --------------------------------------------------------------------------- parameter handling

def test_parameter_order_preserved():
    m = parse("text/plain; charset=utf-8; boundary=x; foo=bar")
    assert [name for name, _ in m.params] == ["charset", "boundary", "foo"]
    assert list(m.parameters.keys()) == ["charset", "boundary", "foo"]


def test_quoted_parameter_values_handled():
    m = parse('multipart/form-data; boundary="----= boundary with spaces ="')
    assert m.boundary == "----= boundary with spaces ="


def test_quoted_value_backslash_escape_handled():
    m = parse(r'application/x; name="a\"b"')
    assert m.get("name") == 'a"b'


def test_parameter_names_lowercased_values_verbatim():
    m = parse("application/json; Charset=UTF-8")
    # name is lower-cased for lookup; the value keeps its case
    assert m.get("charset") == "UTF-8"


def test_duplicate_parameter_keeps_first():
    m = parse("text/plain; charset=utf-8; charset=latin-1")
    assert m.charset == "utf-8"
    assert len([n for n, _ in m.params if n == "charset"]) == 1


# --------------------------------------------------------------------------- junk / empty input

@pytest.mark.parametrize("bad", ["", "   ", "not-a-media-type", "application", "/json", "application/", ";;;", "???"])
def test_junk_and_empty_input_invalid_no_crash(bad):
    m = parse(bad)
    assert isinstance(m, MediaType)
    assert m.valid is False
    assert m.notes          # a note always explains why
    assert note_kinds(m) <= NOTE_KINDS


def test_none_input_is_invalid():
    m = parse(None)
    assert m.valid is False
    assert "empty-input" in note_kinds(m)


def test_wrongly_typed_input_is_invalid():
    m = parse(12345)
    assert m.valid is False
    assert "input-ignored" in note_kinds(m)


# --------------------------------------------------------------------------- bounds

def test_oversized_input_is_bounded():
    huge = "text/plain; x=" + ("a" * (MAX_INPUT * 3))
    m = parse(huge)
    assert isinstance(m, MediaType)
    assert "input-truncated" in note_kinds(m)
    assert len(m.raw) <= MAX_RAW_CHARS + 1       # clip may add one ellipsis char


def test_many_parameters_are_bounded():
    value = "application/json" + "".join(f"; p{i}=v{i}" for i in range(MAX_PARAMS + 50))
    m = parse(value)
    assert len(m.params) <= MAX_PARAMS
    assert "params-truncated" in note_kinds(m)


def test_long_parameter_value_is_clipped():
    m = parse("application/json; x=" + "b" * (MAX_PARAM_CHARS * 2))
    assert len(m.get("x")) <= MAX_PARAM_CHARS
    assert "value-truncated" in note_kinds(m)


# --------------------------------------------------------------------------- determinism

def test_determinism():
    value = 'multipart/form-data; boundary="----X"; charset=utf-8'
    a = parse(value).to_dict()
    b = parse(value).to_dict()
    assert a == b


def test_to_dict_shape():
    d = parse("text/html; charset=utf-8").to_dict()
    assert set(d) == {
        "raw", "valid", "full_type", "top_type", "subtype", "suffix",
        "parameters", "is_multipart", "is_text", "has_suffix", "notes", "disclaimer",
    }
    assert d["parameters"] == {"charset": "utf-8"}
    assert d["is_text"] is True


# --------------------------------------------------------------------------- neutral wording

def test_no_verdict_language_anywhere():
    banned = ("vulnerable", "exploitable", "vulnerability", "exploit", "verdict")
    samples = [
        DISCLAIMER.lower(),
        parse("text/plain").to_dict().__repr__().lower(),
        parse("multipart/form-data; boundary=----X").to_dict().__repr__().lower(),
        parse("application/vnd.api+json").to_dict().__repr__().lower(),
        parse("application/json; charset=utf-8").to_dict().__repr__().lower(),
    ]
    for sample in samples:
        for word in banned:
            assert word not in sample


def test_all_declared_note_kinds_are_strings():
    assert all(isinstance(k, str) and k for k in NOTE_KINDS)


def test_every_emitted_note_kind_is_declared():
    values = [
        None, 123, "", "   ", "junk",
        "text/plain",
        "application/json; charset=utf-8",
        "multipart/form-data; boundary=x",
        "multipart/mixed",
        "application/vnd.api+json",
        "application/json" + "".join(f"; p{i}=v{i}" for i in range(MAX_PARAMS + 10)),
        "text/plain; x=" + "a" * (MAX_PARAM_CHARS * 2),
        "text/plain; y=" + "a" * (MAX_INPUT * 2),
    ]
    for value in values:
        assert note_kinds(parse(value)) <= NOTE_KINDS


# --------------------------------------------------------------------------- banned imports

def test_no_banned_imports():
    import inspect

    import raven.reqlab.mime_tool as module
    # The module itself must import nothing dangerous.
    source = inspect.getsource(module)
    for banned in (
        "import socket", "import subprocess", "import os", "import pickle",
        "import xml", "urllib.request", "import requests", "from os import",
        "eval(", "exec(", "__import__", "open(", "socket.",
        "subprocess.", "pickle.",
    ):
        assert banned not in source, banned
