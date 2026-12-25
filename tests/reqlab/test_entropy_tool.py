"""Tests for raven.reqlab.entropy_tool: the offline token-strength inspector.

Every value here is supplied by the test, as a researcher's OWN captured token
would be. The bench only measures the characters of a supplied value; it makes
no verdict and never echoes the value back. Any "secret-looking" value is
assembled from pieces so no credential literal appears in the source.
"""
import ast
import inspect
import json
import math

import pytest

from raven.reqlab import entropy_tool as et
from raven.reqlab.entropy_tool import (
    BANDS,
    CHARSETS,
    CLASS_NAMES,
    MAX,
    EntropyResult,
    entropy,
)

# Assembled, not written as one literal, so no secret string lives in the file.
_SECRET = "Tok3n" + "-" + "".join(["Z9a", "F2x", "Q7m", "L4w", "B8k", "N1p"])
_HIGH_DIVERSITY = "".join([
    "abcdefghijklmnopqrstuvwxyz",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "0123456789",
])
_BASE64ISH = "".join(["Tm90", "QVNl", "Y3Jl", "dD0="])  # mixed case + digits + '='


# --------------------------------------------------------------------------- shape

def test_entropy_returns_frozen_result_with_to_dict():
    r = entropy("abcABC123")
    assert isinstance(r, EntropyResult)
    with pytest.raises(Exception):
        r.length = 0  # frozen
    assert set(r.to_dict()) == {
        "length", "distinct", "bits_per_char", "total_bits", "classes",
        "charset", "band", "preview", "truncated", "note",
    }


def test_length_and_distinct_counts_are_correct():
    r = entropy("abcabc")
    assert r.length == 6
    assert r.distinct == 3
    r2 = entropy("aAbB12!")
    assert r2.length == 7
    assert r2.distinct == 7


# --------------------------------------------------------------------------- bands

def test_low_vs_high_diversity_give_different_bands():
    low = entropy("aaaaaaaa")          # one distinct char -> 0 bits/char
    high = entropy(_HIGH_DIVERSITY)    # 62 distinct chars -> ~5.95 bits/char
    assert low.bits_per_char == 0.0
    assert low.band == "appears low diversity"
    assert high.band == "appears high diversity"
    assert low.band != high.band
    assert high.bits_per_char > low.bits_per_char
    assert low.band in BANDS and high.band in BANDS


def test_total_bits_is_bits_per_char_times_length():
    r = entropy(_HIGH_DIVERSITY)
    assert r.total_bits == round(r.bits_per_char * r.length, 6)
    # uniform distinct chars: entropy per char is log2(distinct)
    assert r.bits_per_char == pytest.approx(round(math.log2(62), 6))


def test_short_high_entropy_value_does_not_read_above_low():
    # four distinct chars but very short -> length gate keeps the band at low.
    r = entropy("a1B!")
    assert r.length == 4
    assert r.band == "appears low diversity"


# --------------------------------------------------------------------------- charset detection

def test_charset_digits_only():
    r = entropy("0123456789")
    assert r.charset == "digits"
    assert "digits" in r.classes


def test_charset_hex_only():
    # letters a-f present so it is hex, not merely digits.
    r = entropy("deadbeefcafe9001")
    assert r.charset == "hex"


def test_charset_base64ish():
    r = entropy(_BASE64ISH)
    assert r.charset == "base64"
    assert r.charset in CHARSETS


def test_charset_mixed_when_symbols_outside_base64():
    r = entropy("abc def;<>")
    assert r.charset == "mixed"


def test_present_classes_detects_all_four():
    r = entropy("aA1!")
    assert set(r.classes) == {"lowercase", "uppercase", "digits", "symbols"}
    # reported in the fixed canonical order
    order = {name: i for i, name in enumerate(CLASS_NAMES)}
    assert list(r.classes) == sorted(r.classes, key=order.__getitem__)


# --------------------------------------------------------------------------- redaction

def test_raw_value_is_not_verbatim_in_to_dict():
    r = entropy(_SECRET)
    dump = json.dumps(r.to_dict())
    assert _SECRET not in dump
    assert _SECRET not in r.preview
    # no field carries the value whole
    for field_value in r.to_dict().values():
        assert field_value != _SECRET


def test_preview_is_redacted_not_the_value():
    r = entropy(_SECRET)
    assert r.preview  # non-empty for a non-trivial value
    assert "redacted" in r.preview
    # statistics still describe the full supplied value
    assert r.length == len(_SECRET)


# --------------------------------------------------------------------------- empty / defensive

def test_empty_string_handled_no_divide_by_zero():
    r = entropy("")
    assert r.length == 0
    assert r.distinct == 0
    assert r.bits_per_char == 0.0
    assert r.total_bits == 0.0
    assert r.charset == "empty"
    assert r.band == "appears low diversity"
    assert r.preview == ""
    assert r.classes == ()


def test_default_argument_is_empty():
    assert entropy() == entropy("")


@pytest.mark.parametrize("bad", [
    None,
    12345,
    0,
    True,
    3.14,
    b"\xff\xfe\x00\x01rawbytes",
    bytearray(b"\x00\x01\x02"),
    [1, 2, 3],
    {"a": 1},
    object(),
])
def test_junk_binary_and_non_str_input_never_crashes(bad):
    r = entropy(bad)
    assert isinstance(r, EntropyResult)
    assert r.length >= 0
    assert r.band in BANDS
    assert r.charset in CHARSETS
    # round-trips through to_dict without error
    json.dumps(r.to_dict())


def test_binary_bytes_measured_leniently():
    r = entropy(b"\xff\xfe\xfd\xfc")
    assert isinstance(r, EntropyResult)
    assert r.length >= 1


# --------------------------------------------------------------------------- caps

def test_oversized_input_is_bounded():
    big = "a" * (MAX + 500)
    r = entropy(big)
    assert r.truncated is True
    assert r.length == MAX


def test_input_at_cap_is_not_truncated():
    r = entropy("a" * MAX)
    assert r.truncated is False
    assert r.length == MAX


def test_small_input_is_not_truncated():
    r = entropy("abc123")
    assert r.truncated is False


# --------------------------------------------------------------------------- determinism

def test_entropy_is_deterministic():
    assert entropy(_SECRET) == entropy(_SECRET)
    assert entropy(_SECRET).to_dict() == entropy(_SECRET).to_dict()
    assert entropy(_HIGH_DIVERSITY).to_dict() == entropy(_HIGH_DIVERSITY).to_dict()


def test_result_independent_of_when_it_runs():
    first = entropy("abcABC123").to_dict()
    second = entropy("abcABC123").to_dict()
    assert first == second


# --------------------------------------------------------------------------- neutral wording

def test_neutral_wording_over_the_dump():
    blobs = [
        json.dumps(entropy("aaaaaaaa").to_dict()),
        json.dumps(entropy(_HIGH_DIVERSITY).to_dict()),
        json.dumps(entropy(_BASE64ISH).to_dict()),
        json.dumps(entropy("0123456789").to_dict()),
        json.dumps(entropy("deadbeefcafe").to_dict()),
        json.dumps(entropy("").to_dict()),
        json.dumps(entropy(_SECRET).to_dict()),
    ]
    for blob in blobs:
        low = blob.lower()
        assert "vulnerable" not in low
        assert "exploit" not in low
        assert "verdict" not in low
        # a calculator makes no strength verdict
        assert "weak" not in low
        assert "predictable" not in low


def test_band_values_are_descriptions_not_verdicts():
    for band in BANDS:
        assert band.startswith("appears ")
        assert "diversity" in band


# --------------------------------------------------------------------------- stdlib-only / banned imports

ALLOWED_IMPORT_ROOTS = {"math", "re", "dataclasses", "typing", "__future__", "raven"}


def _module_source() -> str:
    return inspect.getsource(et)


def test_module_imports_only_allowed_stdlib_and_raven():
    tree = ast.parse(_module_source())
    roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                pytest.fail("the bench must not use relative imports")
            roots.add((node.module or "").split(".")[0])
    assert roots <= ALLOWED_IMPORT_ROOTS, f"unexpected imports: {roots - ALLOWED_IMPORT_ROOTS}"


def _identifiers(tree: ast.AST) -> set:
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
    return names


@pytest.mark.parametrize("banned", [
    "eval", "exec", "open", "__import__", "system", "popen",
    "Popen", "socket", "connect", "urlopen", "load", "loads", "pickle",
])
def test_module_calls_no_banned_builtin_or_io(banned):
    assert banned not in _identifiers(ast.parse(_module_source()))


def test_module_exposes_no_network_or_io_attributes():
    for banned in ("os", "sys", "socket", "subprocess", "urllib",
                   "requests", "pickle", "time", "json"):
        assert not hasattr(et, banned)
