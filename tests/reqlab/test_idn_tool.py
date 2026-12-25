"""Tests for raven.reqlab.idn_tool: the offline IDN / homograph inspector.

Every value here is supplied by the test, as a researcher's OWN captured host
name would be (from a URL, header or link during a phishing / typosquat /
homograph review). The inspector only decodes and classifies the supplied value
with the stdlib codecs and ``unicodedata``; it never performs a DNS lookup,
opens a socket or reads system state. The one mixed-script host is assembled
from explicit code points so the homograph case is unambiguous.
"""
import ast
import inspect as _inspect        # stdlib, aliased so it does not clash with the tool's inspect
import json

import pytest

from raven.reqlab import idn_tool as it
from raven.reqlab.idn_tool import (
    MAX_INPUT,
    MAX_LABELS,
    IdnInfo,
    IdnLabel,
    inspect,
)

# --------------------------------------------------------------------------- fixtures
ASCII_HOST = "example.com"
PUNY_CYRILLIC = "xn--e1afmkfd.com"        # пример.com — an all-Cyrillic label
PUNY_CYRILLIC_UNICODE = "пример"
UNICODE_HOST = "münchen.de"               # a Latin label with a diacritic
UNICODE_HOST_ACE = "xn--mnchen-3ya.de"
ALL_CYRILLIC_UNICODE = "пример.com"

# A label that mixes Latin and Cyrillic, assembled from explicit code points so
# the homograph case cannot be mistaken for an accidental literal: "appl" in
# Latin followed by U+0435 CYRILLIC SMALL LETTER IE (a look-alike of Latin "e").
MIXED_LABEL = chr(0x61) + chr(0x70) + chr(0x70) + chr(0x6C) + chr(0x0435)
MIXED_HOST = MIXED_LABEL + ".com"

INVALID_ACE = "xn--.com"                  # an empty ACE body — cannot be decoded


# --------------------------------------------------------------------------- plain ASCII host

def test_plain_ascii_host_is_ascii_only_with_no_notes():
    info = inspect(ASCII_HOST)
    assert isinstance(info, IdnInfo)
    assert info.is_valid is True
    assert info.ascii_only is True
    assert info.has_non_ascii is False
    assert info.has_mixed_script is False
    assert info.unicode_form == ASCII_HOST
    assert info.ascii_form == ASCII_HOST
    assert info.notes == ()
    assert len(info.labels) == 2
    first = info.labels[0]
    assert isinstance(first, IdnLabel)
    assert first.is_ace is False
    assert first.non_ascii is False
    assert first.mixed_script is False
    assert first.note is None
    assert first.scripts == ("Latin",)


# --------------------------------------------------------------------------- Punycode decode

def test_punycode_label_is_decoded_to_its_unicode_form():
    info = inspect(PUNY_CYRILLIC)
    assert info.is_valid is True
    assert info.ascii_only is False
    assert info.has_non_ascii is True
    assert info.unicode_form == ALL_CYRILLIC_UNICODE
    puny = info.labels[0]
    assert puny.is_ace is True
    assert puny.unicode_form == PUNY_CYRILLIC_UNICODE
    assert puny.non_ascii is True
    # Re-encoding the decoded form yields the original ACE label (round trip).
    assert puny.ascii_form == "xn--e1afmkfd"
    assert info.ascii_form == PUNY_CYRILLIC


# --------------------------------------------------------------------------- Unicode -> ACE

def test_unicode_host_is_encoded_to_its_ace_form():
    info = inspect(UNICODE_HOST)
    assert info.is_valid is True
    assert info.has_non_ascii is True
    assert info.ascii_only is False
    assert info.unicode_form == UNICODE_HOST
    assert info.ascii_form == UNICODE_HOST_ACE
    label = info.labels[0]
    assert label.is_ace is False
    assert label.non_ascii is True
    assert label.ascii_form == "xn--mnchen-3ya"
    # A single-script diacritic label is non-ASCII but not mixed-script.
    assert label.mixed_script is False
    assert label.note is None


# --------------------------------------------------------------------------- mixed script / homograph

def test_mixed_script_label_gets_a_homograph_review_note():
    info = inspect(MIXED_HOST)
    assert info.is_valid is True
    assert info.has_mixed_script is True
    assert info.has_non_ascii is True
    label = info.labels[0]
    assert label.mixed_script is True
    assert label.scripts == ("Cyrillic", "Latin")
    assert label.note == "label mixes scripts; possible homograph — review"
    assert "label mixes scripts; possible homograph — review" in info.notes
    # The classification note is phrased for a human to review, not as a verdict.
    assert "review" in label.note.lower()


def test_mixed_script_host_review_note_is_not_a_verdict():
    note = inspect(MIXED_HOST).labels[0].note
    assert note is not None
    for banned in ("vulnerable", "exploit", "spoofed", "blocked", "dangerous", "verdict"):
        assert banned not in note.lower()


# --------------------------------------------------------------------------- all-Cyrillic (non-ASCII, not mixed)

def test_all_cyrillic_label_is_non_ascii_but_not_mixed():
    info = inspect(ALL_CYRILLIC_UNICODE)
    assert info.is_valid is True
    assert info.has_non_ascii is True
    assert info.has_mixed_script is False
    label = info.labels[0]
    assert label.non_ascii is True
    assert label.mixed_script is False
    assert label.scripts == ("Cyrillic",)
    assert label.note is None


# --------------------------------------------------------------------------- invalid xn-- label (graceful)

def test_invalid_ace_label_is_reported_not_raised():
    info = inspect(INVALID_ACE)
    assert info.is_valid is True
    bad = info.labels[0]
    assert bad.is_ace is True
    # The malformed ACE label cannot be decoded: it is kept as-is with a note.
    assert bad.unicode_form == "xn--"
    assert bad.note == "could not decode xn-- label to Unicode; review the label"
    assert bad.note in info.notes


@pytest.mark.parametrize("bad_ace", ["xn--", "xn--bad!!", "xn---", "xn--@@@"])
def test_various_invalid_ace_labels_never_crash(bad_ace):
    info = inspect(bad_ace + ".test")
    assert isinstance(info, IdnInfo)
    assert info.is_valid is True
    assert isinstance(info.to_dict(), dict)


# --------------------------------------------------------------------------- empty / whitespace

def test_empty_string():
    info = inspect("")
    assert info.is_valid is False
    assert "empty" in info.note
    assert info.labels == ()


def test_whitespace_only():
    info = inspect("   \t  ")
    assert info.is_valid is False
    assert "empty" in info.note


def test_dots_only_has_no_labels():
    info = inspect("...")
    assert info.is_valid is False


# --------------------------------------------------------------------------- oversized input bounded

def test_oversized_input_is_bounded():
    info = inspect("a" * (MAX_INPUT + 50))
    assert info.is_valid is False
    assert f"longer than {MAX_INPUT}" in info.note


def test_at_cap_still_parses():
    value = ("a" * (MAX_INPUT - len(".com"))) + ".com"
    assert len(value) == MAX_INPUT
    info = inspect(value)
    assert info.is_valid is True
    assert info.ascii_only is True


def test_label_count_is_capped_with_a_note():
    # The most 1-char labels that still fit under MAX_INPUT (n labels need 2n-1
    # chars). MAX_LABELS is below this, so the host triggers the count cap.
    count = (MAX_INPUT + 1) // 2
    assert count > MAX_LABELS
    host = ".".join(["a"] * count)
    assert len(host) <= MAX_INPUT
    info = inspect(host)
    assert info.is_valid is True
    assert len(info.labels) == MAX_LABELS
    assert any("more than" in n for n in info.notes)


# --------------------------------------------------------------------------- junk / binary never crash

@pytest.mark.parametrize("junk", [
    None, 123, 3.14, object(), b"\x00\x01\x02\xff", bytearray(b"\xfe\xfe"),
    ["example.com"], {"host": "example.com"}, "\x00\x00", "\udce2bad",
    "..", "a..b", "xn--", "ホスト.例え.jp",
])
def test_junk_and_binary_never_crash(junk):
    info = inspect(junk)
    assert isinstance(info, IdnInfo)
    assert isinstance(info.to_dict(), dict)
    # to_dict must be JSON-serialisable for every result.
    assert json.dumps(info.to_dict())


# --------------------------------------------------------------------------- determinism / order independence

@pytest.mark.parametrize("value", [
    ASCII_HOST, PUNY_CYRILLIC, UNICODE_HOST, MIXED_HOST, ALL_CYRILLIC_UNICODE,
    INVALID_ACE, "garbage", "",
])
def test_determinism(value):
    assert inspect(value) == inspect(value)
    assert inspect(value).to_dict() == inspect(value).to_dict()


def test_order_independence_across_values():
    forward = [inspect(v).to_dict() for v in (ASCII_HOST, MIXED_HOST, PUNY_CYRILLIC)]
    backward = [inspect(v).to_dict() for v in (PUNY_CYRILLIC, MIXED_HOST, ASCII_HOST)][::-1]
    assert forward == backward


# --------------------------------------------------------------------------- neutral wording

@pytest.mark.parametrize("value", [
    ASCII_HOST, PUNY_CYRILLIC, UNICODE_HOST, MIXED_HOST, ALL_CYRILLIC_UNICODE, INVALID_ACE,
])
def test_wording_is_neutral(value):
    dump = json.dumps(inspect(value).to_dict()).lower()
    for banned in ("vulnerable", "vulnerability", "exploit", "exploitable",
                   "verdict", "insecure", "dangerous", "malicious"):
        assert banned not in dump


# --------------------------------------------------------------------------- stdlib-only / banned imports

ALLOWED_IMPORT_ROOTS = {"unicodedata", "re", "codecs", "dataclasses", "typing", "__future__", "raven"}


def _module_source() -> str:
    return _inspect.getsource(it)


def test_module_imports_only_allowed_stdlib_plus_raven():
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
    "Popen", "socket", "connect", "urlopen", "load", "loads",
])
def test_module_calls_no_banned_builtin_or_io(banned):
    assert banned not in _identifiers(ast.parse(_module_source()))


def test_module_exposes_no_network_or_io_attributes():
    for banned in ("os", "sys", "socket", "subprocess", "urllib", "requests", "pickle", "pathlib"):
        assert not hasattr(it, banned)


# --------------------------------------------------------------------------- NO DNS / NO socket

# Checked against the AST identifier set, not the raw source, so the module's own
# docstring (which honestly names what it does NOT do) does not trip these.
@pytest.mark.parametrize("token", [
    "gethostbyname", "getaddrinfo", "getfqdn", "gethostbyaddr",
    "resolve", "create_connection", "urlopen", "socket", "connect", "query",
])
def test_module_performs_no_dns_or_socket_call(token):
    # Decoding comes from the literal characters of the supplied value alone;
    # no name resolution and no socket are ever used.
    assert token not in _identifiers(ast.parse(_module_source()))


def test_module_imports_no_socket_or_dns_module():
    assert not hasattr(it, "socket")
    assert not hasattr(it, "dns")


# --------------------------------------------------------------------------- to_dict shape

def test_to_dict_contains_every_reported_field():
    d = inspect(MIXED_HOST).to_dict()
    for key in ("is_valid", "host", "ascii_only", "has_non_ascii", "has_mixed_script",
                "unicode_form", "ascii_form", "labels", "note", "notes"):
        assert key in d
    assert isinstance(d["labels"], list)
    label = d["labels"][0]
    for key in ("original", "unicode_form", "ascii_form", "is_ace",
                "non_ascii", "scripts", "mixed_script", "note"):
        assert key in label
