"""Tests for raven.reqlab.uuid_tool: the offline UUID inspector.

Every value here is supplied by the test, as a researcher's OWN captured
identifier would be. The inspector only parses the supplied value, decodes any
embedded instant from the value itself, and never reads the system clock.
"""
import ast
import inspect as _inspect        # stdlib, aliased so it does not clash with the tool's inspect
import json

import pytest

from raven.reqlab import uuid_tool as ut
from raven.reqlab.uuid_tool import (
    MAX_INPUT,
    NODE_BITS,
    UuidInfo,
    inspect,
)

# --------------------------------------------------------------------------- fixtures
# A v1 / v6 / v7 UUID that each embed the same clean instant (1_700_000_000s),
# so the decoded ISO is deterministic and shared across the time-based versions.
ISO = "2023-11-14T22:13:20Z"
MAC = "0242ac110002"                                   # the node field value — must stay redacted

V4 = "550e8400-e29b-41d4-a716-446655440000"
V1 = "04afc000-833b-11ee-8abc-" + MAC
V6 = "1ee833b0-4afc-6000-8abc-" + MAC
V7 = "018bcfe5-6800-7000-8abc-" + MAC
NIL = "00000000-0000-0000-0000-000000000000"


# --------------------------------------------------------------------------- version 4

def test_v4_is_random_based():
    info = inspect(V4)
    assert isinstance(info, UuidInfo)
    assert info.is_uuid is True
    assert info.version == 4
    assert info.variant == "RFC 4122"
    assert info.timestamp is None
    assert info.node_present is False
    assert info.predictability_note is None
    assert "random-based" in info.note


# --------------------------------------------------------------------------- version 1

def test_v1_decodes_fixed_instant_and_redacts_node():
    info = inspect(V1)
    assert info.is_uuid is True
    assert info.version == 1
    assert info.variant == "RFC 4122"
    assert info.timestamp == ISO               # decoded from the value, not the clock
    assert info.node_present is True
    assert info.node_length_bits == NODE_BITS
    assert info.clock_seq is not None
    assert info.predictability_note and "review" in info.predictability_note


def test_v1_canonical_matches_input():
    assert inspect(V1).canonical == V1


# --------------------------------------------------------------------------- version 6

def test_v6_decodes_same_instant():
    info = inspect(V6)
    assert info.is_uuid is True
    assert info.version == 6
    assert info.timestamp == ISO
    assert info.node_present is True
    assert info.node_length_bits == NODE_BITS


# --------------------------------------------------------------------------- version 7

def test_v7_decodes_unix_millis():
    info = inspect(V7)
    assert info.is_uuid is True
    assert info.version == 7
    assert info.timestamp == ISO               # 48-bit unix-millis, decoded from the value
    assert info.node_present is False          # v7 has no node field
    assert info.predictability_note and "timestamp" in info.predictability_note


# --------------------------------------------------------------------------- nil

def test_nil_uuid():
    info = inspect(NIL)
    assert info.is_uuid is True
    assert info.version is None
    assert info.timestamp is None
    assert info.node_present is False
    assert "nil" in info.note


# --------------------------------------------------------------------------- normalization

@pytest.mark.parametrize("form", [
    V4.upper(),                         # upper case
    "urn:uuid:" + V4,                   # urn:uuid: prefix
    "{" + V4 + "}",                     # braces
    "URN:UUID:" + V4.upper(),           # mixed case prefix + body
    "  " + V4 + "  ",                   # surrounding whitespace
    V4.replace("-", ""),               # bare 32-hex form
])
def test_forms_normalize_to_canonical(form):
    info = inspect(form)
    assert info.is_uuid is True
    assert info.canonical == V4
    assert info.version == 4


# --------------------------------------------------------------------------- variant detection

@pytest.mark.parametrize("ninth, expected", [
    ("0", "NCS (reserved)"),
    ("8", "RFC 4122"),
    ("c", "Microsoft (reserved)"),
    ("e", "future (reserved)"),
])
def test_variant_from_ninth_octet(ninth, expected):
    value = "550e8400-e29b-41d4-" + ninth + "716-446655440000"
    assert inspect(value).variant == expected


# --------------------------------------------------------------------------- non-UUID / edge input

@pytest.mark.parametrize("bad", [
    "not-a-uuid",
    "hello world",
    "12345",
    "550e8400-e29b-41d4-a716-44665544000",      # last group one digit short
    "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz",      # right shape, non-hex
    "550e8400e29b41d4a71644665544000",          # 31 hex, not 32
])
def test_non_uuid_is_clean(bad):
    info = inspect(bad)
    assert info.is_uuid is False
    assert info.canonical == ""
    assert info.version is None
    assert info.timestamp is None
    assert isinstance(info.note, str) and info.note


def test_empty_string():
    info = inspect("")
    assert info.is_uuid is False
    assert "empty" in info.note


def test_whitespace_only():
    info = inspect("   \t\n  ")
    assert info.is_uuid is False


@pytest.mark.parametrize("junk", [
    b"\x00\x01\x02\x03",
    "\x00\x01\x02 binary \xff",
    "550e8400\x00e29b41d4a716446655440000",
    12345,
    None,
    3.14,
    ["list"],
    {"dict": 1},
])
def test_junk_and_binary_never_crash(junk):
    info = inspect(junk)
    assert isinstance(info, UuidInfo)
    assert info.is_uuid is False               # none of these is a UUID
    assert isinstance(info.to_dict(), dict)


# --------------------------------------------------------------------------- input cap

def test_oversized_input_is_bounded():
    info = inspect("a" * (MAX_INPUT * 4))
    assert info.is_uuid is False
    assert str(MAX_INPUT) in info.note
    # The note is itself bounded, never the whole oversized echo.
    assert len(info.note) < MAX_INPUT * 2


def test_at_cap_still_parses_a_valid_uuid():
    # A UUID padded with trailing spaces up to exactly the cap still inspects.
    padded = V4 + " " * (MAX_INPUT - len(V4))
    assert len(padded) == MAX_INPUT
    assert inspect(padded).version == 4


# --------------------------------------------------------------------------- determinism

@pytest.mark.parametrize("value", [V1, V4, V6, V7, NIL, "garbage"])
def test_determinism(value):
    assert inspect(value) == inspect(value)
    assert inspect(value).to_dict() == inspect(value).to_dict()


# --------------------------------------------------------------------------- neutral wording

@pytest.mark.parametrize("value", [V1, V4, V6, V7, NIL])
def test_wording_is_neutral(value):
    dump = json.dumps(inspect(value).to_dict()).lower()
    for banned in ("vulnerable", "vulnerability", "exploit", "verdict", "insecure"):
        assert banned not in dump


# --------------------------------------------------------------------------- node redaction

def test_raw_node_is_never_reported():
    info = inspect(V1)
    d = info.to_dict()
    # The node is reported only as a presence flag + bit length.
    assert d["node_present"] is True
    assert d["node_length_bits"] == NODE_BITS
    # No decoded field carries the raw MAC value.
    assert MAC not in (info.note or "")
    assert MAC not in (info.predictability_note or "")
    assert "node" not in d or isinstance(d.get("node_present"), bool)
    # The MAC is not surfaced as any standalone decoded value in the dump.
    structural = {k: v for k, v in d.items() if k != "canonical"}
    assert MAC not in json.dumps(structural)


def test_canonical_is_the_input_echo_only():
    # canonical is the researcher's own captured identifier, echoed verbatim; it is
    # the one place the full value (incl. node) appears, and it is not a decode.
    info = inspect(V1)
    assert info.canonical == V1
    assert json.dumps(info.to_dict()).count(MAC) == 1


# --------------------------------------------------------------------------- stdlib-only / banned imports

ALLOWED_IMPORT_ROOTS = {"re", "datetime", "dataclasses", "typing", "__future__", "raven"}


def _module_source() -> str:
    return _inspect.getsource(ut)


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
    for banned in ("os", "sys", "socket", "subprocess", "urllib", "requests", "pickle", "time"):
        assert not hasattr(ut, banned)


# --------------------------------------------------------------------------- NO system clock

@pytest.mark.parametrize("token", ["time.time", "now", "utcnow", "today"])
def test_module_never_reads_the_system_clock(token):
    # The bench must contain no clock-reading call: its own source must not carry
    # any of these tokens (this also rules out "known"/"unknown"/"today").
    assert token not in _module_source()


def test_module_does_not_import_the_time_module():
    assert not hasattr(ut, "time")
