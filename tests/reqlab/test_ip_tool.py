"""Tests for raven.reqlab.ip_tool: the offline IP / CIDR inspector.

Every value here is supplied by the test, as a researcher's OWN captured
address or redirect/fetch target would be. The inspector only parses the
supplied value with the stdlib ``ipaddress`` module, classifies it purely from
its bits, and never performs a DNS lookup, opens a socket or reads system state.
"""
import ast
import inspect as _inspect        # stdlib, aliased so it does not clash with the tool's inspect
import json

import pytest

from raven.reqlab import ip_tool as it
from raven.reqlab.ip_tool import (
    MAX_INPUT,
    IpInfo,
    inspect,
)

# --------------------------------------------------------------------------- fixtures
PUBLIC_V4 = "8.8.8.8"
PRIVATE_10 = "10.1.2.3"
PRIVATE_192 = "192.168.1.1"
LOOPBACK = "127.0.0.1"
LINK_LOCAL = "169.254.10.20"
V6_LONG = "2001:0db8:0000:0000:0000:0000:0000:0001"
V6_COMPRESSED = "2001:db8::1"
CIDR_V4 = "192.168.0.0/24"
CIDR_V6 = "2001:db8::/32"


# --------------------------------------------------------------------------- public IPv4

def test_public_ipv4_is_global_not_private():
    info = inspect(PUBLIC_V4)
    assert isinstance(info, IpInfo)
    assert info.is_valid is True
    assert info.kind == "address"
    assert info.version == 4
    assert info.is_global is True
    assert info.is_private is False
    assert info.is_loopback is False
    assert info.normalized == PUBLIC_V4
    assert info.review_note is None
    assert "public" in info.note


# --------------------------------------------------------------------------- private IPv4

@pytest.mark.parametrize("value", [PRIVATE_10, PRIVATE_192])
def test_private_ipv4_is_flagged_with_review_note(value):
    info = inspect(value)
    assert info.is_valid is True
    assert info.kind == "address"
    assert info.version == 4
    assert info.is_private is True
    assert info.is_global is False
    assert info.review_note == "non-public address; relevant to SSRF / internal-scope review"


# --------------------------------------------------------------------------- loopback

def test_loopback_is_flagged():
    info = inspect(LOOPBACK)
    assert info.is_valid is True
    assert info.is_loopback is True
    assert info.review_note is not None
    assert "loopback" in info.note


# --------------------------------------------------------------------------- link-local

def test_link_local_is_flagged():
    info = inspect(LINK_LOCAL)
    assert info.is_valid is True
    assert info.is_link_local is True
    assert info.review_note is not None
    assert "link-local" in info.note


# --------------------------------------------------------------------------- IPv6 address

def test_ipv6_reports_version_six_and_compressed_form():
    info = inspect(V6_LONG)
    assert info.is_valid is True
    assert info.kind == "address"
    assert info.version == 6
    assert info.normalized == V6_COMPRESSED
    assert info.broadcast is None


# --------------------------------------------------------------------------- CIDR network

def test_cidr_v4_reports_network_facts():
    info = inspect(CIDR_V4)
    assert info.is_valid is True
    assert info.kind == "network"
    assert info.version == 4
    assert info.prefixlen == 24
    assert info.num_addresses == 256
    assert info.network_address == "192.168.0.0"
    assert info.broadcast == "192.168.0.255"
    assert info.netmask == "255.255.255.0"


def test_cidr_with_host_bits_is_accepted_non_strict():
    info = inspect("10.0.0.5/8")
    assert info.is_valid is True
    assert info.kind == "network"
    assert info.network_address == "10.0.0.0"
    assert info.prefixlen == 8
    assert info.is_private is True


def test_cidr_v6_has_no_broadcast():
    info = inspect(CIDR_V6)
    assert info.is_valid is True
    assert info.kind == "network"
    assert info.version == 6
    assert info.prefixlen == 32
    assert info.broadcast is None
    assert info.num_addresses == 2 ** 96


# --------------------------------------------------------------------------- non-IP input

@pytest.mark.parametrize("bad", [
    "example.com", "not-an-ip", "999.1.1.1", "256.256.256.256",
    "10.0.0.0/33", "::/129", "127.0.0.1:8080", "hello world",
])
def test_non_ip_is_clean(bad):
    info = inspect(bad)
    assert info.is_valid is False
    assert info.kind is None
    assert info.version is None
    assert info.normalized == ""
    assert info.review_note is None
    assert isinstance(info.note, str) and info.note


# --------------------------------------------------------------------------- empty / whitespace

def test_empty_string():
    info = inspect("")
    assert info.is_valid is False
    assert "empty" in info.note


def test_whitespace_only():
    info = inspect("   \t  ")
    assert info.is_valid is False
    assert "empty" in info.note


# --------------------------------------------------------------------------- oversized input bounded

def test_oversized_input_is_bounded():
    info = inspect("1" * (MAX_INPUT + 50))
    assert info.is_valid is False
    assert f"longer than {MAX_INPUT}" in info.note


def test_at_cap_still_parses_a_valid_value():
    # A valid address padded with leading spaces up to the cap still parses.
    value = (" " * (MAX_INPUT - len(PUBLIC_V4))) + PUBLIC_V4
    assert len(value) == MAX_INPUT
    info = inspect(value)
    assert info.is_valid is True
    assert info.normalized == PUBLIC_V4


# --------------------------------------------------------------------------- junk / binary never crash

@pytest.mark.parametrize("junk", [
    None, 123, 3.14, object(), b"\x00\x01\x02\xff", bytearray(b"\xfe\xfe"),
    ["10.0.0.1"], {"ip": "10.0.0.1"}, "\x00\x00", "\udce2bad",
])
def test_junk_and_binary_never_crash(junk):
    info = inspect(junk)
    assert isinstance(info, IpInfo)
    assert info.is_valid is False
    # to_dict never raises on any result
    assert isinstance(info.to_dict(), dict)


# --------------------------------------------------------------------------- determinism

@pytest.mark.parametrize("value", [
    PUBLIC_V4, PRIVATE_10, LOOPBACK, LINK_LOCAL, V6_LONG, CIDR_V4, CIDR_V6, "garbage",
])
def test_determinism(value):
    assert inspect(value) == inspect(value)
    assert inspect(value).to_dict() == inspect(value).to_dict()


def test_order_independence_across_values():
    forward = [inspect(v).to_dict() for v in (PUBLIC_V4, PRIVATE_10, CIDR_V4)]
    backward = [inspect(v).to_dict() for v in (CIDR_V4, PRIVATE_10, PUBLIC_V4)][::-1]
    assert forward == backward


# --------------------------------------------------------------------------- neutral wording

@pytest.mark.parametrize("value", [
    PUBLIC_V4, PRIVATE_10, PRIVATE_192, LOOPBACK, LINK_LOCAL, V6_LONG, CIDR_V4, CIDR_V6,
])
def test_wording_is_neutral(value):
    dump = json.dumps(inspect(value).to_dict()).lower()
    for banned in ("vulnerable", "vulnerability", "exploit", "exploitable", "verdict", "insecure"):
        assert banned not in dump


def test_review_note_is_a_review_note_not_a_verdict():
    note = inspect(PRIVATE_10).review_note
    assert note is not None
    assert "review" in note.lower()
    for banned in ("vulnerable", "exploit", "blocked", "dangerous"):
        assert banned not in note.lower()


# --------------------------------------------------------------------------- stdlib-only / banned imports

ALLOWED_IMPORT_ROOTS = {"ipaddress", "re", "dataclasses", "typing", "__future__", "raven"}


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
    for banned in ("os", "sys", "socket", "subprocess", "urllib", "requests", "pickle"):
        assert not hasattr(it, banned)


# --------------------------------------------------------------------------- NO DNS / NO socket

# Checked against the AST identifier set, not the raw source, so the module's own
# docstring (which honestly names what it does NOT do) does not trip these.
@pytest.mark.parametrize("token", [
    "gethostbyname", "getaddrinfo", "getfqdn", "gethostbyaddr",
    "resolve", "create_connection", "urlopen", "socket", "connect",
])
def test_module_performs_no_dns_or_socket_call(token):
    # The classification comes from the literal bits of the supplied value alone;
    # no name resolution and no socket are ever used.
    assert token not in _identifiers(ast.parse(_module_source()))


def test_module_imports_no_socket_or_dns_module():
    assert not hasattr(it, "socket")
    assert not hasattr(it, "dns")
