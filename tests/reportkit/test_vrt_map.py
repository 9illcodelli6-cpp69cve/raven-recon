"""Tests for raven.reportkit.vrt_map."""
from __future__ import annotations

from urllib.parse import urlsplit

import pytest

from raven.reportkit import vrt_map as m

# Wording a neutral taxonomy lookup must never use.
_BANNED = ("vulnerable", "exploit", "verdict")
# A classification lookup must never read as a monetary value.
_MONEY = ("$", "bounty", "reward", "payout")
_ALLOWED_HOSTS = {"bugcrowd.com", "bugcrowd.github.io"}


def _all_text(mapping) -> str:
    data = mapping.to_dict()
    parts = [
        data["query"], data["weakness_class"], data["title"], data["category"],
        data["priority"], str(data["reference_url"]), data["note"], data["markdown"],
    ]
    parts += list(data["refs"])
    return "\n".join(parts)


def _all_urls(mapping) -> list:
    data = mapping.to_dict()
    urls = list(data["refs"])
    if data["reference_url"]:
        urls.append(data["reference_url"])
    return urls


# --------------------------------------------------------------- module surface

def test_exports_and_source():
    for name in ("SOURCE", "MAX_INPUT_CHARS", "MAX_QUERY_CHARS", "CLASSES",
                 "VRT_PRIORITIES", "VRT_REFERENCE_URL", "VrtMapping", "vrt_map"):
        assert name in m.__all__
    assert m.SOURCE == "vrt_map"


def test_table_size_and_no_duplicate_ids():
    assert 20 <= len(m.CLASSES) <= 30
    assert len(m.CLASSES) == len(set(m.CLASSES))


def test_reference_url_is_bugcrowd_canonical():
    assert urlsplit(m.VRT_REFERENCE_URL).hostname in _ALLOWED_HOSTS
    assert m.VRT_REFERENCE_URL.startswith("https://bugcrowd.com/")


def test_every_class_is_well_formed():
    valid = set(m.VRT_PRIORITIES)
    for cid in m.CLASSES:
        cls = m._BY_ID[cid]
        assert cls.id and cls.title and cls.category
        assert cls.priority in valid, cls.priority
        assert cls.aliases
        # a category reads as a VRT path of snake_case segments
        for seg in cls.category.split(" > "):
            assert seg and seg == seg.lower()


# --------------------------------------------------------------- known weaknesses

# (label, class_id, expected category, expected priority)
_KNOWN = [
    ("sql injection", "sqli",
     "server_side_injection > sql_injection", "P1"),
    ("xss", "xss",
     "cross_site_scripting_xss > reflected", "P3"),
    ("idor", "idor",
     "broken_access_control > insecure_direct_object_references_idor", "P2"),
    ("ssrf", "ssrf",
     "server_side_injection > server_side_request_forgery_ssrf", "P2"),
    ("csrf", "csrf",
     "broken_authentication_and_session_management > cross_site_request_forgery_csrf",
     "P3"),
    ("open redirect", "open-redirect",
     "unvalidated_redirects_and_forwards > open_redirect", "P4"),
    ("security misconfiguration", "security-misconfiguration",
     "server_security_misconfiguration", "P4"),
    ("stored xss", "stored-xss",
     "cross_site_scripting_xss > stored", "P2"),
]


@pytest.mark.parametrize("label,class_id,category,priority", _KNOWN)
def test_known_weaknesses_resolve(label, class_id, category, priority):
    res = m.vrt_map(label)
    assert res.matched is True
    assert res.weakness_class == class_id
    assert res.category == category
    assert res.priority == priority
    # every emitted URL is the canonical bugcrowd VRT page
    urls = _all_urls(res)
    assert urls, "a matched entry emits at least one reference URL"
    for url in urls:
        assert urlsplit(url).hostname in _ALLOWED_HOSTS, url


def test_at_least_six_known_checked():
    assert len({row[1] for row in _KNOWN}) >= 6


def test_matched_dump_has_category_priority_and_url():
    res = m.vrt_map("sqli")
    d = res.to_dict()
    assert d["matched"] is True
    assert d["category"]
    assert d["priority"] in m.VRT_PRIORITIES
    assert d["reference_url"] == m.VRT_REFERENCE_URL
    assert d["refs"] == [m.VRT_REFERENCE_URL]


# --------------------------------------------------------------- normalization

@pytest.mark.parametrize("label,class_id", [
    ("SQL Injection", "sqli"),
    ("sqli", "sqli"),
    ("Insecure Direct Object Reference", "idor"),
    ("BOLA", "idor"),
    ("server-side request forgery", "ssrf"),
    ("Cross Site Request Forgery", "csrf"),
    ("unvalidated redirect", "open-redirect"),
    ("DOM based XSS", "dom-xss"),
    ("remote code execution", "command-injection"),
    ("api key exposure", "hardcoded-secrets"),
])
def test_synonym_and_alias_normalization(label, class_id):
    assert m.vrt_map(label).weakness_class == class_id


@pytest.mark.parametrize("kind,class_id", [
    ("ssrf.surface", "ssrf"),
    ("xss.reflected", "xss"),
    ("idor.probe", "idor"),
    ("sqli.hints", "sqli"),
    ("open_redirect.candidates", "open-redirect"),
])
def test_analyzer_kind_prefix_normalization(kind, class_id):
    assert m.vrt_map(kind).weakness_class == class_id


def test_longest_alias_wins():
    # "stored xss" must resolve to the stored class, not the shorter "xss".
    assert m.vrt_map("stored xss").weakness_class == "stored-xss"
    assert m.vrt_map("dom based xss").weakness_class == "dom-xss"


# --------------------------------------------------------------- unknown / junk

def test_unknown_weakness_is_not_guessed():
    res = m.vrt_map("totally unknown weakness name xyzzy")
    assert res.matched is False
    assert res.weakness_class == ""
    assert res.category == ""        # no guessed category
    assert res.priority == ""
    assert res.reference_url is None
    assert res.refs == ()
    assert "classify manually" in res.note


def test_empty_string_unmatched():
    res = m.vrt_map("")
    assert res.matched is False
    assert res.category == ""
    assert _all_urls(res) == []


def test_whitespace_only_unmatched():
    res = m.vrt_map("   \t  \n ")
    assert res.matched is False
    assert res.category == ""


@pytest.mark.parametrize("junk", [
    None, 123, 4.5, [], {}, object(), b"", ("x",), b"\xff\xfe\x00bad",
    "!!!###...", "\x00\x01\x02",
])
def test_junk_input_never_crashes(junk):
    res = m.vrt_map(junk)
    assert isinstance(res, m.VrtMapping)
    # junk never pulls in a spurious category
    if not res.matched:
        assert res.category == ""


def test_bytes_input_is_read():
    assert m.vrt_map(b"sql injection").weakness_class == "sqli"


def test_non_text_object_is_unmatched_not_mismatched():
    res = m.vrt_map(object())
    assert res.matched is False
    assert res.category == ""


# --------------------------------------------------------------- bounds

def test_oversized_input_bounded():
    res = m.vrt_map("z" * 50_000)
    assert res.matched is False
    # echoed label is capped well under the raw input size
    assert len(res.query) <= m.MAX_QUERY_CHARS + 16


def test_oversized_matching_input_still_resolves_without_growth():
    padded = ("sql injection " + "x" * 40_000)
    res = m.vrt_map(padded)
    assert res.weakness_class == "sqli"
    assert len(res.query) <= m.MAX_QUERY_CHARS + 16


def test_long_token_is_masked_in_echo():
    res = m.vrt_map("A" * 400)
    # an oversized single token must not be echoed back in full
    assert "A" * 400 not in res.query


# --------------------------------------------------------------- determinism

def test_determinism():
    for label in ("sqli", "idor", "unknown xyz", "", "ssrf.surface"):
        a = m.vrt_map(label).to_dict()
        b = m.vrt_map(label).to_dict()
        assert a == b


def test_order_independence_across_classes():
    # resolving one class never changes another's result
    first = m.vrt_map("ssrf").to_dict()
    m.vrt_map("sqli")
    m.vrt_map("csrf")
    assert m.vrt_map("ssrf").to_dict() == first


# --------------------------------------------------------------- neutral wording

@pytest.mark.parametrize("label", [
    "sqli", "xss", "idor", "ssrf", "csrf", "open redirect",
    "security misconfiguration", "unknown weakness",
])
def test_neutral_wording_over_dump(label):
    text = _all_text(m.vrt_map(label)).lower()
    for bad in _BANNED:
        assert bad not in text, bad


# --------------------------------------------------------------- no money terms

@pytest.mark.parametrize("label", [
    "sqli", "xss", "idor", "ssrf", "csrf", "open redirect",
    "security misconfiguration", "stored xss", "weak crypto",
    "information disclosure", "unknown weakness", "",
])
def test_no_money_or_bounty_terms_anywhere(label):
    text = _all_text(m.vrt_map(label)).lower()
    for token in _MONEY:
        assert token not in text, (token, label)


def test_priority_is_not_a_money_value():
    for cid in m.CLASSES:
        prio = m._BY_ID[cid].priority
        assert "$" not in prio
        assert prio in m.VRT_PRIORITIES


# --------------------------------------------------------------- URL hosts

@pytest.mark.parametrize("cid", [c for c in m.CLASSES])
def test_every_matched_class_emits_only_allowed_hosts(cid):
    # resolve each class through its first alias so every entry is exercised
    label = m._BY_ID[cid].aliases[0]
    res = m.vrt_map(label)
    assert res.matched is True
    assert res.weakness_class == cid
    urls = _all_urls(res)
    assert urls
    for url in urls:
        assert urlsplit(url).hostname in _ALLOWED_HOSTS, f"{url} ({cid})"


def test_unmatched_emits_no_url():
    res = m.vrt_map("no such weakness class here")
    assert _all_urls(res) == []


# --------------------------------------------------------------- banned imports

def test_no_banned_imports():
    import raven.reportkit.vrt_map as mod
    src = __import__("inspect").getsource(mod)
    for banned in ("import socket", "urllib.request", "import requests", "import httpx",
                   "subprocess", "import pickle", "eval(", "exec(", "compile(",
                   "open(", "__import__", "import xml", "lxml"):
        assert banned not in src, banned
