"""Tests for raven.reportkit.wstg_map."""
from __future__ import annotations

from urllib.parse import urlsplit

import pytest

from raven.reportkit import wstg_map as m

# Wording a neutral reference lookup must never use.
_BANNED = ("vulnerable", "exploitable", "verdict")
_ALLOWED_HOSTS = {"owasp.org"}


def _all_text(mapping) -> str:
    data = mapping.to_dict()
    parts = [data["query"], data["weakness_class"], data["title"],
             data["note"], data["markdown"]]
    for row in data["tests"]:
        parts += [row["id"], row["title"], row["url"]]
    parts += list(data["refs"])
    return "\n".join(parts).lower()


def _all_urls(mapping) -> list:
    data = mapping.to_dict()
    urls = list(data["refs"])
    urls += [row["url"] for row in data["tests"]]
    return urls


# --------------------------------------------------------------- module surface

def test_exports_and_source():
    for name in ("SOURCE", "MAX_INPUT_CHARS", "MAX_QUERY_CHARS", "CLASSES",
                 "WSTG_IDS", "WstgMapping", "wstg_map"):
        assert name in m.__all__
        assert hasattr(m, name)
    assert m.SOURCE == "wstg_map"


def test_table_size_and_no_duplicate_ids():
    # ~20-30 common weakness classes in the static table.
    assert 20 <= len(m.CLASSES) <= 30
    assert m.CLASSES == tuple(dict.fromkeys(m.CLASSES))  # no duplicate ids


def test_every_class_is_well_formed():
    for cls in m._TABLE:
        assert cls.id and cls.title and cls.wstg_ids and cls.aliases
        for wid in cls.wstg_ids:
            assert wid in m._WSTG                       # every emitted id has an entry
            assert wid.startswith("WSTG-")
        blob = " ".join((cls.title, *[m._WSTG[w][0] for w in cls.wstg_ids])).lower()
        for word in _BANNED:
            assert word not in blob


def test_every_wstg_entry_well_formed():
    for wid, (title, category, slug) in m._WSTG.items():
        assert wid.startswith("WSTG-") and title and category and slug
        for word in _BANNED:
            assert word not in title.lower()


# --------------------------------------------------------------- happy path (>=6 known)

# (label, class_id, primary WSTG id, a word in that test's title)
_KNOWN = [
    ("sql injection", "sqli", "WSTG-INPV-05", "SQL Injection"),
    ("reflected xss", "reflected-xss", "WSTG-INPV-01", "Reflected"),
    ("dom xss", "dom-xss", "WSTG-CLNT-01", "DOM"),
    ("idor", "idor", "WSTG-ATHZ-04", "Insecure Direct Object"),
    ("csrf", "csrf", "WSTG-SESS-05", "Cross Site Request Forgery"),
    ("session fixation", "session-fixation", "WSTG-SESS-03", "Session Fixation"),
    ("clickjacking", "clickjacking", "WSTG-CLNT-09", "Clickjacking"),
    ("security headers", "security-headers", "WSTG-CONF-07", "Strict Transport Security"),
    ("ssrf", "ssrf", "WSTG-INPV-19", "Server-Side Request Forgery"),
    ("open redirect", "open-redirect", "WSTG-CLNT-04", "URL Redirect"),
    ("command injection", "command-injection", "WSTG-INPV-12", "Command Injection"),
    ("information disclosure", "information-disclosure", "WSTG-INFO-05", "Information Leakage"),
]


@pytest.mark.parametrize("label,class_id,primary_id,title_word", _KNOWN)
def test_known_weaknesses_resolve(label, class_id, primary_id, title_word):
    res = m.wstg_map(label)
    assert isinstance(res, m.WstgMapping)
    assert res.matched is True
    assert res.weakness_class == class_id
    assert res.test_ids[0] == primary_id                  # primary WSTG id first
    assert res.tests[0]["id"] == primary_id
    assert title_word.lower() in res.tests[0]["title"].lower()
    # the matching WSTG page URL is emitted and on owasp.org
    assert res.tests[0]["url"] in res.refs
    assert urlsplit(res.tests[0]["url"]).hostname == "owasp.org"
    assert str(res) == res.markdown
    assert "## WSTG tests" in res.markdown
    assert primary_id in res.markdown


def test_at_least_six_known_checked():
    assert len(_KNOWN) >= 6


def test_test_entries_have_id_title_url():
    res = m.wstg_map("sql injection")
    row = res.tests[0]
    assert row["id"] == "WSTG-INPV-05"
    assert row["title"] == "Testing for SQL Injection"
    assert row["url"].startswith(m._WSTG_BASE)
    assert row["url"].endswith("05-Testing_for_SQL_Injection")


def test_multiple_ids_primary_first():
    # idor maps to the IDOR test first, then the broader authorization-schema test.
    res = m.wstg_map("idor")
    assert res.test_ids == ("WSTG-ATHZ-04", "WSTG-ATHZ-02")
    assert [t["id"] for t in res.tests] == ["WSTG-ATHZ-04", "WSTG-ATHZ-02"]


# --------------------------------------------------------------- normalization

@pytest.mark.parametrize("label,class_id", [
    ("SQL Injection", "sqli"),
    ("SQLi", "sqli"),
    ("  Reflected  XSS  ", "reflected-xss"),
    ("reflected_xss", "reflected-xss"),
    ("DOM-Based Cross Site Scripting", "dom-xss"),
    ("Stored XSS", "stored-xss"),
    ("BOLA", "idor"),
    ("insecure direct object reference", "idor"),
    ("Server Side Request Forgery", "ssrf"),
    ("unvalidated redirect", "open-redirect"),
    ("XML External Entity", "xxe"),
    ("HSTS", "security-headers"),
])
def test_synonym_and_alias_normalization(label, class_id):
    assert m.wstg_map(label).weakness_class == class_id


@pytest.mark.parametrize("kind,class_id", [
    ("ssrf.surface", "ssrf"),
    ("sqli.error_based", "sqli"),
    ("idor.object", "idor"),
    ("open-redirect.external", "open-redirect"),
    ("csrf.token", "csrf"),
])
def test_analyzer_kind_prefix_normalization(kind, class_id):
    assert m.wstg_map(kind).weakness_class == class_id


def test_longest_alias_wins():
    # "broken object level authorization" (idor) must beat the shorter
    # "authorization" fragment (access-control).
    assert m.wstg_map("broken object level authorization").weakness_class == "idor"
    # "host header injection" (host-header-injection) beats "header injection" (crlf)
    assert m.wstg_map("host header injection").weakness_class == "host-header-injection"


# --------------------------------------------------------------- unmatched

def test_unknown_weakness_is_not_guessed():
    res = m.wstg_map("quantum flux capacitor overflow")
    assert res.matched is False
    assert res.weakness_class == ""
    assert res.test_ids == ()
    assert res.tests == ()
    assert res.refs == ()
    assert res.note == "no built-in WSTG mapping; add the relevant test id manually"
    # no guessed WSTG id anywhere in the dump
    assert "wstg-" not in _all_text(res)


def test_empty_string_unmatched():
    res = m.wstg_map("")
    assert res.matched is False
    assert res.refs == ()
    assert res.note == "no built-in WSTG mapping; add the relevant test id manually"


def test_whitespace_only_unmatched():
    assert m.wstg_map("   \t  \n ").matched is False


# --------------------------------------------------------------- bounds & junk

def test_oversized_input_bounded():
    big = "zzzz " * 100_000
    res = m.wstg_map(big)
    assert res.matched is False
    assert len(res.query) <= m.MAX_QUERY_CHARS + 16  # echo is capped (+ mask marker slack)
    assert len(res.markdown) <= m.MAX_OUTPUT_CHARS


def test_oversized_matching_input_still_resolves_without_growth():
    res = m.wstg_map("sql injection " + ("a" * 50_000))
    assert res.matched is True
    assert res.weakness_class == "sqli"
    assert len(res.query) <= m.MAX_QUERY_CHARS + 16


@pytest.mark.parametrize("junk", [None, 123, 4.5, True, b"ssrf", bytearray(b"csrf"),
                                   ["sqli"], {"weakness": "xss"}, object()])
def test_junk_input_never_crashes(junk):
    res = m.wstg_map(junk)
    assert isinstance(res, m.WstgMapping)
    assert isinstance(res.matched, bool)
    assert isinstance(res.to_dict(), dict)


def test_bytes_input_is_read():
    assert m.wstg_map(b"open redirect").weakness_class == "open-redirect"
    assert m.wstg_map(bytearray(b"ssrf")).weakness_class == "ssrf"


def test_non_text_object_is_unmatched_not_mismatched():
    # a stray object must never pull in a spurious WSTG mapping
    assert m.wstg_map(["sqli"]).matched is False
    assert m.wstg_map({"weakness": "sqli"}).matched is False


# --------------------------------------------------------------- determinism

def test_determinism():
    for label in ("ssrf", "idor", "totally unknown weakness", ""):
        a = m.wstg_map(label).to_dict()
        b = m.wstg_map(label).to_dict()
        assert a == b


# --------------------------------------------------------------- neutral wording

@pytest.mark.parametrize("label", [lab for lab, *_ in _KNOWN] + ["cors", "xxe",
                                                                  "weak crypto",
                                                                  "mixed content",
                                                                  "unknown thing", ""])
def test_neutral_wording_over_dump(label):
    text = _all_text(m.wstg_map(label))
    for word in _BANNED:
        assert word not in text


# --------------------------------------------------------------- URL hosts

@pytest.mark.parametrize("label", [lab for lab, *_ in _KNOWN] + ["cors", "xxe",
                                                                 "path traversal",
                                                                 "authentication",
                                                                 "weak crypto",
                                                                 "mixed content",
                                                                 "cookie attributes",
                                                                 "ldap injection"])
def test_every_emitted_url_host_is_owasp(label):
    res = m.wstg_map(label)
    urls = _all_urls(res)
    assert urls  # a matched class emits at least one WSTG URL
    for url in urls:
        assert url.startswith("https://")
        host = urlsplit(url).hostname
        assert host in _ALLOWED_HOSTS, f"{host} from {url}"


def test_every_class_emits_only_owasp_hosts():
    # exhaustively walk every built-in class via its first alias and assert
    # every URL it emits is on owasp.org.
    for cls in m._TABLE:
        res = m.wstg_map(cls.aliases[0])
        assert res.matched is True
        assert _all_urls(res)
        for url in _all_urls(res):
            assert urlsplit(url).hostname == "owasp.org"


def test_every_wstg_entry_url_is_owasp():
    for wid in m.WSTG_IDS:
        url = m._wstg_url(wid)
        assert urlsplit(url).hostname == "owasp.org"
        assert url.startswith("https://owasp.org/")


def test_unmatched_emits_no_url():
    res = m.wstg_map("no such weakness name here")
    assert _all_urls(res) == []


# --------------------------------------------------------------- banned imports

def test_no_banned_imports():
    import raven.reportkit.wstg_map as mod
    src = __import__("inspect").getsource(mod)
    for banned in ("import socket", "urllib.request", "import requests", "import httpx",
                   "subprocess", "import pickle", "eval(", "exec(", "compile(",
                   "open(", "__import__", "import xml", "lxml"):
        assert banned not in src, banned
