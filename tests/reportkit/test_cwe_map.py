"""Tests for raven.reportkit.cwe_map."""
from __future__ import annotations

from urllib.parse import urlsplit

import pytest

from raven.reportkit import cwe_map as m

# Wording a neutral reference lookup must never use.
_BANNED = ("vulnerable", "exploitable", "verdict")
_ALLOWED_HOSTS = {"cwe.mitre.org", "owasp.org"}


def _all_text(mapping) -> str:
    data = mapping.to_dict()
    parts = [data["query"], data["weakness_class"], data["title"],
             str(data["owasp_category"]), str(data["owasp_name"]),
             data["note"], data["markdown"]]
    for row in data["cwe"]:
        parts += [row["id"], row["title"], row["url"]]
    parts += list(data["refs"])
    return "\n".join(parts).lower()


def _all_urls(mapping) -> list:
    data = mapping.to_dict()
    urls = list(data["refs"])
    urls += [row["url"] for row in data["cwe"]]
    if data["owasp_url"]:
        urls.append(data["owasp_url"])
    return urls


# --------------------------------------------------------------- module surface

def test_exports_and_source():
    for name in ("SOURCE", "MAX_INPUT_CHARS", "MAX_QUERY_CHARS", "CLASSES",
                 "OWASP_CATEGORIES", "CweMapping", "cwe_map"):
        assert name in m.__all__
        assert hasattr(m, name)
    assert m.SOURCE == "cwe_map"


def test_table_size_and_no_duplicate_ids():
    # ~20-30 common weakness classes in the static table.
    assert 20 <= len(m.CLASSES) <= 30
    assert m.CLASSES == tuple(dict.fromkeys(m.CLASSES))  # no duplicate ids


def test_every_class_is_well_formed():
    for cls in m._TABLE:
        assert cls.id and cls.title and cls.cwe_ids and cls.aliases
        assert cls.owasp in m._OWASP
        for number in cls.cwe_ids:
            assert number in m._CWE_TITLE  # every emitted CWE has a title
        blob = " ".join((cls.title, *[m._CWE_TITLE[n] for n in cls.cwe_ids])).lower()
        for word in _BANNED:
            assert word not in blob


# --------------------------------------------------------------- happy path (>=6 known)

_KNOWN = [
    ("cross-site scripting", "xss", 79, "A03:2021"),
    ("sql injection", "sqli", 89, "A03:2021"),
    ("ssrf", "ssrf", 918, "A10:2021"),
    ("idor", "idor", 639, "A01:2021"),
    ("open redirect", "open-redirect", 601, "A01:2021"),
    ("csrf", "csrf", 352, "A01:2021"),
    ("clickjacking", "clickjacking", 1021, "A04:2021"),
    ("path traversal", "path-traversal", 22, "A01:2021"),
    ("xxe", "xxe", 611, "A05:2021"),
    ("insecure deserialization", "deserialization", 502, "A08:2021"),
    ("command injection", "command-injection", 78, "A03:2021"),
    ("ssti", "ssti", 1336, "A03:2021"),
    ("information disclosure", "information-disclosure", 200, "A01:2021"),
]


@pytest.mark.parametrize("label,class_id,primary_cwe,owasp", _KNOWN)
def test_known_weaknesses_resolve(label, class_id, primary_cwe, owasp):
    res = m.cwe_map(label)
    assert isinstance(res, m.CweMapping)
    assert res.matched is True
    assert res.weakness_class == class_id
    assert res.cwe_ids[0] == primary_cwe           # primary CWE first
    assert res.owasp_category == owasp
    # the primary CWE's definition URL is emitted
    assert m._CWE_URL.format(primary_cwe) in res.refs
    # the matching OWASP category page is emitted
    assert res.owasp_url in res.refs
    assert str(res) == res.markdown
    assert "## References" in res.markdown


def test_at_least_six_known_checked():
    assert len(_KNOWN) >= 6


def test_cwe_entries_have_id_title_url():
    res = m.cwe_map("xss")
    assert res.cwe[0]["id"] == "CWE-79"
    assert "Cross-site Scripting" in res.cwe[0]["title"]
    assert res.cwe[0]["url"] == "https://cwe.mitre.org/data/definitions/79.html"


# --------------------------------------------------------------- normalization

@pytest.mark.parametrize("label,class_id", [
    ("XSS", "xss"),
    ("Cross Site Scripting", "xss"),
    ("reflected_xss", "xss"),
    ("sqli", "sqli"),
    ("SQLi", "sqli"),
    ("  Open  Redirect  ", "open-redirect"),
    ("unvalidated redirect", "open-redirect"),
    ("BOLA", "idor"),
    ("insecure direct object reference", "idor"),
    ("server side request forgery", "ssrf"),
    ("XML External Entity", "xxe"),
    ("JSON Web Token", "jwt"),
])
def test_synonym_and_alias_normalization(label, class_id):
    assert m.cwe_map(label).weakness_class == class_id


@pytest.mark.parametrize("kind,class_id", [
    ("ssrf.surface", "ssrf"),
    ("xss.reflected", "xss"),
    ("open-redirect.external", "open-redirect"),
    ("sqli.error_based", "sqli"),
    ("idor.object", "idor"),
])
def test_analyzer_kind_prefix_normalization(kind, class_id):
    assert m.cwe_map(kind).weakness_class == class_id


# --------------------------------------------------------------- unmatched

def test_unknown_weakness_is_not_guessed():
    res = m.cwe_map("quantum flux capacitor overflow")
    assert res.matched is False
    assert res.weakness_class == ""
    assert res.cwe_ids == ()
    assert res.cwe == ()
    assert res.refs == ()
    assert res.owasp_category is None
    assert res.note == "no built-in mapping; add references manually"
    # no digits (so no guessed CWE number) in the matched fields
    assert "cwe-" not in _all_text(res).replace(res.query.lower(), "")


def test_empty_string_unmatched():
    res = m.cwe_map("")
    assert res.matched is False
    assert res.refs == ()
    assert res.note == "no built-in mapping; add references manually"


def test_whitespace_only_unmatched():
    assert m.cwe_map("   \t  \n ").matched is False


# --------------------------------------------------------------- bounds & junk

def test_oversized_input_bounded():
    big = "zzzz " * 100_000
    res = m.cwe_map(big)
    assert res.matched is False
    assert len(res.query) <= m.MAX_QUERY_CHARS + 16  # echo is capped (+ mask marker slack)
    assert len(res.markdown) <= m.MAX_OUTPUT_CHARS


def test_oversized_matching_input_still_resolves_without_growth():
    res = m.cwe_map("xss " + ("a" * 50_000))
    assert res.matched is True
    assert res.weakness_class == "xss"
    assert len(res.query) <= m.MAX_QUERY_CHARS + 16


@pytest.mark.parametrize("junk", [None, 123, 4.5, True, b"ssrf", bytearray(b"xss"),
                                   ["xss"], {"weakness": "sqli"}, object()])
def test_junk_input_never_crashes(junk):
    res = m.cwe_map(junk)
    assert isinstance(res, m.CweMapping)
    assert isinstance(res.matched, bool)
    assert isinstance(res.to_dict(), dict)


def test_bytes_input_is_read():
    assert m.cwe_map(b"open redirect").weakness_class == "open-redirect"
    assert m.cwe_map(bytearray(b"ssrf")).weakness_class == "ssrf"


def test_non_text_object_is_unmatched_not_mismatched():
    # a stray object must never pull in a spurious CWE mapping
    assert m.cwe_map(["xss"]).matched is False
    assert m.cwe_map({"weakness": "xss"}).matched is False


# --------------------------------------------------------------- determinism

def test_determinism():
    for label in ("ssrf", "idor", "totally unknown weakness", ""):
        a = m.cwe_map(label).to_dict()
        b = m.cwe_map(label).to_dict()
        assert a == b


def test_longest_alias_wins():
    # "broken object level authorization" (idor) must beat the shorter
    # "authorization bypass" fragment (access-control).
    assert m.cwe_map("broken object level authorization").weakness_class == "idor"


# --------------------------------------------------------------- neutral wording

@pytest.mark.parametrize("label", [lab for lab, *_ in _KNOWN] + ["jwt", "cors", "mixed content",
                                                                  "unknown thing", ""])
def test_neutral_wording_over_dump(label):
    text = _all_text(m.cwe_map(label))
    for word in _BANNED:
        assert word not in text


# --------------------------------------------------------------- URL hosts

@pytest.mark.parametrize("label", [lab for lab, *_ in _KNOWN] + ["jwt", "cors", "weak crypto",
                                                                 "session fixation",
                                                                 "hardcoded credentials",
                                                                 "directory listing"])
def test_every_emitted_url_host_is_cwe_or_owasp(label):
    res = m.cwe_map(label)
    urls = _all_urls(res)
    assert urls  # a matched class emits at least the CWE + OWASP URLs
    for url in urls:
        assert url.startswith("https://")
        host = urlsplit(url).hostname
        assert host in _ALLOWED_HOSTS, f"{host} from {url}"


def test_every_class_emits_only_allowed_hosts():
    # exhaustively walk every built-in class via its first alias and assert
    # every URL it emits is on an allowed host.
    for cls in m._TABLE:
        res = m.cwe_map(cls.aliases[0])
        assert res.matched is True
        for url in _all_urls(res):
            assert urlsplit(url).hostname in _ALLOWED_HOSTS


def test_unmatched_emits_no_url():
    res = m.cwe_map("no such weakness name here")
    assert _all_urls(res) == []


# --------------------------------------------------------------- banned imports

def test_no_banned_imports():
    import raven.reportkit.cwe_map as mod
    src = __import__("inspect").getsource(mod)
    for banned in ("import socket", "urllib.request", "import requests", "import httpx",
                   "subprocess", "import pickle", "eval(", "exec(", "compile(",
                   "open(", "__import__", "import xml", "lxml"):
        assert banned not in src, banned
