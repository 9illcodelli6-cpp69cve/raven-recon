"""Tests for raven.reportkit.taxonomy (reporting taxonomy: CWE, OWASP lists, SC-xx)."""
from __future__ import annotations

import copy
import json
import time

import pytest

from raven.reportkit import taxonomy as tx
from raven.reportkit.taxonomy import (
    Cwe,
    Match,
    OwaspCategory,
    SmartContractWeakness,
    api_for_cwe,
    api_top10,
    cwes_for_owasp,
    get_cwe,
    get_smart_contract,
    label_finding,
    mobile_for_cwe,
    mobile_top10,
    owasp_for_cwe,
    owasp_top10,
    search,
    suggest,
    validate_taxonomy,
)


def _top(query: str) -> str:
    results = search(query)
    assert results, f"no result for {query!r}"
    return results[0].id


# --------------------------------------------------------------------------- integrity

def test_validate_taxonomy_reports_no_problems():
    assert validate_taxonomy() == []


def test_cwe_table_has_at_least_120_entries_sorted_by_id():
    entries = tx.all_cwes()
    assert len(entries) >= 120
    ids = [entry.id for entry in entries]
    assert ids == sorted(ids)
    assert len(set(ids)) == len(ids)


@pytest.mark.parametrize("cwe_id, name", [
    (79, "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')"),
    (89, "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')"),
    (22, "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')"),
    (78, "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')"),
    (94, "Improper Control of Generation of Code ('Code Injection')"),
    (352, "Cross-Site Request Forgery (CSRF)"),
    (918, "Server-Side Request Forgery (SSRF)"),
    (639, "Authorization Bypass Through User-Controlled Key"),
    (284, "Improper Access Control"),
    (285, "Improper Authorization"),
    (287, "Improper Authentication"),
    (306, "Missing Authentication for Critical Function"),
    (862, "Missing Authorization"),
    (863, "Incorrect Authorization"),
    (200, "Exposure of Sensitive Information to an Unauthorized Actor"),
    (601, "URL Redirection to Untrusted Site ('Open Redirect')"),
    (611, "Improper Restriction of XML External Entity Reference"),
    (502, "Deserialization of Untrusted Data"),
    (434, "Unrestricted Upload of File with Dangerous Type"),
    (1321, "Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution')"),
    (345, "Insufficient Verification of Data Authenticity"),
    (347, "Improper Verification of Cryptographic Signature"),
    (384, "Session Fixation"),
    (613, "Insufficient Session Expiration"),
    (640, "Weak Password Recovery Mechanism for Forgotten Password"),
    (307, "Improper Restriction of Excessive Authentication Attempts"),
    (770, "Allocation of Resources Without Limits or Throttling"),
    (400, "Uncontrolled Resource Consumption"),
    (209, "Generation of Error Message Containing Sensitive Information"),
    (532, "Insertion of Sensitive Information into Log File"),
    (798, "Use of Hard-coded Credentials"),
    (321, "Use of Hard-coded Cryptographic Key"),
    (327, "Use of a Broken or Risky Cryptographic Algorithm"),
    (330, "Use of Insufficiently Random Values"),
    (915, "Improperly Controlled Modification of Dynamically-Determined Object Attributes"),
    (1336, "Improper Neutralization of Special Elements Used in a Template Engine"),
    (444, "Inconsistent Interpretation of HTTP Requests ('HTTP Request/Response Smuggling')"),
    (1021, "Improper Restriction of Rendered UI Layers or Frames"),
    (841, "Improper Enforcement of Behavioral Workflow"),
    (362, "Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition')"),
    (190, "Integer Overflow or Wraparound"),
    (191, "Integer Underflow (Wrap or Wraparound)"),
    (682, "Incorrect Calculation"),
    (703, "Improper Check or Handling of Exceptional Conditions"),
    (670, "Always-Incorrect Control Flow Implementation"),
])
def test_core_cwe_names(cwe_id, name):
    entry = get_cwe(cwe_id)
    assert entry is not None
    assert entry.name == name


@pytest.mark.parametrize("cwe_id", [113, 942])
def test_task_listed_ids_are_present(cwe_id):
    assert get_cwe(cwe_id) is not None


def test_every_cwe_has_one_sentence_description_and_valid_severity():
    rank = {name: pos for pos, name in enumerate(tx.SEVERITY_LEVELS)}
    for entry in tx.all_cwes():
        assert entry.description.endswith(".")
        assert ". " not in entry.description
        assert entry.description != entry.name
        assert rank[entry.severity_min] <= rank[entry.severity_max]
        assert entry.severity_range == (entry.severity_min, entry.severity_max)


def test_parents_and_related_resolve_and_never_point_at_self():
    for entry in tx.all_cwes():
        for other in entry.parents + entry.related:
            assert other != entry.id
            assert get_cwe(other) is not None, (entry.id, other)


def test_severity_levels_match_finding_vocabulary():
    finding_generator = pytest.importorskip("raven.finding_generator")
    assert set(tx.SEVERITY_LEVELS) == set(finding_generator.VALID_SEVERITIES)
    assert tx.SEVERITY_LEVELS[0] == "info" and tx.SEVERITY_LEVELS[-1] == "critical"


def test_validate_detects_a_dangling_parent(monkeypatch):
    broken = Cwe(id=999001, name="Broken Row", description="A row used only by this test.",
                 parents=(999002,))
    monkeypatch.setitem(tx._CWES, 999001, broken)
    problems = validate_taxonomy()
    assert any("CWE-999002 is not in the table" in line for line in problems)


def test_validate_detects_parent_cycle_and_bad_severity(monkeypatch):
    first = Cwe(id=999011, name="Cycle A", description="First half of a cycle.", parents=(999012,))
    second = Cwe(id=999012, name="Cycle B", description="Second half of a cycle.",
                 severity_min="high", severity_max="low", parents=(999011,))
    monkeypatch.setitem(tx._CWES, 999011, first)
    monkeypatch.setitem(tx._CWES, 999012, second)
    problems = validate_taxonomy()
    assert any("parent cycle" in line for line in problems)
    assert any("severity_min above severity_max" in line for line in problems)


def test_validate_detects_unknown_alias_target(monkeypatch):
    monkeypatch.setattr(tx, "_ALIASES", tx._ALIASES + (("made up label", ((999999, 0.5),)),))
    assert any("CWE-999999" in line for line in validate_taxonomy())


def test_module_all_is_complete_and_resolvable():
    for name in tx.__all__:
        assert hasattr(tx, name), name
    for required in ("get_cwe", "search", "suggest", "owasp_for_cwe", "cwes_for_owasp",
                     "api_top10", "label_finding", "validate_taxonomy"):
        assert required in tx.__all__


def test_module_source_is_offline_and_has_no_dynamic_execution():
    with open(tx.__file__, encoding="utf-8") as handle:
        source = handle.read()
    for banned in ("import socket", "import subprocess", "import os", "import urllib",
                   "import requests", "import pickle", "eval(", "exec(", "open("):
        assert banned not in source, banned


# --------------------------------------------------------------------------- get_cwe

@pytest.mark.parametrize("value", [79, "79", "CWE-79", "cwe79", "cwe-79", "CWE 79", "cwe_79",
                                   "  CWE-79  ", "CWE-079", "Cwe:79", b"CWE-79"])
def test_get_cwe_accepts_common_spellings(value):
    entry = get_cwe(value)
    assert isinstance(entry, Cwe)
    assert entry.id == 79 and entry.cwe_id == "CWE-79"


@pytest.mark.parametrize("value", [None, "", "   ", "xss", "79x", "CWE-", "CWE----79", "-79", 0, -5,
                                   True, False, 3.0, 79.5, [], {}, object(), "CWE-99999999",
                                   "79\n80", 999999])
def test_get_cwe_returns_none_for_unusable_input(value):
    assert get_cwe(value) is None


def test_get_cwe_hostile_long_string_is_fast_and_none():
    hostile = "cwe" + "-" * 200_000 + "79"
    started = time.perf_counter()
    assert get_cwe(hostile) is None
    assert get_cwe(" " * 200_000 + "79") is None
    assert time.perf_counter() - started < 0.5


def test_cwe_to_dict_is_json_serialisable():
    data = get_cwe(89).to_dict()
    assert json.loads(json.dumps(data)) == data
    assert data["cwe_id"] == "CWE-89"
    assert data["parents"] == [943, 74]
    assert data["reference"].endswith("/definitions/89.html")
    assert data["severity_min"] in tx.SEVERITY_LEVELS


# --------------------------------------------------------------------------- OWASP lists

def test_owasp_top10_2021_titles_are_exact():
    assert [(c.id, c.title) for c in tx.OWASP_TOP10_2021] == [
        ("A01:2021", "Broken Access Control"),
        ("A02:2021", "Cryptographic Failures"),
        ("A03:2021", "Injection"),
        ("A04:2021", "Insecure Design"),
        ("A05:2021", "Security Misconfiguration"),
        ("A06:2021", "Vulnerable and Outdated Components"),
        ("A07:2021", "Identification and Authentication Failures"),
        ("A08:2021", "Software and Data Integrity Failures"),
        ("A09:2021", "Security Logging and Monitoring Failures"),
        ("A10:2021", "Server-Side Request Forgery (SSRF)"),
    ]


def test_owasp_api_top10_2023_titles_are_exact():
    assert [(c.id, c.title) for c in tx.OWASP_API_TOP10_2023] == [
        ("API1:2023", "Broken Object Level Authorization"),
        ("API2:2023", "Broken Authentication"),
        ("API3:2023", "Broken Object Property Level Authorization"),
        ("API4:2023", "Unrestricted Resource Consumption"),
        ("API5:2023", "Broken Function Level Authorization"),
        ("API6:2023", "Unrestricted Access to Sensitive Business Flows"),
        ("API7:2023", "Server Side Request Forgery"),
        ("API8:2023", "Security Misconfiguration"),
        ("API9:2023", "Improper Inventory Management"),
        ("API10:2023", "Unsafe Consumption of APIs"),
    ]


def test_owasp_mobile_top10_2024_titles():
    assert [(c.id, c.title) for c in tx.OWASP_MOBILE_TOP10_2024] == [
        ("M1:2024", "Improper Credential Usage"),
        ("M2:2024", "Inadequate Supply Chain Security"),
        ("M3:2024", "Insecure Authentication/Authorization"),
        ("M4:2024", "Insufficient Input/Output Validation"),
        ("M5:2024", "Insecure Communication"),
        ("M6:2024", "Inadequate Privacy Controls"),
        ("M7:2024", "Insufficient Binary Protections"),
        ("M8:2024", "Security Misconfiguration"),
        ("M9:2024", "Insecure Data Storage"),
        ("M10:2024", "Insufficient Cryptography"),
    ]


def test_only_top10_2021_claims_an_owasp_published_mapping():
    assert all(c.cwe_mapping == "owasp" for c in tx.OWASP_TOP10_2021)
    assert all(c.cwe_mapping == "raven" for c in tx.OWASP_API_TOP10_2023)
    assert all(c.cwe_mapping == "raven" for c in tx.OWASP_MOBILE_TOP10_2024)


@pytest.mark.parametrize("cwe_id, expected", [
    (79, ["A03:2021"]),
    (89, ["A03:2021"]),
    (22, ["A01:2021"]),
    (352, ["A01:2021"]),
    (639, ["A01:2021"]),
    (862, ["A01:2021"]),
    (601, ["A01:2021"]),
    (327, ["A02:2021"]),
    (347, ["A02:2021"]),
    (841, ["A04:2021"]),
    (434, ["A04:2021"]),
    (611, ["A05:2021"]),
    (942, ["A05:2021"]),
    (1104, ["A06:2021"]),
    (287, ["A07:2021"]),
    (306, ["A07:2021"]),
    (384, ["A07:2021"]),
    (798, ["A07:2021"]),
    (502, ["A08:2021"]),
    (915, ["A08:2021"]),
    (532, ["A09:2021"]),
    (778, ["A09:2021"]),
    (918, ["A10:2021"]),
])
def test_owasp_for_cwe_direct_mapping(cwe_id, expected):
    assert owasp_for_cwe(cwe_id) == expected
    assert owasp_for_cwe(f"CWE-{cwe_id}") == expected


def test_owasp_for_cwe_inherits_from_nearest_parent():
    assert 1321 not in tx.OWASP_TOP10_2021[7].cwe_ids
    assert owasp_for_cwe(1321) == ["A08:2021"]        # via CWE-915
    assert owasp_for_cwe(1336) == ["A03:2021"]        # via CWE-94
    assert owasp_for_cwe(36) == ["A01:2021"]          # via CWE-22
    assert owasp_for_cwe(1393) == ["A07:2021"]        # via CWE-1392 -> 1391 -> 1390 -> 287


def test_owasp_for_cwe_local_fallback_and_empty_cases():
    assert owasp_for_cwe(1395) == ["A06:2021"]        # RAVEN-local addition
    assert owasp_for_cwe(400) == []                   # no 2021 category lists it
    assert owasp_for_cwe(999999) == []
    assert owasp_for_cwe("not a cwe") == []
    assert owasp_for_cwe(None) == []


def test_each_cwe_sits_in_at_most_one_top10_category():
    seen: dict[int, str] = {}
    for category in tx.OWASP_TOP10_2021:
        for cwe_id in category.cwe_ids:
            assert cwe_id not in seen, (cwe_id, seen.get(cwe_id), category.id)
            seen[cwe_id] = category.id


@pytest.mark.parametrize("value", ["A01", "a01", "A1", "A01:2021", "a1:2021", 1,
                                   "Broken Access Control", "broken access control"])
def test_cwes_for_owasp_accepts_id_forms(value):
    entries = cwes_for_owasp(value)
    assert entries and all(isinstance(entry, Cwe) for entry in entries)
    ids = [entry.id for entry in entries]
    assert ids == sorted(ids)
    assert {22, 284, 285, 639, 862, 863} <= set(ids)


@pytest.mark.parametrize("value", ["A11", "A00", "A01:2017", "API1", "M1", 0, 11, None, True,
                                   "", "zzz", [], "A" * 5000])
def test_cwes_for_owasp_unknown_category_is_empty(value):
    assert cwes_for_owasp(value) == []


def test_cwes_for_owasp_a10_is_ssrf_only():
    assert [entry.id for entry in cwes_for_owasp("A10")] == [918]


@pytest.mark.parametrize("value, expected", [
    ("API1", "API1:2023"),
    ("api1:2023", "API1:2023"),
    ("API01", "API1:2023"),
    (5, "API5:2023"),
    ("API10", "API10:2023"),
    ("Broken Authentication", "API2:2023"),
    ("bola", "API1:2023"),
    ("idor", "API1:2023"),
    ("mass assignment", "API3:2023"),
    ("rate limit", "API4:2023"),
    ("bfla", "API5:2023"),
    ("business logic", "API6:2023"),
    ("ssrf", "API7:2023"),
    ("cors", "API8:2023"),
    ("shadow api", "API9:2023"),
    ("third party api", "API10:2023"),
    ("xxe", "API8:2023"),                 # through the label search, CWE-611
])
def test_api_top10_lookup(value, expected):
    category = api_top10(value)
    assert isinstance(category, OwaspCategory)
    assert category.id == expected
    assert category.family == "api-2023"


@pytest.mark.parametrize("value", ["API11", "API0", "API1:2019", "A01", "M3", 0, 11, None, True,
                                   "", "qqqq zzzz", object()])
def test_api_top10_unknown_is_none(value):
    assert api_top10(value) is None


def test_api_for_cwe_and_mobile_for_cwe():
    assert api_for_cwe(639) == ["API1:2023"]
    assert api_for_cwe(918) == ["API7:2023"]
    assert api_for_cwe(1333) == ["API4:2023"]
    assert api_for_cwe(79) == []
    assert mobile_for_cwe(926) == ["M8:2024"]
    assert mobile_for_cwe(295) == ["M5:2024"]
    assert mobile_for_cwe("nope") == []


def test_mobile_and_top10_keyword_lookup():
    assert mobile_top10("M5").id == "M5:2024"
    assert mobile_top10("ssl pinning").id == "M5:2024"
    assert mobile_top10("root detection").id == "M7:2024"
    assert mobile_top10("A01") is None
    assert owasp_top10("A03").title == "Injection"
    assert owasp_top10("clickjacking").id == "A04:2021"
    assert owasp_top10(10).id == "A10:2021"


def test_category_to_dict_is_json_serialisable():
    data = api_top10("API4").to_dict()
    assert json.loads(json.dumps(data)) == data
    assert data["cwe_mapping"] == "raven"
    assert 770 in data["cwe_ids"]


# --------------------------------------------------------------------------- search

@pytest.mark.parametrize("query, expected", [
    ("idor", "CWE-639"),
    ("IDOR", "CWE-639"),
    ("bola", "CWE-639"),
    ("xss", "CWE-79"),
    ("cross-site scripting", "CWE-79"),
    ("sqli", "CWE-89"),
    ("SQL injection", "CWE-89"),
    ("ssrf", "CWE-918"),
    ("rce", "CWE-94"),
    ("lfi", "CWE-22"),
    ("path traversal", "CWE-22"),
    ("open redirect", "CWE-601"),
    ("account takeover", "CWE-640"),
    ("race condition", "CWE-362"),
    ("mass assignment", "CWE-915"),
    ("cors", "CWE-942"),
    ("jwt", "CWE-347"),
    ("prototype pollution", "CWE-1321"),
    ("request smuggling", "CWE-444"),
    ("subdomain takeover", "CWE-610"),
    ("csrf", "CWE-352"),
    ("xxe", "CWE-611"),
    ("ssti", "CWE-1336"),
    ("clickjacking", "CWE-1021"),
    ("command injection", "CWE-78"),
    ("insecure deserialization", "CWE-502"),
    ("session fixation", "CWE-384"),
    ("hardcoded credentials", "CWE-798"),
    ("file upload", "CWE-434"),
    ("prompt injection", "CWE-1427"),
    ("integer overflow", "CWE-190"),
    ("reentrancy", "SC-01"),
    ("flash loan", "SC-15"),
    ("oracle manipulation", "SC-04"),
    ("front-running", "SC-07"),
    ("signature replay", "SC-08"),
    ("delegatecall", "SC-14"),
    ("uninitialized proxy", "SC-13"),
    ("precision loss", "SC-12"),
    ("unchecked external call", "SC-06"),
])
def test_search_alias_top_hit(query, expected):
    assert _top(query) == expected


def test_search_cache_poisoning_offers_both_candidate_labels():
    ids = [match.id for match in search("cache poisoning", limit=3)]
    assert "CWE-444" in ids and "CWE-349" in ids


def test_search_by_identifier_ranks_exact_entry_first():
    assert search("CWE-79")[0] == Match("cwe", "CWE-79", get_cwe(79).name, 1.0, ("CWE-79",))
    assert search("89")[0].id == "CWE-89"
    assert search(918)[0].id == "CWE-918"
    assert search("sc-01")[0].id == "SC-01"
    assert search("SC1")[0].score == 1.0


def test_search_by_official_name_words():
    assert _top("deserialization of untrusted data") == "CWE-502"
    assert _top("origin validation error") == "CWE-346"
    assert _top("divide by zero") == "CWE-369"


def test_search_results_are_ranked_bounded_and_carry_terms():
    results = search("injection", limit=50)
    assert results
    scores = [match.score for match in results]
    assert scores == sorted(scores, reverse=True)
    assert all(0.0 < score <= 1.0 for score in scores)
    assert all(match.matched_terms for match in results)
    assert all(match.kind in ("cwe", "smart_contract") for match in results)


@pytest.mark.parametrize("limit, expected_max", [(1, 1), (3, 3), (0, 0), (-4, 0), (10_000, 50)])
def test_search_limit_is_clamped(limit, expected_max):
    results = search("injection", limit=limit)
    assert len(results) <= expected_max
    if expected_max == 1:
        assert len(results) == 1


@pytest.mark.parametrize("limit", [None, "5", 2.5, True])
def test_search_non_integer_limit_falls_back_to_default(limit):
    assert search("injection", limit=limit) == search("injection", limit=10)


@pytest.mark.parametrize("value", [None, "", "   ", "\x00\x00", True, [], {}, object(), 3.5,
                                   "zzzzqqqq", "的的的", "\ud800"])
def test_search_unusable_input_gives_empty_list(value):
    assert search(value) == []


def test_search_accepts_bytes_and_is_case_and_punctuation_insensitive():
    assert search(b"open redirect")[0].id == "CWE-601"
    assert search("Open--Redirect!!")[0].id == "CWE-601"
    assert search("  OPEN\tREDIRECT\n")[0].id == "CWE-601"


def test_search_is_deterministic():
    first = [match.to_dict() for match in search("authorization bypass via race condition", limit=20)]
    for _ in range(3):
        assert [m.to_dict() for m in search("authorization bypass via race condition", limit=20)] == first


def test_match_to_dict_is_json_serialisable():
    data = search("idor")[0].to_dict()
    assert json.loads(json.dumps(data)) == data
    assert set(data) == {"kind", "id", "name", "score", "matched_terms"}


# --------------------------------------------------------------------------- suggest

def test_suggest_reports_scores_and_matched_terms():
    results = suggest("Stored XSS in profile bio", "The bio field is rendered without encoding.")
    assert results[0].id == "CWE-79"
    assert 0.5 < results[0].score <= 1.0
    assert "stored xss" in results[0].matched_terms


def test_suggest_title_outweighs_description():
    in_title = suggest("SSRF in webhook URL", "")[0]
    in_body = suggest("Issue in webhook URL", "this looks like ssrf")[0]
    assert in_title.id == in_body.id == "CWE-918"
    assert in_title.score > in_body.score


def test_suggest_more_evidence_scores_higher():
    weak = suggest("account takeover")[0]
    strong = suggest("Account takeover via password reset poisoning")[0]
    assert weak.id == strong.id == "CWE-640"
    assert strong.score > weak.score


def test_suggest_picks_up_cwe_id_written_in_text():
    assert suggest("Finding 12", "Classified by the scanner as CWE-611.")[0].id == "CWE-611"
    assert suggest("cwe79 on search page")[0].id == "CWE-79"


def test_suggest_generic_onchain_terms_need_onchain_context():
    plain = [m.id for m in suggest("Access control issue on admin page")]
    onchain = [m.id for m in suggest("Access control issue in the Solidity vault contract")]
    assert "SC-03" not in plain
    assert "SC-03" in onchain
    assert "CWE-284" in plain


def test_suggest_empty_and_unusable_input():
    assert suggest("") == []
    assert suggest(None, None) == []
    assert suggest(object(), object()) == []
    assert suggest("zzzz qqqq") == []


def test_suggest_caps_results_and_is_deterministic():
    text = " ".join(phrase for phrase, _ in tx._ALIASES[:200])
    first = suggest(text, text)
    assert 0 < len(first) <= tx.MAX_SUGGESTIONS
    assert suggest(text, text) == first


# --------------------------------------------------------------------------- label_finding

def test_label_finding_basic_web_finding():
    label = label_finding({
        "title": "IDOR on /api/v2/invoices/{id}",
        "description": "Changing the id returns an invoice that belongs to another account.",
    })
    assert label["cwe"] == "CWE-639"
    assert label["cwe_name"] == "Authorization Bypass Through User-Controlled Key"
    assert label["owasp"] == "A01:2021" and label["owasp_title"] == "Broken Access Control"
    assert label["owasp_api"] == "API1:2023"
    assert label["source"] == "suggested"
    assert label["confidence_label"] == "high"
    assert 0.0 <= label["confidence"] <= 1.0
    assert json.loads(json.dumps(label)) == label


def test_label_finding_does_not_mutate_input():
    finding = {"title": "Open redirect in login", "description": "next parameter",
               "tags": ["web", "redirect"], "detail": {"param": "next"}, "cwe_ids": []}
    snapshot = copy.deepcopy(finding)
    label_finding(finding)
    assert finding == snapshot


def test_label_finding_keeps_a_declared_cwe():
    label = label_finding({"title": "Unlabelled note", "cwe": "CWE-918"})
    assert label["cwe"] == "CWE-918" and label["source"] == "declared"
    assert label["owasp"] == "A10:2021" and label["owasp_api"] == "API7:2023"
    assert label["confidence"] == 0.9
    from_list = label_finding({"title": "x", "cwe_ids": ["bogus", 999999, "cwe-89"]})
    assert from_list["cwe"] == "CWE-89"


def test_label_finding_unknown_declared_cwe_falls_back_to_text():
    label = label_finding({"title": "Stored XSS in comments", "cwe": "CWE-999999"})
    assert label["cwe"] == "CWE-79" and label["source"] == "suggested"


def test_label_finding_without_any_signal():
    label = label_finding({"title": "Something odd happened"})
    assert label["cwe"] is None and label["owasp"] is None and label["owasp_api"] is None
    assert label["confidence"] == 0.0 and label["confidence_label"] == "none"
    assert label["source"] == "none" and label["alternatives"] == []
    assert label_finding({})["cwe"] is None


def test_label_finding_smart_contract_derives_cwe_from_sc_entry():
    label = label_finding({
        "title": "Reentrancy in withdraw() drains the vault",
        "description": "The Solidity contract sends value before updating balances.",
    })
    assert label["smart_contract"] == "SC-01"
    assert label["smart_contract_name"] == "Reentrancy"
    assert label["cwe"] == "CWE-841"
    assert label["confidence_label"] == "high"


def test_label_finding_prefers_sc_entry_that_agrees_with_cwe():
    label = label_finding({
        "title": "Integer overflow in reward calculation",
        "description": "ERC20 staking contract, arithmetic inside an unchecked block.",
    })
    assert label["cwe"] == "CWE-190"
    assert label["smart_contract"] == "SC-05"


def test_label_finding_mobile_category_needs_mobile_context():
    mobile = label_finding({"title": "Exported activity leaks session data",
                            "description": "Android app, AndroidManifest marks it exported."})
    assert mobile["cwe"] == "CWE-926" and mobile["owasp_mobile"] == "M8:2024"
    web = label_finding({"title": "Hardcoded credentials in JavaScript bundle"})
    assert web["cwe"] == "CWE-798" and web["owasp_mobile"] is None


def test_label_finding_api_keyword_fallback_without_cwe():
    label = label_finding({"title": "Old API version still reachable on the gateway"})
    assert label["cwe"] is None
    assert label["owasp_api"] == "API9:2023"
    assert label["owasp_api_title"] == "Improper Inventory Management"
    # Single generic words ("login", "token") must not trigger the fallback.
    assert label_finding({"title": "Stored XSS on the login page"})["owasp_api"] is None


def test_label_finding_ambiguous_label_lowers_confidence_and_lists_alternatives():
    label = label_finding({"title": "Account takeover"})
    assert label["cwe"] == "CWE-640"
    assert label["confidence_label"] == "low"
    assert [alt["id"] for alt in label["alternatives"]][:1] == ["CWE-287"]
    assert all(alt["id"] != label["cwe"] for alt in label["alternatives"])


@pytest.mark.parametrize("value", [None, "title", 5, ["title"], ("a", "b"), object()])
def test_label_finding_rejects_non_dict(value):
    with pytest.raises(TypeError):
        label_finding(value)


def test_label_finding_tolerates_hostile_value_types():
    class Explosive:
        def __str__(self):
            raise RuntimeError("must not be called")

        __repr__ = __str__

    finding = {
        "title": Explosive(),
        "name": ["not", "text"],
        "kind": b"ssrf",
        "description": {"a": "request to cloud metadata", "b": Explosive(), "c": 7, "d": None},
        "tags": [Explosive(), "blind ssrf", 3.5, b"\xff\xfe"],
        "cwe": Explosive(),
        "cwe_ids": {"not": "a list"},
        5: "ignored",
    }
    label = label_finding(finding)
    assert label["cwe"] == "CWE-918"
    assert json.loads(json.dumps(label)) == label


def test_label_finding_never_echoes_finding_text_or_secrets():
    stripe_like = "sk_" "live_" + "a1B2c3D4" * 3
    aws_like = "AK" + "IA" + "1234567890ABCDEF"
    bearer = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "payload" + "." + "sig"
    finding = {
        "title": f"Hardcoded API key {stripe_like} found in bundle",
        "description": f"Authorization: Bearer {bearer}; aws_access_key_id={aws_like}; "
                       "password=Sup3rS3cret!Value",
        "evidence": f"cookie: session={stripe_like}",
        "tags": [aws_like],
        "cwe": stripe_like,
    }
    label = label_finding(finding)
    assert label["cwe"] == "CWE-798"
    rendered = json.dumps(label)
    rendered += json.dumps([m.to_dict() for m in suggest(finding["title"], finding["description"])])
    rendered += json.dumps([m.to_dict() for m in search(finding["title"], limit=50)])
    for secret in (stripe_like, aws_like, bearer, "Sup3rS3cret!Value", "a1B2c3D4"):
        assert secret not in rendered


def test_label_finding_is_deterministic():
    finding = {"title": "JWT signature not verified (alg none accepted)",
               "description": "Tokens with alg none pass; also CORS reflects any origin."}
    first = label_finding(finding)
    assert first["cwe"] == "CWE-347"
    for _ in range(3):
        assert label_finding(finding) == first


# --------------------------------------------------------------------------- smart contracts

def test_smart_contract_ids_are_sequential_and_documented_as_local():
    entries = tx.SMART_CONTRACT_WEAKNESSES
    assert len(entries) >= 12
    assert [entry.id for entry in entries] == [f"SC-{n:02d}" for n in range(1, len(entries) + 1)]
    assert all(isinstance(entry, SmartContractWeakness) for entry in entries)
    assert all(entry.to_dict()["standard"] == "raven-local" for entry in entries)
    assert "RAVEN-local" in tx.__doc__


def test_smart_contract_entries_reference_known_cwes():
    for entry in tx.SMART_CONTRACT_WEAKNESSES:
        assert entry.cwe_ids
        for cwe_id in entry.cwe_ids:
            assert get_cwe(cwe_id) is not None, (entry.id, cwe_id)
        assert entry.description.endswith(".")


@pytest.mark.parametrize("topic", [
    "reentrancy", "missing onlyOwner", "oracle manipulation", "unchecked arithmetic",
    "unchecked external call", "front-running", "signature replay", "dos by revert",
    "block gas limit", "precision loss", "uninitialized proxy", "delegatecall", "flash loan",
])
def test_required_smart_contract_topics_are_findable(topic):
    assert _top(topic).startswith("SC-")


@pytest.mark.parametrize("value, expected", [("SC-01", "SC-01"), ("sc1", "SC-01"), ("SC_14", "SC-14"),
                                             (15, "SC-15"), (" sc-08 ", "SC-08")])
def test_get_smart_contract_forms(value, expected):
    assert get_smart_contract(value).id == expected


@pytest.mark.parametrize("value", ["SC-00", "SC-999", "CWE-79", "", None, True, 0, -1, 9999,
                                   "sc" + "-" * 1000 + "1", object()])
def test_get_smart_contract_unknown_is_none(value):
    assert get_smart_contract(value) is None


# --------------------------------------------------------------------------- performance

def test_one_megabyte_hostile_input_is_bounded_and_fast():
    hostile = ("<script>" + "a" * 61 + " ../../ cwe-" + "9" * 40 + " ") * 9_000
    assert len(hostile) >= 1_000_000
    started = time.perf_counter()
    search(hostile)
    suggest(hostile, hostile)
    label_finding({"title": hostile, "description": [hostile] * 60, "evidence": hostile.encode()})
    api_top10(hostile)
    get_cwe(hostile)
    assert time.perf_counter() - started < 1.0


def test_many_short_tokens_do_not_blow_up():
    hostile = "a " * 600_000
    started = time.perf_counter()
    assert suggest(hostile, hostile) == []
    assert search(hostile) == []
    assert time.perf_counter() - started < 1.0
