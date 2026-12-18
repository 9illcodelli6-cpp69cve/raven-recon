"""Tests for raven.reportkit.impact_statement."""
from __future__ import annotations

import time

import pytest

from raven.reportkit import cvss
from raven.reportkit import impact_statement as m
from raven.analyzers.base import Signal

# Credential-shaped values are built from pieces so push protection never trips.
_FAKE_KEY = "sk_" "live_" + "a" * 28
_FAKE_BEARER = "ey" + "J" + "b" * 40
_FAKE_COOKIE = "s" * 48

# Banned wording that would overclaim beyond the finding.
_HYPE = ("vulnerable", "exploitable", "0-day", "guaranteed", "weaponise",
         "weaponize", "catastrophic", "unlimited", "trivially")


def _loop():
    return list(m.SUPPORTED_CLASSES)


# --------------------------------------------------------------- table / basics

def test_supported_classes_present_and_sorted():
    assert m.SUPPORTED_CLASSES == tuple(sorted(m.SUPPORTED_CLASSES))
    assert len(m.SUPPORTED_CLASSES) == 18
    assert m.supported_classes() == m.SUPPORTED_CLASSES


def test_all_required_classes_supported():
    required = {
        "idor-bola", "access-control-function", "mass-assignment",
        "excessive-data-exposure", "open-redirect", "ssrf", "xss-reflected",
        "xss-stored", "csrf-state-change", "auth-bypass", "jwt-flaw",
        "info-disclosure", "access-control-missing", "reentrancy",
        "arithmetic-rounding", "price-oracle-manipulation", "uninitialized-proxy",
        "signature-replay",
    }
    assert required == set(m.SUPPORTED_CLASSES)


def test_unknown_class_raises():
    with pytest.raises(ValueError):
        m.attacker_capability({"finding_class": "sql-injection-not-listed"})


def test_non_mapping_input_raises():
    with pytest.raises(ValueError):
        m.impact_statement(["not", "a", "finding"])


def test_missing_finding_class_raises():
    with pytest.raises(ValueError):
        m.suggest_cvss({"asset": "/x"})


def test_empty_finding_class_raises():
    with pytest.raises(ValueError):
        m.attacker_capability({"finding_class": "   "})


def test_class_key_case_insensitive():
    cap = m.attacker_capability({"finding_class": "IDOR-BOLA"})
    assert cap.startswith("As an attacker")


# --------------------------------------------------------------- capability

def test_each_class_capability_sentence():
    for key in _loop():
        cap = m.attacker_capability({"finding_class": key})
        assert cap.startswith("As an attacker ")
        assert cap.endswith(".")
        assert "{asset}" not in cap
        assert "{" not in cap


def test_capability_uses_given_pre_access():
    cap = m.attacker_capability({"finding_class": "idor-bola",
                                 "pre_access": "a read-only support account"})
    assert "a read-only support account" in cap


def test_capability_prepends_with_when_missing_connector():
    cap = m.attacker_capability({"finding_class": "ssrf", "pre_access": "a basic account"})
    assert "with a basic account" in cap


def test_capability_keeps_existing_connector():
    cap = m.attacker_capability({"finding_class": "ssrf",
                                 "pre_access": "who controls an internal webhook"})
    assert "with who controls" not in cap
    assert "who controls an internal webhook" in cap


def test_capability_uses_asset():
    cap = m.attacker_capability({"finding_class": "ssrf", "asset": "the avatar import feature"})
    assert "the avatar import feature" in cap


def test_capability_default_asset_phrase():
    cap = m.attacker_capability({"finding_class": "ssrf"})
    assert "the affected endpoint or function" in cap


def test_attacker_capability_returns_str():
    assert isinstance(m.attacker_capability({"finding_class": "xss-stored"}), str)


# --------------------------------------------------------------- scope logic

def test_idor_broad_scope():
    cap = m.attacker_capability({"finding_class": "idor-bola",
                                 "identifier_sequential": True,
                                 "ownership_checked": False})
    assert "other users" in cap
    assert "to be confirmed" not in cap


def test_idor_scoped_own_only():
    cap = m.attacker_capability({"finding_class": "idor-bola",
                                 "ownership_checked": True})
    assert "my own account" in cap
    assert "re-verify" in cap


def test_idor_unknown_scope_says_to_confirm():
    cap = m.attacker_capability({"finding_class": "idor-bola",
                                 "identifier_sequential": True})
    assert "still to be confirmed" in cap


def test_scope_sensitive_classes_have_three_variants():
    for key in ("idor-bola", "access-control-function", "excessive-data-exposure"):
        broad = m.attacker_capability({"finding_class": key,
                                       "identifier_sequential": True,
                                       "ownership_checked": False})
        scoped = m.attacker_capability({"finding_class": key, "ownership_checked": True})
        unknown = m.attacker_capability({"finding_class": key})
        assert broad != scoped != unknown
        assert broad != unknown


def test_bad_boolean_field_raises():
    with pytest.raises(ValueError):
        m.attacker_capability({"finding_class": "idor-bola", "ownership_checked": "yes"})


# --------------------------------------------------------------- impact statement

def test_impact_statement_markdown_structure():
    r = m.impact_statement({"finding_class": "idor-bola"})
    md = r.markdown
    assert "**Attacker capability.**" in md
    assert "**Who is affected.**" in md
    assert "**Worst case (bounded by this finding).**" in md
    assert "**Preconditions / assumptions.**" in md
    assert "verified by hand" in md


def test_impact_statement_affected_parties():
    r = m.impact_statement({"finding_class": "ssrf"})
    assert r.affected_parties
    assert all(isinstance(p, str) for p in r.affected_parties)


def test_impact_statement_worst_case_bounded():
    for key in _loop():
        r = m.impact_statement({"finding_class": key})
        assert r.worst_case.startswith("at most")


def test_impact_statement_includes_preconditions():
    r = m.impact_statement({"finding_class": "ssrf",
                            "preconditions": ["the import feature must be enabled"]})
    assert "the import feature must be enabled" in r.markdown
    assert "the import feature must be enabled" in r.preconditions


def test_impact_statement_default_access_recorded_as_assumption():
    r = m.impact_statement({"finding_class": "idor-bola"})
    assert any("Pre-access was not stated" in a for a in r.assumptions)


def test_impact_statement_scope_unknown_assumption():
    r = m.impact_statement({"finding_class": "idor-bola", "pre_access": "a normal account"})
    assert any("not yet confirmed" in a for a in r.assumptions)


def test_impact_statement_no_assumption_when_access_given_and_broad():
    r = m.impact_statement({"finding_class": "idor-bola",
                            "pre_access": "a normal account",
                            "identifier_sequential": True,
                            "ownership_checked": False})
    assert not any("Pre-access was not stated" in a for a in r.assumptions)
    assert not any("not yet confirmed" in a for a in r.assumptions)


def test_impact_statement_none_stated_line():
    r = m.impact_statement({"finding_class": "reentrancy", "pre_access": "a contract I control"})
    assert "None stated" in r.markdown


def test_impact_statement_observed_shown():
    r = m.impact_statement({"finding_class": "idor-bola",
                            "observed_effect": "response to account B contained account A order id"})
    assert "account A order id" in r.markdown


def test_impact_statement_to_dict_roundtrip():
    d = m.impact_statement({"finding_class": "xss-stored"}).to_dict()
    assert d["finding_class"] == "xss-stored"
    assert isinstance(d["affected_parties"], list)
    assert isinstance(d["assumptions"], list)
    assert "markdown" in d


def test_impact_statement_weakness_label_from_taxonomy():
    r = m.impact_statement({"finding_class": "idor-bola"})
    assert r.weakness_id == "CWE-639"
    assert r.weakness_name


# --------------------------------------------------------------- suggest_cvss

def test_each_class_cvss_parses_and_scores():
    for key in _loop():
        s = m.suggest_cvss({"finding_class": key})
        parsed = cvss.parse_vector(s.vector)
        assert parsed.version == "3.1"
        assert 0.0 <= s.base_score <= 10.0
        assert s.severity in ("None", "Low", "Medium", "High", "Critical")


def test_cvss_metrics_cover_all_eight():
    s = m.suggest_cvss({"finding_class": "ssrf"})
    codes = [row["metric"] for row in s.metrics]
    assert codes == ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]


def test_cvss_nothing_stated_all_assumed():
    s = m.suggest_cvss({"finding_class": "ssrf"})
    assert s.stated == ()
    assert set(s.assumed) == {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    assert all(row["source"] == "assumed" for row in s.metrics)


def test_cvss_stated_vs_assumed_split():
    s = m.suggest_cvss({"finding_class": "ssrf",
                        "privileges_required": "none",
                        "confidentiality": "high"})
    assert set(s.stated) == {"PR", "C"}
    assert "AC" in s.assumed
    by_code = {row["metric"]: row for row in s.metrics}
    assert by_code["PR"]["source"] == "stated"
    assert by_code["PR"]["value"] == "N"
    assert by_code["C"]["value"] == "H"
    assert by_code["AV"]["source"] == "assumed"


def test_cvss_all_stated_only_ac_assumed():
    s = m.suggest_cvss({
        "finding_class": "idor-bola",
        "attack_vector": "network", "privileges_required": "low",
        "user_interaction": False, "scope_changed": False,
        "confidentiality": "high", "integrity": "none", "availability": "none",
    })
    assert s.assumed == ("AC",)
    assert set(s.stated) == {"AV", "PR", "UI", "S", "C", "I", "A"}


def test_cvss_scope_changed_bool():
    s = m.suggest_cvss({"finding_class": "idor-bola", "scope_changed": True})
    assert "/S:C/" in s.vector


def test_cvss_user_interaction_bool():
    s = m.suggest_cvss({"finding_class": "auth-bypass", "user_interaction": True})
    assert "/UI:R/" in s.vector


def test_cvss_user_interaction_string():
    s = m.suggest_cvss({"finding_class": "auth-bypass", "user_interaction": "required"})
    assert "/UI:R/" in s.vector


def test_cvss_short_codes_accepted():
    s = m.suggest_cvss({"finding_class": "ssrf", "attack_vector": "L",
                        "privileges_required": "H", "confidentiality": "l"})
    assert "/AV:L/" in s.vector and "/PR:H/" in s.vector and "/C:L/" in s.vector


def test_cvss_note_not_authoritative():
    s = m.suggest_cvss({"finding_class": "idor-bola"})
    assert "not an authoritative score" in s.note


def test_cvss_web3_note_added():
    s = m.suggest_cvss({"finding_class": "reentrancy"})
    assert "smart-contract" in s.note


def test_cvss_web2_note_has_no_web3_clause():
    s = m.suggest_cvss({"finding_class": "idor-bola"})
    assert "smart-contract" not in s.note


def test_cvss_invalid_attack_vector_raises():
    with pytest.raises(ValueError):
        m.suggest_cvss({"finding_class": "ssrf", "attack_vector": "quantum"})


def test_cvss_invalid_privileges_raises():
    with pytest.raises(ValueError):
        m.suggest_cvss({"finding_class": "ssrf", "privileges_required": "root"})


def test_cvss_invalid_impact_raises():
    with pytest.raises(ValueError):
        m.suggest_cvss({"finding_class": "ssrf", "integrity": "massive"})


def test_cvss_invalid_scope_raises():
    with pytest.raises(ValueError):
        m.suggest_cvss({"finding_class": "ssrf", "scope_changed": "sideways"})


def test_cvss_to_dict():
    d = m.suggest_cvss({"finding_class": "ssrf"}).to_dict()
    assert d["vector"].startswith("CVSS:3.1/")
    assert isinstance(d["metrics"], list)
    assert isinstance(d["assumed"], list)


# --------------------------------------------------------------- remediation

def test_remediation_steps_nonempty():
    for key in _loop():
        r = m.remediation_outline({"finding_class": key})
        assert r.steps
        assert r.do_not.lower().startswith("do not")


def test_remediation_idor_object_level():
    r = m.remediation_outline({"finding_class": "idor-bola"})
    assert any("object-level authorisation" in s for s in r.steps)
    assert "server side" in r.steps[0]


def test_remediation_reference_from_taxonomy():
    r = m.remediation_outline({"finding_class": "idor-bola"})
    assert r.reference.startswith("https://cwe.mitre.org/")


def test_remediation_to_dict():
    d = m.remediation_outline({"finding_class": "ssrf"}).to_dict()
    assert d["finding_class"] == "ssrf"
    assert isinstance(d["steps"], list)
    assert "do_not" in d


# --------------------------------------------------------------- profile

def test_profile_returns_cwe_label():
    p = m.profile("open-redirect")
    assert p.weakness_id == "CWE-601"
    assert p.default_cvss.startswith("CVSS:3.1/")
    assert "adjust" in p.default_cvss_note.lower()


def test_profile_web3_has_sc_id():
    p = m.profile("reentrancy")
    assert p.smart_contract_id == "SC-01"
    assert "SC-01" in p.weakness_id


def test_profile_unknown_raises():
    with pytest.raises(ValueError):
        m.profile("not-a-class")


def test_profile_to_dict():
    d = m.profile("jwt-flaw").to_dict()
    assert d["weakness_id"] == "CWE-347"
    assert isinstance(d["affected_parties"], list)


# --------------------------------------------------------------- signals

def test_impact_signals_bounded_and_sorted():
    sigs = m.impact_signals({"finding_class": "reentrancy"})
    assert 1 <= len(sigs) <= m.MAX_SIGNALS
    assert all(isinstance(s, Signal) for s in sigs)


def test_impact_signals_factual_info_severity():
    sig = m.impact_signals({"finding_class": "idor-bola"})[0]
    assert sig.severity == "info"
    assert sig.kind == "impact.candidate"
    low = sig.title.lower()
    assert "vulnerable" not in low and "exploitable" not in low
    assert sig.detail["suggested_cvss"].startswith("CVSS:3.1/")


# --------------------------------------------------------------- redaction

def test_redaction_long_token_in_observed():
    r = m.impact_statement({"finding_class": "info-disclosure",
                            "observed_effect": "leaked key " + _FAKE_KEY})
    assert _FAKE_KEY not in r.markdown
    assert _FAKE_KEY not in r.observed


def test_redaction_bearer_header():
    r = m.impact_statement({"finding_class": "jwt-flaw",
                            "observed_effect": "Authorization: Bearer " + _FAKE_BEARER})
    assert _FAKE_BEARER not in r.markdown


def test_redaction_cookie_in_asset():
    cap = m.attacker_capability({"finding_class": "idor-bola",
                                 "asset": "endpoint with cookie=" + _FAKE_COOKIE})
    assert _FAKE_COOKIE not in cap


def test_redaction_in_preconditions():
    r = m.impact_statement({"finding_class": "ssrf",
                            "preconditions": ["token " + _FAKE_BEARER + " needed"]})
    assert _FAKE_BEARER not in r.markdown


# --------------------------------------------------------------- no exaggeration

def test_no_hype_wording_in_outputs():
    for key in _loop():
        r = m.impact_statement({"finding_class": key})
        text = (r.markdown + " " + " ".join(r.assumptions)).lower()
        for word in _HYPE:
            assert word not in text, (key, word)


def test_capability_contains_no_payload_markers():
    # The module must never emit attack strings; capability is a neutral sentence.
    for key in _loop():
        cap = m.attacker_capability({"finding_class": key}).lower()
        assert "<script" not in cap
        assert "' or '1'='1" not in cap
        assert "../" not in cap


# --------------------------------------------------------------- input shapes

def test_accepts_finding_dataclass():
    f = m.Finding(finding_class="ssrf", pre_access="a basic account")
    cap = m.attacker_capability(f)
    assert "a basic account" in cap


def test_finding_to_dict():
    f = m.Finding(finding_class="ssrf")
    assert f.to_dict()["finding_class"] == "ssrf"


def test_preconditions_accepts_single_string():
    r = m.impact_statement({"finding_class": "ssrf", "preconditions": "one note"})
    assert "one note" in r.preconditions


def test_preconditions_bad_type_raises():
    with pytest.raises(ValueError):
        m.impact_statement({"finding_class": "ssrf", "preconditions": 123})


def test_class_alias_key_field():
    cap = m.attacker_capability({"class": "ssrf"})
    assert cap.startswith("As an attacker")


# --------------------------------------------------------------- caps

def test_long_pre_access_clipped():
    cap = m.attacker_capability({"finding_class": "ssrf", "pre_access": "x" * 5000})
    # pre_access is bounded to MAX_FIELD_CHARS before it reaches the sentence.
    assert len([c for c in cap if c == "x"]) <= m.MAX_FIELD_CHARS


def test_many_preconditions_truncated():
    r = m.impact_statement({"finding_class": "ssrf",
                            "preconditions": ["note %d" % i for i in range(50)]})
    assert len(r.preconditions) <= m.MAX_ITEMS


def test_observed_effect_clipped():
    r = m.impact_statement({"finding_class": "info-disclosure",
                            "observed_effect": "data " + "y" * 10000})
    assert len(r.observed) <= m.MAX_ECHO_CHARS + 1


# --------------------------------------------------------------- determinism / perf

def test_determinism_impact_statement():
    f = {"finding_class": "idor-bola", "identifier_sequential": True,
         "ownership_checked": False, "pre_access": "a normal account",
         "preconditions": ["a", "b"]}
    assert m.impact_statement(f).to_dict() == m.impact_statement(f).to_dict()


def test_determinism_suggest_cvss():
    f = {"finding_class": "ssrf", "confidentiality": "high"}
    assert m.suggest_cvss(f).to_dict() == m.suggest_cvss(f).to_dict()


def test_determinism_remediation():
    f = {"finding_class": "reentrancy"}
    assert m.remediation_outline(f).to_dict() == m.remediation_outline(f).to_dict()


def test_performance_hostile_megabyte():
    payload = ("A" * 500_000) + (" cookie=" + _FAKE_COOKIE) + ("/" * 500_000)
    start = time.perf_counter()
    r = m.impact_statement({"finding_class": "ssrf", "observed_effect": payload,
                            "asset": payload})
    elapsed = time.perf_counter() - start
    assert elapsed < 2.0
    assert _FAKE_COOKIE not in r.markdown
    assert len(r.observed) <= m.MAX_ECHO_CHARS + 1
