"""Tests for raven.reportkit.remediation_guide."""
from __future__ import annotations

import pytest

from raven.reportkit import remediation_guide as m

# Credential-shaped values assembled from pieces so push protection never trips.
_FAKE_JWT = "ey" + "J" + "a" * 30 + "." + "b" * 40 + "." + "c" * 20
_FAKE_STRIPE = "sk_" + "live_" + "d" * 28

# Wording a neutral guide must never use: it offers advice, not a verdict.
_BANNED = ("vulnerable", "exploitable")


def _all_text(guide) -> str:
    data = guide.to_dict()
    parts = [data["query"], data["name"], data["summary"], data["markdown"]]
    parts += list(data["fix_steps"]) + list(data["avoid"])
    parts += list(data["references"]) + list(data["notes"])
    return "\n".join(parts).lower()


# --------------------------------------------------------------- module surface

def test_exports_and_source():
    for name in ("SOURCE", "CLASSES", "GENERIC_CLASS", "RemediationClass",
                 "RemediationGuide", "remediation_guide", "get_class"):
        assert name in m.__all__
        assert hasattr(m, name)
    assert m.SOURCE == "remediation_guide"


def test_classes_cover_the_expected_set():
    expected = {
        "xss", "sqli", "access-control", "ssrf", "csrf", "open-redirect", "xxe",
        "deserialization", "path-traversal", "auth-session", "secrets-exposure",
        "cache-poisoning", "clickjacking", "generic",
    }
    assert set(m.CLASSES) == expected
    assert m.CLASSES == tuple(dict.fromkeys(m.CLASSES))  # no duplicates


def test_every_builtin_class_is_well_formed():
    for class_id in m.CLASSES:
        cls = m.get_class(class_id)
        assert isinstance(cls, m.RemediationClass)
        assert cls.name and cls.summary
        assert cls.fix_steps and cls.avoid and cls.references
        # references look like URLs
        assert all(ref.startswith("http") for ref in cls.references)
        # neutral wording even in the table
        blob = " ".join((cls.name, cls.summary, *cls.fix_steps, *cls.avoid)).lower()
        for word in _BANNED:
            assert word not in blob


# --------------------------------------------------------------- happy path

def test_happy_path_has_every_section():
    guide = m.remediation_guide("Reflected XSS in search")
    assert isinstance(guide, m.RemediationGuide)
    assert guide.recognized is True
    assert guide.weakness_class == "xss"
    assert guide.summary and guide.fix_steps and guide.avoid and guide.references
    assert guide.cwe_ids  # class CWE ids filled in
    assert str(guide) == guide.markdown
    for heading in ("## Summary", "## Fix steps", "## What not to do",
                    "## References", "## Notes"):
        assert heading in guide.markdown


def test_to_dict_roundtrips_keys():
    data = m.remediation_guide("sqli").to_dict()
    for key in ("query", "recognized", "weakness_class", "name", "cwe_ids", "summary",
                "fix_steps", "avoid", "references", "matched_terms", "notes", "markdown"):
        assert key in data


def test_matched_terms_come_from_the_table_not_input():
    guide = m.remediation_guide("Insecure Direct Object Reference / IDOR")
    assert guide.weakness_class == "access-control"
    # every matched term is a table keyword (or a CWE tag), never arbitrary input text
    cls = m.get_class("access-control")
    for term in guide.matched_terms:
        assert term in cls.keywords or term.startswith("CWE-")


# --------------------------------------------------------------- classification

@pytest.mark.parametrize("label, class_id", [
    ("Stored XSS", "xss"),
    ("SQL injection in login", "sqli"),
    ("nosql injection", "sqli"),
    ("Broken access control (BOLA)", "access-control"),
    ("SSRF via webhook url", "ssrf"),
    ("CSRF on password change", "csrf"),
    ("Open redirect in return url", "open-redirect"),
    ("XXE in XML import", "xxe"),
    ("Insecure deserialization", "deserialization"),
    ("Path traversal / LFI", "path-traversal"),
    ("Broken authentication, session fixation", "auth-session"),
    ("Hardcoded credentials / secret exposure", "secrets-exposure"),
    ("Web cache poisoning", "cache-poisoning"),
    ("Clickjacking / UI redress", "clickjacking"),
])
def test_label_maps_to_class(label, class_id):
    guide = m.remediation_guide(label)
    assert guide.weakness_class == class_id
    assert guide.recognized is True


@pytest.mark.parametrize("cwe, class_id", [
    ("CWE-79", "xss"),
    ("CWE-89", "sqli"),
    ("CWE-639", "access-control"),
    ("CWE-918", "ssrf"),
    ("CWE-352", "csrf"),
    ("CWE-601", "open-redirect"),
    ("CWE-611", "xxe"),
    ("CWE-502", "deserialization"),
    ("CWE-22", "path-traversal"),
    ("CWE-287", "auth-session"),
    ("CWE-1021", "clickjacking"),
])
def test_cwe_reference_maps_to_class(cwe, class_id):
    guide = m.remediation_guide(cwe)
    assert guide.weakness_class == class_id


def test_cwe_in_dict_field_maps_to_class():
    guide = m.remediation_guide({"weakness": "some label", "cwe_id": 352})
    assert guide.weakness_class == "csrf"


def test_cwe_match_wins_over_weak_keyword():
    # "redirect" alone would hint open-redirect, but the CWE pins access control.
    guide = m.remediation_guide({"description": "issue with a redirect somewhere", "cwe": "CWE-639"})
    assert guide.weakness_class == "access-control"


def test_supplied_cwe_is_surfaced_first_in_cwe_ids():
    guide = m.remediation_guide("CWE-862 missing authorization")
    assert guide.weakness_class == "access-control"
    assert guide.cwe_ids[0] == 862


# --------------------------------------------------------------- fallback

def test_unrecognised_label_falls_back_to_generic():
    guide = m.remediation_guide("some exotic logic flaw nobody listed")
    assert guide.recognized is False
    assert guide.weakness_class == "generic"
    assert guide.fix_steps and guide.references
    assert "generic guidance" in guide.markdown.lower()


def test_empty_and_blank_inputs_return_generic():
    for value in ("", "   ", {}, None):
        guide = m.remediation_guide(value)
        assert isinstance(guide, m.RemediationGuide)
        assert guide.weakness_class == "generic"
        assert guide.markdown


def test_query_shows_not_provided_when_empty():
    assert "not provided" in m.remediation_guide("").markdown.lower()


# --------------------------------------------------------------- defensive input

@pytest.mark.parametrize("junk", [None, 123, 4.5, True, ["a", "b"], ("x",), object(), b"bytes", set()])
def test_junk_input_does_not_raise(junk):
    guide = m.remediation_guide(junk)
    assert isinstance(guide, m.RemediationGuide)
    assert guide.markdown


def test_weird_dict_field_types_do_not_raise():
    guide = m.remediation_guide({
        "weakness": 42, "label": None, "cwe": object(),
        "description": ["a", "b"], "type": {"not": "scalar"},
    })
    assert isinstance(guide, m.RemediationGuide)


def test_string_input_used_as_label_echo():
    guide = m.remediation_guide("Reflected XSS in the q parameter")
    assert "Reflected XSS" in guide.query


def test_bytes_input_handled():
    guide = m.remediation_guide(b"sql injection")
    assert guide.weakness_class == "sqli"


# --------------------------------------------------------------- caps

def test_label_echo_is_length_capped():
    guide = m.remediation_guide("X" * (m.MAX_LABEL_CHARS + 500))
    assert len(guide.query) <= m.MAX_LABEL_CHARS + 4  # clip adds an ellipsis only


def test_many_cwe_ids_are_bounded():
    label = " ".join(f"CWE-{i}" for i in range(1, m.MAX_CWE_IDS + 50))
    guide = m.remediation_guide(label)
    assert len(guide.cwe_ids) <= m.MAX_CWE_IDS


def test_output_within_cap():
    guide = m.remediation_guide("X" * 50_000)
    assert len(guide.markdown) <= m.MAX_OUTPUT_CHARS + 60


def test_get_class_unknown_returns_none():
    assert m.get_class("nope") is None
    assert m.get_class(123) is None


# --------------------------------------------------------------- determinism

def test_deterministic():
    a = m.remediation_guide("SSRF via url param").to_dict()
    b = m.remediation_guide("SSRF via url param").to_dict()
    assert a == b


def test_order_independence_of_dict_keys():
    one = m.remediation_guide({"weakness": "idor", "cwe": "CWE-639"})
    two = m.remediation_guide({"cwe": "CWE-639", "weakness": "idor"})
    assert one.to_dict() == two.to_dict()


# --------------------------------------------------------------- neutral wording

def test_no_verdict_wording_anywhere():
    for label in ("xss", "sqli", "idor", "ssrf", "", "some unlisted thing"):
        guide = m.remediation_guide(label)
        text = _all_text(guide)
        for word in _BANNED:
            assert word not in text


def test_guidance_is_advice_marked_in_markdown():
    guide = m.remediation_guide("xss")
    assert "guidance only" in guide.markdown.lower()


# --------------------------------------------------------------- redaction

@pytest.mark.parametrize("secret, label", [
    (_FAKE_JWT, "xss with token " + _FAKE_JWT),
    (_FAKE_STRIPE, "secret exposure of key " + _FAKE_STRIPE),
])
def test_credential_shaped_value_never_appears_in_output(secret, label):
    guide = m.remediation_guide(label)
    blob = guide.markdown + repr(guide.to_dict())
    assert secret not in blob


def test_credential_in_dict_label_is_redacted():
    guide = m.remediation_guide({"weakness": "idor", "description": "token " + _FAKE_JWT})
    blob = guide.markdown + repr(guide.to_dict())
    assert _FAKE_JWT not in blob
    assert guide.weakness_class == "access-control"
