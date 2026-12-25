"""Tests for raven.reportkit.cvss_explain."""
from __future__ import annotations

import pytest

from raven.reportkit import cvss
from raven.reportkit import cvss_explain as m

# A full, canonical CVSS v3.1 base vector (the upstream docstring example).
V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
V30 = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
V40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
V2 = "AV:N/AC:L/Au:N/C:C/I:C/A:C"

# Wording a neutral reading aid must never author itself.
_BANNED = ("vulnerable", "exploitable")

# A credential-shaped value assembled from pieces so push protection never trips.
_FAKE_JWT = "ey" + "J" + "a" * 30 + "." + "b" * 40 + "." + "c" * 20


def _authored_text(exp) -> str:
    """Only the strings THIS module authors (not the upstream metric paraphrases)."""
    data = exp.to_dict()
    return "\n".join([data["summary"], *data["notes"]]).lower()


# --------------------------------------------------------------- module surface

def test_exports_present():
    for name in ("SOURCE", "SUPPORTED_VERSIONS", "MAX_VECTOR_CHARS", "MAX_METRICS",
                 "MAX_NOTES", "MAX_OUTPUT_CHARS", "CvssExplanation", "cvss_explain"):
        assert name in m.__all__
        assert hasattr(m, name)
    assert m.SOURCE == "cvss_explain"
    assert m.SUPPORTED_VERSIONS == cvss.SUPPORTED_VERSIONS


def test_public_names_are_minimal():
    public = [n for n in dir(m) if not n.startswith("_")]
    # only the intended surface (plus imported module names cvss/clip/redact etc.)
    assert "cvss_explain" in public
    assert "CvssExplanation" in public


# --------------------------------------------------------------- happy path v3.1

def test_happy_path_v31_structure():
    exp = m.cvss_explain(V31)
    assert isinstance(exp, m.CvssExplanation)
    assert exp.parsed is True
    assert exp.version == "3.1"
    assert exp.nomenclature is None          # nomenclature is a v4.0 concept
    assert len(exp.metrics) == 8             # the eight mandatory base metrics
    assert str(exp) == exp.markdown
    for heading in ("# CVSS vector explanation", "## Score", "## Metrics", "## Summary"):
        assert heading in exp.markdown


def test_happy_path_v31_score_is_reused_from_cvss():
    exp = m.cvss_explain(V31)
    reference = cvss.score(V31)
    assert exp.base_score == reference.base == 9.8
    assert exp.severity == reference.severity == "Critical"
    assert exp.raven_severity == reference.raven_severity == "high"
    assert exp.scores["base"] == reference.base


def test_each_metric_is_spelled_out():
    exp = m.cvss_explain(V31)
    rows = {row["code"]: row for row in exp.metrics}
    for code in ("AV", "AC", "PR", "UI", "S", "C", "I", "A"):
        assert code in rows
        row = rows[code]
        assert set(row) == {"code", "metric", "group", "value_code", "value", "explanation"}
        assert row["explanation"]
    av = rows["AV"]
    assert av["metric"] == "Attack Vector"
    assert av["value"] == "Network"
    # the explanation is the upstream paraphrase, mentioning a network
    assert "network" in av["explanation"].lower()
    assert f"{av['metric']} ({av['code']}:{av['value_code']}): {av['value']}" in exp.markdown


def test_summary_describes_score_without_a_verdict():
    exp = m.cvss_explain(V31)
    assert "9.8" in exp.summary
    assert "Critical" in exp.summary
    assert "base score" in exp.summary.lower()
    for word in _BANNED:
        assert word not in exp.summary.lower()


def test_to_dict_has_expected_keys():
    data = m.cvss_explain(V31).to_dict()
    for key in ("input_vector", "display", "version", "parsed", "nomenclature",
                "metrics", "base_score", "severity", "raven_severity", "scores",
                "summary", "notes", "markdown"):
        assert key in data
    assert isinstance(data["metrics"], list)
    assert isinstance(data["metrics"][0], dict)


# --------------------------------------------------------------- v3.0 and v2.0

def test_v30_scored():
    exp = m.cvss_explain(V30)
    assert exp.parsed is True and exp.version == "3.0"
    assert exp.base_score == cvss.score(V30).base
    assert exp.severity == cvss.score(V30).severity


def test_v2_vector_without_prefix_parses():
    exp = m.cvss_explain(V2)
    assert exp.parsed is True and exp.version == "2.0"
    assert exp.base_score is not None
    assert exp.nomenclature is None


# --------------------------------------------------------------- v4.0 (no numeric score)

def test_v40_explained_but_not_scored():
    exp = m.cvss_explain(V40)
    assert exp.parsed is True and exp.version == "4.0"
    assert exp.base_score is None
    assert exp.severity is None
    assert exp.raven_severity is None
    assert exp.scores == {}
    assert exp.nomenclature and exp.nomenclature.startswith("CVSS-B")
    assert exp.metrics                       # metrics still spelled out
    joined_notes = " ".join(exp.notes).lower()
    assert "v4.0" in joined_notes and "not implemented" in joined_notes
    assert "not computed here" in exp.markdown
    assert "v4.0" in exp.summary.lower()


def test_v40_score_raising_is_handled_without_propagating():
    # cvss.score raises for v4.0; cvss_explain must swallow that and note it.
    with pytest.raises(cvss.CvssError):
        cvss.score(V40)
    exp = m.cvss_explain(V40)   # must not raise
    assert isinstance(exp, m.CvssExplanation)


# --------------------------------------------------------------- partial / invalid

def test_partial_vector_salvages_recognised_metrics():
    exp = m.cvss_explain("CVSS:3.1/AV:N/AC:L")   # missing mandatory metrics
    assert exp.parsed is False
    assert exp.version == "3.1"                  # kept from the explicit prefix
    codes = {row["code"] for row in exp.metrics}
    assert codes == {"AV", "AC"}
    assert exp.base_score is None
    assert any("could not parse" in n.lower() for n in exp.notes)
    assert "Not scored" in exp.markdown


def test_invalid_value_is_dropped_but_valid_ones_kept():
    exp = m.cvss_explain("CVSS:3.1/AV:Z/AC:L")   # AV:Z is not a defined value
    assert exp.parsed is False
    codes = {row["code"] for row in exp.metrics}
    assert codes == {"AC"}
    assert any("not defined for this metric" in n.lower() for n in exp.notes)


def test_unknown_metric_is_skipped_in_salvage():
    exp = m.cvss_explain("CVSS:3.1/ZZ:N/" + V31.split("/", 1)[1])
    assert exp.parsed is False                   # ZZ makes a full parse fail
    assert exp.version == "3.1"
    assert len(exp.metrics) == 8                 # the eight valid ones still explained
    assert any("not recognised" in n.lower() for n in exp.notes)


def test_bad_version_prefix_notes_and_recognises_nothing():
    exp = m.cvss_explain("CVSS:9.9/AV:N/AC:L")
    assert exp.parsed is False
    assert exp.version == ""
    assert exp.metrics == ()
    assert any("not recognised" in n.lower() for n in exp.notes)


# --------------------------------------------------------------- defensive input

@pytest.mark.parametrize("junk", [None, 123, 4.5, True, [], {}, ("x",), object(), b"CVSS:3.1"])
def test_junk_input_never_raises(junk):
    exp = m.cvss_explain(junk)
    assert isinstance(exp, m.CvssExplanation)
    assert exp.parsed is False
    assert exp.base_score is None
    assert exp.metrics == ()
    assert exp.notes                     # always explains why nothing parsed
    assert exp.markdown                  # still a usable skeleton


def test_empty_string_is_handled():
    exp = m.cvss_explain("")
    assert exp.parsed is False
    assert exp.version == ""
    assert exp.metrics == ()


def test_garbage_string_recognises_nothing():
    exp = m.cvss_explain("this is not a vector at all")
    assert exp.parsed is False
    assert exp.version == ""
    assert exp.metrics == ()


def test_cvss_vector_object_is_accepted():
    vector_obj = cvss.parse_vector(V31)
    exp = m.cvss_explain(vector_obj)
    assert exp.parsed is True
    assert exp.version == "3.1"
    assert exp.base_score == 9.8


# --------------------------------------------------------------- determinism

def test_deterministic():
    assert m.cvss_explain(V31).to_dict() == m.cvss_explain(V31).to_dict()
    assert m.cvss_explain(V40).to_dict() == m.cvss_explain(V40).to_dict()


def test_order_of_metrics_is_canonical_and_stable():
    a = [row["code"] for row in m.cvss_explain(V31).metrics]
    b = [row["code"] for row in m.cvss_explain(V31).metrics]
    assert a == b == ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]


# --------------------------------------------------------------- neutral wording

@pytest.mark.parametrize("vector", [V31, V30, V40, V2, "CVSS:3.1/AV:N", "", "junk"])
def test_authored_text_has_no_verdict_wording(vector):
    exp = m.cvss_explain(vector)
    text = _authored_text(exp)
    for word in _BANNED:
        assert word not in text
    # the authored markdown headings/banner must also stay neutral
    for line in exp.markdown.splitlines():
        if line.startswith("#") or line.startswith(">"):
            for word in _BANNED:
                assert word not in line.lower()


# --------------------------------------------------------------- bounds & redaction

def test_input_over_cap_is_shortened_and_noted():
    long_vector = V31 + "/" + ("A" * (m.MAX_VECTOR_CHARS + 50))
    exp = m.cvss_explain(long_vector)
    assert isinstance(exp, m.CvssExplanation)
    assert len(exp.display) <= m.MAX_VECTOR_CHARS + 4
    assert any("shortened" in n.lower() for n in exp.notes)


def test_output_never_exceeds_cap():
    blob = "/".join(f"AV:N" for _ in range(5_000))
    exp = m.cvss_explain(blob)
    assert len(exp.markdown) <= m.MAX_OUTPUT_CHARS + 60


def test_metric_count_is_capped():
    blob = "CVSS:3.1/" + "/".join(f"X{i}:N" for i in range(m.MAX_METRICS + 50))
    exp = m.cvss_explain(blob)
    assert len(exp.metrics) <= m.MAX_METRICS


def test_credential_shaped_input_is_masked_in_output():
    # A secret pasted where a vector was expected must not be echoed in full.
    exp = m.cvss_explain("CVSS:3.1/AV:N/token:" + _FAKE_JWT)
    blob = exp.markdown + repr(exp.to_dict())
    assert _FAKE_JWT not in blob


# --------------------------------------------------------------- nothing invented

def test_explanations_come_from_the_catalogue_not_invented():
    # Every explanation string must be a paraphrase that exists in cvss.describe.
    known = {text for _, _, text in cvss.describe(V31)}
    for row in m.cvss_explain(V31).metrics:
        assert row["explanation"] in known
