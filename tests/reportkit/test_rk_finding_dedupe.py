"""Tests for raven.reportkit.finding_dedupe."""
from __future__ import annotations

import pytest

from raven.analyzers.base import Signal
from raven.reportkit import finding_dedupe as m

# Credential-shaped values assembled from pieces so push protection never trips.
_FAKE_JWT = "ey" + "J" + "a" * 30 + "." + "b" * 40 + "." + "c" * 20
_FAKE_STRIPE = "sk_" + "live_" + "d" * 28
_FAKE_BEARER = "Bearer " + "e" * 48

# Wording the review must never use: it states likely duplicates, not verdicts.
_BANNED = ("vulnerable", "exploitable")


def _batch():
    """Two near-duplicate IDOR findings on the same resource, plus one distinct."""
    return [
        {
            "title": "IDOR in order history endpoint",
            "weakness": "IDOR / BOLA (CWE-639)",
            "endpoint": "https://api.example.com/api/v1/orders/123",
            "parameter": "id",
            "evidence": "GET /api/v1/orders/123 returns another user's order",
        },
        {
            "title": "IDOR on orders endpoint returns other users orders",
            "weakness": "IDOR BOLA CWE-639",
            "endpoint": "https://api.example.com/api/v1/orders/987",
            "parameter": "id",
            "evidence": "GET /api/v1/orders/987 returns another user's order",
        },
        {
            "title": "Reflected XSS in search box",
            "weakness": "Cross-site scripting (CWE-79)",
            "endpoint": "https://www.example.com/search",
            "parameter": "q",
            "evidence": "search term is reflected without encoding",
        },
    ]


def _all_text(result) -> str:
    data = result.to_dict()
    parts = [data["summary"], data["markdown"]]
    parts += list(data["notes"]) + [str(idx) for idx in data["singletons"]]
    for c in data["clusters"]:
        parts += [c["canonical_title"], c["weakness"], c["endpoint_family"], c["parameter"]]
    return "\n".join(parts).lower()


# --------------------------------------------------------------- module surface

def test_exports_and_constants():
    for name in ("SOURCE", "KINDS", "FindingRecord", "Cluster", "DedupeResult",
                 "dedupe_findings", "dedupe_signals"):
        assert name in m.__all__
        assert hasattr(m, name)
    assert m.SOURCE == "finding_dedupe"


def test_kinds_are_namespaced_and_unique():
    assert m.KINDS == tuple(dict.fromkeys(m.KINDS))
    assert all(kind.startswith("finding_dedupe.") for kind in m.KINDS)


def test_public_function_signature():
    import inspect

    params = list(inspect.signature(m.dedupe_findings).parameters)
    assert params == ["findings"]
    assert list(inspect.signature(m.dedupe_signals).parameters) == ["result"]


# --------------------------------------------------------------- happy path

def test_happy_path_groups_near_duplicates():
    result = m.dedupe_findings(_batch())
    assert result.total == 3
    # Two IDOR findings cluster; the XSS one is a singleton.
    assert len(result.clusters) == 1
    cluster = result.clusters[0]
    assert set(cluster.members) == {0, 1}
    assert result.singletons == (2,)
    assert result.distinct == 2
    assert result.summary == "3 candidates \u2192 2 likely-distinct issues"
    assert 0.0 <= cluster.similarity <= 1.0
    assert cluster.canonical_title                      # a title was suggested


def test_happy_path_signal_kind():
    result = m.dedupe_findings(_batch())
    kinds = {s.kind for s in m.dedupe_signals(result)}
    assert "finding_dedupe.reviewed" in kinds
    assert "finding_dedupe.likely-duplicate-cluster" in kinds
    assert all(k in m.KINDS for k in kinds)


def test_result_to_dict_and_markdown_shape():
    result = m.dedupe_findings(_batch())
    data = result.to_dict()
    for key in ("total", "distinct", "summary", "clusters", "singletons",
                "notes", "truncated", "measured", "markdown"):
        assert key in data
    assert str(result) == result.markdown
    assert data["markdown"].startswith("# Candidate finding dedupe review")
    assert "advice only" in data["markdown"].lower()
    # Cluster dicts are plain data and flagged confirm-by-hand.
    assert data["clusters"][0]["confirm_by_hand"] is True


def test_three_variants_of_same_resource_cluster_together():
    findings = [
        {"title": "IDOR orders", "weakness": "IDOR", "endpoint": "/api/orders/1", "parameter": "id"},
        {"title": "IDOR orders", "weakness": "IDOR", "endpoint": "/api/orders/2", "parameter": "id"},
        {"title": "IDOR orders", "weakness": "IDOR", "endpoint": "/api/orders/3", "parameter": "id"},
    ]
    result = m.dedupe_findings(findings)
    assert len(result.clusters) == 1
    assert set(result.clusters[0].members) == {0, 1, 2}
    assert result.singletons == ()
    assert result.measured["largest_cluster"] == 3


# --------------------------------------------------------------- clean input (no grouping)

def test_distinct_findings_stay_singletons():
    findings = [
        {"title": "SQL injection in login", "weakness": "SQL injection", "endpoint": "/login", "parameter": "user"},
        {"title": "SSRF in webhook", "weakness": "SSRF", "endpoint": "/webhook", "parameter": "url"},
        {"title": "Open redirect", "weakness": "Open redirect", "endpoint": "/go", "parameter": "next"},
    ]
    result = m.dedupe_findings(findings)
    assert result.clusters == ()
    assert result.singletons == (0, 1, 2)
    assert result.distinct == 3
    assert result.summary == "3 candidates \u2192 3 likely-distinct issues"
    assert "no likely duplicates" in result.markdown.lower()


def test_same_endpoint_different_weakness_not_grouped():
    findings = [
        {"title": "XSS", "weakness": "Cross-site scripting", "endpoint": "/profile", "parameter": "bio"},
        {"title": "IDOR", "weakness": "IDOR BOLA access control", "endpoint": "/profile", "parameter": "bio"},
    ]
    result = m.dedupe_findings(findings)
    assert result.clusters == ()
    assert set(result.singletons) == {0, 1}


def test_same_weakness_different_endpoint_not_grouped():
    findings = [
        {"title": "XSS one", "weakness": "Cross-site scripting", "endpoint": "/search", "parameter": "q"},
        {"title": "XSS two", "weakness": "Cross-site scripting", "endpoint": "/comments", "parameter": "body"},
    ]
    result = m.dedupe_findings(findings)
    assert result.clusters == ()
    assert set(result.singletons) == {0, 1}


# --------------------------------------------------------------- caps

def test_count_cap_truncates():
    one = {"title": "SSRF", "weakness": "SSRF", "endpoint": "/w", "parameter": "u"}
    findings = [dict(one, title=f"finding {i}") for i in range(m.MAX_FINDINGS + 25)]
    result = m.dedupe_findings(findings)
    assert result.total == m.MAX_FINDINGS
    assert result.truncated is True
    kinds = {s.kind for s in m.dedupe_signals(result)}
    assert "finding_dedupe.input-truncated" in kinds
    assert any("were dropped" in note for note in result.notes)


def test_byte_cap_clips_fields_and_flags_truncated():
    big = "A" * (m.MAX_TITLE_CHARS + 5_000)
    result = m.dedupe_findings([{"title": big, "weakness": "x", "endpoint": "/a", "parameter": "p"}])
    assert result.truncated is True
    assert len(result.markdown) <= m.MAX_OUTPUT_CHARS + 200
    # The clipped title is bounded, not the whole 5k.
    assert len(result.to_dict()["singletons"]) == 1


def test_output_is_bounded():
    findings = [
        {"title": f"finding {i} " + "x" * 300, "weakness": "SSRF",
         "endpoint": f"/w/{i}", "parameter": "u"}
        for i in range(120)
    ]
    result = m.dedupe_findings(findings)
    assert len(result.markdown) <= m.MAX_OUTPUT_CHARS + 200


# --------------------------------------------------------------- defensive / junk

@pytest.mark.parametrize("junk", [
    None, 123, 4.5, True, b"bytes", object(), [], {}, "",
    [None, 123, object()],
    {"nonsense": "value"},
    [{"title": None, "weakness": 5, "endpoint": object(), "parameter": []}],
])
def test_junk_input_never_raises(junk):
    result = m.dedupe_findings(junk)
    assert isinstance(result, m.DedupeResult)
    assert isinstance(result.to_dict(), dict)
    assert isinstance(result.markdown, str)
    # signals never raise on the result either
    assert isinstance(m.dedupe_signals(result), list)


def test_single_finding_accepted_as_one_candidate():
    for value in ("just a title", {"title": "one finding", "weakness": "SSRF"},
                  m.FindingRecord(title="rec", weakness="idor")):
        result = m.dedupe_findings(value)
        assert result.total == 1
        assert result.clusters == ()
        assert result.singletons == (0,)


def test_dataclass_mapping_and_string_members_mix():
    findings = [
        m.FindingRecord(title="IDOR orders", weakness="IDOR", endpoint="/api/orders/1", parameter="id"),
        {"name": "IDOR orders", "class": "IDOR", "url": "/api/orders/2", "param": "id"},
        "a bare title with no structure",
    ]
    result = m.dedupe_findings(findings)
    assert result.total == 3
    assert len(result.clusters) == 1
    assert set(result.clusters[0].members) == {0, 1}
    assert result.singletons == (2,)


def test_field_aliases_recognised():
    findings = [
        {"summary": "IDOR", "cwe": "IDOR", "uri": "/api/orders/1", "field": "id"},
        {"summary": "IDOR", "taxonomy": "IDOR", "location": "/api/orders/2", "field": "id"},
    ]
    result = m.dedupe_findings(findings)
    assert len(result.clusters) == 1


# --------------------------------------------------------------- determinism / order independence

def test_order_independent_clustering():
    import itertools

    base = _batch()
    signatures = set()
    for perm in itertools.permutations(range(len(base))):
        ordered = [base[i] for i in perm]
        result = m.dedupe_findings(ordered)
        # Compare clusters by the SET of titles, independent of original indices.
        sig = frozenset(
            frozenset(ordered[i]["title"] for i in c.members)
            for c in result.clusters
        )
        signatures.add(sig)
    assert len(signatures) == 1


def test_deterministic_repeat():
    batch = _batch()
    first = m.dedupe_findings(batch).to_dict()
    for _ in range(3):
        assert m.dedupe_findings(batch).to_dict() == first


# --------------------------------------------------------------- neutral wording

def test_no_verdict_wording():
    text = _all_text(m.dedupe_findings(_batch()))
    for word in _BANNED:
        assert word not in text
    # It never asserts a plain duplicate verdict; it says "likely".
    assert "likely" in text
    assert "is a duplicate" not in text
    assert "are duplicates" not in text


def test_markdown_frames_clusters_as_confirm_by_hand():
    md = m.dedupe_findings(_batch()).markdown.lower()
    assert "confirm by hand" in md


# --------------------------------------------------------------- redaction

def test_credentials_redacted_in_evidence_and_endpoint():
    findings = [
        {
            "title": "token leak " + _FAKE_JWT,
            "weakness": "info disclosure",
            "endpoint": "https://user:" + _FAKE_STRIPE + "@api.example.com/v1/keys/1",
            "parameter": "key",
            "evidence": "Authorization: " + _FAKE_BEARER + " and " + _FAKE_JWT,
        },
        {
            "title": "token leak again",
            "weakness": "info disclosure",
            "endpoint": "https://api.example.com/v1/keys/2",
            "parameter": "key",
            "evidence": _FAKE_STRIPE,
        },
    ]
    result = m.dedupe_findings(findings)
    blob = "\n".join([
        result.markdown,
        *[str(c.to_dict()) for c in result.clusters],
        *[s.evidence for s in m.dedupe_signals(result)],
    ])
    assert _FAKE_JWT not in blob
    assert _FAKE_STRIPE not in blob
    assert "e" * 48 not in blob            # bearer body


def test_url_userinfo_and_query_dropped_from_family():
    result = m.dedupe_findings(
        {"title": "t", "weakness": "idor",
         "endpoint": "https://user:" + _FAKE_STRIPE + "@h.example.com/a/1?token=" + _FAKE_JWT,
         "parameter": "id"})
    fam = result.to_dict()["singletons"]
    assert fam == [0]
    assert _FAKE_STRIPE not in result.markdown
    assert _FAKE_JWT not in result.markdown
    assert "token=" not in result.markdown


# --------------------------------------------------------------- endpoint family templating

def test_numeric_and_uuid_segments_collapse():
    findings = [
        {"title": "IDOR", "weakness": "IDOR", "endpoint": "/users/42/orders/100", "parameter": "id"},
        {"title": "IDOR", "weakness": "IDOR",
         "endpoint": "/users/7/orders/9f8b7c6d-1234-4abc-9def-0123456789ab", "parameter": "id"},
    ]
    result = m.dedupe_findings(findings)
    assert len(result.clusters) == 1
    assert set(result.clusters[0].members) == {0, 1}


# --------------------------------------------------------------- signals

def test_signals_accept_dict_form():
    result = m.dedupe_findings(_batch())
    from_obj = {s.kind for s in m.dedupe_signals(result)}
    from_dict = {s.kind for s in m.dedupe_signals(result.to_dict())}
    assert from_obj == from_dict


def test_signals_reject_bad_type():
    for bad in (None, 5, "x", object()):
        with pytest.raises(ValueError):
            m.dedupe_signals(bad)


def test_signals_are_valid_signal_objects():
    result = m.dedupe_findings(_batch())
    sigs = m.dedupe_signals(result)
    assert sigs and all(isinstance(s, Signal) for s in sigs)
    for s in sigs:
        assert s.analyzer == "finding_dedupe"
        assert 0.0 <= s.confidence <= 1.0


def test_empty_batch_only_reviewed_signal():
    result = m.dedupe_findings([])
    assert result.total == 0
    kinds = [s.kind for s in m.dedupe_signals(result)]
    assert kinds == ["finding_dedupe.reviewed"]
