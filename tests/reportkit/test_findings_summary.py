"""Tests for raven.reportkit.findings_summary."""
from __future__ import annotations

import inspect

import pytest

from raven.analyzers.base import Signal
from raven.reportkit import findings_summary as m

# Credential-shaped values assembled from pieces so push protection never trips.
_FAKE_JWT = "ey" + "J" + "a" * 30 + "." + "b" * 40 + "." + "c" * 20
_FAKE_STRIPE = "sk_" + "live_" + "d" * 28

# Wording a neutral tally must never carry.
_BANNED = ("vulnerable", "exploit", "verdict")


def _batch():
    """Five findings in Signal.to_dict() shape with known analyzers/kinds/severities."""
    return [
        {"analyzer": "csp", "kind": "csp.missing", "severity": "high"},
        {"analyzer": "csp", "kind": "csp.missing", "severity": "high"},
        {"analyzer": "csp", "kind": "csp.unsafe-inline", "severity": "medium"},
        {"analyzer": "cors", "kind": "cors.wildcard", "severity": "low"},
        {"analyzer": "cookies", "kind": "cookies.no-httponly", "severity": "info"},
    ]


def _all_text(summary) -> str:
    data = summary.to_dict()
    parts = [data["markdown"]]
    parts += list(data["notes"])
    parts += list(data["by_severity"].keys())
    parts += list(data["by_analyzer"].keys())
    parts += list(data["by_kind"].keys())
    parts += [tk["kind"] for tk in data["top_kinds"]]
    return "\n".join(str(p) for p in parts).lower()


# --------------------------------------------------------------- module surface

def test_exports_and_source():
    for name in ("SOURCE", "FindingsSummary", "findings_summary", "SEVERITY_BUCKETS",
                 "MAX_FINDINGS", "MAX_LABEL_CHARS"):
        assert name in m.__all__
        assert hasattr(m, name)
    assert m.SOURCE == "findings_summary"
    assert m.SEVERITY_BUCKETS == ("high", "medium", "low", "info", "unknown")


def test_public_function_signature():
    params = list(inspect.signature(m.findings_summary).parameters)
    assert params == ["findings", "top_n"]


# --------------------------------------------------------------- happy path

def test_happy_path_counts():
    s = m.findings_summary(_batch())
    assert s.total == 5
    assert s.by_severity == {"high": 2, "medium": 1, "low": 1, "info": 1, "unknown": 0}
    assert s.by_analyzer == {"csp": 3, "cors": 1, "cookies": 1}
    assert s.by_kind == {
        "csp.missing": 2,
        "cookies.no-httponly": 1,
        "cors.wildcard": 1,
        "csp.unsafe-inline": 1,
    }
    # Top kinds: most frequent first, ties broken by kind name.
    assert s.top_kinds[0] == ("csp.missing", 2)
    assert [k for k, _ in s.top_kinds] == [
        "csp.missing", "cookies.no-httponly", "cors.wildcard", "csp.unsafe-inline",
    ]
    assert s.analyzers == ("cookies", "cors", "csp")
    assert s.truncated is False


def test_to_dict_shape_and_markdown():
    s = m.findings_summary(_batch())
    data = s.to_dict()
    for key in ("total", "by_severity", "by_analyzer", "by_kind", "top_kinds",
                "analyzers", "distinct_analyzers", "distinct_kinds", "truncated",
                "notes", "markdown"):
        assert key in data
    assert str(s) == s.markdown
    assert data["markdown"].startswith("# Findings summary")
    assert data["distinct_analyzers"] == 3
    assert data["distinct_kinds"] == 4
    assert data["top_kinds"][0] == {"kind": "csp.missing", "count": 2}
    # Severity sum equals total; counts never exceed what was supplied.
    assert sum(data["by_severity"].values()) == data["total"]
    assert sum(data["by_analyzer"].values()) == data["total"]
    assert sum(data["by_kind"].values()) == data["total"]


def test_markdown_renders_each_bucket_and_table():
    md = m.findings_summary(_batch()).markdown
    for bucket in m.SEVERITY_BUCKETS:
        assert f"| {bucket} |" in md
    assert "## By severity" in md
    assert "## By analyzer (3 distinct)" in md
    assert "## Top kinds" in md
    assert "| csp.missing | 2 |" in md


def test_top_n_bounds_the_list():
    s = m.findings_summary(_batch(), top_n=2)
    assert len(s.top_kinds) == 2
    assert s.top_kinds[0] == ("csp.missing", 2)
    # by_kind is still the full count; only the top list is bounded.
    assert len(s.by_kind) == 4


@pytest.mark.parametrize("bad_top", [None, 0, -3, "x", 2.5, True, object()])
def test_top_n_defaults_on_bad_value(bad_top):
    s = m.findings_summary(_batch(), top_n=bad_top)
    assert len(s.top_kinds) == min(m.DEFAULT_TOP_KINDS, len(s.by_kind))


def test_top_n_capped_at_max():
    s = m.findings_summary(_batch(), top_n=10_000)
    assert len(s.top_kinds) <= m.MAX_TOP_KINDS


# --------------------------------------------------------------- missing / partial

def test_missing_severity_counts_as_unknown():
    s = m.findings_summary([
        {"analyzer": "csp", "kind": "csp.missing", "severity": "high"},
        {"analyzer": "csp", "kind": "csp.unknown-dir"},            # no severity
        {"analyzer": "csp", "kind": "csp.x", "severity": "weird"},  # unrecognised
    ])
    assert s.total == 3
    assert s.by_severity["high"] == 1
    assert s.by_severity["unknown"] == 2


def test_missing_analyzer_and_kind_use_unknown_label():
    s = m.findings_summary([{"severity": "low"}, {"severity": "info"}])
    assert s.total == 2
    assert s.by_analyzer == {m.UNKNOWN_LABEL: 2}
    assert s.by_kind == {m.UNKNOWN_LABEL: 2}
    assert s.analyzers == (m.UNKNOWN_LABEL,)


@pytest.mark.parametrize("partial", [
    {},
    {"analyzer": "csp"},
    {"kind": "csp.missing"},
    {"severity": "high"},
    {"analyzer": 5, "kind": 7, "severity": 9},
    {"analyzer": None, "kind": None, "severity": None},
    {"analyzer": ["list"], "kind": {"d": 1}, "severity": object()},
])
def test_partial_and_odd_dicts_tolerated(partial):
    s = m.findings_summary([partial])
    assert s.total == 1
    assert sum(s.by_severity.values()) == 1
    assert isinstance(s.to_dict(), dict)
    assert isinstance(s.markdown, str)


def test_non_string_numeric_label_kept():
    s = m.findings_summary([{"analyzer": 42, "kind": "k", "severity": "low"}])
    assert s.by_analyzer == {"42": 1}


# --------------------------------------------------------------- empty / zero

def test_empty_list_is_valid_zero_summary():
    s = m.findings_summary([])
    assert s.total == 0
    assert s.by_severity == {"high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0}
    assert s.by_analyzer == {}
    assert s.by_kind == {}
    assert s.top_kinds == ()
    assert s.analyzers == ()
    assert s.truncated is False
    assert any("no findings were supplied" in n.lower() for n in s.notes)
    assert s.markdown.startswith("# Findings summary")
    assert "| (none) | 0 |" in s.markdown


def test_none_is_zero_summary():
    s = m.findings_summary(None)
    assert s.total == 0
    assert sum(s.by_severity.values()) == 0


# --------------------------------------------------------------- bounds

def test_count_cap_bounds_findings():
    one = {"analyzer": "csp", "kind": "csp.missing", "severity": "info"}
    s = m.findings_summary([dict(one) for _ in range(m.MAX_FINDINGS + 50)])
    assert s.total == m.MAX_FINDINGS
    assert s.truncated is True
    assert any("only the first" in n.lower() for n in s.notes)


def test_label_cap_clips_and_flags():
    long_label = "a" * (m.MAX_LABEL_CHARS + 500)
    s = m.findings_summary([{"analyzer": long_label, "kind": "k", "severity": "low"}])
    assert s.truncated is True
    key = next(iter(s.by_analyzer))
    assert len(key) <= m.MAX_LABEL_CHARS
    assert any("were clipped" in n.lower() for n in s.notes)


def test_output_is_bounded():
    findings = [
        {"analyzer": f"an{i}", "kind": f"an{i}.k{i}", "severity": "info"}
        for i in range(600)
    ]
    s = m.findings_summary(findings)
    assert len(s.markdown) <= m.MAX_OUTPUT_CHARS + 200
    # The analyzer table is row-capped, with an overflow marker.
    assert "more)" in s.markdown


# --------------------------------------------------------------- junk / no crash

@pytest.mark.parametrize("junk", [
    None, 123, 4.5, True, b"bytes", "a bare string", object(), [], {},
    [None, 123, object()],
    [{"nonsense": "value"}],
    {"analyzer": "csp", "kind": "csp.missing", "severity": "high"},  # single mapping
])
def test_junk_input_never_raises(junk):
    s = m.findings_summary(junk)
    assert isinstance(s, m.FindingsSummary)
    assert isinstance(s.to_dict(), dict)
    assert isinstance(s.markdown, str)
    assert s.total >= 0


def test_single_mapping_is_one_finding():
    s = m.findings_summary({"analyzer": "csp", "kind": "csp.missing", "severity": "high"})
    assert s.total == 1
    assert s.by_severity["high"] == 1


# --------------------------------------------------------------- Signal objects

def test_accepts_signal_objects():
    signals = [
        Signal(analyzer="csp", kind="csp.missing", title="t", severity="high"),
        Signal(analyzer="cors", kind="cors.wildcard", title="t", severity="low"),
    ]
    s = m.findings_summary(signals)
    assert s.total == 2
    assert s.by_analyzer == {"cors": 1, "csp": 1}
    assert s.by_severity["high"] == 1
    assert s.by_severity["low"] == 1


def test_mixed_signal_and_dict():
    mixed = [
        Signal(analyzer="csp", kind="csp.missing", title="t", severity="high"),
        {"analyzer": "csp", "kind": "csp.missing", "severity": "high"},
    ]
    s = m.findings_summary(mixed)
    assert s.total == 2
    assert s.by_kind == {"csp.missing": 2}


# --------------------------------------------------------------- determinism

def test_deterministic_repeat():
    batch = _batch()
    first = m.findings_summary(batch)
    for _ in range(3):
        again = m.findings_summary(batch)
        assert again.to_dict() == first.to_dict()
        assert again.markdown == first.markdown


def test_order_independent():
    batch = _batch()
    shuffled = list(reversed(batch))
    a = m.findings_summary(batch).to_dict()
    b = m.findings_summary(shuffled).to_dict()
    assert a == b


# --------------------------------------------------------------- neutral wording

def test_no_verdict_wording_in_dump():
    text = _all_text(m.findings_summary(_batch()))
    for word in _BANNED:
        assert word not in text
    assert "counts only" in text
    assert "invents no finding" in text


def test_markdown_frames_as_tally_not_judgement():
    md = m.findings_summary(_batch()).markdown.lower()
    assert "judges nothing" in md
    for word in _BANNED:
        assert word not in md


# --------------------------------------------------------------- evidence not leaked

def test_evidence_and_detail_never_read():
    findings = [
        {
            "analyzer": "secrets",
            "kind": "secrets.exposed",
            "severity": "high",
            "evidence": "Authorization: Bearer " + _FAKE_JWT,
            "detail": {"token": _FAKE_STRIPE},
        },
    ]
    s = m.findings_summary(findings)
    blob = s.markdown + "\n" + str(s.to_dict())
    assert _FAKE_JWT not in blob
    assert _FAKE_STRIPE not in blob
    # The finding is still counted.
    assert s.total == 1
    assert s.by_kind == {"secrets.exposed": 1}


# --------------------------------------------------------------- banned imports

def test_no_banned_imports_or_calls():
    src = inspect.getsource(m)
    for banned in (
        "subprocess", "socket", "pickle", "urllib.request", "httpx",
        "import requests", "eval(", "exec(", "compile(", "open(",
        "import os", "import xml", "lxml", "__import__",
    ):
        assert banned not in src, banned
