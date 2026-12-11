"""Shared analyzer contract: Signal validation, redaction and ordering."""
import pytest

from raven.analyzers import Signal, clip, redact, sort_signals
from raven.analyzers.base import bound


def _sig(**kw):
    base = dict(analyzer="demo", kind="demo.kind", title="Demo")
    base.update(kw)
    return Signal(**base)


def test_signal_defaults_and_dict_roundtrip():
    s = _sig(evidence="x", location="header:foo", references=["https://owasp.org"])
    d = s.to_dict()
    assert d["severity"] == "info" and d["confidence"] == 0.5
    assert d["references"] == ["https://owasp.org"]
    assert isinstance(s.references, tuple)


@pytest.mark.parametrize("severity", ["critical", "", "HIGH", None])
def test_signal_rejects_unknown_severity(severity):
    with pytest.raises(ValueError):
        _sig(severity=severity)


@pytest.mark.parametrize("confidence", [-0.1, 1.1, "high", None])
def test_signal_rejects_bad_confidence(confidence):
    with pytest.raises(ValueError):
        _sig(confidence=confidence)


@pytest.mark.parametrize("field", ["analyzer", "kind", "title"])
def test_signal_requires_identity_fields(field):
    with pytest.raises(ValueError):
        _sig(**{field: ""})


def test_signal_evidence_is_clipped_and_single_line():
    s = _sig(evidence="a\r\nb\x1b[31m" + "c" * 5000)
    assert "\n" not in s.evidence and "\x1b" not in s.evidence
    assert len(s.evidence) <= 300


def test_signal_is_immutable():
    s = _sig()
    with pytest.raises(Exception):
        s.title = "changed"


def test_clip_bounds_and_cleans():
    assert clip("  a \t b  ") == "a b"
    assert len(clip("x" * 1000, 50)) == 50
    assert clip("x" * 1000, 50).endswith("…")


def test_redact_never_reveals_short_values():
    assert redact("") == ""
    assert redact("abc") == "***"
    assert "secret" not in redact("secret12")
    long = "AKIA" + "Z" * 30
    out = redact(long)
    assert out.startswith("AKIA") and "Z" not in out


def test_bound_decodes_bytes_and_limits():
    assert bound(b"\xffabc", 3) == "�ab"
    assert bound("abcdef", 2) == "ab"


def test_sort_signals_priority_then_confidence():
    a = _sig(kind="a", severity="low", confidence=0.9)
    b = _sig(kind="b", severity="high", confidence=0.2)
    c = _sig(kind="c", severity="high", confidence=0.8)
    assert [s.kind for s in sort_signals([a, b, c])] == ["c", "b", "a"]
