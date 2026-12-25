"""Tests for raven.reportkit.scope_check."""
from __future__ import annotations

import pytest

from raven.analyzers.base import Signal
from raven.reportkit import scope_check as m

# Credential-shaped values assembled from pieces so push protection never trips.
_FAKE_JWT = "ey" + "J" + "a" * 30 + "." + "b" * 40 + "." + "c" * 20
_FAKE_STRIPE = "sk_" + "live_" + "d" * 28

# Wording a scope check must never use: a review aid states what to confirm, never a verdict.
_BANNED = ("vulnerable", "exploitable")


def _good_scope() -> dict:
    return {
        "in_scope": ["*.example.com", "api.example.com", "203.0.113.0/24"],
        "out_of_scope": ["secret.example.com", "legacy.example.com"],
    }


def _verdict(check, host_fragment):
    return next(v for v in check.verdicts if host_fragment in v.host or host_fragment in v.target)


def _all_text(check) -> str:
    data = check.to_dict()
    parts = [data["markdown"], data["source"]]
    parts += list(data["include_rules"]) + list(data["exclude_rules"])
    parts += list(data["warnings"]) + list(data["notes"])
    for v in data["verdicts"]:
        parts += [v["target"], v["status"], v["matched_rule"], v["note"]]
    return "\n".join(parts).lower()


# --------------------------------------------------------------- module surface

def test_exports_and_constants():
    for name in ("SOURCE", "KINDS", "STATUSES", "TargetVerdict", "ScopeCheck",
                 "scope_check", "scope_check_signals"):
        assert name in m.__all__
        assert hasattr(m, name)
    assert m.SOURCE == "scope_check"
    assert m.STATUSES == ("in", "out", "uncertain")


def test_kinds_are_namespaced_and_unique():
    assert m.KINDS == tuple(dict.fromkeys(m.KINDS))
    assert all(kind.startswith("scope_check.") for kind in m.KINDS)
    assert set(m.KINDS) == {
        "scope_check.checked",
        "scope_check.out-of-scope",
        "scope_check.uncertain",
        "scope_check.no-scope",
        "scope_check.input-truncated",
    }


# --------------------------------------------------------------- happy path

def test_happy_path_classifies_each_target():
    targets = [
        "https://api.example.com/v1/users",   # in (exact + wildcard)
        "shop.example.com",                   # in (wildcard)
        "secret.example.com",                 # out (exclude wins)
        "evil.com",                           # out (no include matches)
        "203.0.113.55",                       # in (CIDR)
    ]
    check = m.scope_check(targets, _good_scope())
    assert isinstance(check, m.ScopeCheck)
    assert check.counts["total"] == 5
    assert _verdict(check, "api.example.com").status == "in"
    assert _verdict(check, "shop.example.com").status == "in"
    assert _verdict(check, "secret.example.com").status == "out"
    assert _verdict(check, "secret.example.com").direction == "exclude"
    assert _verdict(check, "evil.com").status == "out"
    assert _verdict(check, "203.0.113.55").status == "in"
    for heading in ("## In scope", "## Out of scope", "## Uncertain", "## Rules read", "## Notes"):
        assert heading in check.markdown
    assert str(check) == check.markdown


def test_matched_rule_is_named():
    check = m.scope_check(["api.example.com"], _good_scope())
    v = _verdict(check, "api.example.com")
    assert v.matched_rule in ("api.example.com", "*.example.com")
    assert v.direction == "include"
    assert "confirm" in v.note.lower()


def test_exclude_wins_over_include():
    # secret.example.com matches the *.example.com include, but the exclude wins.
    check = m.scope_check(["secret.example.com"], _good_scope())
    v = _verdict(check, "secret.example.com")
    assert v.status == "out"
    assert v.direction == "exclude"
    assert v.matched_rule == "secret.example.com"


def test_wildcard_does_not_match_apex():
    check = m.scope_check(["example.com"], {"in_scope": ["*.example.com"]})
    v = check.verdicts[0]
    assert v.status == "out"            # apex is not covered by *.example.com
    assert v.matched_rule == ""


def test_exact_host_rule_does_not_match_subdomain():
    check = m.scope_check(["www.example.com"], {"in_scope": ["example.com"]})
    assert check.verdicts[0].status == "out"


def test_to_dict_roundtrips_keys():
    data = m.scope_check(["api.example.com"], _good_scope()).to_dict()
    for key in ("verdicts", "counts", "include_rules", "exclude_rules", "ports",
                "warnings", "notes", "source", "truncated", "measured", "markdown"):
        assert key in data
    assert data["verdicts"][0]["status"] in m.STATUSES


# --------------------------------------------------------------- happy-path signals

def test_signals_always_report_checked():
    check = m.scope_check(["api.example.com"], _good_scope())
    signals = m.scope_check_signals(check)
    assert all(isinstance(s, Signal) for s in signals)
    assert "scope_check.checked" in [s.kind for s in signals]


def test_out_of_scope_signal_emitted_when_targets_out():
    check = m.scope_check(["evil.com"], _good_scope())
    assert "scope_check.out-of-scope" in [s.kind for s in m.scope_check_signals(check)]


def test_all_in_scope_emits_no_out_or_uncertain_signal():
    check = m.scope_check(["api.example.com", "shop.example.com"], _good_scope())
    kinds = [s.kind for s in m.scope_check_signals(check)]
    assert "scope_check.out-of-scope" not in kinds
    assert "scope_check.uncertain" not in kinds


# --------------------------------------------------------------- uncertain / no scope

def test_no_include_rule_makes_targets_uncertain():
    check = m.scope_check(["evil.com"], {"out_of_scope": ["x.example.com"]})
    assert check.verdicts[0].status == "uncertain"
    kinds = [s.kind for s in m.scope_check_signals(check)]
    assert "scope_check.no-scope" in kinds
    assert "scope_check.uncertain" in kinds


def test_unparseable_target_is_uncertain_not_in():
    check = m.scope_check(["http://", "not a host", "*.example.com"], _good_scope())
    assert all(v.status == "uncertain" for v in check.verdicts)


def test_pattern_as_target_is_uncertain():
    check = m.scope_check(["*.example.com"], _good_scope())
    assert check.verdicts[0].status == "uncertain"
    assert "pattern" in check.verdicts[0].note.lower()


def test_no_target_is_out_when_include_rules_exist():
    check = m.scope_check(["unrelated.org"], _good_scope())
    v = check.verdicts[0]
    assert v.status == "out"
    assert v.direction == ""           # not an exclude match, just uncovered
    assert "likely out of scope" in v.note.lower()


# --------------------------------------------------------------- scope input forms

def test_scope_from_raven_scope_object():
    from raven.scope import Scope
    sc = Scope(include=["*.example.com"], exclude=["admin.example.com"], ports=[443])
    check = m.scope_check(["a.example.com", "admin.example.com"], sc)
    assert check.source == "scope-object"
    assert _verdict(check, "a.example.com").status == "in"
    assert _verdict(check, "admin.example.com").status == "out"


def test_scope_from_scope_proposal_object():
    from raven.importers.scope_import import ScopeProposal
    prop = ScopeProposal(include=["api.example.com"], exclude=["old.example.com"])
    check = m.scope_check(["api.example.com", "old.example.com"], prop)
    assert check.source == "scope-object"
    assert _verdict(check, "api.example.com").status == "in"
    assert _verdict(check, "old.example.com").status == "out"


def test_scope_from_free_text_with_prefixes():
    text = "in: *.example.com\n- api.example.com\nout: secret.example.com\n! legacy.example.com"
    check = m.scope_check(["api.example.com", "secret.example.com", "legacy.example.com"], text)
    assert check.source == "text"
    assert _verdict(check, "api.example.com").status == "in"
    assert _verdict(check, "secret.example.com").status == "out"
    assert _verdict(check, "legacy.example.com").status == "out"


def test_scope_from_plain_list_is_all_include():
    check = m.scope_check(["a.example.com", "evil.com"], ["*.example.com"])
    assert check.source == "list"
    assert _verdict(check, "a.example.com").status == "in"
    assert _verdict(check, "evil.com").status == "out"


def test_targets_from_newline_string():
    check = m.scope_check("api.example.com\nevil.com", _good_scope())
    assert check.counts["total"] == 2


# --------------------------------------------------------------- url prefix / cidr / port

def test_url_prefix_rule_narrows_by_path():
    scope = {"in_scope": ["https://example.com/app/"]}
    inside = m.scope_check(["https://example.com/app/login"], scope).verdicts[0]
    outside = m.scope_check(["https://example.com/other"], scope).verdicts[0]
    assert inside.status == "in"
    assert outside.status == "out"


def test_cidr_rule_matches_member_and_not_outsider():
    scope = {"in_scope": ["10.0.0.0/24"]}
    assert m.scope_check(["10.0.0.5"], scope).verdicts[0].status == "in"
    assert m.scope_check(["10.0.5.5"], scope).verdicts[0].status == "out"


def test_single_host_ip_rule():
    scope = {"in_scope": ["198.51.100.7"]}
    assert m.scope_check(["198.51.100.7"], scope).verdicts[0].status == "in"
    assert m.scope_check(["198.51.100.8"], scope).verdicts[0].status == "out"


def test_port_not_listed_adds_confirm_note_but_stays_in():
    from raven.scope import Scope
    sc = Scope(include=["api.example.com"], exclude=[], ports=[443])
    v = m.scope_check(["http://api.example.com:8080/"], sc).verdicts[0]
    assert v.status == "in"
    assert "8080" in v.note


# --------------------------------------------------------------- input caps

def test_target_count_cap():
    targets = [f"h{i}.example.com" for i in range(m.MAX_TARGETS + 25)]
    check = m.scope_check(targets, {"in_scope": ["*.example.com"]})
    assert check.counts["total"] == m.MAX_TARGETS
    assert check.truncated is True
    assert "scope_check.input-truncated" in [s.kind for s in m.scope_check_signals(check)]


def test_long_target_is_uncertain_not_crash():
    huge = "a" * (m.MAX_TARGET_CHARS + 50) + ".example.com"
    check = m.scope_check([huge], _good_scope())
    assert check.verdicts[0].status == "uncertain"


def test_output_never_exceeds_cap():
    targets = [f"host-{i}.example.com" for i in range(m.MAX_TARGETS)]
    check = m.scope_check(targets, {"in_scope": ["*.example.com"]})
    assert len(check.markdown) <= m.MAX_OUTPUT_CHARS + 60


def test_unparseable_rule_is_warned_and_never_matches():
    check = m.scope_check(["anything.com"], {"in_scope": ["???not a rule???"]})
    assert check.verdicts[0].status in ("out", "uncertain")
    assert check.measured["unparsed_rules"] >= 1


# --------------------------------------------------------------- defensive input

@pytest.mark.parametrize("junk", [None, 123, 4.5, True, object(), b"api.example.com", {"a": 1}])
def test_junk_scope_does_not_raise(junk):
    check = m.scope_check(["api.example.com"], junk)
    assert isinstance(check, m.ScopeCheck)


@pytest.mark.parametrize("junk", [None, 123, 4.5, True, object(), {"k": "v"}])
def test_junk_targets_do_not_raise(junk):
    check = m.scope_check(junk, _good_scope())
    assert isinstance(check, m.ScopeCheck)


def test_target_list_with_mixed_junk_elements():
    check = m.scope_check(["api.example.com", None, 42, object(), "evil.com"], _good_scope())
    assert check.counts["total"] == 5
    assert check.counts["in"] >= 1
    assert check.counts["uncertain"] >= 1


def test_empty_everything_does_not_raise():
    check = m.scope_check([], None)
    assert isinstance(check, m.ScopeCheck)
    assert check.counts["total"] == 0
    assert check.markdown


# --------------------------------------------------------------- determinism / order

def test_deterministic():
    a = m.scope_check(["api.example.com", "evil.com"], _good_scope()).to_dict()
    b = m.scope_check(["api.example.com", "evil.com"], _good_scope()).to_dict()
    assert a == b


def test_classification_is_order_independent():
    scope = _good_scope()
    one = {v.host: v.status for v in m.scope_check(
        ["api.example.com", "secret.example.com", "evil.com"], scope).verdicts}
    two = {v.host: v.status for v in m.scope_check(
        ["evil.com", "api.example.com", "secret.example.com"], scope).verdicts}
    assert one == two


def test_targetverdict_to_dict():
    v = m.scope_check(["api.example.com"], _good_scope()).verdicts[0]
    data = v.to_dict()
    assert set(data) == {"target", "status", "host", "matched_rule", "direction", "note"}


# --------------------------------------------------------------- neutral / advice-only wording

def test_no_verdict_wording_in_text():
    check = m.scope_check(["api.example.com", "evil.com", "*.bad"], _good_scope())
    text = _all_text(check)
    for word in _BANNED:
        assert word not in text


def test_never_claims_testing_is_authorised():
    check = m.scope_check(["api.example.com"], _good_scope())
    text = _all_text(check)
    assert "authorised to test" not in text
    assert "authorized to test" not in text
    assert "you are authorised" not in text
    assert "you may test" not in text
    # the in-scope result is phrased as something to confirm, not as permission
    assert "confirm" in _verdict(check, "api.example.com").note.lower()


def test_no_verdict_wording_in_signal_titles():
    for scope in (_good_scope(), {"out_of_scope": ["x.example.com"]}):
        check = m.scope_check(["evil.com"], scope)
        for signal in m.scope_check_signals(check):
            low = signal.title.lower()
            for word in _BANNED:
                assert word not in low
            assert "authoris" not in low and "authoriz" not in low


# --------------------------------------------------------------- redaction

@pytest.mark.parametrize("secret", [_FAKE_JWT, _FAKE_STRIPE])
def test_credentials_in_target_never_appear_in_output(secret):
    target = "https://user:" + secret + "@api.example.com/x?token=" + secret
    check = m.scope_check([target], _good_scope())
    blob = check.markdown + repr(check.to_dict())
    assert secret not in blob
    # the host is still parsed and classified
    assert check.verdicts[0].host == "api.example.com"


def test_userinfo_dropped_from_matching_and_echo():
    v = m.scope_check(["https://admin:pw@secret.example.com/"], _good_scope()).verdicts[0]
    assert v.status == "out"                 # host matched the exclude, userinfo ignored
    assert "admin:pw" not in v.target


# --------------------------------------------------------------- signals helper

def test_scope_check_signals_accepts_dict_form():
    check = m.scope_check(["api.example.com", "evil.com"], _good_scope())
    assert [s.kind for s in m.scope_check_signals(check)] == \
        [s.kind for s in m.scope_check_signals(check.to_dict())]


@pytest.mark.parametrize("bad", [None, 123, "a string", ["x"]])
def test_scope_check_signals_rejects_wrong_type(bad):
    with pytest.raises(ValueError):
        m.scope_check_signals(bad)


def test_signals_sorted_and_bounded():
    check = m.scope_check(["evil.com", "*.pattern", "http://"], {"out_of_scope": ["x.example.com"]})
    signals = m.scope_check_signals(check)
    assert len(signals) <= m.MAX_SIGNALS
    ranks = [s.rank for s in signals]
    assert ranks == sorted(ranks, reverse=True)
