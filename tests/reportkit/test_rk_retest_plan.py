"""Tests for raven.reportkit.retest_plan."""
from __future__ import annotations

import pytest

from raven.analyzers.base import Signal
from raven.reportkit import retest_plan as m

# Credential-shaped values assembled from pieces so push protection never trips.
_FAKE_JWT = "ey" + "J" + "a" * 30 + "." + "b" * 40 + "." + "c" * 20
_FAKE_STRIPE = "sk_" + "live_" + "d" * 28
_FAKE_COOKIE = "e" * 50

# Wording a retest plan must never use: it states outcomes to confirm, not verdicts.
_BANNED = ("vulnerable", "exploitable")


def _good_finding() -> dict:
    return {
        "title": "IDOR in order history",
        "weakness": "IDOR / BOLA (CWE-639)",
        "affected": ["/api/v1/orders/{id}", "/api/v1/orders/{id}/items"],
        "original_steps": [
            "Log in as user A",
            "Request GET /api/v1/orders/123",
            "Observe that user B's order is returned",
        ],
        "test_accounts": ["user A (owner)", "user B (victim)"],
        "target_kind": "api",
        "fix_summary": "Added a server-side owner check",
    }


def _all_text(plan) -> str:
    """Every researcher-visible string of a plan, for wording assertions."""
    data = plan.to_dict()
    parts = [
        data["title"], data["weakness"], data["fix_summary"],
        data["expected_if_fixed"], data["expected_if_not_fixed"], data["markdown"],
    ]
    parts += list(data["preconditions"]) + list(data["retest_steps"])
    parts += list(data["recorded_steps"]) + list(data["regression_checks"])
    parts += list(data["notes"]) + list(data["signoff"]["checklist"])
    return "\n".join(parts).lower()


# --------------------------------------------------------------- module surface

def test_exports_and_constants():
    for name in ("SOURCE", "KINDS", "TARGET_KINDS", "SIGNOFF_OPTIONS",
                 "RetestFinding", "RetestPlan", "retest_plan", "retest_signals"):
        assert name in m.__all__
        assert hasattr(m, name)
    assert m.SOURCE == "retest_plan"
    assert m.SIGNOFF_OPTIONS == ("fixed", "partially fixed", "not fixed")


def test_kinds_are_namespaced_and_unique():
    assert m.KINDS == tuple(dict.fromkeys(m.KINDS))        # no duplicates
    assert all(kind.startswith("retest_plan.") for kind in m.KINDS)
    assert set(m.KINDS) == {
        "retest_plan.prepared",
        "retest_plan.inputs-incomplete",
        "retest_plan.input-truncated",
    }


# --------------------------------------------------------------- happy path

def test_happy_path_has_every_section():
    plan = m.retest_plan(_good_finding())
    assert isinstance(plan, m.RetestPlan)
    assert plan.inputs_complete is True
    assert plan.truncated is False
    assert plan.preconditions and plan.retest_steps and plan.recorded_steps
    assert plan.regression_checks
    assert plan.expected_if_fixed and plan.expected_if_not_fixed
    assert plan.signoff["options"] == list(m.SIGNOFF_OPTIONS)
    assert plan.signoff["checklist"]
    assert plan.signoff["verdict"] == "" and plan.signoff["notes"] == ""
    assert str(plan) == plan.markdown
    for heading in ("## Preconditions", "## Retest steps", "## Expected result",
                    "## Regression checks", "## Sign-off"):
        assert heading in plan.markdown


def test_happy_path_signal_is_prepared():
    plan = m.retest_plan(_good_finding())
    signals = m.retest_signals(plan)
    assert all(isinstance(s, Signal) for s in signals)
    kinds = [s.kind for s in signals]
    assert "retest_plan.prepared" in kinds
    assert "retest_plan.inputs-incomplete" not in kinds
    assert "retest_plan.input-truncated" not in kinds


def test_to_dict_roundtrips_keys():
    data = m.retest_plan(_good_finding()).to_dict()
    for key in ("title", "weakness", "target_kind", "preconditions", "retest_steps",
                "recorded_steps", "expected_if_fixed", "expected_if_not_fixed",
                "regression_checks", "signoff", "notes", "inputs_complete",
                "truncated", "measured", "markdown"):
        assert key in data


# --------------------------------------------------------------- reuse, not invention

def test_recorded_steps_match_supplied_count_and_order():
    finding = _good_finding()
    plan = m.retest_plan(finding)
    assert len(plan.recorded_steps) == len(finding["original_steps"])
    # order preserved
    assert "user a" in plan.recorded_steps[0].lower()
    assert "123" in plan.recorded_steps[1]


def test_retest_procedure_is_the_fixed_neutral_set():
    plan = m.retest_plan(_good_finding())
    assert len(plan.retest_steps) == 5
    joined = " ".join(plan.retest_steps).lower()
    assert "adding no new input" in joined
    assert "exactly as it was captured" in joined


def test_no_invented_payload_language_anywhere():
    # Nothing in the plan should read like a crafted attack string.
    plan = m.retest_plan(_good_finding())
    text = _all_text(plan)
    for marker in ("<script", "' or '1'='1", "../../", "javascript:"):
        assert marker not in text


# --------------------------------------------------------------- missing inputs

def test_missing_steps_and_affected_marks_incomplete():
    plan = m.retest_plan({"title": "x", "weakness": "idor"})
    assert plan.inputs_complete is False
    assert plan.recorded_steps == ()
    assert "to be provided" in plan.markdown.lower()
    kinds = [s.kind for s in m.retest_signals(plan)]
    assert "retest_plan.inputs-incomplete" in kinds


def test_incomplete_signal_names_missing_inputs():
    plan = m.retest_plan({"title": "x"})
    signal = next(s for s in m.retest_signals(plan) if s.kind == "retest_plan.inputs-incomplete")
    missing = signal.detail["missing"]
    assert "original reproduction steps" in missing
    assert "affected endpoints or functions" in missing


def test_only_steps_supplied_still_incomplete_without_affected():
    plan = m.retest_plan({"original_steps": ["do a thing"]})
    assert plan.recorded_steps  # steps are present
    assert plan.inputs_complete is False  # affected missing


def test_empty_finding_does_not_raise():
    plan = m.retest_plan({})
    assert isinstance(plan, m.RetestPlan)
    assert plan.inputs_complete is False
    assert plan.markdown  # still a usable skeleton


# --------------------------------------------------------------- input caps

def test_step_count_cap():
    steps = [f"step number {i}" for i in range(m.MAX_STEPS + 40)]
    plan = m.retest_plan({"original_steps": steps, "affected": ["/x"]})
    assert len(plan.recorded_steps) == m.MAX_STEPS
    assert plan.truncated is True
    assert plan.measured["steps_recorded"] == m.MAX_STEPS
    assert "retest_plan.input-truncated" in [s.kind for s in m.retest_signals(plan)]


def test_affected_count_cap():
    affected = [f"/endpoint/{i}" for i in range(m.MAX_AFFECTED + 10)]
    plan = m.retest_plan({"original_steps": ["s"], "affected": affected})
    assert plan.measured["affected"] == m.MAX_AFFECTED
    assert plan.truncated is True


def test_per_field_byte_cap_clips_and_flags():
    huge = "A" * (m.MAX_STEP_CHARS + 500)
    plan = m.retest_plan({"original_steps": [huge], "affected": ["/x"]})
    assert plan.truncated is True
    assert len(plan.recorded_steps[0]) <= m.MAX_STEP_CHARS + 4  # clip adds an ellipsis only


def test_title_cap_clips():
    plan = m.retest_plan({"title": "T" * (m.MAX_TITLE_CHARS + 100)})
    assert len(plan.title) <= m.MAX_TITLE_CHARS + 4
    assert plan.truncated is True


def test_output_never_exceeds_cap():
    steps = [("word " * 300).strip() for _ in range(m.MAX_STEPS)]
    plan = m.retest_plan({"original_steps": steps, "affected": ["/x"]})
    assert len(plan.markdown) <= m.MAX_OUTPUT_CHARS + 60


# --------------------------------------------------------------- defensive input

@pytest.mark.parametrize("junk", [None, 123, 4.5, True, ["a", "b"], ("x",), object(), b"bytes"])
def test_junk_input_returns_plan_without_raising(junk):
    plan = m.retest_plan(junk)
    assert isinstance(plan, m.RetestPlan)
    assert plan.inputs_complete is False


def test_string_input_taken_as_title():
    plan = m.retest_plan("Reflected XSS in search")
    assert "Reflected XSS in search" in plan.title


def test_weird_field_types_do_not_raise():
    plan = m.retest_plan({
        "title": 42, "weakness": None, "affected": 3.14,
        "original_steps": {"not": "a list"}, "test_accounts": object(),
        "target_kind": 999, "fix_summary": ["a", "b"],
    })
    assert isinstance(plan, m.RetestPlan)


# --------------------------------------------------------------- determinism

def test_deterministic():
    a = m.retest_plan(_good_finding()).to_dict()
    b = m.retest_plan(_good_finding()).to_dict()
    assert a == b


def test_dataclass_and_dict_inputs_agree():
    finding = _good_finding()
    from_dict = m.retest_plan(finding)
    from_dc = m.retest_plan(m.RetestFinding(**finding))
    assert from_dict.to_dict() == from_dc.to_dict()


def test_retest_finding_to_dict():
    dc = m.RetestFinding(title="t", weakness="w")
    data = dc.to_dict()
    assert data["title"] == "t" and data["weakness"] == "w"
    assert set(data) == {"title", "weakness", "affected", "original_steps",
                         "test_accounts", "target_kind", "fix_summary"}


# --------------------------------------------------------------- neutral wording

def test_no_verdict_wording_in_text():
    plan = m.retest_plan(_good_finding())
    text = _all_text(plan)
    for word in _BANNED:
        assert word not in text


def test_no_verdict_wording_in_signal_titles():
    for finding in (_good_finding(), {}, {"title": "x"}):
        plan = m.retest_plan(finding)
        for signal in m.retest_signals(plan):
            low = signal.title.lower()
            for word in _BANNED:
                assert word not in low


# --------------------------------------------------------------- redaction

# Shape-recognisable secrets (JWT, Stripe-style key) are redacted in every field;
# a bare cookie value is a secret only in its capture context (a Cookie header),
# which is where a researcher's recorded steps would hold it.
@pytest.mark.parametrize("secret, finding", [
    (_FAKE_JWT, {
        "title": "finding with a token " + _FAKE_JWT,
        "weakness": "idor",
        "affected": ["/x?t=" + _FAKE_JWT],
        "original_steps": ["Send Authorization: Bearer " + _FAKE_JWT],
        "test_accounts": ["token " + _FAKE_JWT],
        "fix_summary": "rotated " + _FAKE_JWT,
    }),
    (_FAKE_STRIPE, {
        "title": "key " + _FAKE_STRIPE + " exposed",
        "weakness": "info disclosure",
        "affected": ["/pay?k=" + _FAKE_STRIPE],
        "original_steps": ["Use the key " + _FAKE_STRIPE],
        "test_accounts": [_FAKE_STRIPE],
        "fix_summary": "revoked " + _FAKE_STRIPE,
    }),
    (_FAKE_COOKIE, {
        "weakness": "idor",
        "affected": ["/orders"],
        "original_steps": ["Replay with Cookie: session=" + _FAKE_COOKIE],
    }),
])
def test_credentials_never_appear_in_output(secret, finding):
    plan = m.retest_plan(finding)
    blob = plan.markdown + repr(plan.to_dict())
    assert secret not in blob


# --------------------------------------------------------------- class-specific wording

@pytest.mark.parametrize("weakness, needle", [
    ("IDOR / BOLA access control", "no longer returned"),
    ("Reflected XSS", "no longer runs as script"),
    ("SSRF", "no longer issues the request"),
    ("Open redirect", "refused or limited to allowed destinations"),
    ("Information disclosure of PII", "no longer present in the response"),
    ("Reentrancy in withdraw()", "local instance or fork"),
    ("some unlisted weakness class", "no longer occurs"),
])
def test_expected_if_fixed_tracks_class(weakness, needle):
    plan = m.retest_plan({"weakness": weakness, "original_steps": ["s"], "affected": ["/x"]})
    assert needle in plan.expected_if_fixed


def test_not_fixed_wording_is_generic_and_stable():
    a = m.retest_plan({"weakness": "idor"}).expected_if_not_fixed
    b = m.retest_plan({"weakness": "ssrf"}).expected_if_not_fixed
    assert a == b
    assert "still occurs" in a


# --------------------------------------------------------------- target kinds

def test_smart_contract_kind_uses_fork_wording():
    plan = m.retest_plan({
        "target_kind": "smart-contract",
        "weakness": "reentrancy",
        "original_steps": ["call withdraw twice"],
        "affected": ["withdraw()"],
    })
    assert plan.measured["smart_contract"] is True
    assert "fork" in plan.markdown.lower()
    # regression for contracts mentions modifier/role sharing, not HTTP methods
    reg = " ".join(plan.regression_checks).lower()
    assert "modifier" in reg
    assert "http methods" not in reg


def test_unknown_target_kind_falls_back_to_generic():
    plan = m.retest_plan({"target_kind": "spaceship", "original_steps": ["s"], "affected": ["/x"]})
    assert plan.target_kind == "generic"


def test_access_control_adds_two_account_precondition():
    plan = m.retest_plan({"weakness": "BOLA", "original_steps": ["s"], "affected": ["/x"]})
    joined = " ".join(plan.preconditions).lower()
    assert "two accounts or roles" in joined


# --------------------------------------------------------------- signals helper

def test_retest_signals_accepts_dict_form():
    plan = m.retest_plan(_good_finding())
    assert [s.kind for s in m.retest_signals(plan)] == \
        [s.kind for s in m.retest_signals(plan.to_dict())]


@pytest.mark.parametrize("bad", [None, 123, "a string", ["x"]])
def test_retest_signals_rejects_wrong_type(bad):
    with pytest.raises(ValueError):
        m.retest_signals(bad)


def test_signals_sorted_and_bounded():
    # truncated + incomplete together: still returns sorted Signals within the cap
    plan = m.retest_plan({"original_steps": [f"s{i}" for i in range(m.MAX_STEPS + 5)]})
    signals = m.retest_signals(plan)
    assert len(signals) <= m.MAX_SIGNALS
    ranks = [s.rank for s in signals]
    assert ranks == sorted(ranks, reverse=True)
