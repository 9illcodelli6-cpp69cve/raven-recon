"""Tests for raven.reportkit.triage_check (pre-submission self-triage of a report draft)."""
from __future__ import annotations

import ast
import copy
import json
import pathlib
import time

import pytest

from raven.reportkit import triage_check as tc
from raven.reportkit.templates import REDACTED, ReportInput
from raven.reportkit.triage_check import (
    BLOCKED_NOTICE,
    CHECK_IDS,
    EXCLUDED_CLASSES,
    OUTCOMES,
    READINESS_LEVELS,
    Check,
    ExcludedClass,
    ProgramContext,
    TriageResult,
    explain_outcome_risk,
    get_excluded_class,
    triage,
)
from raven.scope import Scope

# Every credential-shaped value is assembled from pieces so no literal in this file
# looks like a real secret.
AWS_KEY = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
GITHUB_TOKEN = "gh" + "p_" + "a1B2c3D4" * 5
STRIPE_KEY = "sk_" + "live_" + "c0ffee" * 4
COOKIE_VALUE = "s3ss" + "10nV4lu3" + "abcdef987"
BEARER_VALUE = "opq" + "9f8e7d6c5b4a3210" + "ZZtop"
PROSE_KEY = "Zx81kq0P" + "9s7Lm2Qw44"
PEM_BLOCK = (
    "-----BEGIN RSA " + "PRIVATE KEY-----\n" + "MIIEvQIBADANBg" + "kqhkiG9w0BAQEFAASC"
    + "\n-----END RSA " + "PRIVATE KEY-----"
)

GOOD = {
    "title": "IDOR in GET /api/v2/invoices/{id} allows any logged-in user to read other tenants' invoices",
    "summary": (
        "The invoice endpoint returns an invoice by numeric id without checking that it belongs "
        "to the caller's tenant. An authenticated low-privileged user needs only a valid account "
        "to read invoices of another tenant. No victim interaction is needed."
    ),
    "asset": "https://app.example-shop.com",
    "weakness": "Insecure Direct Object Reference",
    "cwe_id": 639,
    "severity": "medium",
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    "cvss_score": 6.5,
    "steps_to_reproduce": [
        "Log in as account A (attacker, tenant 1) and create an invoice; note its id 1001.",
        "Log in as account B (victim, tenant 2) in a second browser and create an invoice; note its id 2002.",
        "As account A send GET /api/v2/invoices/2002 with account A's session.",
        "Expected: 403 Forbidden. Actual: the server returns 200 with the invoice of account B.",
    ],
    "affected_components": [{"endpoint": "/api/v2/invoices/{id}", "parameter": "id"}],
    "attacker_capabilities": ["Read invoices of any other tenant by iterating the numeric id"],
    "impact": (
        "I was able to read the invoice of my second test account from the first one. The "
        "response contains the billing name, address and line items of the other tenant."
    ),
    "remediation": [
        "In InvoiceController.show, load the invoice through the caller's tenant scope "
        "and return 404 when it does not belong to the caller."
    ],
    "evidence": [{
        "label": "cross-tenant read",
        "request": "GET /api/v2/invoices/2002 HTTP/1.1\nHost: app.example-shop.com\n"
                   "Cookie: session=" + REDACTED + "\n",
        "response": "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"id\":2002,\"tenant\":2}",
        "note": "Both accounts are my own test accounts.",
    }],
    "references": ["https://cwe.mitre.org/data/definitions/639.html"],
    "researcher_handle": "tester",
    "program_name": "Example Shop",
    "test_account_notes": "Account A: attacker, tenant 1. Account B: victim, tenant 2. Both created by me.",
}

CTX = {
    "in_scope": ["*.example-shop.com"],
    "excluded_issue_classes": "- Clickjacking\n- Missing rate limiting\n- Self-XSS",
    "max_request_rate": 5,
    "automated_scanning_allowed": False,
    "known_issues": ["Stored XSS in profile name"],
    "previous_titles": ["Open redirect in /login next parameter"],
}


@pytest.fixture(autouse=True)
def local_similarity_only(monkeypatch):
    """Pin duplicate scoring to the local fallback so results do not depend on
    whether the optional shared helper is present in this checkout."""
    monkeypatch.setattr(tc, "_EXTERNAL_STATE", {})
    monkeypatch.setattr(tc, "_load_external_similarity", lambda: None)


def draft(**overrides) -> dict:
    data = copy.deepcopy(GOOD)
    data.update(overrides)
    return data


def ctx(**overrides) -> dict:
    data = copy.deepcopy(CTX)
    data.update(overrides)
    return data


def run(context="default", **overrides) -> TriageResult:
    return triage(draft(**overrides), ctx() if context == "default" else context)


def outcome(result: TriageResult, check_id: str) -> str:
    check = result.get(check_id)
    assert check is not None, check_id
    return check.outcome


def all_text(result: TriageResult) -> str:
    return "\n".join((
        result.render_text(), json.dumps(result.to_dict()), explain_outcome_risk(result),
    ))


# --------------------------------------------------------------------------- shape and API

def test_good_draft_is_ready_and_checks_follow_fixed_order():
    result = run()
    assert result.readiness == "ready"
    assert [check.id for check in result.checks] == list(CHECK_IDS)
    assert all(check.outcome == "pass" for check in result.checks)
    assert result.quality == 100
    assert result.matched_classes == ()


def test_report_input_and_dict_give_the_same_result():
    from_dict = triage(draft(), ctx())
    from_object = triage(ReportInput.from_dict(draft()), ProgramContext.from_any(ctx()))
    assert from_dict.to_dict() == from_object.to_dict()


def test_to_dict_is_json_serialisable_and_never_claims_submission():
    data = run().to_dict()
    assert json.loads(json.dumps(data)) == data
    assert data["submitted"] is False
    assert set(data["counts"]) == set(OUTCOMES)
    assert sum(data["counts"].values()) == len(CHECK_IDS)
    assert data["readiness"] in READINESS_LEVELS
    assert set(data["checks"][0]) == {"id", "title", "outcome", "explanation", "how_to_fix", "blocking"}


def test_render_text_lists_every_check_and_says_nothing_is_submitted():
    text = run().render_text()
    assert "nothing is submitted" in text
    assert "Readiness: ready" in text
    for check_id in CHECK_IDS:
        assert check_id in text
    assert text.endswith("\n")


def test_explain_outcome_risk_is_advice_not_a_prediction():
    result = run(title="Missing security headers", weakness="", cwe_id=None)
    text = explain_outcome_risk(result)
    assert "not a prediction" in text
    assert "A triager is likely to push back on" in text
    assert "What to do:" in text
    assert "Nothing was submitted" in text
    assert "will be closed" not in text.lower()
    assert "Every check passed." in explain_outcome_risk(run())


def test_explain_outcome_risk_rejects_other_types():
    with pytest.raises(TypeError):
        explain_outcome_risk({"readiness": "ready"})


def test_without_context_program_checks_are_unknown():
    result = triage(draft())
    assert outcome(result, "scope.asset") == "unknown"
    assert outcome(result, "class.policy_excluded") == "unknown"
    assert outcome(result, "duplicate.risk") == "unknown"
    assert result.readiness == "ready"


def test_check_rejects_an_invalid_outcome():
    with pytest.raises(ValueError):
        Check(id="x", title="t", outcome="maybe", explanation="e")
    with pytest.raises(ValueError):
        Check(id="", title="t", outcome="pass", explanation="e")


def test_public_names_exist_and_module_stays_offline():
    for name in tc.__all__:
        assert hasattr(tc, name), name
    tree = ast.parse(pathlib.Path(tc.__file__).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= {"__future__", "importlib", "re", "dataclasses", "typing", "urllib", "raven"}
    forbidden = {"eval", "exec", "open", "compile", "__import__"}
    called = {
        node.func.id for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert not called & forbidden


# --------------------------------------------------------------------------- scope

def test_asset_outside_host_list_is_blocked():
    result = run(asset="https://other.example-corp.io/x")
    check = result.get("scope.asset")
    assert check.outcome == "fail" and check.blocking
    assert BLOCKED_NOTICE in check.explanation
    assert "other.example-corp.io" in check.explanation
    assert result.readiness == "blocked"
    assert "[BLOCKED] scope.asset" in result.render_text()


def test_scope_object_allows_and_excludes_hosts():
    allowed = Scope(["*.example-shop.com"], ["admin.example-shop.com"], [443])
    assert outcome(run(context=ctx(in_scope=allowed)), "scope.asset") == "pass"
    result = run(context=ctx(in_scope=allowed), asset="https://admin.example-shop.com/")
    assert result.get("scope.asset").blocking
    assert result.readiness == "blocked"


def test_wildcard_assets_are_matched_as_rules():
    assert outcome(run(asset="*.example-shop.com"), "scope.asset") == "pass"
    assert outcome(run(asset="*.api.example-shop.com"), "scope.asset") == "pass"
    assert outcome(run(asset="*.example-corp.io"), "scope.asset") == "fail"


def test_missing_asset_is_a_warning_not_a_block():
    check = run(asset="").get("scope.asset")
    assert check.outcome == "warn" and not check.blocking


def test_non_host_assets_are_unknown_unless_listed_literally():
    contract = "0x" + "ab12" * 10
    assert outcome(run(asset=contract), "scope.asset") == "unknown"
    assert outcome(run(asset="Vault.sol"), "scope.asset") == "unknown"
    assert outcome(run(asset="com.exampleshop.android"), "scope.asset") == "unknown"
    listed = ctx(in_scope=["*.example-shop.com", contract, "github.com/example-shop/core"])
    assert outcome(run(context=listed, asset=contract.upper().replace("0X", "0x")), "scope.asset") == "pass"
    assert outcome(
        run(context=listed, asset="https://github.com/example-shop/core/tree/main"), "scope.asset"
    ) == "pass"


def test_out_of_scope_asset_list_blocks_host_and_path_entries():
    context = ctx(out_of_scope_assets=["blog.example-shop.com", "app.example-shop.com/legacy"])
    assert run(context=context, asset="https://blog.example-shop.com").readiness == "blocked"
    assert run(context=context, asset="https://app.example-shop.com/legacy/login").readiness == "blocked"
    assert outcome(run(context=context), "scope.asset") == "pass"


def test_other_hosts_in_steps_warn_but_reserved_names_do_not():
    steps = GOOD["steps_to_reproduce"] + [
        "Then open https://partner.other-corp.io/cb and https://attacker.example/x",
    ]
    check = run(steps_to_reproduce=steps).get("scope.asset")
    assert check.outcome == "warn"
    assert "partner.other-corp.io" in check.explanation
    assert "attacker.example" not in check.explanation
    only_reserved = GOOD["steps_to_reproduce"] + ["Host the page on https://poc.example.org/a.html"]
    assert outcome(run(steps_to_reproduce=only_reserved), "scope.asset") == "pass"


def test_port_outside_scope_object_is_a_warning():
    context = ctx(in_scope=Scope(["*.example-shop.com"], [], [443]))
    check = run(context=context, asset="https://app.example-shop.com:8443/x").get("scope.asset")
    assert check.outcome == "warn"
    assert "port" in check.explanation


def test_asset_written_as_prose_still_yields_its_host():
    assert outcome(run(asset="Main web app (app.example-shop.com)"), "scope.asset") == "pass"


# --------------------------------------------------------------------------- excluded classes

CLASS_SAMPLES = {
    "security-headers": "Missing Content-Security-Policy header on the login page",
    "cookie-flags": "Session cookie without HttpOnly flag",
    "clickjacking": "Clickjacking on the pricing page",
    "self-xss": "Self-XSS in the profile bio",
    "logout-csrf": "Logout CSRF on /signout",
    "email-auth-records": "Missing DMARC record for example-shop.com",
    "rate-limiting": "No rate limiting on the contact form",
    "banner-disclosure": "Server version disclosure via the Server header",
    "version-only": "Outdated jQuery library in use",
    "open-redirect": "Open redirect in the next parameter",
    "host-header": "Host header injection on the home page",
    "csv-injection": "CSV injection in the export of contacts",
    "tabnabbing": "Reverse tabnabbing through target=_blank links",
    "content-spoofing": "Content spoofing through the error parameter",
    "tls-configuration": "Weak TLS cipher suites supported",
    "autocomplete": "Autocomplete enabled on the password field",
    "user-enumeration": "Username enumeration on the signup form",
    "verbose-errors": "Stack trace shown on malformed input",
    "physical-or-rooted": "Token readable on a rooted device",
    "social-engineering": "Phishing of support staff is possible",
    "denial-of-service": "Denial of service through large uploads",
    "unlikely-interaction": "XSS that needs the victim on an outdated browser",
    "third-party": "Third-party widget vulnerability on the help page",
    "zero-day-grace": "Recently disclosed zero-day in the VPN gateway",
    "theoretical-subdomain-takeover": "Subdomain takeover of shop.example-shop.com",
}

BARE = {
    "weakness": "", "cwe_id": None, "summary": "The behaviour is present on the page.",
    "impact": "This is a weakness in the configuration of the site.",
    "attacker_capabilities": ["Observe the behaviour"], "evidence": [],
    "steps_to_reproduce": ["Open https://app.example-shop.com/ and look at the result."],
}


def test_every_class_has_a_sample_and_the_list_matches_the_brief():
    assert set(CLASS_SAMPLES) == {cls.id for cls in EXCLUDED_CLASSES}
    assert len(EXCLUDED_CLASSES) == 25


@pytest.mark.parametrize("class_id", sorted(CLASS_SAMPLES))
def test_sample_title_matches_its_class(class_id):
    result = run(title=CLASS_SAMPLES[class_id], **BARE)
    assert class_id in result.matched_classes
    check = result.get("class.commonly_excluded")
    assert check.outcome in ("fail", "warn")
    assert get_excluded_class(class_id).reportable_if in check.how_to_fix


def test_excluded_class_data_is_complete_and_unique():
    ids = [cls.id for cls in EXCLUDED_CLASSES]
    assert len(ids) == len(set(ids))
    for cls in EXCLUDED_CLASSES:
        assert isinstance(cls, ExcludedClass)
        assert cls.name and cls.patterns
        assert len(cls.why_excluded) > 30 and len(cls.reportable_if) > 15
        data = cls.to_dict()
        assert json.loads(json.dumps(data)) == data
        assert set(data) == {"id", "name", "why_excluded", "reportable_if", "cwe_ids", "policy_dependent"}
    assert get_excluded_class("clickjacking").id == "clickjacking"
    assert get_excluded_class("nope") is None
    assert get_excluded_class(42) is None


def test_bare_excluded_class_is_likely_not_applicable():
    result = run(title="Missing security headers on app.example-shop.com", **BARE)
    assert outcome(result, "class.commonly_excluded") == "fail"
    assert result.readiness == "likely-not-applicable"


def test_class_with_claimed_but_unshown_effect_is_a_warning():
    overrides = dict(BARE, impact="Without the header an attacker could inject script and steal the session.")
    result = run(title="Missing Content-Security-Policy header", **overrides)
    assert outcome(result, "class.commonly_excluded") == "warn"
    assert result.readiness != "likely-not-applicable"


def test_class_with_shown_effect_beyond_it_passes():
    result = run(
        title="No rate limit on OTP verification allows guessing the 4-digit code",
        weakness="Missing rate limiting", cwe_id=None,
    )
    assert result.matched_classes == ("rate-limiting",)
    check = result.get("class.commonly_excluded")
    assert check.outcome == "pass"
    assert "beyond the bare class" in check.explanation


def test_open_redirect_depends_on_the_policy():
    overrides = dict(BARE)
    no_line = run(title="Open redirect in the next parameter", **overrides)
    assert outcome(no_line, "class.commonly_excluded") == "warn"
    assert outcome(no_line, "class.policy_excluded") == "pass"
    context = ctx(excluded_issue_classes=["Open redirects without additional security impact"])
    with_line = run(context=context, title="Open redirect in the next parameter", **overrides)
    check = with_line.get("class.policy_excluded")
    assert check.outcome == "fail"
    assert "Open redirects without additional security impact" in check.explanation
    assert with_line.readiness == "likely-not-applicable"


def test_declared_cwe_alone_can_match_a_class():
    result = run(title="Settings page can be embedded by another origin", **dict(BARE, cwe_id=1021))
    assert "clickjacking" in result.matched_classes
    assert "CWE-1021" in result.get("class.commonly_excluded").explanation


@pytest.mark.parametrize("title", [
    "Stored XSS in comment body allows session theft",
    "Jailbreak via persona stored in the preferences field",
    "TLS certificate validation disabled in the Android app allows MITM",
    "SQL injection in the order filter allows reading the users table",
    "Reentrancy in withdraw() allows draining the vault",
])
def test_ordinary_findings_do_not_match_an_excluded_class(title):
    result = run(title=title, weakness="", cwe_id=None)
    assert result.matched_classes == ()
    assert outcome(result, "class.commonly_excluded") == "pass"


# --------------------------------------------------------------------------- policy text

def test_policy_line_is_quoted_back_for_a_matching_class():
    result = run(title="Clickjacking on the pricing page", **BARE)
    check = result.get("class.policy_excluded")
    assert check.outcome == "fail"
    assert '"Clickjacking"' in check.explanation


def test_policy_line_with_a_secret_is_redacted_when_quoted():
    line = "Clickjacking reports; contact token=" + PROSE_KEY + " for questions"
    result = run(context=ctx(excluded_issue_classes=[line]),
                 title="Clickjacking on the pricing page", **BARE)
    assert outcome(result, "class.policy_excluded") == "fail"
    assert PROSE_KEY not in all_text(result)


def test_policy_line_outside_the_curated_list_matches_by_words():
    context = ctx(excluded_issue_classes=["Reports about missing CAA records"])
    result = run(context=context, title="Missing CAA record on example-shop.com", weakness="", cwe_id=None)
    check = result.get("class.policy_excluded")
    assert check.outcome == "warn"
    assert "CAA" in check.explanation


def test_policy_line_with_effect_beyond_class_is_a_warning():
    result = run(
        title="No rate limit on OTP verification allows guessing the 4-digit code",
        weakness="Missing rate limiting", cwe_id=None,
    )
    assert outcome(result, "class.policy_excluded") == "warn"


def test_policy_text_accepts_bullets_numbers_and_one_string():
    context = ProgramContext(excluded_issue_classes="1. Self-XSS\n  * Clickjacking\n\n\u2022 Tabnabbing\n")
    assert context.to_dict()["excluded_issue_classes"] == ["Self-XSS", "Clickjacking", "Tabnabbing"]


# --------------------------------------------------------------------------- reproducibility

def test_no_steps_fails_reproducibility():
    assert outcome(run(steps_to_reproduce=[]), "repro.steps") == "fail"


def test_steps_without_a_concrete_request_fail():
    steps = ["Go to the invoices area.", "Change the number.", "Expected denial but actual data shown instead."]
    check = run(steps_to_reproduce=steps).get("repro.steps")
    assert check.outcome == "fail"
    assert "concrete request" in check.explanation


def test_single_unnumbered_step_warns_but_numbered_lines_count():
    single = ["Send GET /api/v2/invoices/2002 as account A; expected 403 but actual 200 instead."]
    assert outcome(run(steps_to_reproduce=single), "repro.steps") == "warn"
    numbered = ["1. Log in as account A.\n2. Send GET /api/v2/invoices/2002.\n"
                "3. Expected 403, actual response is 200 instead."]
    assert outcome(run(steps_to_reproduce=numbered), "repro.steps") == "pass"


def test_missing_expected_and_actual_result_warns():
    steps = ["Log in as account A.", "Send GET /api/v2/invoices/2002 as account A."]
    check = run(steps_to_reproduce=steps, summary="Invoices of account B are readable.").get("repro.steps")
    assert check.outcome == "warn"
    assert "expected and actual" in check.explanation


def test_login_without_described_accounts_warns():
    steps = ["Log in to the application.", "Send GET /api/v2/invoices/2002.",
             "Expected 403, actual 200 instead."]
    check = run(steps_to_reproduce=steps, test_account_notes="").get("repro.steps")
    assert check.outcome == "warn"
    assert "test accounts are not described" in check.explanation


# --------------------------------------------------------------------------- impact and CVSS

HEDGED = "An attacker could potentially read invoices and might possibly escalate further."


def test_hedged_impact_without_evidence_fails():
    check = run(impact=HEDGED, evidence=[]).get("impact.demonstrated")
    assert check.outcome == "fail"
    assert "hedging" in check.explanation and "no evidence" in check.explanation


def test_hedged_impact_with_evidence_is_only_a_warning():
    assert outcome(run(impact=HEDGED), "impact.demonstrated") == "warn"


def test_missing_impact_fails():
    assert outcome(run(impact="   "), "impact.demonstrated") == "fail"


def test_missing_evidence_warns_and_fails_for_high_claims():
    assert outcome(run(evidence=[]), "impact.demonstrated") == "warn"
    high = run(evidence=[], severity="high", cvss_vector="", cvss_score=None)
    assert outcome(high, "impact.demonstrated") == "fail"


def test_ui_none_vector_contradicts_a_victim_click():
    steps = ["Send the link https://app.example-shop.com/?q=x to the victim.",
             "The victim clicks the link while logged in.",
             "Expected: the value is encoded. Actual: the script runs instead."]
    result = run(steps_to_reproduce=steps, severity="critical", cvss_score=9.1,
                 cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N")
    check = result.get("impact.demonstrated")
    assert check.outcome == "fail"
    assert "UI:N" in check.explanation
    assert "PR:N" not in check.explanation


def test_pr_none_vector_contradicts_attacker_login_but_not_victim_login():
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
    check = run(cvss_vector=vector, cvss_score=5.3).get("impact.demonstrated")
    assert check.outcome == "warn"
    assert "PR:N" in check.explanation and "step 1" in check.explanation
    victim_only = ["The victim logs in to the shop.", "Send GET /api/v2/invoices/2002 without a session.",
                   "Expected 401, actual 200 instead."]
    quiet = run(cvss_vector=vector, cvss_score=5.3, steps_to_reproduce=victim_only)
    assert "PR:N" not in quiet.get("impact.demonstrated").explanation


def test_privileged_vector_contradicts_unauthenticated_narrative():
    summary = GOOD["summary"] + " An unauthenticated attacker can do this without authentication."
    check = run(summary=summary).get("impact.demonstrated")
    assert check.outcome == "warn"
    assert "PR:L" in check.explanation


def test_cvss_v4_vector_is_understood_and_garbage_is_ignored():
    v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
    assert "PR:N" in run(cvss_vector=v4, cvss_score=None).get("impact.demonstrated").explanation
    assert outcome(run(cvss_vector="CVSS:3.1/garbage", cvss_score=6.5), "impact.demonstrated") == "pass"


# --------------------------------------------------------------------------- attacker model

def test_attacker_model_needs_all_three_parts():
    assert outcome(run(), "attacker.model") == "pass"
    vague = run(
        summary="Invoices leak through the endpoint.", impact="Data is exposed to others.",
        attacker_capabilities=[], cvss_vector="", cvss_score=None, test_account_notes="",
        steps_to_reproduce=["Send GET /api/v2/invoices/2002.", "Expected 403, actual 200 instead."],
    )
    check = vague.get("attacker.model")
    assert check.outcome == "fail"
    assert "who the attacker is" in check.explanation
    partial = run(
        summary="Invoices of other tenants are returned by the endpoint.", attacker_capabilities=[],
        impact="Billing data of another tenant is returned.", cvss_vector="", cvss_score=None,
    ).get("attacker.model")
    assert partial.outcome == "warn" and "Not stated" in partial.explanation


# --------------------------------------------------------------------------- two-account rule

def test_access_control_claim_with_one_account_fails():
    steps = ["Log in to the app.", "Send GET /api/v2/invoices/2002.", "Expected 403, actual 200 instead."]
    check = run(steps_to_reproduce=steps, test_account_notes="").get("access.two_accounts")
    assert check.outcome == "fail"
    assert "only one account" in check.explanation


def test_access_control_claim_with_two_accounts_or_no_session_passes():
    assert outcome(run(), "access.two_accounts") == "pass"
    steps = ["Create an invoice as the owner.", "Without a session send GET /api/v2/invoices/2002.",
             "Expected 401, actual 200 instead."]
    assert outcome(run(steps_to_reproduce=steps, test_account_notes=""), "access.two_accounts") == "pass"
    by_mail = ["Log in as first@example.com.", "Read the invoice of second@example.com with GET /api/v2/invoices/2002."]
    assert outcome(run(steps_to_reproduce=by_mail, test_account_notes=""), "access.two_accounts") == "pass"


def test_two_account_rule_keys_on_cwe_and_skips_other_classes():
    steps = ["Open https://app.example-shop.com/search?q=x and observe the result."]
    plain = run(title="Reflected XSS in /search q parameter allows script execution",
                weakness="Cross-site scripting", cwe_id=79, steps_to_reproduce=steps, test_account_notes="")
    check = plain.get("access.two_accounts")
    assert check.outcome == "pass" and "does not apply" in check.explanation
    by_cwe = run(title="Export endpoint returns data of every customer", weakness="",
                 cwe_id=862, steps_to_reproduce=steps, test_account_notes="")
    assert outcome(by_cwe, "access.two_accounts") == "fail"


# --------------------------------------------------------------------------- evidence hygiene

def evidence_with(request_extra: str = "", response_extra: str = "") -> list:
    items = copy.deepcopy(GOOD["evidence"])
    items[0]["request"] += request_extra
    items[0]["response"] += response_extra
    return items


def test_unmasked_session_material_warns_and_is_never_echoed():
    extra = "Cookie: sid=" + COOKIE_VALUE + "\nAuthorization: Bearer " + BEARER_VALUE + "\n"
    result = run(evidence=evidence_with(request_extra=extra))
    check = result.get("evidence.hygiene")
    assert check.outcome == "warn"
    assert "Cookie header" in check.explanation and "evidence 1" in check.explanation
    text = all_text(result)
    assert COOKIE_VALUE not in text and BEARER_VALUE not in text


@pytest.mark.parametrize("secret", [AWS_KEY, GITHUB_TOKEN, STRIPE_KEY, PEM_BLOCK])
def test_long_lived_credentials_fail_hygiene_and_are_never_echoed(secret):
    result = run(evidence=evidence_with(response_extra="\nleaked: " + secret + "\n"))
    check = result.get("evidence.hygiene")
    assert check.outcome == "fail"
    assert "long-lived" in check.explanation
    text = all_text(result)
    assert secret not in text
    assert secret[:12] not in text
    assert result.readiness == "needs-work"


def test_masked_values_pass_hygiene():
    extra = "Authorization: Bearer ***\nX-Api-Key: <redacted>\nCookie: sid=" + REDACTED + "\n"
    assert outcome(run(evidence=evidence_with(request_extra=extra)), "evidence.hygiene") == "pass"


def test_third_party_emails_are_counted_not_shown():
    body = '\n{"users":["jane.doe@realcorp.io","sam@realcorp.io","qa@example.com"]}'
    result = run(evidence=evidence_with(response_extra=body))
    check = result.get("evidence.hygiene")
    assert check.outcome == "warn"
    assert "2 email addresses" in check.explanation
    assert "jane.doe" not in all_text(result) and "realcorp" not in all_text(result)


def test_emails_of_described_test_accounts_are_not_third_party():
    notes = GOOD["test_account_notes"] + " Logins: a.tester@mailbox.io and b.tester@mailbox.io."
    body = '\n{"owner":"b.tester@mailbox.io"}'
    result = run(evidence=evidence_with(response_extra=body), test_account_notes=notes)
    assert outcome(result, "evidence.hygiene") == "pass"


def test_card_shaped_number_warns_without_showing_it():
    result = run(evidence=evidence_with(response_extra='\n{"pan":"4111 1111 1111 1111"}'))
    check = result.get("evidence.hygiene")
    assert check.outcome == "warn"
    assert "card-number-shaped" in check.explanation
    assert "4111" not in all_text(result)


def test_secret_in_prose_is_flagged_by_field_and_never_echoed():
    result = run(summary=GOOD["summary"] + " The api_key=" + PROSE_KEY + " was used.")
    check = result.get("evidence.hygiene")
    assert check.outcome == "fail"
    assert "summary" in check.explanation
    assert PROSE_KEY not in all_text(result)


def test_evidence_beyond_the_scan_budget_is_reported_not_hidden():
    filler = "GET /static/app.js HTTP/1.1\nHost: app.example-shop.com\n\n" + "a" * 31_000
    items = [{"request": filler, "response": filler} for _ in range(10)]
    check = run(evidence=items).get("evidence.hygiene")
    assert check.outcome == "unknown"
    assert "Only the first %d characters" % tc.MAX_EVIDENCE_SCAN_TOTAL in check.explanation
    items[0]["request"] = "Cookie: sid=" + COOKIE_VALUE + "\n" + filler
    found = run(evidence=items)
    check = found.get("evidence.hygiene")
    assert check.outcome == "warn"
    assert "only the first %d characters" % tc.MAX_EVIDENCE_SCAN_TOTAL in check.explanation
    assert COOKIE_VALUE not in all_text(found)


def test_no_evidence_makes_hygiene_unknown():
    check = run(evidence=[]).get("evidence.hygiene")
    assert check.outcome == "unknown"
    assert "Screenshots" in check.how_to_fix


# --------------------------------------------------------------------------- testing conduct

def with_note(text: str, **context_overrides) -> TriageResult:
    return run(context=ctx(**context_overrides), environment_notes=text)


def test_brute_forcing_in_the_drafts_own_words_blocks():
    steps = GOOD["steps_to_reproduce"] + ["I brute-forced all invoice ids from 1 to 50000."]
    result = run(steps_to_reproduce=steps)
    check = result.get("conduct.flags")
    assert check.outcome == "fail" and check.blocking
    assert check.explanation.startswith(BLOCKED_NOTICE)
    assert "brute forcing (step 5)" in check.explanation
    assert result.readiness == "blocked"


@pytest.mark.parametrize("text", [
    "I did not brute force anything and no automated scanner was used.",
    "The ids can be brute-forced by an attacker.",
    "An attacker could have crashed the server with this.",
    "Without mass scanning, one request was enough.",
    "I crashed the node on my local devnet with one transaction.",
    "I accessed another user's invoice; both are my own test accounts.",
])
def test_negated_hypothetical_or_own_lab_wording_is_not_flagged(text):
    assert outcome(with_note(text), "conduct.flags") == "pass"


@pytest.mark.parametrize("text,label", [
    ("The test crashed the production server for two minutes.", "denial of service"),
    ("I downloaded invoices of real customers to confirm.", "real data"),
    ("We were able to read production customers records.", "real data"),
    ("I used the leaked credentials to log in to the admin panel.", "pivoting"),
    ("I mass-scanned the whole range.", "mass scanning"),
    ("I sent 120,000 requests to confirm the issue.", "request volume"),
])
def test_conduct_statements_block(text, label):
    result = with_note(text)
    check = result.get("conduct.flags")
    assert check.blocking and check.outcome == "fail"
    assert label in check.explanation
    assert result.readiness == "blocked"


def test_scanner_tools_follow_the_scanning_policy():
    text = "Found with ffuf and nuclei."
    forbidden = with_note(text).get("conduct.flags")
    assert forbidden.blocking and "forbids" in forbidden.explanation
    unknown = with_note(text, automated_scanning_allowed=None).get("conduct.flags")
    assert unknown.outcome == "warn" and not unknown.blocking
    assert outcome(with_note(text, automated_scanning_allowed=True), "conduct.flags") == "pass"
    assert outcome(with_note(text, automated_scanning_allowed="yes"), "conduct.flags") == "pass"


def test_stated_rate_is_compared_with_the_program_limit():
    over = with_note("Requests were sent at 50 requests per second.").get("conduct.flags")
    assert over.blocking and "50 requests per second" in over.explanation
    assert outcome(with_note("Requests were sent at 2 requests per second."), "conduct.flags") == "pass"
    per_minute = with_note("Requests were sent at 600 requests per minute.", max_request_rate="300 per minute")
    assert per_minute.get("conduct.flags").blocking
    assert outcome(with_note("Requests were sent at 50 rps.", max_request_rate=None), "conduct.flags") == "pass"
    assert outcome(with_note("See /api/v1/s and v2/m for details."), "conduct.flags") == "pass"


def test_safe_harbour_notes_are_quoted_redacted():
    notes = "Do not touch data of other users. Portal password: " + PROSE_KEY
    result = with_note("I mass-scanned the whole range.", safe_harbour_notes=notes)
    check = result.get("conduct.flags")
    assert "Do not touch data of other users" in check.how_to_fix
    assert PROSE_KEY not in all_text(result)


# --------------------------------------------------------------------------- duplicates

def test_identical_previous_title_fails_duplicate_check():
    result = run(context=ctx(previous_titles=[GOOD["title"]]))
    check = result.get("duplicate.risk")
    assert check.outcome == "fail"
    assert "your earlier report" in check.explanation and "1.00" in check.explanation


def test_contained_known_issue_warns_and_unrelated_titles_pass():
    context = ctx(known_issues=["IDOR invoices tenants"])
    check = run(context=context).get("duplicate.risk")
    assert check.outcome == "warn"
    assert "the known issue" in check.explanation
    assert outcome(run(), "duplicate.risk") == "pass"


def test_duplicate_quote_is_redacted():
    previous = GOOD["title"] + " token=" + PROSE_KEY
    result = run(context=ctx(previous_titles=[previous]))
    assert outcome(result, "duplicate.risk") in ("warn", "fail")
    assert PROSE_KEY not in all_text(result)


def test_local_similarity_properties():
    same = tc._local_similarity("Stored XSS in profile name", "stored xss in the profile names")
    assert same == 1.0
    assert tc._local_similarity("Stored XSS in profile name", "Weak TLS cipher on mail host") == 0.0
    assert tc._local_similarity("", "anything") == 0.0
    left, right = "IDOR in invoices endpoint", "IDOR in orders endpoint allows reading orders"
    assert tc._local_similarity(left, right) == tc._local_similarity(right, left)
    assert 0.0 < tc._local_similarity(left, right) < 1.0


def use_helper(monkeypatch, helper) -> None:
    monkeypatch.setattr(tc, "_EXTERNAL_STATE", {})
    monkeypatch.setattr(tc, "_load_external_similarity", lambda: helper)


def test_shared_helper_taking_finding_dicts_raises_the_local_score(monkeypatch):
    seen = []

    def helper(left, right):
        seen.append((left, right))
        if left == right:
            return 1.0
        return 0.9 if "zebra" in right["title"] else 0.0

    use_helper(monkeypatch, helper)
    context = ctx(previous_titles=["zebra crossing"], known_issues=[])
    check = run(context=context).get("duplicate.risk")
    assert check.outcome == "fail" and "0.90" in check.explanation
    assert all(isinstance(left, dict) and set(left) == {"title"} for left, _ in seen)
    # the local score stays a floor when the helper scores lower
    floor = run(context=ctx(previous_titles=["IDOR invoices tenants"]))
    assert outcome(floor, "duplicate.risk") == "warn"


def test_shared_helper_taking_strings_is_also_accepted(monkeypatch):
    def helper(left, right):
        if not isinstance(left, str):
            raise TypeError("strings only")
        return 1.0 if left == right else (0.7 if "zebra" in right else 0.0)

    use_helper(monkeypatch, helper)
    check = run(context=ctx(previous_titles=["zebra crossing"])).get("duplicate.risk")
    assert check.outcome == "warn" and "0.70" in check.explanation


@pytest.mark.parametrize("broken", [
    lambda left, right: [left, right],
    lambda left, right: 1 / 0,
    lambda findings: 0.5,
    lambda left, right: 0.5,
    lambda left, right: True,
    lambda left, right: float("nan"),
    "not callable at all",
], ids=["list", "raises", "arity", "constant", "bool", "nan", "not-callable"])
def test_misbehaving_shared_helper_falls_back_to_local(monkeypatch, broken):
    use_helper(monkeypatch, broken if callable(broken) else None)
    assert tc._pair_similarity() is tc._local_similarity
    result = run(context=ctx(previous_titles=["IDOR invoices tenants"]))
    assert outcome(result, "duplicate.risk") == "warn"


def test_helper_that_fails_after_probing_falls_back_per_call(monkeypatch):
    def helper(left, right):
        if left == right:
            return 1.0
        if "stored xss" in left["title"]:
            return 0.0
        return 7.5 if "tenants" in right["title"] else 1 / 0

    use_helper(monkeypatch, helper)
    context = ctx(previous_titles=["IDOR invoices tenants"], known_issues=["Weak cipher"])
    assert outcome(run(context=context), "duplicate.risk") == "warn"


def test_real_shared_helper_if_present_keeps_basic_expectations(monkeypatch):
    monkeypatch.undo()                       # drop the autouse pin for this test
    monkeypatch.setattr(tc, "_EXTERNAL_STATE", {})
    identical = run(context=ctx(previous_titles=[GOOD["title"]]))
    assert outcome(identical, "duplicate.risk") == "fail"
    contained = run(context=ctx(previous_titles=["IDOR invoices tenants"]))
    assert outcome(contained, "duplicate.risk") in ("warn", "fail")
    empty = run(context=ctx(previous_titles=[], known_issues=[]))
    assert outcome(empty, "duplicate.risk") == "unknown"


# --------------------------------------------------------------------------- title, remediation, severity

def test_title_checks():
    assert outcome(run(title=""), "title.quality") == "fail"
    bug_class = run(title="IDOR").get("title.quality")
    assert bug_class.outcome == "fail" and "bug class" in bug_class.explanation
    hype = run(title="URGENT!!! CRITICAL BUG IN YOUR SITE PLEASE FIX").get("title.quality")
    assert hype.outcome == "warn" and "urgency" in hype.explanation
    no_place = run(title="Insecure direct object reference allows reading invoices of others",
                   affected_components=[]).get("title.quality")
    assert no_place.outcome == "warn" and "where" in no_place.explanation


def test_remediation_checks():
    assert outcome(run(remediation=[]), "remediation.specific") == "fail"
    assert outcome(run(remediation=["Fix it"]), "remediation.specific") == "warn"
    assert outcome(run(), "remediation.specific") == "pass"


def test_severity_above_the_class_range_is_flagged():
    xss = dict(title="Reflected XSS in /search q parameter allows script execution",
               weakness="Cross-site scripting", cvss_vector="", cvss_score=None)
    one_above = run(severity="critical", cwe_id=79, **xss).get("severity.sanity")
    assert one_above.outcome == "warn" and "CWE-79" in one_above.explanation
    suggested = run(severity="critical", cwe_id=None, **xss).get("severity.sanity")
    assert suggested.outcome == "warn" and "suggested from the text" in suggested.explanation
    two_above = run(severity="high", cwe_id=1004, cvss_vector="", cvss_score=None).get("severity.sanity")
    assert two_above.outcome == "fail"


def test_high_claim_for_a_bare_excluded_class_fails_severity():
    result = run(title="Missing security headers", severity="critical",
                 cvss_vector="", cvss_score=None, **BARE)
    check = result.get("severity.sanity")
    assert check.outcome == "fail"
    assert "commonly excluded class" in check.explanation


def test_severity_missing_mismatched_and_aliased():
    missing = run(severity="", cvss_vector="", cvss_score=None)
    assert outcome(missing, "severity.sanity") == "warn"
    mismatch = run(severity="high").get("severity.sanity")
    assert mismatch.outcome == "warn" and "band" in mismatch.explanation
    alias = run(severity="Moderate").get("severity.sanity")
    assert alias.outcome == "pass" and "'medium'" in alias.explanation
    unknown_word = run(severity="P3").get("severity.sanity")
    assert unknown_word.outcome == "warn" and "not one of" in unknown_word.explanation
    from_vector = run(severity="", cvss_score=None).get("severity.sanity")
    assert from_vector.outcome == "pass" and "'medium'" in from_vector.explanation


def test_completeness_follows_the_template_score():
    assert outcome(run(), "draft.completeness") == "pass"
    thin = triage({"title": "Reflected XSS in /search allows script execution"})
    check = thin.get("draft.completeness")
    assert check.outcome == "fail" and thin.quality is not None and thin.quality < 60
    assert "Reproducible steps" in check.explanation


# --------------------------------------------------------------------------- readiness

def test_three_warnings_mean_needs_work():
    result = run(remediation=["Fix it"], title="Insecure direct object reference on invoices of others",
                 affected_components=[], impact=HEDGED)
    warns = [check for check in result.checks if check.outcome == "warn"]
    assert len(warns) >= 3
    assert not [check for check in result.checks if check.outcome == "fail"]
    assert result.readiness == "needs-work"


def test_blocked_outranks_every_other_readiness():
    result = run(title="Missing security headers", asset="https://other.example-corp.io", **BARE)
    assert outcome(result, "class.commonly_excluded") == "fail"
    assert result.readiness == "blocked"
    assert "Resolve with the program rules first" in explain_outcome_risk(result)


# --------------------------------------------------------------------------- malformed and hostile input

class Explosive:
    def __str__(self):
        raise RuntimeError("boom")

    __repr__ = __str__


@pytest.mark.parametrize("bad", [None, "text", 42, ["title"], object()])
def test_report_of_another_type_raises_type_error(bad):
    with pytest.raises(TypeError):
        triage(bad)


@pytest.mark.parametrize("bad", ["text", 42, ["scope"]])
def test_context_of_another_type_raises_type_error(bad):
    with pytest.raises(TypeError):
        triage(draft(), bad)


def test_garbage_field_types_do_not_crash():
    garbage = {
        "title": ["a", "b"], "summary": 12345, "asset": {"host": "x"}, "weakness": None,
        "cwe_id": "not-a-cwe", "severity": 9, "cvss_vector": ["CVSS"], "cvss_score": "nan",
        "steps_to_reproduce": "one string", "affected_components": [None, 3, "note"],
        "attacker_capabilities": {"a": 1}, "impact": b"\xff\xfe bytes", "remediation": 7,
        "evidence": ["note only", {"request": 5, "response": None}, None],
        "references": None, "platform_fields": "not a dict", "unknown_key": "ignored",
    }
    result = triage(garbage)
    assert result.readiness in READINESS_LEVELS
    assert len(result.checks) == len(CHECK_IDS)
    json.dumps(result.to_dict())


def test_objects_that_raise_on_str_do_not_crash():
    hostile = {name: Explosive() for name in ReportInput.__dataclass_fields__}
    hostile["steps_to_reproduce"] = [Explosive(), Explosive()]
    hostile["evidence"] = [{"request": Explosive(), "note": Explosive()}]
    context = {name: Explosive() for name in ProgramContext.__dataclass_fields__}
    result = triage(hostile, context)
    assert result.readiness in READINESS_LEVELS


def test_garbage_context_values_do_not_crash():
    context = {
        "in_scope": [None, 5, "not a host!!", "*.example-shop.com", "http://[bad", "*.1.2.3.4"],
        "out_of_scope_assets": 17, "excluded_issue_classes": [None, 3, ""],
        "max_request_rate": "fast", "automated_scanning_allowed": "perhaps",
        "known_issues": {"b", "a"}, "previous_titles": b"bytes title\nsecond",
        "safe_harbour_notes": ["list"],
    }
    result = triage(draft(), context)
    assert outcome(result, "scope.asset") == "pass"
    assert outcome(result, "conduct.flags") == "pass"


def test_control_and_bidi_characters_never_reach_the_output():
    nasty = "IDOR\x00 in\x1b[31m /api\u202e/invoices\u200b allows reading\r\n## heading"
    result = run(title=nasty, context=ctx(previous_titles=[nasty], excluded_issue_classes=[nasty]))
    text = all_text(result).replace("\\n", "")
    for char in ("\x00", "\x1b", "\u202e", "\u200b", "\r"):
        assert char not in result.render_text()
        assert char not in explain_outcome_risk(result)
    assert "\\u202e" not in text and "\\u0000" not in text


def test_huge_lists_are_bounded():
    context = ctx(previous_titles=["title %d about nothing" % n for n in range(50_000)],
                  in_scope=["h%d.example-shop.com" % n for n in range(50_000)])
    started = time.perf_counter()
    result = run(context=context, steps_to_reproduce=["GET /a/%d" % n for n in range(5_000)])
    assert time.perf_counter() - started < 2.0
    assert outcome(result, "duplicate.risk") == "pass"


# --------------------------------------------------------------------------- determinism and context

def test_result_is_deterministic():
    context = ctx(known_issues={"b issue", "a issue", "c issue"})
    first = triage(draft(), context).to_dict()
    for _ in range(3):
        assert triage(draft(), context).to_dict() == first
    assert triage(draft(), context).render_text() == triage(draft(), context).render_text()


def test_triage_does_not_modify_its_inputs():
    data, context = draft(), ctx()
    before = (copy.deepcopy(data), copy.deepcopy(context))
    triage(data, context)
    assert (data, context) == before


def test_program_context_coercion_and_serialisation():
    assert ProgramContext.from_any(None).to_dict()["in_scope"] == []
    existing = ProgramContext(max_request_rate="120 requests per minute")
    assert ProgramContext.from_any(existing) is existing
    data = existing.to_dict()
    assert data["max_request_rate"] == 2.0
    assert data["automated_scanning_allowed"] is None
    scoped = ProgramContext(in_scope=Scope(["*.example-shop.com"], [], [443]),
                            automated_scanning_allowed="no")
    as_dict = scoped.to_dict()
    assert as_dict["in_scope"] == {"include": ["*.example-shop.com"], "exclude": [], "ports": [443]}
    assert as_dict["automated_scanning_allowed"] is False
    assert json.loads(json.dumps(as_dict)) == as_dict
    assert ProgramContext.from_any({"known_issues": ["x"], "extra": 1}).known_issues == ["x"]


@pytest.mark.parametrize("text,expected", [
    ("5", 5.0), (10, 10.0), ("300 requests per minute", 5.0), ("2 req/s", 2.0), ("90 rpm", 1.5),
    ("3600 calls per hour", 1.0), ("1,200 requests per minute", 20.0), ("fast", None), (True, None),
    (0, None), (-3, None), (None, None),
])
def test_max_rate_parsing(text, expected):
    assert tc._parse_max_rate(text) == expected


# --------------------------------------------------------------------------- performance

def test_one_megabyte_hostile_input_is_fast():
    block = ("Cookie: a=b; c=d\nAuthorization: Bearer " + BEARER_VALUE + "\n"
             + "x=1&token=abcd " * 50 + "\n") * 1400         # about 1.1 MB
    assert len(block) > 1_000_000
    hostile = draft(
        title="A" * 1_000_000,
        summary="could might potentially " * 45_000,
        impact=("victim clicks " * 40_000) + ("@" * 100_000),
        steps_to_reproduce=[("log in as " * 500) + ("9" * 2_000)] * 300,
        attacker_capabilities=["a" * 1_000_000],
        evidence=[{"request": block, "response": block, "note": "4" * 100_000}] * 30,
        test_account_notes="user@" * 200_000,
        environment_notes="sent " + "1" * 500_000 + " requests " + ("no " * 100_000),
    )
    context = ctx(excluded_issue_classes="missing " * 150_000,
                  safe_harbour_notes="x" * 1_000_000, previous_titles=["b" * 1_000_000] * 100)
    started = time.perf_counter()
    result = triage(hostile, context)
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0, elapsed
    assert result.readiness in READINESS_LEVELS
    assert BEARER_VALUE not in all_text(result)
    assert len(result.render_text()) < 40_000


@pytest.mark.parametrize("payload", [
    "a " * 40_000,
    "no " * 30_000 + "rate limit",
    "missing " * 10_000,
    "1 " * 40_000,
    "http://" * 10_000,
    "sent " * 15_000,
    "(" * 50_000,
    "user a " * 10_000,
    "1.2.3.4." * 10_000,
], ids=["words", "negations", "missing", "digits", "urls", "sent", "parens", "actors", "dotted"])
def test_regex_hostile_payloads_stay_fast(payload):
    started = time.perf_counter()
    result = triage(
        {"title": payload, "weakness": payload, "summary": payload, "impact": payload,
         "asset": payload, "steps_to_reproduce": [payload] * 20, "test_account_notes": payload,
         "environment_notes": payload, "evidence": [{"request": payload, "note": payload}]},
        {"in_scope": [payload, "*.example-shop.com"], "excluded_issue_classes": payload,
         "known_issues": [payload], "previous_titles": payload, "safe_harbour_notes": payload},
    )
    assert time.perf_counter() - started < 2.0
    assert len(result.checks) == len(CHECK_IDS)
