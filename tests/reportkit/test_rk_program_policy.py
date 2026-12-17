"""Tests for raven.reportkit.program_policy (pasted program policy text -> reviewable summary)."""
from __future__ import annotations

import ast
import json
import pathlib
import socket
import sys
import time

import pytest

from raven.importers.scope_import import ScopeProposal
from raven.reportkit import program_policy as pp
from raven.reportkit.program_policy import (
    ASK_PROGRAM,
    ASSET_TYPES,
    MAX_POLICY_CHARS,
    PROHIBITED_TECHNIQUES,
    SECTION_CATEGORIES,
    UNCLEAR,
    ProgramPolicy,
    diff_policies,
    parse_policy,
)
from raven.reportkit.triage_check import EXCLUDED_CLASSES, ProgramContext
from raven.scope import Scope

# Every credential-shaped value is assembled from pieces so no literal in this file
# looks like a real secret.
AWS_KEY = "AK" + "IA" + "1234567890ABCDEF"
STRIPE_KEY = "sk_" + "live_" + "a1b2c3" * 4
GITHUB_TOKEN = "gh" + "p_" + "a1B2c3D4" * 5
BEARER_VALUE = "opq" + "9f8e7d6c5b4a3210" + "ZZtop"
PASSWORD_VALUE = "Tr0ub4dor" + "-horse-" + "staple9"
PEM_BODY = "MIIEvQIBADANBg" + "kqhkiG9w0BAQEFAASC"
PEM_LINE = ("-----BEGIN RSA " + "PRIVATE KEY----- " + PEM_BODY
            + " -----END RSA " + "PRIVATE KEY-----")
SECRETS = (AWS_KEY, STRIPE_KEY, GITHUB_TOKEN, BEARER_VALUE, PASSWORD_VALUE, PEM_BODY)

CONTRACT = "0x" + "00" * 19 + "aa"

POLICY = """# Example Corp Bug Bounty

## In scope
- *.example.com
- api.example.com
- https://app.example.com/
- com.example.android
- https://github.com/example/widget
- %s

## Out of scope
- admin.example.com
- blog.example.com (hosted by a third party)

## Rules
Please limit automated requests to 5 requests per second.
Automated scanners are not allowed.
Add the header X-Bug-Bounty: yourname to every request.
Only test against accounts you own.
Denial of service attacks are prohibited.
Social engineering of our staff is not allowed.
If you encounter personal data, stop testing and report it immediately.
Do not disclose any vulnerability without our written consent.

## Rewards
| Severity | Reward |
|----------|--------|
| Critical | $5,000 |
| High | $2,000 - $3,000 |
| Medium | $500 |
| Low | $100 |

## Response targets
We aim to send a first response within 2 business days.
Time to triage: 5 days.

## Exclusions
- Missing security headers
- Self-XSS
- Clickjacking on pages with no sensitive actions

## Safe harbour
We will not pursue legal action against researchers who act in good faith.

## Testing windows
Testing is only permitted between 09:00 and 17:00 UTC on weekdays.
""" % CONTRACT

MODULE_PATH = pathlib.Path(pp.__file__)


def status_of(policy: ProgramPolicy) -> dict:
    """identifier -> list of statuses, in text order."""
    table: dict = {}
    for asset in policy.assets:
        table.setdefault(asset.identifier, []).append(asset.status)
    return table


def everything(policy: ProgramPolicy) -> str:
    """Every output a caller can get from a policy, as one string."""
    return json.dumps([
        policy.to_dict(),
        policy.to_scope_proposal().to_dict(),
        policy.to_program_context(),
        policy.to_safety_settings(),
        policy.questions(),
        policy.checklist(),
        policy.conflicts(),
        diff_policies(None, policy),
    ], sort_keys=True, default=str)


@pytest.fixture(scope="module")
def policy() -> ProgramPolicy:
    return parse_policy(POLICY, platform="h1")


# --------------------------------------------------------------------------- public surface

def test_public_names_are_exported():
    assert sorted(pp.__all__) == sorted([
        "ASK_PROGRAM", "ASSET_TYPES", "AccountRule", "AssetProposal", "AutomationRule",
        "DataHandlingDuty", "DisclosureTerms", "ExcludedFinding", "MAX_POLICY_CHARS",
        "PROHIBITED_TECHNIQUES", "PolicySection", "ProgramPolicy", "ProhibitedTechnique",
        "RateLimit", "RequiredIdentifier", "ResponseTarget", "RewardRow", "SECTION_CATEGORIES",
        "SafeHarbour", "TextRule", "UNCLEAR", "diff_policies", "parse_policy",
    ])
    for name in pp.__all__:
        assert hasattr(pp, name), name


def test_module_docstring_states_purpose_and_limits():
    doc = pp.__doc__ or ""
    assert "Purpose" in doc and "Limits" in doc
    assert "never followed" in doc


# --------------------------------------------------------------------------- normal reading

def test_sections_are_recognised_with_categories(policy):
    found = {section.title: section.category for section in policy.sections}
    assert found["In scope"] == "scope"
    assert found["Out of scope"] == "out_of_scope"
    assert found["Rules"] == "rules"
    assert found["Rewards"] == "rewards"
    assert found["Exclusions"] == "exclusions"
    assert found["Safe harbour"] == "safe_harbour"
    assert all(section.category in SECTION_CATEGORIES for section in policy.sections)
    assert all(section.style == "markdown" for section in policy.sections)


def test_page_title_and_response_targets_are_not_scope_or_reward_sections(policy):
    found = {section.title: section.category for section in policy.sections}
    assert found["Example Corp Bug Bounty"] == "other"
    assert found["Response targets"] == "other"


def test_in_scope_assets_and_their_types(policy):
    kinds = {asset.identifier: asset.asset_type for asset in policy.in_scope_assets}
    assert kinds == {
        "*.example.com": "wildcard",
        "api.example.com": "domain",
        "https://app.example.com/": "url",
        "com.example.android": "mobile_app",
        "https://github.com/example/widget": "repository",
        CONTRACT: "smart_contract",
    }
    assert set(kinds.values()) <= set(ASSET_TYPES)
    assert policy.unclear_assets == []


def test_out_of_scope_assets(policy):
    assert [asset.identifier for asset in policy.out_of_scope_assets] == [
        "admin.example.com", "blog.example.com"]
    assert all(asset.in_scope is False and asset.status == "out"
               for asset in policy.out_of_scope_assets)


def test_assets_quote_their_source_line(policy):
    asset = next(a for a in policy.assets if a.identifier == "blog.example.com")
    assert asset.sentence == "blog.example.com (hosted by a third party)"
    assert asset.line == 13 and asset.mixed is True


def test_rate_limit_is_normalised_to_requests_per_second(policy):
    assert policy.max_requests_per_second == 5.0
    assert policy.rate_limit_status == "stated"
    per_minute = parse_policy("## Rules\nDo not exceed 120 requests per minute.\n")
    assert per_minute.max_requests_per_second == 2.0


def test_rate_mentioned_without_limit_words_is_not_a_limit():
    result = parse_policy("## Rules\nOur API handles a rate of 1000 requests per second.\n")
    assert result.max_requests_per_second is None
    assert result.rate_limit_status == UNCLEAR
    assert result.to_program_context()["max_request_rate"] is None
    assert ASK_PROGRAM in result.to_safety_settings()["rate_limit_note"]


def test_lowest_stated_rate_wins():
    result = parse_policy("## Rules\nPlease limit scans to 10 requests per second.\n"
                          "Rate limit: 300 requests/minute.\n")
    assert result.max_requests_per_second == 5.0


def test_no_rate_in_text_is_not_stated():
    result = parse_policy("## Rules\nBe nice.\n")
    assert result.rate_limit_status == "not-stated"
    assert result.max_requests_per_second is None


def test_forbidden_automation(policy):
    assert policy.automation_allowed == "no"
    assert policy.to_program_context()["automated_scanning_allowed"] is False
    assert any(rule.stance == "forbidden" for rule in policy.automation)


@pytest.mark.parametrize("sentence, expected", [
    ("Automated scanning is allowed.", "yes"),
    ("You may use automated scanners.", "yes"),
    ("Scanners can cause outages on our platform.", UNCLEAR),
    ("Automated scanners are allowed, but not against production.", UNCLEAR),
    ("Automated scanners are allowed only with prior permission.", UNCLEAR),
    ("Are automated scanners allowed?", UNCLEAR),
    ("Automated scanners are not allowed.", "no"),
    ("We love coffee.", UNCLEAR),
], ids=["allowed", "you-may", "bare-can", "but-not", "conditional", "question", "forbidden", "silent"])
def test_automation_is_yes_only_for_plain_permission(sentence, expected):
    result = parse_policy("## Rules\n" + sentence + "\n")
    assert result.automation_allowed == expected
    wanted = True if expected == "yes" else False if expected == "no" else None
    assert result.to_program_context()["automated_scanning_allowed"] is wanted


def test_contradicting_automation_rules_are_unclear_and_listed_as_a_conflict():
    result = parse_policy("## Rules\nAutomated scanners are allowed.\nDo not use automated scanners.\n")
    assert result.automation_allowed == UNCLEAR
    assert result.to_program_context()["automated_scanning_allowed"] is None
    assert result.conflicts()
    assert "off" in result.to_safety_settings()["automation_note"]


def test_required_header_is_extracted(policy):
    (identifier,) = policy.required_identifiers
    assert (identifier.kind, identifier.name, identifier.value) == ("header", "X-Bug-Bounty", "yourname")
    settings = policy.to_safety_settings()
    assert settings["required_headers"][0]["name"] == "X-Bug-Bounty"
    assert settings["required_headers"][0]["confirm"] is True


def test_user_agent_email_alias_and_account_rules():
    result = parse_policy(
        "## Rules\nSet your User-Agent to include bugbounty-yourhandle.\n"
        "Use your handle@wearehackerone.com email address to register.\n"
        "You may create up to 3 test accounts.\n")
    kinds = {(item.kind, item.value) for item in result.required_identifiers}
    assert ("user-agent", "bugbounty-yourhandle") in kinds
    assert ("email-alias", "@wearehackerone.com") in kinds
    assert ("account-limit", "3") in {(rule.kind, rule.value) for rule in result.account_rules}


def test_own_accounts_rule(policy):
    assert [rule.kind for rule in policy.account_rules] == ["own-accounts-only"]


def test_prohibited_techniques_keep_a_fixed_order(policy):
    assert [item.id for item in policy.prohibited] == [tid for tid, _name in PROHIBITED_TECHNIQUES]
    assert policy.technique("denial_of_service").prohibited is True
    assert policy.technique("social_engineering").status == "prohibited"
    assert policy.technique("no-such-technique") is None


def test_a_technique_that_is_not_mentioned_is_not_permission(policy):
    brute = policy.technique("brute_force")
    assert (brute.status, brute.prohibited) == ("not-mentioned", False)
    assert any("not permission" in line and "brute force" in line for line in policy.checklist())
    empty = parse_policy("")
    assert all(item.status == "not-mentioned" and not item.prohibited for item in empty.prohibited)


def test_contradicting_technique_rules_take_the_strict_reading():
    result = parse_policy("## Rules\nDenial of service testing is prohibited.\n"
                          "Denial of service testing is allowed on staging.\n")
    dos = result.technique("denial_of_service")
    assert dos.prohibited is True and dos.status == "prohibited"
    result = parse_policy("## Rules\nDenial of service testing is allowed.\n"
                          "Denial of service testing is prohibited.\n")
    dos = result.technique("denial_of_service")
    assert dos.prohibited is True and dos.conflict is True
    assert any("denial" in json.dumps(conflict).lower() for conflict in result.conflicts())


def test_technique_named_as_harmful_is_not_read_as_allowed():
    result = parse_policy("## Rules\nDenial of service can harm our customers.\n")
    assert result.technique("denial_of_service").status != "allowed"


def test_data_handling_duties(policy):
    assert [duty.kind for duty in policy.data_handling] == ["stop-and-report"]
    more = parse_policy("## Rules\nDelete any data you downloaded once the report is filed. "
                        "Access only the minimum data needed.\n")
    assert {duty.kind for duty in more.data_handling} == {"delete", "minimise"}


def test_disclosure_terms(policy):
    assert policy.disclosure.mode == "non-disclosure"
    coordinated = parse_policy("## Disclosure\nWe follow coordinated disclosure. "
                               "You may publish after 90 days.\n")
    assert coordinated.disclosure.mode == "coordinated"
    assert [t["days"] for t in coordinated.disclosure.timelines] == [90.0]
    assert parse_policy("## Rules\nBe nice.\n").disclosure.mode == "not-stated"


def test_reward_table_rows(policy):
    rows = {row.severity: (row.min_amount, row.max_amount, row.currency) for row in policy.rewards}
    assert rows == {
        "critical": (5000.0, 5000.0, "USD"),
        "high": (2000.0, 3000.0, "USD"),
        "medium": (500.0, 500.0, "USD"),
        "low": (100.0, 100.0, "USD"),
    }


def test_reward_table_with_severity_columns_and_tiers():
    result = parse_policy("## Rewards\n| Tier | Critical | High |\n|---|---|---|\n"
                          "| Tier 1 | $5,000 | $2,000 |\n| Tier 2 | $1,000 | $500 |\n")
    assert [(r.tier, r.severity, r.max_amount) for r in result.rewards] == [
        ("Tier 1", "critical", 5000.0), ("Tier 1", "high", 2000.0),
        ("Tier 2", "critical", 1000.0), ("Tier 2", "high", 500.0)]


def test_rewards_in_sentences_and_bounds():
    result = parse_policy("## Rewards\nCritical issues pay up to $10,000. Low severity issues pay 50 EUR.\n")
    assert [(r.severity, r.min_amount, r.max_amount, r.currency) for r in result.rewards] == [
        ("critical", None, 10000.0, "USD"), ("low", 50.0, 50.0, "EUR")]
    assert parse_policy("## Rules\nCritical systems handle 5000 requests daily.\n").rewards == []


def test_response_targets(policy):
    assert [(t.kind, t.days, t.business_days) for t in policy.response_targets] == [
        ("first-response", 2.0, True), ("triage", 5.0, False)]


def test_excluded_findings_map_to_triage_check_class_ids(policy):
    known = {item.id for item in EXCLUDED_CLASSES}
    ids = policy.excluded_class_ids()
    assert {"security-headers", "self-xss", "clickjacking"} <= set(ids)
    assert set(ids) <= known
    texts = [finding.text for finding in policy.excluded_findings]
    assert "Self-XSS" in texts and "Missing security headers" in texts


def test_unknown_exclusion_is_kept_as_text_without_an_id():
    result = parse_policy("## Exclusions\n- Reports about the colour of the logo\n")
    (finding,) = result.excluded_findings
    assert finding.text == "Reports about the colour of the logo"
    assert finding.class_ids == ()


def test_safe_harbour_states(policy):
    assert policy.safe_harbour.present is True and policy.safe_harbour.status == "present"
    absent = parse_policy("## Rules\nBe nice.\n")
    assert absent.safe_harbour.status == "absent" and absent.safe_harbour.present is False
    mixed = parse_policy("## Legal\nWe consider research under this policy authorized. "
                         "We reserve the right to take legal action.\n")
    assert mixed.safe_harbour.status == UNCLEAR and mixed.safe_harbour.present is False


def test_testing_window_is_kept_as_text(policy):
    (window,) = policy.testing_windows
    assert window.kind == "testing-window"
    assert "09:00" in window.sentence
    assert policy.to_safety_settings()["testing_windows"] == [window.sentence]


def test_rule_like_sentence_that_is_not_understood_is_listed():
    result = parse_policy("## Rules\nYou must always wear a blue hat while testing.\n")
    (item,) = result.unparsed
    assert item.sentence == "You must always wear a blue hat while testing."
    assert "not understood" in item.note
    assert any("not understood" in line for line in result.checklist())


def test_platform_label_is_normalised_and_checked():
    assert parse_policy("", platform="H1").platform == "hackerone"
    assert parse_policy("", platform=" Bugcrowd ").platform == "bugcrowd"
    assert parse_policy("", platform=None).platform == ""
    with pytest.raises(ValueError):
        parse_policy("", platform="<script>alert(1)</script>")
    with pytest.raises(ValueError):
        parse_policy("", platform="x" * 200)
    with pytest.raises(TypeError):
        parse_policy("", platform=5)


@pytest.mark.parametrize("value", [None, 5, 1.5, [], {}, object()],
                         ids=["none", "int", "float", "list", "dict", "object"])
def test_non_text_input_raises_type_error(value):
    with pytest.raises(TypeError):
        parse_policy(value)


def test_bytes_input_is_read_and_bad_bytes_do_not_raise():
    assert status_of(parse_policy(b"## In scope\n- a.example.com\n")) == {"a.example.com": ["in"]}
    result = parse_policy(b"## In scope\n- a.example.com\n\xff\xfe\x00\x80")
    assert status_of(result) == {"a.example.com": ["in"]}
    assert status_of(parse_policy(bytearray(b"## Out of scope\n- a.example.com\n"))) == {
        "a.example.com": ["out"]}


@pytest.mark.parametrize("text", ["", "   \n\n\t\n", "\x00\x01\x02", "#", "|", "- ", "## \n"],
                         ids=["empty", "blank", "controls", "hash", "pipe", "dash", "empty-heading"])
def test_empty_and_degenerate_text_gives_an_empty_summary(text):
    result = parse_policy(text)
    assert result.assets == [] and result.truncated is False
    assert result.automation_allowed == UNCLEAR
    assert result.safe_harbour.status == "absent"
    proposal = result.to_scope_proposal()
    assert proposal.include == [] and proposal.exclude == []
    assert result.questions()


# --------------------------------------------------------------------------- layout variants

@pytest.mark.parametrize("text, style", [
    ("In scope:\n- a.example.com\n\nOut of scope:\n- b.example.com\n", "colon"),
    ("IN SCOPE\na.example.com\n\nOUT OF SCOPE\nb.example.com\n", "caps"),
    ("In scope\n========\n- a.example.com\n\nOut of scope\n------------\n- b.example.com\n", "setext"),
    ("**In scope**\n- a.example.com\n\n**Out of scope**\n- b.example.com\n", "bold"),
    ("### In scope\n* a.example.com\n\n### Out of scope\n* b.example.com\n", "markdown"),
], ids=["colon", "caps", "setext", "bold", "markdown"])
def test_heading_styles(text, style):
    result = parse_policy(text)
    assert status_of(result) == {"a.example.com": ["in"], "b.example.com": ["out"]}
    assert [section.style for section in result.sections] == [style, style]


def test_inline_labels():
    result = parse_policy("In scope: a.example.com, b.example.com\nOut of scope: c.example.com\n")
    assert status_of(result) == {"a.example.com": ["in"], "b.example.com": ["in"],
                                 "c.example.com": ["out"]}


def test_scope_table_with_a_flag_column():
    result = parse_policy(
        "## Scope\n| Asset | In scope | Notes |\n|---|---|---|\n"
        "| a.example.com | Yes | |\n| b.example.com | No | |\n"
        "| c.example.com | Yes | only with permission |\n| d.example.com | | |\n")
    assert status_of(result) == {"a.example.com": ["in"], "b.example.com": ["out"],
                                 "c.example.com": [UNCLEAR], "d.example.com": [UNCLEAR]}


def test_scope_table_with_two_list_columns():
    result = parse_policy("## Scope\n| In scope | Out of scope |\n|---|---|\n"
                          "| a.example.com | b.example.com |\n| c.example.com | |\n")
    assert status_of(result) == {"a.example.com": ["in"], "b.example.com": ["out"],
                                 "c.example.com": ["in"]}


def test_windows_line_endings_read_like_unix_ones():
    unix = "## Scope\n| Asset | In scope |\n|---|---|\n| a.example.com | Yes |\n| b.example.com | No |\n"
    assert parse_policy(unix.replace("\n", "\r\n")).to_dict() == parse_policy(unix).to_dict()


def test_asset_types_are_classified_by_syntax():
    result = parse_policy(
        "## In scope\n- 198.51.100.7\n- 198.51.100.0/24\n- 2001:db8::1\n"
        "- https://play.google.com/store/apps/details?id=com.example.app\n"
        "- https://apps.apple.com/us/app/example/id123456789\n"
        "- https://bscscan.com/address/" + CONTRACT + "\n")
    kinds = {asset.identifier: asset.asset_type for asset in result.assets}
    assert kinds["198.51.100.7"] == "ip"
    assert kinds["198.51.100.0/24"] == "cidr"
    assert kinds["2001:db8::1"] == "ip"
    assert kinds["https://play.google.com/store/apps/details?id=com.example.app"] == "mobile_app"
    assert kinds["https://apps.apple.com/us/app/example/id123456789"] == "mobile_app"
    assert kinds["https://bscscan.com/address/" + CONTRACT] == "smart_contract"


def test_file_names_and_versions_are_not_assets():
    result = parse_policy("## Out of scope\n- Missing robots.txt or security.txt\n"
                          "- Issues in Node.js v2.0, e.g. index.php\n")
    assert result.assets == []


PLAIN_PASTE = """Acme looks forward to working with the security community.

Disclosure Policy
Please do not discuss this program or any vulnerabilities (even resolved ones) outside of the program without express consent from the organization.

Program Rules
- Social engineering (e.g. phishing, vishing, smishing) is prohibited.
- Automated scanning must be limited to 10 requests per second.

Rewards

| Critical | High | Medium | Low |
| --- | --- | --- | --- |
| $10,000 | $4,000 | $1,000 | $250 |

Scope
The following assets are in scope:

| Asset | Type | Eligible for bounty |
| --- | --- | --- |
| *.acme-corp.com | Wildcard | Yes |
| api.acme-corp.com | Domain | Yes |
| legacy.acme-corp.com | Domain | No |

Out of scope
- www.acme-blog.com
- Any service hosted by a third party such as support.acme-corp.com (Zendesk)

Out of scope vulnerabilities
- Clickjacking on pages with no sensitive actions
- Any activity that could lead to the disruption of our service (DoS).

Safe Harbor
Any activities conducted in a manner consistent with this policy will be considered authorized conduct and we will not initiate legal action against you.
"""


def test_page_copied_without_heading_markup_is_still_read_by_section():
    result = parse_policy(PLAIN_PASTE, platform="hackerone")
    found = {section.title: (section.category, section.style) for section in result.sections}
    assert found["Scope"] == ("scope", "plain")
    assert found["Out of scope"] == ("out_of_scope", "plain")
    assert found["Out of scope vulnerabilities"] == ("exclusions", "plain")
    assert found["Safe Harbor"] == ("safe_harbour", "plain")
    assert status_of(result) == {
        "*.acme-corp.com": ["in"], "api.acme-corp.com": ["in"], "legacy.acme-corp.com": [UNCLEAR],
        "www.acme-blog.com": ["out"], "support.acme-corp.com": ["out"]}
    assert result.disclosure.mode == "non-disclosure"
    assert result.max_requests_per_second == 10.0
    assert result.automation_allowed == UNCLEAR
    assert result.technique("denial_of_service").prohibited is True
    assert result.safe_harbour.present is True
    assert {"clickjacking", "denial-of-service"} <= set(result.excluded_class_ids())
    proposal = result.to_scope_proposal()
    assert proposal.include == ["*.acme-corp.com", "api.acme-corp.com"]
    assert proposal.exclude == ["www.acme-blog.com", "support.acme-corp.com", "legacy.acme-corp.com"]
    scope = proposal.to_scope()
    assert scope.allows_host("api.acme-corp.com") is True
    assert scope.allows_host("legacy.acme-corp.com") is False
    assert scope.allows_host("support.acme-corp.com") is False


@pytest.mark.parametrize("text, expected", [
    ("Scope\na.example.com\n", {"a.example.com": ["in"]}),
    ("In scope targets\n\na.example.com\n\nNot in scope\n\nb.example.com\n",
     {"a.example.com": ["in"], "b.example.com": ["out"]}),
    ("Targets\na.example.com\n", {"a.example.com": [UNCLEAR]}),
    ("Some intro.\nScope\na.example.com\n", {"a.example.com": [UNCLEAR]}),
    ("Scope\na.example.com\n\nContact\nb.example.com\n",
     {"a.example.com": ["in"], "b.example.com": [UNCLEAR]}),
    ("Scope\na.example.com\n\nFormer domains\nb.example.com\n",
     {"a.example.com": ["in"], "b.example.com": [UNCLEAR]}),
    ("Scope\na.example.com\n\nKnown issues\nb.example.com\n",
     {"a.example.com": ["in"], "b.example.com": ["out"]}),
    ("Out of scope\na.example.com\n\nDomains\nb.example.com\n",
     {"a.example.com": ["out"], "b.example.com": ["out"]}),
], ids=["scope", "in-then-out", "loose-name", "not-alone", "unknown-title", "doubting-title",
        "excluding-title", "stays-out"])
def test_unmarked_titles_never_widen_the_scope(text, expected):
    assert status_of(parse_policy(text)) == expected


# --------------------------------------------------------------------------- HTML input

HTML_POLICY = (
    "<html><head><title>Policy</title><style>.x{color:red}</style></head><body>"
    "<h2>In scope</h2><ul>"
    "<li><a href='https://tracker.example.net/click?u=1'>shop.example.com</a></li>"
    "<li><del>old.example.com</del></li>"
    "</ul>"
    "<script>var hidden = 'scripted.example.org';</script>"
    "<!-- commented.example.org -->"
    "<h2>Out of scope</h2><ul><li>legacy.example.com</li></ul>"
    "<p>Automated scanners are <b>not</b> allowed.</p>"
    "</body></html>"
)


def test_html_is_reduced_to_its_text():
    result = parse_policy(HTML_POLICY)
    assert status_of(result) == {"shop.example.com": ["in"], "old.example.com": [UNCLEAR],
                                 "legacy.example.com": ["out"]}
    assert result.automation_allowed == "no"
    assert result.truncated is False


def test_links_scripts_and_comments_in_html_are_never_read_as_content():
    dumped = everything(parse_policy(HTML_POLICY))
    for hidden in ("tracker.example.net", "scripted.example.org", "commented.example.org", "color:red"):
        assert hidden not in dumped


def test_struck_through_entry_is_never_in_scope():
    result = parse_policy(HTML_POLICY)
    struck = next(asset for asset in result.assets if asset.identifier == "old.example.com")
    assert struck.in_scope is None and "struck" in struck.note
    assert "old.example.com" not in result.to_scope_proposal().include
    markdown = parse_policy("## In scope\n- ~~gone.example.com~~\n- kept.example.com\n")
    assert status_of(markdown) == {"gone.example.com": [UNCLEAR], "kept.example.com": ["in"]}


def test_entities_are_decoded_once_and_never_expanded():
    result = parse_policy(
        '<!DOCTYPE x [<!ENTITY e "declared.example.com">]>\n<h2>In scope</h2>'
        "<ul><li>&e;</li><li>b&#46;example&#46;com</li><li>&amp;lt;p&amp;gt;</li></ul>")
    assert status_of(result) == {"b.example.com": ["in"]}
    assert "declared.example.com" not in everything(result)


@pytest.mark.parametrize("tail, word", [
    ("<script>var x = 1;\n<h2>In scope</h2><li>late.example.com</li>", "script"),
    ("<style>.a{}\n<h2>In scope</h2><li>late.example.com</li>", "style"),
    ("<!-- note\n<h2>In scope</h2><li>late.example.com</li>", "comment"),
], ids=["script", "style", "comment"])
def test_unclosed_html_block_is_reported_as_a_cut(tail, word):
    result = parse_policy("<h2>In scope</h2><ul><li>a.example.com</li></ul>" + tail)
    assert result.truncated is True
    assert any(word in warning and "not read" in warning for warning in result.warnings)
    assert "late.example.com" not in status_of(result)
    assert result.to_scope_proposal().include == []


# --------------------------------------------------------------------------- conservative scope reading

@pytest.mark.parametrize("line", [
    "- a.example.com?",
    "- Is a.example.com in scope?",
    "- a.example.com (only with prior permission)",
    "- a.example.com, except the /admin area",
    "- a.example.com will be added soon",
    "- a.example.com once the migration is done",
    "- a.example.com (third-party hosted)",
    "- ~~a.example.com~~",
    "The team also runs a.example.com for customers.",
], ids=["question-mark", "question", "permission", "except", "soon", "once", "third-party",
        "struck", "prose"])
def test_doubt_on_a_scope_line_is_never_resolved_as_in_scope(line):
    result = parse_policy("## In scope\n" + line + "\n- b.example.com\n")
    assert "in" not in status_of(result)["a.example.com"]
    proposal = result.to_scope_proposal()
    assert "a.example.com" not in proposal.include
    assert any("a.example.com" in question for question in result.questions()) or \
        status_of(result)["a.example.com"] == ["out"]


@pytest.mark.parametrize("line", [
    "- Do not test a.example.com",
    "- a.example.com is out of scope",
    "- a.example.com is no longer in scope",
    "- a.example.com isn't in scope",
    "- a.example.com (excluded)",
], ids=["do-not-test", "out-of-scope", "no-longer", "isnt", "excluded"])
def test_explicit_exclusion_inside_an_in_scope_list_is_out(line):
    result = parse_policy("## In scope\n" + line + "\n- b.example.com\n")
    assert status_of(result) == {"a.example.com": ["out"], "b.example.com": ["in"]}
    proposal = result.to_scope_proposal()
    assert proposal.include == ["b.example.com"] and proposal.exclude == ["a.example.com"]


@pytest.mark.parametrize("heading", [
    "No longer in scope", "Future scope", "Scope changes", "Not in scope", "Previously in scope",
    "Scope?",
])
def test_scope_heading_with_negating_or_doubting_words_is_never_in_scope(heading):
    result = parse_policy("## " + heading + "\n- a.example.com\n")
    assert status_of(result)["a.example.com"] in ([UNCLEAR], ["out"])
    assert result.to_scope_proposal().include == []


def test_neutral_heading_after_an_out_of_scope_list_does_not_flip_to_in_scope():
    result = parse_policy("## Out of scope\n- a.example.com\n\n## Domains\n- b.example.com\n")
    assert status_of(result) == {"a.example.com": ["out"], "b.example.com": [UNCLEAR]}


def test_caption_inside_an_in_scope_list_puts_later_entries_in_doubt():
    result = parse_policy("## In scope\n- a.example.com\n\nExclusions\n- b.example.com\n")
    assert status_of(result)["a.example.com"] == ["in"]
    assert "in" not in status_of(result)["b.example.com"]


def test_assets_outside_any_scope_section_are_undecided():
    result = parse_policy("pay.example.com\nshop.example.com\n\n## Focus areas\n- api.example.com\n")
    assert status_of(result) == {"pay.example.com": [UNCLEAR], "shop.example.com": [UNCLEAR],
                                 "api.example.com": [UNCLEAR]}
    assert result.to_scope_proposal().include == []


def test_assets_under_a_prohibiting_heading_are_out_of_scope():
    result = parse_policy("## Do not test\n- a.example.com\n")
    assert status_of(result) == {"a.example.com": ["out"]}
    assert result.to_scope_proposal().exclude == ["a.example.com"]


def test_program_name_in_a_title_is_not_a_scope_entry():
    result = parse_policy("# Scope of example.com program\n\n## In scope\n- example.com\n")
    assert status_of(result) == {"example.com": ["in"]}


@pytest.mark.parametrize("entry", ["*.com", "*.co.uk", "*.github.io", "example.*", "0.0.0.0/0",
                                   "10.0.0.0/4", "::/0"])
def test_over_broad_entries_are_never_in_scope(entry):
    result = parse_policy("## In scope\n- " + entry + "\n- *.example.com\n")
    statuses = status_of(result)
    assert statuses["*.example.com"] == ["in"]
    assert all(value != ["in"] for key, value in statuses.items() if key != "*.example.com")
    assert result.to_scope_proposal().include == ["*.example.com"]


def test_internationalised_name_is_not_guessed():
    result = parse_policy("## In scope\n- b\u00fccher.example\n")
    assert result.assets == []
    assert [item.sentence for item in result.unparsed] == ["b\u00fccher.example"]


def test_invisible_and_direction_control_characters_are_removed_with_a_warning():
    result = parse_policy("## In scope\n- a.exam\u200bple.com\n- \u202emoc.elpmaxe.b\n")
    assert any("Invisible" in warning for warning in result.warnings)
    dumped = everything(result)
    assert "\u200b" not in dumped and "\u202e" not in dumped
    assert "a.example.com" in status_of(result)


# --------------------------------------------------------------------------- scope proposal

def test_scope_proposal_is_a_reviewable_proposal_and_nothing_is_applied(policy):
    proposal = policy.to_scope_proposal()
    assert isinstance(proposal, ScopeProposal)
    assert proposal.source == "program-policy:hackerone"
    assert proposal.include == ["*.example.com", "api.example.com", "app.example.com"]
    assert proposal.exclude == ["admin.example.com", "blog.example.com"]
    assert proposal.to_dict()["needs_review"] is True
    assert policy.to_dict()["applied"] is False
    assert policy.to_safety_settings()["applied"] is False
    assert policy.to_safety_settings()["needs_operator_confirmation"] is True


def test_scope_built_by_hand_from_the_proposal_keeps_exclusions(policy):
    scope = policy.to_scope_proposal().to_scope()
    assert isinstance(scope, Scope)
    assert scope.allows_host("api.example.com") is True
    assert scope.allows_host("admin.example.com") is False
    assert scope.allows_host("blog.example.com") is False
    assert scope.allows_host("example.org") is False


def test_repository_store_and_explorer_urls_never_become_host_rules():
    result = parse_policy(
        "## In scope\n- https://github.com/example/widget\n"
        "- https://play.google.com/store/apps/details?id=com.example.app\n"
        "- https://apps.apple.com/us/app/example/id123456789\n"
        "- https://bscscan.com/address/" + CONTRACT + "\n- " + CONTRACT + "\n- com.example.android\n")
    proposal = result.to_scope_proposal()
    assert proposal.include == []
    assert len(proposal.non_web_assets) == 6
    scope_text = json.dumps([proposal.include, proposal.exclude])
    for host in ("github.com", "google.com", "apple.com", "bscscan.com"):
        assert host not in scope_text


def test_path_or_port_limited_entry_is_not_widened_to_the_whole_host():
    result = parse_policy("## In scope\n- https://a.example.com:8443/\n"
                          "- https://b.example.com/api/v2/\n- c.example.com\n")
    proposal = result.to_scope_proposal()
    assert proposal.include == ["c.example.com"]
    assert proposal.ports == [80, 443]
    left_out = [warning for warning in proposal.warnings if warning.startswith("Left out")]
    assert len(left_out) == 2
    assert any("a.example.com:8443" in warning for warning in left_out)
    assert any("/api/v2" in warning for warning in left_out)


def test_entry_listed_both_in_and_out_of_scope_is_excluded():
    result = parse_policy("## In scope\n- a.example.com\n- b.example.com\n\n"
                          "## Out of scope\n- a.example.com\n")
    proposal = result.to_scope_proposal()
    assert proposal.include == ["b.example.com"] and proposal.exclude == ["a.example.com"]
    assert any("a.example.com" in conflict["detail"] for conflict in result.conflicts())
    assert result.to_program_context()["in_scope"] == ["b.example.com"]
    assert any("a.example.com" in question for question in result.questions())


def test_undecided_host_under_an_include_wildcard_is_held_back():
    result = parse_policy("## In scope\n- *.example.com\n- staging.example.com (only with permission)\n")
    proposal = result.to_scope_proposal()
    assert proposal.include == ["*.example.com"]
    assert proposal.exclude == ["staging.example.com"]
    assert any(warning.startswith("Held back") and "staging.example.com" in warning
               for warning in proposal.warnings)
    assert proposal.to_scope().allows_host("staging.example.com") is False


def test_host_named_with_negating_words_outside_scope_sections_is_held_back():
    result = parse_policy("## In scope\n- *.example.com\n\n## Notes\n"
                          "The vendor asked us not to touch payments.example.com for now.\n"
                          "Our main site www.example.com has a new design.\n")
    assert status_of(result) == {"*.example.com": ["in"], "payments.example.com": [UNCLEAR]}
    proposal = result.to_scope_proposal()
    assert proposal.exclude == ["payments.example.com"]
    assert proposal.to_scope().allows_host("payments.example.com") is False


SCOPE_TEXTS = [
    POLICY,
    HTML_POLICY,
    "## In scope\n- *.example.com\n- https://x.example.com/only/here\n- y.example.com?\n",
    "## Scope\nexample.com and all subdomains except admin.example.com\n",
    "## In scope\n*.example.com\n## Out of scope\nEverything else, e.g. *.example.net\n",
    "In scope: a.example.com b.example.com\nNot in scope: a.example.com\n",
    "## Targets\n| Target | Eligible |\n|---|---|\n| a.example.com | maybe |\n| b.example.com | yes |\n",
    "## In scope\n- https://bscscan.com/token/" + CONTRACT + "\n- *.com\n- 198.51.100.0/24\n",
]


@pytest.mark.parametrize("text", SCOPE_TEXTS, ids=[str(n) for n in range(len(SCOPE_TEXTS))])
def test_include_rules_are_never_wider_than_the_clearly_in_scope_entries(text):
    result = parse_policy(text)
    proposal = result.to_scope_proposal()
    states = {}
    for asset in result.assets:
        states.setdefault(asset.identifier.lower(), set()).add(asset.status)
    clearly_in = {key for key, seen in states.items() if seen == {"in"}}
    hosts = set()
    for key in clearly_in:
        bare = key.split("://", 1)[-1].rstrip("/")
        hosts.add(bare)
    for rule in proposal.include:
        assert rule in hosts, (rule, sorted(hosts))
    scope = proposal.to_scope() if proposal.include else None
    for asset in result.assets:
        if asset.status != "in" and asset.asset_type == "domain" and scope is not None:
            assert scope.allows_host(asset.identifier) is False, asset.identifier


def test_program_context_is_accepted_by_triage_check(policy):
    context = ProgramContext.from_any(policy.to_program_context())
    assert isinstance(context, ProgramContext)
    assert context.max_request_rate == 5.0
    assert context.automated_scanning_allowed is False
    assert "admin.example.com" in context.out_of_scope_assets
    assert "*.example.com" in context.in_scope
    assert context.safe_harbour_notes.startswith("Safe harbour (present)")


def test_program_context_leaves_out_what_is_not_clear():
    result = parse_policy("## In scope\n- a.example.com (only with permission)\n")
    context = result.to_program_context()
    assert context["in_scope"] is None
    assert context["max_request_rate"] is None
    assert context["automated_scanning_allowed"] is None
    assert "no statement found" in context["safe_harbour_notes"]


def test_questions_cover_every_field_that_is_unclear():
    questions = parse_policy("## In scope\n- a.example.com?\n").questions()
    joined = " ".join(questions)
    assert "a.example.com" in joined
    assert "request-rate" in joined and "scanners" in joined
    assert "disclosure" in joined and "safe-harbour" in joined


# --------------------------------------------------------------------------- cuts are reported

def test_text_cut_for_size_is_reported_and_proposes_no_include_rule():
    filler = "Some words about the company and its history.\n" * 9_000
    text = "## In scope\n- *.example.com\n\n" + filler + "\n## Out of scope\n- admin.example.com\n"
    assert len(text) > MAX_POLICY_CHARS
    result = parse_policy(text)
    assert result.truncated is True
    assert any("not read" in warning and "out-of-scope" in warning for warning in result.warnings)
    assert status_of(result) == {"*.example.com": ["in"]}
    proposal = result.to_scope_proposal()
    assert proposal.include == []
    assert "not read completely" in proposal.warnings[0]
    assert result.to_program_context()["in_scope"] is None
    assert result.to_safety_settings()["policy_text_incomplete"] is True
    assert any("not read completely" in line for line in result.checklist())


def test_cut_never_keeps_half_a_line():
    line = "- a.example.com is out of scope and must not be tested at all\n"
    text = "## In scope\n" + line * (MAX_POLICY_CHARS // len(line) + 50)
    result = parse_policy(text)
    assert result.truncated is True
    assert status_of(result) == {"a.example.com": ["out"]}


def test_huge_text_without_line_breaks_is_not_read_and_says_so():
    result = parse_policy("a.example.com " * 40_000)
    assert result.truncated is True
    assert result.assets == []
    assert any("no line break" in warning for warning in result.warnings)


def test_line_count_cut_is_reported():
    text = "## Rules\n" + "x\n" * (pp.MAX_LINES + 10) + "## Out of scope\n- a.example.com\n"
    result = parse_policy(text)
    assert result.truncated is True
    assert any(str(pp.MAX_LINES) in warning for warning in result.warnings)


def test_over_long_scope_line_is_reported_not_cut_into_a_rule():
    hosts = " ".join("h%d.example.com" % n for n in range(400))
    result = parse_policy("## In scope\n- a.example.com\n\n## Out of scope\n" + hosts + "\n")
    assert len(hosts) > pp.MAX_LINE_CHARS
    assert result.truncated is True
    assert any("too long" in warning or "not interpreted" in warning or "not read" in warning
               for warning in result.warnings)
    assert result.to_scope_proposal().include == []


def test_many_in_scope_entries_cannot_crowd_out_later_exclusions():
    many = "".join("- in%d.example.com\n" % n for n in range(pp.MAX_ITEMS + 150))
    result = parse_policy("## In scope\n" + many + "\n## Out of scope\n- admin.example.com\n"
                          "- *.internal.example.com\n")
    assert [asset.identifier for asset in result.out_of_scope_assets] == [
        "admin.example.com", "*.internal.example.com"]
    assert len(result.in_scope_assets) == pp.MAX_ITEMS
    assert any("in-scope" in warning or "in scope" in warning for warning in result.warnings)
    assert result.to_scope_proposal().exclude[:1] == ["admin.example.com"]


def test_dropped_out_of_scope_entries_mark_the_read_as_incomplete():
    many = "".join("- out%d.example.com\n" % n for n in range(pp.MAX_ITEMS + 25))
    result = parse_policy("## In scope\n- *.example.com\n\n## Out of scope\n" + many)
    assert len(result.out_of_scope_assets) == pp.MAX_ITEMS
    assert result.truncated is True
    assert any("out-of-scope" in warning or "out of scope" in warning for warning in result.warnings)
    assert result.to_scope_proposal().include == []


def test_late_prohibition_survives_a_flood_of_earlier_sentences():
    flood = "".join("Denial of service testing is allowed on lab %d.\n" % n for n in range(700))
    result = parse_policy("## Rules\n" + flood + "Denial of service testing is prohibited.\n")
    dos = result.technique("denial_of_service")
    assert dos.prohibited is True and dos.conflict is True


def test_late_lower_rate_survives_a_flood_of_earlier_rates():
    flood = "".join("Limit to %d requests per second on host %d.\n" % (1000 + n, n) for n in range(700))
    result = parse_policy("## Rules\n" + flood + "Never exceed 2 requests per second.\n")
    assert result.max_requests_per_second == 2.0


def test_late_automation_ban_survives_a_flood_of_permissions():
    flood = "".join("Automated scanners are allowed on lab %d.\n" % n for n in range(700))
    result = parse_policy("## Rules\n" + flood + "Automated scanners are not allowed.\n")
    assert result.automation_allowed != "yes"
    assert result.to_program_context()["automated_scanning_allowed"] is not True


def test_late_non_disclosure_and_harbour_denial_survive_a_flood():
    flood = "".join("We follow coordinated disclosure for product %d.\n" % n for n in range(700))
    grants = "".join("We will not pursue legal action for research on product %d.\n" % n
                     for n in range(700))
    result = parse_policy("## Disclosure\n" + flood
                          + "Do not disclose any vulnerability without our written consent.\n"
                          + "## Legal\n" + grants + "We reserve the right to take legal action.\n")
    assert result.disclosure.mode == "non-disclosure"
    assert result.safe_harbour.status != "present"


# --------------------------------------------------------------------------- the module itself stays offline

def test_dynamic_imports_are_limited_to_a_fixed_allowlist():
    assert pp._SIBLING_MODULES == frozenset({
        "raven.reportkit.triage_check", "raven.importers.scope_import"})
    for name in ("os", "subprocess", "raven.cli", "raven.reportkit.triage_check.os", "", "socket",
                 "raven.reportkit.triage_check\n", " raven.importers.scope_import"):
        with pytest.raises(ValueError):
            pp._import_sibling(name)
    for name in (None, 5, b"raven.importers.scope_import", ["os"]):
        with pytest.raises(ValueError):
            pp._import_sibling(name)
    assert pp._import_sibling("raven.importers.scope_import").ScopeProposal is ScopeProposal


def test_source_has_one_guarded_import_call_and_no_dangerous_calls():
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module)
    assert imported == {"__future__", "bisect", "functools", "html", "importlib", "ipaddress", "re",
                        "dataclasses", "typing", "raven.analyzers.base"}
    banned = {"eval", "exec", "compile", "open", "__import__", "input", "print", "setattr",
              "delattr", "globals", "locals", "vars", "breakpoint"}
    dynamic = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            target = node.func
            if isinstance(target, ast.Name):
                assert target.id not in banned, (target.id, node.lineno)
                if target.id == "getattr":
                    # Attribute names are literals, never taken from data.
                    name = node.args[1]
                    assert isinstance(name, ast.Constant) and isinstance(name.value, str), node.lineno
            if isinstance(target, ast.Attribute) and target.attr in ("import_module", "__import__"):
                dynamic.append(node)
    assert len(dynamic) == 1
    owner = next(node for node in ast.walk(tree)
                 if isinstance(node, ast.FunctionDef) and dynamic[0] in list(ast.walk(node)))
    assert owner.name == "_import_sibling"
    argument = dynamic[0].args[0]
    assert isinstance(argument, ast.Name) and argument.id == "name"


def test_parsing_never_opens_a_socket_or_resolves_a_name(monkeypatch):
    def refuse(*_args, **_kwargs):
        raise AssertionError("network use")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "gethostbyname", refuse)
    text = (POLICY + "\nFull policy: https://policy.example.net/full and "
            "[more](http://198.51.100.9/more) <a href='https://x.example.net/'>here</a>\n")
    result = parse_policy(text)
    everything(result)
    diff_policies(text, POLICY)
    assert result.in_scope_assets


def test_names_in_the_text_or_the_platform_label_never_reach_the_import_system():
    parse_policy(POLICY).to_scope_proposal()            # warm up the two allowlisted modules
    before = set(sys.modules)
    text = ("## In scope\n- antigravity.example.com\n\n## Rules\n"
            "import antigravity\nraven.cli\n__import__('this')\nUse the module this or antigravity.\n")
    result = parse_policy(text, platform="this")
    everything(result)
    assert result.platform == "this"
    assert set(sys.modules) == before
    assert "this" not in sys.modules and "antigravity" not in sys.modules


# --------------------------------------------------------------------------- redaction

@pytest.mark.parametrize("line", [
    "Use the header X-Api-Key: " + AWS_KEY + " for testing.",
    "Log in to the sandbox with the password: " + PASSWORD_VALUE,
    "The test token is " + GITHUB_TOKEN + " and must not be shared.",
    "Send Authorization: Bearer " + BEARER_VALUE + " with every request.",
    "Our payment sandbox key " + STRIPE_KEY + " is rate limited to 5 requests per second.",
    "- Do not use automated scanners with " + STRIPE_KEY,
    PEM_LINE + " Do not test admin.example.com",
], ids=["aws-header", "password", "github", "bearer", "stripe-rate", "stripe-bullet", "pem"])
def test_secrets_in_the_policy_text_are_never_echoed(line):
    result = parse_policy("## Rules\n" + line + "\n\n## In scope\n- a.example.com\n")
    dumped = everything(result)
    for secret in SECRETS:
        assert secret not in dumped
    assert "a.example.com" in status_of(result)


def test_entry_with_a_secret_in_its_url_is_reduced_to_the_host_and_never_in_scope():
    result = parse_policy("## In scope\n- https://a.example.com/?token=" + STRIPE_KEY + "\n"
                          "- https://user:" + PASSWORD_VALUE + "@b.example.com/\n- c.example.com\n")
    statuses = status_of(result)
    assert statuses["a.example.com"] == [UNCLEAR]
    assert statuses["c.example.com"] == ["in"]
    assert "in" not in statuses.get("b.example.com", [UNCLEAR])
    dumped = everything(result)
    assert STRIPE_KEY not in dumped and PASSWORD_VALUE not in dumped
    assert result.to_scope_proposal().include == ["c.example.com"]


def test_rule_after_a_private_key_on_the_same_line_is_still_read():
    result = parse_policy("## Notes\n" + PEM_LINE + " Do not test admin.example.com\n")
    assert status_of(result) == {"admin.example.com": ["out"]}
    assert PEM_BODY not in everything(result)


def test_masked_header_value_is_shown_as_one_whole_mask():
    result = parse_policy("## Rules\nUse the header X-Api-Key: " + AWS_KEY + " for testing.\n")
    (identifier,) = result.required_identifiers
    assert identifier.name == "X-Api-Key" and identifier.value == "[redacted]"
    assert identifier.sentence.count("redacted") == 1


def test_redaction_is_idempotent():
    once = pp._redact_text("api_key=" + AWS_KEY + " and token: " + GITHUB_TOKEN)
    assert AWS_KEY not in once and GITHUB_TOKEN not in once
    assert pp._redact_text(once) == once
    assert pp._quote(once) == pp._quote(pp._quote(once))


def test_contract_addresses_and_plain_words_are_not_masked():
    result = parse_policy("## In scope\n- " + CONTRACT + "\n")
    assert status_of(result) == {CONTRACT: ["in"]}
    assert pp._redact_text("The secretary keeps the keyboard token-free.") == \
        "The secretary keeps the keyboard token-free."


# --------------------------------------------------------------------------- determinism and shape

def test_same_input_gives_the_same_output():
    first = json.dumps(parse_policy(POLICY, platform="h1").to_dict(), sort_keys=True)
    second = json.dumps(parse_policy(POLICY, platform="h1").to_dict(), sort_keys=True)
    assert first == second
    as_bytes = json.dumps(parse_policy(POLICY.encode("utf-8"), platform="h1").to_dict(), sort_keys=True)
    assert as_bytes == first
    assert everything(parse_policy(HTML_POLICY)) == everything(parse_policy(HTML_POLICY))


def test_to_dict_is_json_serialisable_with_a_stable_shape(policy):
    data = policy.to_dict()
    assert json.loads(json.dumps(data)) == data
    assert set(data) == {
        "platform", "truncated", "sections", "scope", "rate_limits", "max_requests_per_second",
        "rate_limit_status", "automation", "required_identifiers", "account_rules", "prohibited",
        "data_handling", "disclosure", "rewards", "reward_notes", "response_targets",
        "excluded_findings", "excluded_class_ids", "safe_harbour", "testing_windows", "unparsed",
        "warnings", "conflicts", "questions", "checklist", "unclear_means", "applied",
    }
    assert set(data["scope"]) == {"in_scope", "out_of_scope", "unclear"}
    assert list(data["prohibited"]) == [tid for tid, _name in PROHIBITED_TECHNIQUES]
    assert data["unclear_means"] == ASK_PROGRAM
    assert data["scope"]["in_scope"][0] == {
        "identifier": "*.example.com", "asset_type": "wildcard", "in_scope": True, "status": "in",
        "sentence": "*.example.com", "line": 4, "note": "", "mixed": False}


def test_default_policy_object_is_empty_and_conservative():
    blank = ProgramPolicy()
    assert blank.automation_allowed == UNCLEAR
    assert blank.max_requests_per_second is None
    assert [item.status for item in blank.prohibited] == ["not-mentioned"] * len(PROHIBITED_TECHNIQUES)
    assert blank.to_scope_proposal().include == []
    assert blank.to_program_context()["in_scope"] is None
    assert json.loads(json.dumps(blank.to_dict()))["truncated"] is False


def test_outputs_are_independent_copies(policy):
    first = policy.to_dict()
    first["scope"]["in_scope"].clear()
    first["warnings"].append("edited")
    again = policy.to_dict()
    assert again["scope"]["in_scope"] and "edited" not in again["warnings"]
    proposal = policy.to_scope_proposal()
    proposal.include.append("evil.example.net")
    assert "evil.example.net" not in policy.to_scope_proposal().include


# --------------------------------------------------------------------------- diff

OLD = "## In scope\n- a.example.com\n\n## Rules\nMax 5 requests per second.\n"
NEW = ("## In scope\n- a.example.com\n- b.example.com\n\n## Out of scope\n- c.example.com\n\n"
       "## Rules\nMax 10 requests per second.\nAutomated scanners are not allowed.\n")


def test_diff_reports_looser_and_stricter_changes():
    diff = diff_policies(OLD, NEW)
    assert diff["unchanged"] is False
    assert diff["scope"]["added_in_scope"] == ["b.example.com"]
    assert diff["scope"]["added_out_of_scope"] == ["c.example.com"]
    assert diff["rate_limit"] == {"old": 5.0, "new": 10.0, "changed": True}
    assert diff["automation"] == {"old": UNCLEAR, "new": "no", "changed": True}
    assert diff["loosens"] is True
    assert any("b.example.com" in line for line in diff["looser"])
    assert any("10.0" in line for line in diff["looser"])
    assert any("c.example.com" in line for line in diff["stricter"])
    assert "nothing is applied" in diff["note"]


def test_diff_of_identical_policies_is_unchanged():
    diff = diff_policies(POLICY, parse_policy(POLICY))
    assert diff["unchanged"] is True
    assert diff["looser"] == [] and diff["stricter"] == [] and diff["loosens"] is False
    assert diff_policies(None, None)["unchanged"] is True


def test_diff_flags_a_removed_exclusion_or_rule_as_looser():
    diff = diff_policies(NEW, OLD)
    assert any("c.example.com" in line for line in diff["looser"])
    assert diff["scope"]["removed_out_of_scope"] == ["c.example.com"]
    assert any("b.example.com" in line for line in diff["stricter"])
    lost = diff_policies("## Rules\nDenial of service attacks are prohibited.\n"
                         "Do not disclose any vulnerability without our written consent.\n",
                         "## Rules\nBe nice.\n")
    assert lost["prohibited"]["no_longer_prohibited"] == ["denial_of_service"]
    assert lost["loosens"] is True
    assert any("non-disclosure" in line for line in lost["looser"])


def test_diff_says_when_one_side_was_not_read_completely():
    cut = "## In scope\n- a.example.com\n" + "words and more words\n" * 25_000
    diff = diff_policies(OLD, cut)
    assert diff["incomplete"] == {"old": False, "new": True}
    assert "not read completely" in diff["note"]


@pytest.mark.parametrize("value", [5, [], {"a": 1}, 1.5])
def test_diff_rejects_other_argument_types(value):
    with pytest.raises(TypeError):
        diff_policies(value, None)
    with pytest.raises(TypeError):
        diff_policies(None, value)


# --------------------------------------------------------------------------- hostile input

HOSTILE = {
    "pipes": "## Scope\n" + "|" * 100_000,
    "table-rows": "## Scope\n" + "| a | b |\n" * 20_000,
    "hashes": "#" * 100_000 + "\n" + "# \n" * 10_000,
    "stars": "## In scope\n" + "*." * 60_000,
    "dots": "## In scope\n- " + "a." * 60_000 + "\n",
    "brackets": "## Rules\n" + "[" * 50_000 + "](" * 20_000,
    "open-tags": "<p>" + "<a " * 50_000,
    "nested-tags": "<div>" * 30_000 + "x" + "</div>" * 30_000,
    "entities": "<p>" + "&amp;" * 40_000 + "&#x110000;&#99999999999;</p>",
    "nulls": "## In scope\n" + "\x00" * 100_000 + "\n- a.example.com\n",
    "colons": "## Rules\n" + "a: " * 50_000,
    "not-not": "## Rules\n" + "do not not " * 20_000,
    "numbers": "## Rules\n" + "1 requests per 1 " * 15_000,
    "dollars": "## Rewards\n" + "critical $1 - " * 20_000,
    "questions": "## In scope\n" + "a.example.com? " * 20_000,
    "long-token": "## In scope\n- " + "a" * 200_000 + ".example.com\n",
    "setext": ("x\n" + "=" * 300 + "\n") * 5_000,
    "bidi": "## In scope\n" + "\u202e\u200b" * 50_000 + "a.example.com\n",
    "ipv6": "## In scope\n" + "::1:" * 40_000,
    "windows": "## Rules\n" + "testing between 9 and " * 12_000,
}


@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_hostile_shapes_never_raise_and_stay_bounded(name):
    started = time.perf_counter()
    result = parse_policy(HOSTILE[name])
    data = result.to_dict()
    proposal = result.to_scope_proposal()
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0, elapsed
    assert isinstance(json.dumps(data), str)
    assert len(result.assets) <= 3 * pp.MAX_ITEMS
    assert len(result.unparsed) <= pp.MAX_ITEMS and len(result.warnings) <= 40
    assert all(len(asset.sentence) <= pp.MAX_QUOTE_CHARS for asset in result.assets)
    assert all(len(item.sentence) <= pp.MAX_QUOTE_CHARS for item in result.unparsed)
    assert isinstance(proposal.include, list)


def _megabyte_of_hostile_text() -> str:
    block = (
        "## In scope\n"
        + "".join("- h%d.example.com, *.w%d.example.com https://u%d.example.com/p?q=%d\n" % (n, n, n, n)
                  for n in range(1_500))
        + "## Out of scope\n"
        + "".join("- o%d.example.com (do not test, not in scope, except when allowed?)\n" % n
                  for n in range(1_500))
        + "## Rules\n"
        + "Do not exceed 5 requests per second, never run automated scanners, " * 300 + "\n"
        + "| Critical | $5,000 - $10,000 | " * 400 + "\n"
        + "no testing between " * 2_000 + "\n"
        + "<a href='" + "x" * 5_000 + "'>" + "a.b" * 3_000 + "\n"
    )
    text = block
    while len(text) < 1_000_000:
        text += block
    return text[:1_050_000]


def test_one_megabyte_of_hostile_text_is_read_in_bounded_time():
    text = _megabyte_of_hostile_text()
    assert len(text) >= 1_000_000

    def run() -> float:
        started = time.perf_counter()
        result = parse_policy(text)
        result.to_dict()
        result.to_scope_proposal()
        assert result.truncated is True
        return time.perf_counter() - started

    elapsed = run()
    if elapsed >= 2.0:
        # A slow first run can be a busy machine: measure again, keep the faster.
        elapsed = min(elapsed, run())
    assert elapsed < 2.0, elapsed
