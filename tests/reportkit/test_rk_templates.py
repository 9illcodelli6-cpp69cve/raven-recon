"""Report templates: backbone order, platform fields, redaction, Markdown safety, checks."""
import ast
import base64
import json
import re
import time

import pytest

from raven.reportkit import templates as mod
from raven.reportkit.templates import (
    BACKBONE,
    DRAFT_MARKER,
    FORMATS,
    PLATFORM_IDS,
    PLATFORMS,
    REDACTED,
    AffectedComponent,
    EvidenceItem,
    ReportInput,
    ValidationIssue,
    quality_score,
    redact_evidence,
    render,
    render_all,
    title_suggestions,
)


def _b64(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


# Every credential-shaped value is assembled from pieces so no literal in this file
# looks like a real secret.
JWT = ".".join([
    _b64({"alg": "HS256", "typ": "JWT"}),
    _b64({"sub": "42", "role": "admin"}),
    "c2lnbmF0dXJl" + "LXZhbHVlLXh5eg",
])
BEARER_OPAQUE = "opq" + "9f8e7d6c5b4a3210" + "ZZtop"
COOKIE_VALUE = "s3ss" + "10nV4lu3" + "abcdef"
SETCOOKIE_VALUE = "srv" + "S1dV4lu3" + "qrstuv"
API_KEY_HEADER = "hdrkey" + "-11aa22bb33cc"
URL_TOKEN = "urltok" + "55ee66ff77aa"
JSON_PASSWORD = "Sup3r" + "-S3cret-" + "Pa55w0rd!"
AWS_KEY = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
GITHUB_TOKEN = "gh" + "p_" + "a1B2c3D4" * 5
SLACK_TOKEN = "xo" + "xb-" + "1234567890-" + "abcdefghij"
GOOGLE_KEY = "AI" + "za" + "Sy" + "B" * 33
STRIPE_KEY = "sk_" + "live_" + "c0ffee" * 4
USERINFO_PASSWORD = "dbP4ss" + "w0rdXYZ"
PEM_BODY = "MIIEvQIBADANBg" + "kqhkiG9w0BAQEFAASC"
PEM_BLOCK = (
    "-----BEGIN RSA " + "PRIVATE KEY-----\n" + PEM_BODY + "\n-----END RSA " + "PRIVATE KEY-----"
)
CSRF_VALUE = "csrf" + "7788990011aabb"
BASIC_B64 = base64.b64encode(b"alice:w0nderl4nd-pass").decode()
ACCOUNT_PASSWORD = "hunter2" + "hunter2x"

ALL_SECRETS = (
    JWT, BEARER_OPAQUE, COOKIE_VALUE, SETCOOKIE_VALUE, API_KEY_HEADER, URL_TOKEN,
    JSON_PASSWORD, AWS_KEY, GITHUB_TOKEN, SLACK_TOKEN, GOOGLE_KEY, STRIPE_KEY,
    USERINFO_PASSWORD, PEM_BODY, CSRF_VALUE, BASIC_B64, ACCOUNT_PASSWORD,
)

REQUEST = (
    f"GET /api/v2/invoices/5001?access_token={URL_TOKEN}&page=2 HTTP/1.1\n"
    "Host: app.example.com\n"
    f"Authorization: Bearer {JWT}\n"
    f"Cookie: session={COOKIE_VALUE}; theme=dark\n"
    f"X-Api-Key: {API_KEY_HEADER}\n"
    f"Proxy-Authorization: Basic {BASIC_B64}\n"
    "Accept: application/json\n"
)
RESPONSE = (
    "HTTP/1.1 200 OK\n"
    f"Set-Cookie: sid={SETCOOKIE_VALUE}; Path=/; HttpOnly; Secure\n"
    "Content-Type: application/json\n"
    "\n"
    f'{{"id":5001,"owner":1002,"password":"{JSON_PASSWORD}","jwt_copy":"x {JWT}",'
    f'"aws":"{AWS_KEY}","gh":"{GITHUB_TOKEN}","slack":"{SLACK_TOKEN}",'
    f'"google":"{GOOGLE_KEY}","stripe":"{STRIPE_KEY}",'
    f'"dsn":"postgres://svc:{USERINFO_PASSWORD}@db.internal:5432/app"}}\n'
    f'<input type="hidden" name="csrf_token" value="{CSRF_VALUE}">\n'
    f"{PEM_BLOCK}\n"
)


def full_report(**overrides) -> ReportInput:
    data = dict(
        title="IDOR in GET /api/v2/invoices/{id} allows any authenticated user to read other "
              "customers' invoices",
        summary="The invoice endpoint does not check that the invoice belongs to the caller. "
                "Any logged-in user can read any invoice by changing the numeric id.",
        asset="https://app.example.com",
        weakness="Insecure direct object reference",
        cwe_id="CWE-639",
        severity="medium",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        cvss_score=6.5,
        steps_to_reproduce=[
            "Log in as user A (account 1001) and note invoice id 5001, owned by user B.",
            f'Run curl -H "Authorization: Bearer {BEARER_OPAQUE}" '
            "https://app.example.com/api/v2/invoices/5001",
            "Observe the 200 response that contains user B's invoice.",
        ],
        affected_components=[
            {"endpoint": "GET /api/v2/invoices/{id}", "parameter": "id"},
            {"file": "billing/views.py", "function": "InvoiceView.get", "lines": [88, 104]},
        ],
        attacker_capabilities=[
            "I can read any customer's invoice, including name, address and amounts.",
            "Enumerate every invoice by iterating the numeric id.",
        ],
        impact="Any authenticated user can read the billing documents of every other customer, "
               "which exposes personal data and purchase history.",
        remediation=[
            "Filter the invoice query by the caller's account id in InvoiceView.get.",
            "Return 404 for invoices outside the caller's account and add a regression test.",
        ],
        evidence=[
            {"label": "Cross-account read", "request": REQUEST, "response": RESPONSE,
             "note": "User A reads user B's invoice."},
        ],
        references=["https://cwe.mitre.org/data/definitions/639.html"],
        researcher_handle="researcher_one",
        program_name="Example BBP",
        test_account_notes=f"user A: a@example.test\npassword: {ACCOUNT_PASSWORD}",
        environment_notes="Firefox 133 through an intercepting proxy",
    )
    data.update(overrides)
    return ReportInput(**data)


def clean_report(**overrides) -> ReportInput:
    """A complete report with no credential-like material anywhere."""
    data = dict(
        steps_to_reproduce=[
            "Log in as user A (account 1001) and note invoice id 5001, owned by user B.",
            "Send GET /api/v2/invoices/5001 with user A's session.",
            "Observe the 200 response that contains user B's invoice.",
        ],
        evidence=[{
            "label": "Cross-account read",
            "request": "GET /api/v2/invoices/5001 HTTP/1.1\nHost: app.example.com\n",
            "response": 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"id":5001,"owner":1002}\n',
            "note": "User A reads user B's invoice.",
        }],
        test_account_notes="user A and user B are two self-registered test accounts",
    )
    data.update(overrides)
    return full_report(**data)


def md_structure(text: str) -> tuple[list[tuple[str, str]], bool]:
    """Classify Markdown lines as text/fence/code using the CommonMark fence rules."""
    out = []
    fence = None
    for line in text.split("\n"):
        stripped = line.lstrip(" ")
        indent = len(line) - len(stripped)
        if fence is None:
            opened = re.match(r"(`{3,}|~{3,})(.*)$", stripped)
            if opened and indent <= 3 and not (opened.group(1)[0] == "`" and "`" in opened.group(2)):
                fence = opened.group(1)
                out.append(("fence", line))
            else:
                out.append(("text", line))
        else:
            closed = re.match(r"(`{3,}|~{3,})\s*$", stripped)
            if (closed and indent <= 3 and closed.group(1)[0] == fence[0]
                    and len(closed.group(1)) >= len(fence)):
                fence = None
                out.append(("fence", line))
            else:
                out.append(("code", line))
    return out, fence is None


def md_headings(text: str) -> list[str]:
    lines, closed = md_structure(text)
    assert closed, "a fenced block was left open"
    return [line for kind, line in lines if kind == "text" and line.startswith("#")]


def expected_md_headings(report_title: str, platform: str, evidence_labels: list[str]) -> list[str]:
    spec = PLATFORMS[platform]
    extras = {}
    for after, _key, title, _kind in spec.extra_sections:
        extras.setdefault(after, []).append(title)
    out = ["# " + report_title]
    for key in BACKBONE:
        out.append("## " + spec.title_for(key))
        if key == "evidence":
            out += [f"### Evidence {i}: {label}" for i, label in enumerate(evidence_labels, 1)]
        out += ["## " + title for title in extras.get(key, [])]
    return out


# --------------------------------------------------------------------------- draft marker


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize("platform", PLATFORM_IDS)
def test_every_draft_starts_with_the_draft_marker(platform, fmt):
    first = render(full_report(), platform, fmt=fmt).split("\n")[0]
    assert DRAFT_MARKER in first
    assert first.lstrip("> *").startswith(DRAFT_MARKER)


def test_draft_notice_says_nothing_was_sent():
    out = render(clean_report())
    assert "nothing was sent to any platform" in out.split("\n\n")[0]


def test_empty_report_is_still_marked_as_draft_and_keeps_placeholders():
    out = render(ReportInput())
    assert out.startswith("> **" + DRAFT_MARKER)
    assert "# TODO: add a title" in out
    assert out.count("_TODO:") >= len(BACKBONE)


# --------------------------------------------------------------------------- backbone


@pytest.mark.parametrize("report_factory", [full_report, ReportInput])
@pytest.mark.parametrize("platform", PLATFORM_IDS)
def test_backbone_sections_present_and_ordered_markdown(platform, report_factory):
    out = render(report_factory(), platform)
    spec = PLATFORMS[platform]
    positions = [out.index("\n## " + spec.title_for(key) + "\n") for key in BACKBONE]
    assert positions == sorted(positions)


@pytest.mark.parametrize("platform", PLATFORM_IDS)
def test_backbone_sections_present_and_ordered_plain(platform):
    out = render(full_report(), platform, fmt="plain")
    spec = PLATFORMS[platform]
    positions = [out.index("\n== " + spec.title_for(key) + " ==\n") for key in BACKBONE]
    assert positions == sorted(positions)


@pytest.mark.parametrize("platform", PLATFORM_IDS)
def test_attacker_section_keeps_its_wording_everywhere(platform):
    assert "## As an attacker, what can I do\n" in render(full_report(), platform)


@pytest.mark.parametrize("platform", PLATFORM_IDS)
def test_default_backbone_words_survive_renames(platform):
    spec = PLATFORMS[platform]
    assert "summary" in spec.title_for("summary").lower()
    assert "steps" in spec.title_for("steps").lower()
    assert "impact" in spec.title_for("impact").lower()
    assert "remediation" in spec.title_for("remediation").lower()
    assert "reference" in spec.title_for("references").lower()


def test_markdown_heading_set_is_exactly_the_expected_one():
    report = clean_report()
    assert md_headings(render(report, "generic")) == expected_md_headings(
        report.title, "generic", ["Cross-account read"])


# --------------------------------------------------------------------------- platforms


def test_hackerone_has_weakness_and_severity_lines():
    out = render(full_report(), "hackerone")
    assert "- **Weakness:** Insecure direct object reference (CWE-639)" in out
    assert "- **Severity:** Medium, CVSS 6.5, vector `CVSS:3.1/" in out
    assert "## Steps To Reproduce" in out
    assert "## Supporting Material" in out


def test_hackerone_maps_info_to_none():
    out = render(full_report(severity="info", cvss_vector="", cvss_score=None), "hackerone")
    assert "- **Severity:** None" in out


def test_bugcrowd_vrt_line_is_a_placeholder_until_provided():
    out = render(full_report(), "bugcrowd")
    assert "- **VRT category:** _TODO: select the Bugcrowd VRT entry" in out
    filled = render(
        full_report(platform_fields={"vrt_category": "Broken Access Control > IDOR"}), "bugcrowd")
    assert "- **VRT category:** Broken Access Control &gt; IDOR" in filled


def test_bugcrowd_priority_and_location():
    out = render(full_report(severity="high"), "bugcrowd")
    assert "- **Suggested priority:** P2" in out
    assert "- **URL / Location:** `GET /api/v2/invoices/{id}`" in out
    assert "- **Target:** `https://app.example.com`" in out


def test_intigriti_uses_proof_of_concept_naming():
    out = render(full_report(), "intigriti")
    assert "## Proof of concept (steps to reproduce)" in out
    assert "## Recommended solution (remediation)" in out
    assert "- **Domain:** `https://app.example.com`" in out
    assert "- **Type:** Insecure direct object reference (CWE-639)" in out


def test_yeswehack_form_fields():
    out = render(full_report(), "yeswehack")
    assert "- **Bug type:** Insecure direct object reference (CWE-639)" in out
    assert "- **Endpoint:** `GET /api/v2/invoices/{id}`" in out
    assert "- **Part name affected:** `id`" in out
    assert "- **Payload:** _TODO: give the exact payload used_" in out
    assert "- **Technical environment:** Firefox 133 through an intercepting proxy" in out


def test_immunefi_adds_contract_poc_and_funds_sections_in_place():
    report = full_report(
        affected_components=[{"contract": "Vault", "file": "src/Vault.sol",
                              "function": "withdraw(uint256)", "lines": "120-141"}],
        platform_fields={
            "poc_test": "function testDrain() public {\n    vault.withdraw(1 ether);\n}",
            "funds_at_risk": "All ETH held by the vault on a local fork at block 19000000.",
        },
    )
    out = render(report, "immunefi")
    order = [
        "## Brief / Intro (summary)", "## Steps to reproduce", "## Proof-of-concept test",
        "## Affected contract and function", "## As an attacker, what can I do", "## Impact",
        "## Funds at risk", "## Remediation", "## Supporting evidence", "## References",
    ]
    positions = [out.index(title) for title in order]
    assert positions == sorted(positions)
    assert "- contract `Vault`, file `src/Vault.sol`, function `withdraw(uint256)`, lines `120-141`" in out
    assert "```text\nfunction testDrain() public {\n    vault.withdraw(1 ether);\n}\n```" in out
    assert "All ETH held by the vault on a local fork" in out


def test_immunefi_placeholders_when_poc_and_funds_missing():
    out = render(full_report(), "immunefi")
    assert "## Proof-of-concept test\n\n_TODO: paste the runnable proof-of-concept test" in out
    assert "## Funds at risk\n\n_TODO: state the funds at risk" in out


def test_other_platforms_do_not_get_immunefi_sections():
    for platform in PLATFORM_IDS:
        if platform != "immunefi":
            assert "Funds at risk" not in render(full_report(), platform)


def test_hackenproof_validation_steps():
    out = render(full_report(), "hackenproof")
    assert "## Validation steps (steps to reproduce)" in out
    assert "- **Vulnerability type:** Insecure direct object reference (CWE-639)" in out


def test_github_advisory_fields_and_moderate_label():
    report = full_report(platform_fields={
        "ecosystem": "pip", "package": "example-billing", "affected_versions": "< 2.4.1"})
    out = render(report, "github-advisory")
    assert "- **Ecosystem:** pip" in out
    assert "- **Package:** example-billing" in out
    assert "- **Affected versions:** &lt; 2.4.1" in out
    assert "- **Patched versions:** _TODO: give the patched version" in out
    assert "- **Severity:** Moderate" in out
    assert "- **Credit:** researcher_one" in out


def test_platforms_metadata_is_complete_and_serialisable():
    assert set(PLATFORMS) == {
        "generic", "hackerone", "bugcrowd", "intigriti", "yeswehack", "immunefi",
        "hackenproof", "github-advisory",
    }
    for pid, spec in PLATFORMS.items():
        data = spec.to_dict()
        assert data["id"] == pid and data["name"]
        assert data["expected_fields"] and data["notes"]
        assert len(data["sections"]) == len(BACKBONE)
        assert set(data["severity_labels"]) == set(mod.SEVERITY_LEVELS)
        json.dumps(data)


def test_platform_name_normalisation_and_aliases():
    report = clean_report()
    assert render(report, "HackerOne") == render(report, "hackerone")
    assert render(report, "github") == render(report, "github-advisory")
    assert render(report, "github_advisory") == render(report, "github-advisory")
    assert render(report, fmt="MD") == render(report, fmt="markdown")


@pytest.mark.parametrize("platform", ["", "nope", "hackerone; rm -rf", None, 7])
def test_unknown_platform_is_a_value_error(platform):
    with pytest.raises(ValueError):
        render(clean_report(), platform)


def test_unknown_format_is_a_value_error():
    with pytest.raises(ValueError):
        render(clean_report(), fmt="html")
    with pytest.raises(ValueError):
        render_all(clean_report(), fmt="pdf")


@pytest.mark.parametrize("bad", [None, {}, "report", 3])
def test_non_report_input_is_a_type_error(bad):
    with pytest.raises(TypeError):
        render(bad)
    with pytest.raises(TypeError):
        quality_score(bad)
    with pytest.raises(TypeError):
        title_suggestions(bad)


def test_render_all_matches_single_renders():
    report = full_report()
    everything = render_all(report)
    assert tuple(everything) == PLATFORM_IDS
    for platform, text in everything.items():
        assert text == render(report, platform)
    plain = render_all(report, fmt="plain")
    assert plain["bugcrowd"] == render(report, "bugcrowd", fmt="plain")


def test_rendering_is_deterministic():
    assert render_all(full_report()) == render_all(full_report())


# --------------------------------------------------------------------------- content


def test_components_show_file_function_and_line_numbers():
    out = render(full_report())
    assert "- endpoint `GET /api/v2/invoices/{id}`, parameter `id`" in out
    assert "- file `billing/views.py`, function `InvoiceView.get`, lines `88-104`" in out


def test_component_objects_and_free_text_are_accepted():
    report = clean_report(affected_components=[
        AffectedComponent(file="a.py", lines="7"), "the export worker"])
    out = render(report)
    assert "- file `a.py`, lines `7`" in out
    assert "- the export worker" in out


def test_steps_are_numbered_and_carry_environment_and_accounts():
    out = render(clean_report())
    section = out.split("## Steps to reproduce")[1].split("## Affected")[0]
    assert "**Environment:** Firefox 133 through an intercepting proxy" in section
    assert "**Test accounts:** user A and user B" in section
    assert "\n1. Log in as user A" in section
    assert "\n3. Observe the 200 response" in section


def test_cvss_score_is_computed_from_vector_when_absent():
    out = render(clean_report(
        cvss_score=None, severity="critical",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
    assert "CVSS 9.8 (computed from the vector)" in out


@pytest.mark.parametrize("vector,score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", 8.1),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0.0),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
])
def test_cvss_cross_check_matches_known_scores(vector, score):
    assert mod._cvss3_base(vector) == score


def test_reference_urls_become_autolinks_and_text_is_escaped():
    out = render(clean_report(references=[
        "https://owasp.org/API-Security/", "OWASP [API1](http://evil.example) note"]))
    assert "- <https://owasp.org/API-Security/>" in out
    assert "- OWASP \\[API1\\](http://evil.example) note" in out


def test_evidence_item_objects_are_accepted():
    out = render(clean_report(evidence=[
        EvidenceItem(label="Probe", request="GET /health HTTP/1.1", response="HTTP/1.1 200 OK")]))
    assert "### Evidence 1: Probe" in out
    assert "```http\nGET /health HTTP/1.1\n```" in out


# --------------------------------------------------------------------------- redaction


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize("platform", PLATFORM_IDS)
def test_no_raw_secret_in_any_rendered_draft(platform, fmt):
    out = render(full_report(), platform, fmt=fmt)
    for secret in ALL_SECRETS:
        assert secret not in out


def test_no_raw_secret_in_checks_scores_or_titles():
    report = full_report(attacker_capabilities=[f"I can replay the token {JWT} as the victim."])
    blob = json.dumps([report.validate(), [i.to_dict() for i in report.issues()],
                       quality_score(report), title_suggestions(report)])
    for secret in ALL_SECRETS:
        assert secret not in blob


def test_authorization_keeps_scheme_and_masks_value():
    text, labels = redact_evidence(f"GET / HTTP/1.1\nAuthorization: Bearer {JWT}\n")
    assert f"Authorization: Bearer {REDACTED}" in text
    assert JWT not in text
    assert labels == ["Authorization header"]


def test_authorization_without_known_scheme_is_fully_masked():
    text, _labels = redact_evidence(f"Authorization: {BEARER_OPAQUE} extra\n")
    assert text.strip() == f"Authorization: {REDACTED}"


def test_cookie_names_survive_values_do_not():
    text, labels = redact_evidence(f"Cookie: session={COOKIE_VALUE}; theme=dark\n")
    assert text.strip() == f"Cookie: session={REDACTED}; theme={REDACTED}"
    assert labels == ["Cookie header"]


def test_set_cookie_keeps_attributes_for_flag_findings():
    text, labels = redact_evidence(
        f"Set-Cookie: sid={SETCOOKIE_VALUE}; Path=/; HttpOnly; SameSite=Lax; Evil={COOKIE_VALUE}\n")
    assert text.strip() == f"Set-Cookie: sid={REDACTED}; Path=/; HttpOnly; SameSite=Lax; {REDACTED}"
    assert labels == ["Set-Cookie header"]


@pytest.mark.parametrize("header", [
    "X-Api-Key", "x-auth-token", "X-CSRF-Token", "X-Amz-Security-Token", "Api-Key",
    "X-Upstream-Secret", "Private-Token",
])
def test_api_key_style_headers_are_masked(header):
    text, labels = redact_evidence(f"POST /x HTTP/1.1\n{header}: {API_KEY_HEADER}\nHost: h\n")
    assert API_KEY_HEADER not in text
    assert f"{header}: {REDACTED}" in text
    assert "Host: h" in text
    assert len(labels) == 1 and labels[0].endswith(" header")


@pytest.mark.parametrize("name", [
    "access_token", "token", "api_key", "apikey", "client_secret", "password", "sig",
    "X-Amz-Signature", "sessionid", "id_token",
])
def test_tokens_in_urls_are_masked(name):
    text, labels = redact_evidence(f"GET /cb?{name}={URL_TOKEN}&page=2 HTTP/1.1\n")
    assert URL_TOKEN not in text
    assert f"{name}={REDACTED}&page=2" in text
    assert labels == [f'parameter "{name}"']


def test_jwt_shaped_strings_are_masked_anywhere():
    text, labels = redact_evidence(f'{{"note":"value {JWT} end"}}')
    assert JWT not in text and JWT.split(".")[1] not in text
    assert "redacted" in text
    assert labels == ["JWT-shaped string"]


def test_json_secret_fields_are_masked_but_benign_fields_kept():
    body = (f'{{"token_type":"Bearer","access_token":"{URL_TOKEN}","expires_in":3600,'
            f'"password":"{JSON_PASSWORD}","pin": 4321,"user":"bob"}}')
    text, labels = redact_evidence(body)
    assert URL_TOKEN not in text and JSON_PASSWORD not in text and "4321" not in text
    assert '"token_type":"Bearer"' in text and '"expires_in":3600' in text and '"user":"bob"' in text
    assert labels == ['JSON field "access_token"', 'JSON field "password"', 'JSON field "pin"']


def test_known_key_shapes_are_masked():
    body = " ".join([AWS_KEY, GITHUB_TOKEN, SLACK_TOKEN, GOOGLE_KEY, STRIPE_KEY])
    text, labels = redact_evidence(body)
    for secret in (AWS_KEY, GITHUB_TOKEN, SLACK_TOKEN, GOOGLE_KEY, STRIPE_KEY):
        assert secret not in text
    assert labels == [
        "AWS access key id", "GitHub token", "Google API key", "Slack token", "Stripe-style key"]


def test_url_userinfo_is_masked_and_ports_are_not_mistaken_for_it():
    text, labels = redact_evidence(
        f"postgres://svc:{USERINFO_PASSWORD}@db.internal:5432/app https://example.com:8443/a@b")
    assert USERINFO_PASSWORD not in text
    assert f"postgres://{REDACTED}@db.internal:5432/app" in text
    assert "https://example.com:8443/a@b" in text
    assert labels == ["URL credentials"]


def test_private_key_block_is_masked_even_when_unterminated():
    text, labels = redact_evidence("before\n" + PEM_BLOCK + "\nafter")
    assert PEM_BODY not in text and "before" in text and "after" in text
    assert labels == ["private key block"]
    cut, _ = redact_evidence("x\n-----BEGIN EC " + "PRIVATE KEY-----\n" + PEM_BODY)
    assert PEM_BODY not in cut


def test_html_hidden_fields_are_masked():
    text, labels = redact_evidence(
        f'<input type="hidden" name="csrf_token" value="{CSRF_VALUE}"><input name="q" value="shoes">')
    assert CSRF_VALUE not in text and 'value="shoes"' in text
    assert labels == ['HTML field "csrf_token"']


def test_quoted_assignments_and_escaped_strings_are_masked():
    text, labels = redact_evidence(
        f'export API_TOKEN="{URL_TOKEN}" mode=\'fast\'\n'
        f'{{"query":"mutation {{ login(password: \\"{JSON_PASSWORD}\\", user: \\"bob\\") }}"}}\n')
    assert URL_TOKEN not in text and JSON_PASSWORD not in text
    assert "mode='fast'" in text and 'user: \\"bob\\"' in text
    assert labels == ['field "password"', 'parameter "API_TOKEN"']


def test_token_inside_a_quoted_attribute_is_still_found():
    text, labels = redact_evidence(f'<a href="/cb?token={URL_TOKEN}&x=1">go</a>')
    assert text == f'<a href="/cb?token={REDACTED}&x=1">go</a>'
    assert labels == ['parameter "token"']


def test_curl_user_option_is_masked():
    text, labels = redact_evidence(f"curl -u alice:{USERINFO_PASSWORD} https://h.example/x -u nocolon")
    assert text == f"curl -u {REDACTED} https://h.example/x -u nocolon"
    assert labels == ["curl user credentials"]


def test_http_message_pasted_into_a_step_gets_header_handling():
    step = "Send this request:\nPOST /api/login HTTP/1.1\nHost: h.example\nX-Upstream-Secret: plainwordvalue\n"
    report = clean_report(steps_to_reproduce=["Log in as the first test user.", step])
    out = render(report)
    assert "plainwordvalue" not in out
    assert "X-Upstream-Secret: \\[REDACTED\\]" in out
    assert "text.secrets" in {i.code for i in report.issues()}


def test_redaction_labels_carry_counts_and_stay_sorted():
    text, labels = redact_evidence(f"a {JWT} b {JWT}\nCookie: a=1\nCookie: b=2\n")
    assert labels == ["Cookie header (x2)", "JWT-shaped string (x2)"]
    assert JWT not in text


def test_redaction_is_idempotent():
    once, _ = redact_evidence(REQUEST + "\n" + RESPONSE)
    twice, labels = redact_evidence(once)
    assert twice == once
    assert labels == []


def test_control_characters_cannot_split_a_header_name():
    text, _ = redact_evidence(f"Author\x00ization: Bearer {BEARER_OPAQUE}\n")
    assert BEARER_OPAQUE not in text


def test_ordinary_prose_is_not_mangled():
    prose = ("The basic read/write access and token validation use Bearer authentication. "
             "Password: must be at least 8 characters.")
    report = clean_report(summary=prose)
    assert prose in render(report, fmt="plain")
    assert not [i for i in report.issues() if i.code == "text.secrets"]


def test_evidence_section_lists_what_was_redacted():
    out = render(full_report())
    note = [line for line in out.split("\n") if line.startswith("_Redacted before rendering:")]
    assert len(note) == 1
    for label in ("Authorization header", "Cookie header", "Set-Cookie header",
                  "X-Api-Key header", "JWT-shaped string", 'parameter "access_token"'):
        assert label in note[0]


def test_evidence_without_matches_says_so():
    out = render(clean_report())
    assert "_Redaction: no credential pattern matched; check this evidence by eye" in out
    assert "> - Redacted: nothing matched the redaction patterns." in out


def test_secrets_in_steps_and_notes_are_masked_and_reported_in_the_notice():
    out = render(full_report())
    assert 'curl -H "Authorization: Bearer \\[REDACTED\\]"' in out
    assert "password: \\[REDACTED\\]" in out
    banner = out.split("\n\n")[0]
    assert "steps to reproduce (Authorization header)" in banner
    assert 'test account notes (field "password")' in banner


def test_redactor_from_reporting_decides_core_header_names():
    seen = []

    class Spy(mod.Redactor):
        def redact_headers(self, headers):
            seen.extend(headers)
            return super().redact_headers(headers)

    original = mod._BASE_REDACTOR
    mod._is_sensitive_header.cache_clear()
    mod._BASE_REDACTOR = Spy()
    try:
        text, _ = redact_evidence("X-Api-Key: abcdefgh12345678\n")
    finally:
        mod._BASE_REDACTOR = original
        mod._is_sensitive_header.cache_clear()
    assert seen == ["x-api-key"]
    assert text.strip() == f"X-Api-Key: {REDACTED}"


# --------------------------------------------------------------------------- Markdown safety

HOSTILE_LINES = (
    "first line\n# Injected heading\n## Impact\n- injected item\n+ plus\n1. numbered\n"
    "> quote\n===\n---\n***\n___\n```\n~~~\n    indented code\n| a | b |\n|---|---|\n"
    "[click](http://evil.example) ![img](http://evil.example/p.png) <script>alert(1)</script> "
    "<http://evil.example> [ref]: http://evil.example\n&#35; entity"
)


def hostile_report() -> ReportInput:
    return ReportInput(
        title="Title\n## Fake section\n[x](http://evil.example)",
        summary=HOSTILE_LINES,
        asset="https://app.example.com/`\n## Fake",
        weakness="IDOR\n# Fake",
        severity="high",
        steps_to_reproduce=[HOSTILE_LINES, "second\n\n## Remediation\n\nthird"],
        affected_components=[{"file": "a`b``c.py\n## X", "function": "f()", "lines": "1\n# Y",
                              "note": HOSTILE_LINES}],
        attacker_capabilities=[HOSTILE_LINES],
        impact=HOSTILE_LINES,
        remediation=[HOSTILE_LINES],
        evidence=[{
            "label": "Label\n## Fake [x](http://evil.example)",
            "note": HOSTILE_LINES,
            "request": "GET / HTTP/1.1\n```\n## Impact\n~~~\n````\n# heading in body\n",
            "response": "HTTP/1.1 200 OK\n\n```\n</code>\n## References\n",
        }],
        references=[HOSTILE_LINES, "javascript:alert(1)", "https://ok.example/a b"],
        researcher_handle="me\n# Fake",
        program_name="prog\n# Fake",
        test_account_notes=HOSTILE_LINES,
        environment_notes=HOSTILE_LINES,
        platform_fields={"vrt_category": HOSTILE_LINES, "funds_at_risk": HOSTILE_LINES,
                         "poc_test": "```\n## Impact\n~~~\n", "payload": HOSTILE_LINES,
                         "ecosystem": HOSTILE_LINES},
    )


@pytest.mark.parametrize("platform", PLATFORM_IDS)
def test_user_fields_cannot_add_or_change_headings(platform):
    out = render(hostile_report(), platform)
    expected = expected_md_headings(
        "Title ## Fake section \\[x\\](http://evil.example)", platform,
        ["Label ## Fake \\[x\\](http://evil.example)"])
    assert md_headings(out) == expected


@pytest.mark.parametrize("platform", PLATFORM_IDS)
def test_user_fields_cannot_inject_links_images_or_html(platform):
    lines, closed = md_structure(render(hostile_report(), platform))
    assert closed
    text = "\n".join(line for kind, line in lines if kind == "text")
    assert not re.search(r"(?<!\\)\]\(", text)          # no live [text](target)
    assert not re.search(r"(?<!\\)\]:", text)           # no link reference definition
    assert "<" not in text                              # no raw HTML or autolink
    assert "&lt;script&gt;" in text
    assert "&amp;#35; entity" in text


def test_block_level_markers_are_escaped_at_line_start():
    section = render(hostile_report()).split("\n## Impact\n")[1].split("\n## Remediation")[0]
    lines = [line for line in section.split("\n") if line]
    assert "\\# Injected heading" in lines
    assert "\\- injected item" in lines
    assert "\\+ plus" in lines
    assert "1\\. numbered" in lines
    assert "&gt; quote" in lines
    assert "\\===" in lines and "\\---" in lines
    assert "\\*\\*\\*" in lines and "\\_\\_\\_" in lines
    assert "\\`\\`\\`" in lines and "\\~\\~\\~" in lines
    assert "indented code" in lines                     # leading indentation removed
    assert not [line for line in lines if line.startswith((" ", "\t", "|", "#", ">"))]


def test_evidence_body_cannot_break_its_fence():
    out = render(hostile_report())
    lines, closed = md_structure(out)
    assert closed
    code = [line for kind, line in lines if kind == "code"]
    for expected in ("```", "## Impact", "~~~", "````", "# heading in body", "</code>",
                     "## References"):
        assert expected in code
    # The real References heading is outside every fence, after the evidence.
    text_lines = [line for kind, line in lines if kind == "text"]
    assert text_lines.count("## References") == 1


def test_fence_choice_avoids_runs_in_the_body():
    assert mod._fence_for("plain body") == "```"
    assert mod._fence_for("has ``` inside") == "~~~"
    assert mod._fence_for("has ``` and ~~~ inside") == "````"
    assert mod._fence_for("has `````` and ~~~~ inside") == "```````"


def test_code_spans_for_values_cannot_be_closed_by_backticks():
    out = render(hostile_report())
    assert "file ``` a`b``c.py ## X ```, function `f()`, lines `1 # Y`" in out


def test_researcher_inline_code_is_kept_and_underscores_stay_readable():
    out = render(clean_report(
        summary="Send `GET /api/users?id=1` and read the access_token field; _note_ *bold*."))
    assert "Send `GET /api/users?id=1` and read the access_token field; \\_note\\_ \\*bold\\*." in out


def test_unbalanced_backticks_are_escaped_not_left_open():
    out = render(clean_report(summary="broken ` span and ``` fence start"))
    assert "broken \\` span and \\`\\`\\` fence start" in out


def test_control_and_bidi_characters_are_removed():
    out = render(clean_report(
        title="Read invoices\u202e via \x1b[31mIDOR\x00 in the\u200b billing API endpoint"))
    for char in ("\u202e", "\x1b", "\x00", "\u200b"):
        assert char not in out
    assert "# Read invoices via \\[31mIDOR in the billing API endpoint" in out


@pytest.mark.parametrize("platform", PLATFORM_IDS)
def test_plain_format_user_content_cannot_pose_as_a_section(platform):
    report = hostile_report()
    report.summary = "ok\n== Impact ==\n-- Evidence 9 --"
    report.impact = "== References =="
    out = render(report, platform, fmt="plain")
    spec = PLATFORMS[platform]
    expected = []
    extras = {}
    for after, _key, title, _kind in spec.extra_sections:
        extras.setdefault(after, []).append(title)
    for key in BACKBONE:
        expected.append(f"== {spec.title_for(key)} ==")
        expected += [f"== {title} ==" for title in extras.get(key, [])]
    assert [line for line in out.split("\n") if line.startswith("==")] == expected
    assert len([line for line in out.split("\n") if line.startswith("-- ")]) == 1
    assert "  == Impact ==" in out


def test_plain_format_has_no_markdown_escapes_and_quotes_evidence():
    out = render(full_report(), fmt="plain")
    assert "\\[" not in out and "&lt;" not in out
    assert f"    | Authorization: Bearer {REDACTED}" in out
    assert "Title: IDOR in GET /api/v2/invoices/{id} allows" in out


# --------------------------------------------------------------------------- caps


def test_long_evidence_is_capped_with_a_note():
    body = "HTTP/1.1 200 OK\n\n" + "\n".join(f"row {i} " + "x" * 60 for i in range(2000))
    out = render(clean_report(evidence=[{"label": "big", "response": body}]))
    block = out.split("```http\n")[1].split("\n```")[0]
    assert len(block) <= mod.MAX_EVIDENCE_CHARS + 40
    assert len(block.split("\n")) <= mod.MAX_EVIDENCE_LINES
    assert re.search(r"_Response truncated for length: showing \d+ of %d characters\._" % len(body), out)


def test_very_long_evidence_line_is_cut():
    out = render(clean_report(evidence=[{"label": "one line", "response": "A" * 50_000}]))
    block = out.split("```http\n")[1].split("\n```")[0]
    assert block.startswith("A" * mod.MAX_EVIDENCE_LINE_CHARS + " [line truncated]")
    assert "showing" in out and "of 50000 characters" in out


def test_secret_beyond_the_shown_window_is_never_rendered():
    body = "HTTP/1.1 200 OK\n" + "filler line\n" * 5000 + f"Authorization: Bearer {JWT}\n"
    out = render(clean_report(evidence=[{"label": "tail", "response": body}]))
    assert JWT not in out and JWT.split(".")[2] not in out


def test_excess_evidence_items_are_dropped_and_reported():
    items = [{"label": f"e{i}", "request": "GET / HTTP/1.1"} for i in range(mod.MAX_EVIDENCE_ITEMS + 3)]
    report = clean_report(evidence=items)
    out = render(report)
    assert out.count("### Evidence ") == mod.MAX_EVIDENCE_ITEMS
    assert "_3 further evidence item(s) were not rendered._" in out
    assert [i for i in report.issues() if i.code == "input.truncated" and i.field == "evidence"]


def test_excess_list_items_are_bounded():
    report = clean_report(steps_to_reproduce=[f"GET /item/{i}" for i in range(500)])
    out = render(report)
    assert f"\n{mod.MAX_LIST_ITEMS}. GET /item/{mod.MAX_LIST_ITEMS - 1}" in out
    assert f"\n{mod.MAX_LIST_ITEMS + 1}. " not in out
    assert any("steps_to_reproduce" in line and "will not be rendered" in line
               for line in report.validate())


# --------------------------------------------------------------------------- validate


def test_complete_clean_report_has_no_issues():
    assert clean_report().validate() == []


def test_empty_report_lists_everything_missing():
    issues = ReportInput().issues()
    missing = {i.field for i in issues if i.level == "missing"}
    assert missing == {
        "title", "summary", "asset", "weakness", "severity", "steps_to_reproduce",
        "affected_components", "attacker_capabilities", "impact", "remediation", "evidence",
    }


def test_validate_lines_follow_the_documented_shape():
    report = ReportInput(title="XSS")
    lines = report.validate()
    assert lines and all(re.match(r"(missing|weak): [a-z_]+: \S", line) for line in lines)
    assert lines == [str(issue) for issue in report.issues()]
    issue = report.issues()[0]
    assert isinstance(issue, ValidationIssue)
    assert set(issue.to_dict()) == {"level", "field", "code", "message"}


@pytest.mark.parametrize("title", [
    "XSS", "Stored XSS", "SQL Injection vulnerability", "IDOR", "Broken Access Control issue",
    "Reflected Cross-Site Scripting (XSS)", "Critical RCE found", "Reentrancy",
])
def test_title_that_only_names_a_bug_class_is_weak(title):
    codes = {i.code for i in clean_report(title=title).issues()}
    assert "title.bug_class_only" in codes


@pytest.mark.parametrize("title", [
    "Stored XSS in the profile bio field allows any user to run script in an admin session",
    "Reentrancy in Vault.withdraw() lets a depositor drain pooled ETH",
    "IDOR in /api/orders/{id} exposes other customers' orders",
])
def test_specific_titles_are_not_flagged(title):
    codes = {i.code for i in clean_report(title=title).issues()}
    assert not codes & {"title.bug_class_only", "title.short", "title.missing"}


@pytest.mark.parametrize("impact", ["Bad.", "Data leak", "Attacker wins everything"])
def test_impact_shorter_than_a_sentence_is_weak(impact):
    assert "impact.short" in {i.code for i in clean_report(impact=impact).issues()}


def test_summary_shorter_than_a_sentence_is_weak():
    assert "summary.short" in {i.code for i in clean_report(summary="IDOR here").issues()}


def test_steps_without_a_concrete_request_are_weak():
    report = clean_report(steps_to_reproduce=[
        "Log in to the application as a normal user(s).",
        "Go to the invoices page and change the number.",
        "See that it works and/or fails.",
    ])
    assert "steps.no_concrete_request" in {i.code for i in report.issues()}


@pytest.mark.parametrize("step", [
    "Send GET /api/v2/invoices/5001 as user A.",
    "Open https://app.example.com/invoices/5001 in the second browser.",
    "Run curl -s -X POST with the body below.",
    "Request `invoices(first: 5)` through the GraphQL endpoint.",
    "Call withdraw(1 ether) from the attacker contract.",
    "Run forge test --match-test testDrain against a local fork.",
    "Fetch /etc/app/config.yml through the download parameter.",
])
def test_concrete_requests_commands_and_calls_are_recognised(step):
    report = clean_report(steps_to_reproduce=["Log in as the first test user.", step])
    assert "steps.no_concrete_request" not in {i.code for i in report.issues()}


def test_single_step_is_weak():
    report = clean_report(steps_to_reproduce="Send GET /api/v2/invoices/5001 as user A.")
    assert "steps.single" in {i.code for i in report.issues()}


def test_secrets_in_evidence_are_reported_without_the_secret():
    report = full_report()
    found = [i for i in report.issues() if i.code == "evidence.secrets"]
    assert [i.field for i in found] == ["evidence", "evidence"]
    assert "secrets detected in evidence 1 request (Authorization header" in found[0].message
    assert all(secret not in i.message for i in found for secret in ALL_SECRETS)
    other = [i for i in report.issues() if i.code == "text.secrets"]
    assert {i.field for i in other} == {"steps_to_reproduce", "test_account_notes"}


@pytest.mark.parametrize("overrides,code", [
    ({"cvss_vector": "CVSS:3.1/AV:X/AC:L"}, "cvss.vector_invalid"),
    ({"cvss_vector": "AV:N/AC:L/PR:N"}, "cvss.vector_invalid"),
    ({"cvss_score": 11}, "cvss.score_invalid"),
    ({"cvss_score": "high"}, "cvss.score_invalid"),
    ({"cvss_score": float("nan")}, "cvss.score_invalid"),
    ({"cvss_score": 9.8}, "cvss.score_mismatch"),
    ({"severity": "critical"}, "cvss.severity_mismatch"),
    ({"severity": "catastrophic"}, "severity.unknown"),
    ({"cwe_id": "seventy-nine"}, "cwe.invalid"),
    ({"cwe_id": 0}, "cwe.invalid"),
    ({"remediation": ["Sanitize input.", "Fix it"]}, "remediation.generic"),
    ({"affected_components": ["the backend"]}, "components.vague"),
    ({"affected_components": [{"file": "app.py"}]}, "components.imprecise"),
    ({"evidence": [{"label": "empty"}]}, "evidence.empty_item"),
    ({"title": "T" * 200 + " allows reading other users data"}, "title.long"),
])
def test_weak_fields_get_specific_codes(overrides, code):
    assert code in {i.code for i in clean_report(**overrides).issues()}


def test_cvss4_vector_is_accepted_without_a_computed_score():
    report = clean_report(
        cvss_score=None,
        cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N")
    assert not [i for i in report.issues() if i.code.startswith("cvss.")]
    assert "computed from the vector" not in render(report)


@pytest.mark.parametrize("value,expected", [
    ("CWE-79", 79), ("cwe 639", 639), (89, 89), ("352", 352), (None, None), ("", None),
])
def test_cwe_forms_are_normalised(value, expected):
    report = clean_report(cwe_id=value)
    assert "cwe.invalid" not in {i.code for i in report.issues()}
    assert (f"(CWE-{expected})" in render(report)) is (expected is not None)


# --------------------------------------------------------------------------- quality score


def test_quality_score_shape_and_bounds():
    result = quality_score(clean_report())
    assert set(result) == {"score", "max_score", "rating", "criteria", "issues"}
    assert result["max_score"] == 100 == sum(c["max"] for c in result["criteria"])
    assert result["score"] == sum(c["score"] for c in result["criteria"])
    assert all(0 <= c["score"] <= c["max"] and c["notes"] for c in result["criteria"])
    assert result["score"] == 100 and result["rating"] == "ready for review"
    json.dumps(result)


def test_quality_score_of_empty_report_is_zero():
    result = quality_score(ReportInput())
    assert result["score"] == 0 and result["rating"] == "incomplete"
    assert result["issues"] == ReportInput().validate()


def test_quality_score_drops_when_fields_weaken():
    best = quality_score(clean_report())["score"]
    no_steps = quality_score(clean_report(steps_to_reproduce=[]))["score"]
    vague = quality_score(clean_report(title="XSS", impact="Bad."))["score"]
    assert no_steps == best - 20
    assert vague < best
    by_id = {c["id"]: c for c in quality_score(clean_report(title="XSS"))["criteria"]}
    assert by_id["title"]["score"] <= 3 and "only names a bug class" in by_id["title"]["notes"]


def test_quality_score_notes_secrets_without_penalty():
    by_id = {c["id"]: c for c in quality_score(full_report())["criteria"]}
    assert by_id["evidence"]["score"] == 10
    assert any("credential-like" in note for note in by_id["evidence"]["notes"])


def test_quality_score_is_deterministic():
    assert quality_score(full_report()) == quality_score(full_report())


# --------------------------------------------------------------------------- title suggestions

TITLE_PATTERN = re.compile(r"^.+ in .+ allows (an?|the) .+ to .+$")


def test_title_suggestions_follow_the_pattern():
    titles = title_suggestions(clean_report())
    assert titles and len(titles) <= mod.MAX_TITLE_SUGGESTIONS
    assert all(TITLE_PATTERN.match(title) and "\n" not in title for title in titles)
    assert titles[0] == (
        "Insecure direct object reference in the id parameter of GET /api/v2/invoices/{id} "
        "allows an authenticated low-privileged user to read any customer's invoice, "
        "including name, address and amounts"
    )
    assert len(set(titles)) == len(titles)


@pytest.mark.parametrize("privileges,actor", [
    ("N", "an unauthenticated attacker"),
    ("L", "an authenticated low-privileged user"),
    ("H", "a high-privileged user"),
])
def test_title_actor_follows_cvss_privileges(privileges, actor):
    vector = f"CVSS:3.1/AV:N/AC:L/PR:{privileges}/UI:N/S:U/C:H/I:N/A:N"
    titles = title_suggestions(clean_report(cvss_vector=vector, cvss_score=None))
    assert all(f" allows {actor} to " in title for title in titles)


def test_title_suggestions_use_placeholders_instead_of_inventing():
    assert title_suggestions(ReportInput()) == [
        "<weakness> in <component> allows an attacker to <impact>"]
    partial = title_suggestions(ReportInput(cwe_id=79, asset="app.example.com"))
    assert partial == ["CWE-79 in app.example.com allows an attacker to <impact>"]


def test_title_suggestions_strip_capability_lead_ins():
    report = clean_report(attacker_capabilities=[
        "As an attacker, I can delete any project.", "An attacker could Reset any password",
        "to read private messages;"])
    endings = [title.split(" to ", 1)[1] for title in title_suggestions(report)[::2]]
    assert endings == ["delete any project", "reset any password", "read private messages"]


def test_title_suggestions_never_carry_secrets():
    report = clean_report(
        affected_components=[{"endpoint": f"GET /cb?access_token={URL_TOKEN}"}],
        attacker_capabilities=[f"I can reuse {JWT} to act as the victim."])
    blob = "\n".join(title_suggestions(report))
    assert URL_TOKEN not in blob and JWT not in blob and REDACTED in blob


# --------------------------------------------------------------------------- input model


def test_from_dict_ignores_unknown_keys_and_rejects_non_dicts():
    report = ReportInput.from_dict({"title": "T", "unknown": 1, "steps_to_reproduce": ["a"]})
    assert report.title == "T" and report.steps_to_reproduce == ["a"]
    for bad in (None, [], "x"):
        with pytest.raises(TypeError):
            ReportInput.from_dict(bad)


def test_to_dict_round_trips_through_json():
    report = full_report()
    data = json.loads(json.dumps(report.to_dict()))
    again = ReportInput.from_dict(data)
    assert render(again) == render(report)
    assert data["cwe_id"] == 639 and data["affected_components"][1]["lines"] == "88-104"


@pytest.mark.parametrize("junk", [
    None, 0, 3.5, True, b"bytes \xff\xfe", {"nested": {"a": [1, 2]}}, [[1, [2]], None, {}],
    object(), ("tuple",), "", "\x00\x01\x02", "\ud800 lone surrogate",
])
def test_hostile_field_types_never_crash(junk):
    names = ReportInput.__dataclass_fields__
    report = ReportInput(**{name: junk for name in names})
    for platform in PLATFORM_IDS:
        for fmt in FORMATS:
            out = render(report, platform, fmt=fmt)
            assert DRAFT_MARKER in out.split("\n")[0]
            out.encode("utf-8")
    assert isinstance(report.validate(), list)
    assert 0 <= quality_score(report)["score"] <= 100
    assert isinstance(title_suggestions(report), list)
    json.dumps(report.to_dict())


def test_object_whose_str_raises_is_treated_as_empty():
    class Boom:
        def __str__(self):
            raise RuntimeError("no")

    report = clean_report(summary=Boom(), steps_to_reproduce=[Boom(), "Send GET /api/x now."])
    out = render(report)
    assert "## Summary\n\n_TODO:" in out
    assert "1. Send GET /api/x now." in out


def test_platform_field_keys_that_cannot_be_printed_do_not_crash():
    class Boom:
        def __str__(self):
            raise RuntimeError("no")

    report = clean_report(platform_fields={Boom(): "x", "vrt_category": "Server Security", 5: "n"})
    assert "- **VRT category:** Server Security" in render(report, "bugcrowd")
    json.dumps(report.to_dict())


def test_draft_notice_reminds_about_safe_remediation():
    for fmt in FORMATS:
        head = render(clean_report(), fmt=fmt).split("\n\n")[0]
        assert "fixes the root cause without breaking intended behaviour or opening a new hole" in head


def test_one_megabyte_of_hostile_input_renders_quickly():
    chunk = ("eyJ" * 40 + " Bearer " + '"a":"' + "name=a token: ://a:b " + "`~#<[" + "a=" * 20
             + "<input " + "-----BEGIN " + "/a(" + "\n")
    blob = chunk * (1_000_000 // len(chunk) + 1)
    assert len(blob) >= 1_000_000
    report = ReportInput(
        title=blob, summary=blob, asset=blob, weakness=blob, impact=blob,
        steps_to_reproduce=[blob] * 3, attacker_capabilities=[blob], remediation=[blob],
        affected_components=[{"file": blob, "endpoint": blob}], references=[blob],
        evidence=[{"label": blob, "request": blob, "response": blob, "note": blob}] * 2,
        platform_fields={"poc_test": blob, "funds_at_risk": blob},
    )
    started = time.perf_counter()
    out = render(report, "immunefi")
    report.validate()
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0
    assert len(out) < 400_000
    assert md_structure(out)[1]


def test_module_imports_nothing_that_can_reach_outside():
    with open(mod.__file__, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "functools", "math", "re", "dataclasses", "typing", "raven"}
    calls = {node.func.id for node in ast.walk(tree)
             if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    assert not calls & {"eval", "exec", "open", "__import__", "compile"}


def test_public_names_are_exported():
    for name in mod.__all__:
        assert hasattr(mod, name)
    assert {"ReportInput", "render", "render_all", "quality_score", "title_suggestions",
            "PLATFORMS"} <= set(mod.__all__)
