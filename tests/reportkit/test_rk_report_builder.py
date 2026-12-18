"""Tests for raven.reportkit.report_builder."""
from __future__ import annotations

import ast

import pytest

from raven.reportkit import report_builder as rb
from raven.reportkit.foundry_poc import FORBIDDEN_TOKENS, foundry_poc
from raven.reqlab.http_poc import assemble_http_poc

# Credential-shaped values are built from pieces so push protection never trips.
_FAKE_KEY = "sk_" "live_" + "a" * 28
_FAKE_BEARER = "ey" + "J" + "b" * 60
_FAKE_COOKIE = "s" * 48

# Wording the tool must never add as its own verdict.
_HYPE = ("vulnerable", "exploitable", "0-day", "weaponise", "weaponize",
         "guaranteed", "catastrophic")


def _web_finding(**over):
    data = {
        "finding_class": "idor-bola",
        "title": "IDOR in invoice endpoint",
        "summary": "Changing the id returns another user's invoice.",
        "pre_access": "a normal account",
        "asset": "/api/invoice/{id}",
        "identifier_sequential": True,
        "ownership_checked": False,
        "observed_effect": "Response contained another user's billing_email.",
        "steps": [
            "Log in as user A",
            "GET /api/invoice/1002 with A's cookie",
            "Observe user B billing_email returned",
        ],
        "affected_functions": [
            {"file": "app/controllers/invoice.py", "symbol": "show",
             "line": 142, "note": "no owner check"},
            {"file": "app/models/invoice.py", "symbol": "find",
             "note": "missing scope filter"},
        ],
    }
    data.update(over)
    return data


def _all_classes():
    return list(rb.supported_classes())


def _no_forbidden(text: str) -> bool:
    return all(token not in text for token in FORBIDDEN_TOKENS)


# --------------------------------------------------------------- module shape

def test_section_order_is_the_required_order():
    assert rb.SECTION_ORDER == (
        "Summary", "Steps to reproduce", "Affected functions",
        "Attacker capability", "Impact", "Remediation",
    )


def test_supported_classes_reexported():
    assert rb.supported_classes() == tuple(sorted(rb.supported_classes()))
    assert "idor-bola" in rb.supported_classes()


def test_forbidden_tokens_reexported():
    assert rb.FORBIDDEN_TOKENS == FORBIDDEN_TOKENS


def test_draft_marker_present():
    assert "NOT SUBMITTED" in rb.DRAFT_MARKER


def test_module_has_no_network_process_or_file_imports():
    tree = ast.parse(open(rb.__file__, encoding="utf-8").read())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
            assert node.module != "urllib.request"
    assert not imported & {
        "socket", "subprocess", "os", "sys", "requests", "http", "urllib",
        "asyncio", "pathlib", "shutil", "pickle",
    }
    calls = {
        n.func.id for n in ast.walk(tree)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
    }
    assert not calls & {"open", "eval", "exec", "__import__", "compile"}


def test_module_docstring_states_offline_and_verified():
    doc = rb.__doc__ or ""
    assert "offline" in doc.lower()
    assert "verified" in doc.lower()


# --------------------------------------------------------------- basic build

def test_build_returns_report_draft():
    d = rb.build_report(_web_finding())
    assert isinstance(d, rb.ReportDraft)
    assert d.finding_class == "idor-bola"


def test_sections_in_exact_order():
    d = rb.build_report(_web_finding())
    assert tuple(s.name for s in d.sections) == rb.SECTION_ORDER


def test_markdown_headings_in_exact_order():
    md = rb.build_report(_web_finding()).to_markdown()
    positions = [md.index("## {}. {}".format(i + 1, name))
                 for i, name in enumerate(rb.SECTION_ORDER)]
    assert positions == sorted(positions)


def test_each_section_heading_numbered():
    md = rb.build_report(_web_finding()).to_markdown()
    for i, name in enumerate(rb.SECTION_ORDER, start=1):
        assert "## {}. {}".format(i, name) in md


def test_markdown_starts_with_title_then_banner():
    md = rb.build_report(_web_finding()).to_markdown()
    assert md.startswith("# IDOR in invoice endpoint")
    assert rb.DRAFT_MARKER in md.split("## 1.")[0]


def test_draft_banner_says_not_submitted_and_not_sent():
    md = rb.build_report(_web_finding()).to_markdown()
    head = md.split("## 1.")[0]
    assert "NOT SUBMITTED" in head
    assert "Nothing here was sent" in head


def test_to_markdown_equals_markdown_attr():
    d = rb.build_report(_web_finding())
    assert d.to_markdown() == d.markdown


def test_markdown_ends_with_single_newline():
    md = rb.build_report(_web_finding()).to_markdown()
    assert md.endswith("\n")
    assert not md.endswith("\n\n")


# --------------------------------------------------------------- summary section

def test_summary_section_contains_summary_text():
    d = rb.build_report(_web_finding())
    body = dict((s.name, s.body) for s in d.sections)["Summary"]
    assert "another user's invoice" in body


def test_summary_section_has_weakness_label():
    body = _section(_web_finding(), "Summary")
    assert "CWE-639" in body


def test_summary_missing_is_to_be_confirmed():
    body = _section(_web_finding(summary=""), "Summary")
    assert rb._TO_BE_CONFIRMED in body.lower()


def test_title_falls_back_to_class_title():
    d = rb.build_report(_web_finding(title=""))
    assert d.title  # non-empty
    assert d.to_markdown().startswith("# ")


# --------------------------------------------------------------- steps section

def test_steps_rendered_numbered():
    body = _section(_web_finding(), "Steps to reproduce")
    assert "1. Log in as user A" in body
    assert "2. GET /api/invoice/1002 with A's cookie" in body
    assert "3. Observe user B billing_email returned" in body


def test_steps_accepts_steps_to_reproduce_alias():
    f = _web_finding()
    del f["steps"]
    f["steps_to_reproduce"] = ["only step"]
    body = _section(f, "Steps to reproduce")
    assert "1. only step" in body


def test_steps_single_string_becomes_one_step():
    body = _section(_web_finding(steps="do the thing"), "Steps to reproduce")
    assert "1. do the thing" in body


def test_steps_missing_is_to_be_confirmed():
    f = _web_finding()
    del f["steps"]
    body = _section(f, "Steps to reproduce")
    assert rb._TO_BE_CONFIRMED in body.lower()


def test_steps_bad_type_raises():
    with pytest.raises(ValueError):
        rb.build_report(_web_finding(steps=123))


def test_steps_capped():
    f = _web_finding(steps=["step %d" % i for i in range(rb.MAX_ITEMS + 50)])
    body = _section(f, "Steps to reproduce")
    assert "{}.".format(rb.MAX_ITEMS) in body
    assert "{}.".format(rb.MAX_ITEMS + 1) not in body


def test_step_item_char_capped():
    # Many short words (not one long token, which redaction would shrink) overflow the cap.
    f = _web_finding(steps=["word " * (rb.MAX_ITEM_CHARS)])
    body = _section(f, "Steps to reproduce")
    assert "[truncated]" in body


# --------------------------------------------------------------- affected functions

def test_affected_function_rendered_file_line_symbol():
    body = _section(_web_finding(), "Affected functions")
    assert "`app/controllers/invoice.py:142` \u2014 show" in body
    assert "no owner check" in body


def test_affected_function_missing_line_to_be_confirmed():
    body = _section(_web_finding(), "Affected functions")
    assert "app/models/invoice.py:to be confirmed" in body


def test_affected_functions_missing_is_to_be_confirmed():
    f = _web_finding()
    del f["affected_functions"]
    body = _section(f, "Affected functions")
    assert rb._TO_BE_CONFIRMED in body.lower()


def test_affected_components_alias_accepted():
    f = _web_finding()
    del f["affected_functions"]
    f["affected_components"] = [{"file": "a.py", "function": "g", "lines": [10, 20]}]
    body = _section(f, "Affected functions")
    assert "`a.py:10-20` \u2014 g" in body


def test_affected_function_endpoint_fallback():
    f = _web_finding(affected_functions=[{"endpoint": "/api/x", "parameter": "id"}])
    body = _section(f, "Affected functions")
    assert "`/api/x`" in body
    assert "parameter: `id`" in body


def test_affected_function_symbol_only_marks_file_tbc():
    f = _web_finding(affected_functions=[{"symbol": "doThing", "line": 9}])
    body = _section(f, "Affected functions")
    assert "to be confirmed (file):9 \u2014 doThing" in body


def test_affected_function_plain_string_becomes_note():
    f = _web_finding(affected_functions=["free text note"])
    body = _section(f, "Affected functions")
    assert "- free text note" in body


def test_affected_function_missing_symbol_marked():
    f = _web_finding(affected_functions=[{"file": "a.py", "line": 3}])
    body = _section(f, "Affected functions")
    assert "symbol" in body.lower()


def test_affected_functions_capped():
    f = _web_finding(affected_functions=[{"file": "f%d.py" % i, "symbol": "s", "line": i}
                                         for i in range(rb.MAX_FUNCTIONS + 10)])
    body = _section(f, "Affected functions")
    assert body.count("- `") <= rb.MAX_FUNCTIONS


def test_affected_function_single_mapping_accepted():
    f = _web_finding(affected_functions={"file": "solo.py", "symbol": "h", "line": 5})
    body = _section(f, "Affected functions")
    assert "`solo.py:5` \u2014 h" in body


def test_affected_functions_bad_type_raises():
    with pytest.raises(ValueError):
        rb.build_report(_web_finding(affected_functions=42))


def test_affected_function_file_path_not_redacted():
    f = _web_finding(affected_functions=[{"file": "src/controllers/UserInvoiceController.py",
                                          "symbol": "show", "line": 10}])
    body = _section(f, "Affected functions")
    assert "src/controllers/UserInvoiceController.py" in body


# --------------------------------------------------------------- attacker capability

def test_attacker_capability_section_is_the_sentence():
    body = _section(_web_finding(), "Attacker capability")
    assert body.startswith("As an attacker")
    assert body.endswith(".")


def test_attacker_capability_uses_pre_access():
    body = _section(_web_finding(pre_access="a read-only support account"),
                    "Attacker capability")
    assert "a read-only support account" in body


# --------------------------------------------------------------- impact

def test_impact_section_parts():
    body = _section(_web_finding(), "Impact")
    assert "Who is affected" in body
    assert "Worst case" in body
    assert "What the finding shows" in body
    assert "Suggested CVSS 3.1" in body


def test_impact_cvss_vector_in_body_and_draft_fields():
    d = rb.build_report(_web_finding())
    body = dict((s.name, s.body) for s in d.sections)["Impact"]
    assert d.cvss_vector in body
    assert d.cvss_vector.startswith("CVSS:3.1/")
    assert d.cvss_severity in ("None", "Low", "Medium", "High", "Critical")


def test_impact_observed_missing_is_to_be_confirmed():
    body = _section(_web_finding(observed_effect=""), "Impact")
    assert rb._TO_BE_CONFIRMED in body.lower()


def test_impact_cvss_not_reimplemented_matches_suggest():
    from raven.reportkit.impact_statement import suggest_cvss
    f = _web_finding()
    assert rb.build_report(f).cvss_vector == suggest_cvss(f).vector


# --------------------------------------------------------------- remediation

def test_remediation_section_numbered_steps():
    body = _section(_web_finding(), "Remediation")
    assert "1. " in body


def test_remediation_has_do_not_line():
    body = _section(_web_finding(), "Remediation")
    assert "Do not" in body


def test_remediation_matches_outline():
    from raven.reportkit.impact_statement import remediation_outline
    f = _web_finding()
    body = _section(f, "Remediation")
    first = remediation_outline(f).steps[0]
    assert first in body


# --------------------------------------------------------------- PoC integration

def _poc_section():
    return assemble_http_poc({
        "class": "idor-bola", "title": "t", "evidence_fields": ["billing_email"],
        "requests": [{"url": "https://x/api/invoice/1002", "method": "GET",
                      "proving": True, "identity": "A"}],
        "attacker_identity": "A", "owner_identity": "B",
    })


def test_pocsection_feeds_steps_section():
    d = rb.build_report(_web_finding(), poc=_poc_section())
    body = dict((s.name, s.body) for s in d.sections)["Steps to reproduce"]
    assert "proof of concept" in body.lower()


def test_pocsection_overrides_finding_steps():
    # The finding's own steps text should not be what is used when a poc is given.
    d = rb.build_report(_web_finding(), poc=_poc_section())
    note_text = " ".join(d.notes)
    assert "proof of concept" in note_text


def test_poc_string_used_as_steps():
    d = rb.build_report(_web_finding(), poc="1. replay request as A\n2. see B data")
    body = dict((s.name, s.body) for s in d.sections)["Steps to reproduce"]
    assert "replay request as A" in body


def test_poc_package_duck_typed_to_markdown():
    class Pkg:
        def to_markdown(self):
            return "# PoC\n## Steps to reproduce\n1. do x"
    d = rb.build_report(_web_finding(), poc=Pkg())
    body = dict((s.name, s.body) for s in d.sections)["Steps to reproduce"]
    assert "do x" in body


def test_poc_headings_demoted():
    class Pkg:
        def to_markdown(self):
            return "# Top\n## Steps to reproduce\nbody"
    d = rb.build_report(_web_finding(), poc=Pkg())
    md = d.to_markdown()
    assert "\n### Steps to reproduce" in md  # demoted, not a new top-level section
    assert "\n## Top" in md


def test_poc_bad_object_raises():
    with pytest.raises(ValueError):
        rb.build_report(_web_finding(), poc=object())


def test_poc_none_uses_finding_steps():
    d = rb.build_report(_web_finding(), poc=None)
    assert any("own 'steps'" in n for n in d.notes)


def test_poc_object_with_text_attr():
    class Thing:
        text = "## Steps to reproduce\n1. captured request"
    d = rb.build_report(_web_finding(), poc=Thing())
    body = dict((s.name, s.body) for s in d.sections)["Steps to reproduce"]
    assert "captured request" in body


# --------------------------------------------------------------- redaction

def test_summary_secret_redacted():
    f = _web_finding(summary="the api_key is " + _FAKE_KEY + " here")
    md = rb.build_report(f).to_markdown()
    assert _FAKE_KEY not in md


def test_bearer_token_redacted_in_summary():
    f = _web_finding(summary="Authorization: Bearer " + _FAKE_BEARER)
    md = rb.build_report(f).to_markdown()
    assert _FAKE_BEARER not in md


def test_cookie_value_redacted_in_step():
    f = _web_finding(steps=["send Cookie: session=" + _FAKE_COOKIE])
    md = rb.build_report(f).to_markdown()
    assert _FAKE_COOKIE not in md


def test_note_secret_redacted():
    f = _web_finding(affected_functions=[{"file": "a.py", "symbol": "s", "line": 1,
                                          "note": "token=" + _FAKE_KEY}])
    md = rb.build_report(f).to_markdown()
    assert _FAKE_KEY not in md


def test_poc_string_secret_redacted():
    d = rb.build_report(_web_finding(), poc="password=" + _FAKE_KEY)
    assert _FAKE_KEY not in d.to_markdown()


# --------------------------------------------------------------- forbidden tokens

def test_no_forbidden_token_in_plain_report():
    md = rb.build_report(_web_finding()).to_markdown()
    assert _no_forbidden(md)


@pytest.mark.parametrize("token", list(FORBIDDEN_TOKENS))
def test_forbidden_token_in_summary_stripped(token):
    md = rb.build_report(_web_finding(summary="try " + token + " now")).to_markdown()
    assert _no_forbidden(md)


@pytest.mark.parametrize("token", list(FORBIDDEN_TOKENS))
def test_forbidden_token_in_poc_string_stripped(token):
    md = rb.build_report(_web_finding(), poc="run " + token).to_markdown()
    assert _no_forbidden(md)


def test_forbidden_token_in_step_stripped():
    md = rb.build_report(_web_finding(steps=["call vm.startBroadcast()"])).to_markdown()
    assert _no_forbidden(md)


def test_foundry_scaffold_poc_has_no_forbidden_token():
    # A foundry scaffold mentions "broadcast" in warning prose but no cheatcode token.
    scaffold = foundry_poc("reentrancy")
    d = rb.build_report({"finding_class": "reentrancy", "summary": "s"}, poc=scaffold)
    assert _no_forbidden(d.to_markdown())


# --------------------------------------------------------------- neutral wording

def test_tool_adds_no_hype_wording():
    md = rb.build_report(_web_finding()).to_markdown().lower()
    # The researcher's own fields are neutral here, so no hype should appear.
    for word in _HYPE:
        assert word not in md


def test_hype_only_from_user_text_not_tool_scaffolding():
    # Even if the researcher writes it, the tool's own scaffolding stays neutral:
    # strip the user summary and nothing hyped remains.
    d = rb.build_report(_web_finding(summary="x"))
    scaffolding = "\n".join(
        s.body for s in d.sections if s.name != "Summary"
    ).lower()
    for word in _HYPE:
        assert word not in scaffolding


# --------------------------------------------------------------- determinism / caps

def test_deterministic_same_input_same_output():
    f = _web_finding()
    assert rb.build_report(f).to_markdown() == rb.build_report(f).to_markdown()


def test_now_rendered_when_given():
    d = rb.build_report(_web_finding(), now="2026-12-18T00:00:00Z")
    assert "2026-12-18T00:00:00Z" in d.to_markdown()
    assert d.generated_at == "2026-12-18T00:00:00Z"


def test_now_absent_omits_timestamp_line():
    d = rb.build_report(_web_finding())
    assert d.generated_at == ""
    assert "Assembled:" not in d.to_markdown()


def test_now_does_not_change_body_sections():
    a = rb.build_report(_web_finding())
    b = rb.build_report(_web_finding(), now="whenever")
    assert [s.body for s in a.sections] == [s.body for s in b.sections]


def test_output_size_capped():
    huge = ["step " + "y" * (rb.MAX_ITEM_CHARS - 10) for _ in range(rb.MAX_ITEMS)]
    d = rb.build_report(_web_finding(steps=huge))
    assert len(d.to_markdown()) <= rb.MAX_OUTPUT_CHARS + 60
    if d.truncated:
        assert "size cap" in d.to_markdown()


def test_scope_recorded_in_notes():
    d = rb.build_report(_web_finding(), scope={"include": ["*.example.com"]})
    assert any("scope" in n.lower() for n in d.notes)


def test_unsafe_control_chars_removed():
    d = rb.build_report(_web_finding(summary="line1\u202eRTL\x00nul"))
    md = d.to_markdown()
    assert "\x00" not in md
    assert "\u202e" not in md


# --------------------------------------------------------------- input validation

def test_non_mapping_finding_raises():
    with pytest.raises(ValueError):
        rb.build_report(["not", "a", "finding"])


def test_missing_class_raises():
    with pytest.raises(ValueError):
        rb.build_report({"summary": "x"})


def test_unknown_class_raises():
    with pytest.raises(ValueError):
        rb.build_report({"finding_class": "sql-injection-not-listed"})


def test_class_alias_accepted():
    d = rb.build_report({"class": "idor-bola", "summary": "s"})
    assert d.finding_class == "idor-bola"


def test_class_case_insensitive():
    d = rb.build_report({"finding_class": "IDOR-BOLA", "summary": "s"})
    assert d.finding_class == "idor-bola"


# --------------------------------------------------------------- to_dict

def test_to_dict_round_trips_sections():
    d = rb.build_report(_web_finding())
    data = d.to_dict()
    assert [s["name"] for s in data["sections"]] == list(rb.SECTION_ORDER)
    assert data["markdown"] == d.to_markdown()
    assert data["finding_class"] == "idor-bola"


def test_to_dict_is_plain_data():
    data = rb.build_report(_web_finding()).to_dict()
    assert isinstance(data, dict)
    assert isinstance(data["sections"], list)
    assert isinstance(data["notes"], list)
    assert isinstance(data["cvss_base_score"], float)


def test_section_to_dict():
    d = rb.build_report(_web_finding())
    sec = d.sections[0].to_dict()
    assert set(sec) == {"name", "body"}


def test_draft_notes_say_not_submitted():
    d = rb.build_report(_web_finding())
    assert any("submit it by hand" in n or "submitted" in n for n in d.notes)


# --------------------------------------------------------------- every class

@pytest.mark.parametrize("cls", _all_classes())
def test_every_class_builds_and_is_safe(cls):
    d = rb.build_report({"finding_class": cls, "summary": "verified by hand"})
    md = d.to_markdown()
    assert tuple(s.name for s in d.sections) == rb.SECTION_ORDER
    assert _no_forbidden(md)
    assert "As an attacker" in dict((s.name, s.body) for s in d.sections)["Attacker capability"]
    assert md.count("## ") >= 6


@pytest.mark.parametrize("cls", _all_classes())
def test_every_class_cvss_vector_valid_shape(cls):
    d = rb.build_report({"finding_class": cls})
    assert d.cvss_vector.startswith("CVSS:3.1/")
    assert 0.0 <= d.cvss_base_score <= 10.0


# --------------------------------------------------------------- helper


def _section(finding, name):
    d = rb.build_report(finding)
    return dict((s.name, s.body) for s in d.sections)[name]
