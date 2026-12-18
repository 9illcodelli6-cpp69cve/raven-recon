"""Tests for raven.reportkit.poc_builder.

poc_builder orchestrates the wave-A PoC pieces (http_poc for web classes,
foundry_poc for smart-contract classes, impact_statement for impact / capability
/ CVSS) into one package from a single hand-verified finding. It sends, runs,
compiles and deploys nothing. These tests cover routing, every supported class,
redaction, the no-forbidden-token and no-secret guards on the Markdown, graceful
handling of classes with no impact template, input validation, caps,
determinism and the dict/markdown surface.
"""
import time

import pytest

from raven.reportkit import poc_builder as b
from raven.reqlab.http_poc import PocSection
from raven.reportkit.foundry_poc import FoundryPocResult, FORBIDDEN_TOKENS
from raven.scope import Scope


# Fake credential values assembled from pieces so no literal here looks real.
_BEARER = "eyJ" + "a" * 24 + "." + "b" * 16 + "." + "c" * 16
_COOKIE = "S" + "e" * 40
_PASSWORD = "pw" + "Z" * 20
_QUERY_TOKEN = "qtok" + "7" * 30
_JSON_TOKEN = "jtok" + "9" * 30

SCOPE = Scope(include=["example.com", "*.example.com"], exclude=[], ports=[443])

# Wording a neutral tool must never add as its own verdict.
_HYPE = ("vulnerable", "exploitable", "0-day", "weaponise", "weaponize")


def _idor(**over):
    finding = {
        "class": "idor-bola",
        "title": "IDOR on /api/orders/{id}",
        "requests": [
            {
                "method": "POST",
                "url": "https://api.example.com/login",
                "headers": {"Content-Type": "application/json"},
                "body": '{"user":"a","pass":"' + _PASSWORD + '"}',
                "note": "log in as A",
                "identity": "account_A",
            },
            {
                "method": "GET",
                "url": "https://api.example.com/api/orders/777",
                "headers": {"Cookie": "sid=" + _COOKIE, "Authorization": "Bearer " + _BEARER},
                "note": "read B's order as A",
                "identity": "account_A",
                "essential": True,
                "proving": True,
                "response": {
                    "status": 200,
                    "headers": {"Content-Type": "application/json"},
                    "body": '{"email":"b@example.com","order_total":42}',
                },
            },
        ],
        "evidence_fields": ["email", "order_total"],
        "attacker_identity": "account_A",
        "owner_identity": "account_B",
        "pre_access": "a normal account",
        "asset": "the /api/orders endpoint",
        "identifier_sequential": True,
        "ownership_checked": False,
    }
    finding.update(over)
    return finding


def _web3(**over):
    finding = {
        "class": "reentrancy",
        "title": "Reentrancy in Vault.withdraw",
        "contract": "Vault",
        "target_function": "withdraw",
        "actors": ["eve", "bob"],
        "pre_access": "a contract I control",
        "asset": "the withdraw function",
    }
    finding.update(over)
    return finding


# --------------------------------------------------------------------------- constants / shape

def test_source_id():
    assert b.SOURCE == "poc_builder"


def test_web_classes_are_http_classes():
    from raven.reqlab import http_poc
    assert b.WEB_CLASSES == tuple(http_poc.SUPPORTED_CLASSES)
    assert len(b.WEB_CLASSES) == 8


def test_web3_classes_are_foundry_classes():
    from raven.reportkit import foundry_poc
    assert set(b.WEB3_CLASSES) == {name for name, _ in foundry_poc.list_classes()}
    assert len(b.WEB3_CLASSES) == 8


def test_supported_is_sorted_union():
    assert b.SUPPORTED_CLASSES == tuple(sorted(set(b.WEB_CLASSES) | set(b.WEB3_CLASSES)))
    assert len(b.SUPPORTED_CLASSES) == 16
    assert b.supported_classes() == b.SUPPORTED_CLASSES


def test_web_and_web3_are_disjoint():
    assert not (set(b.WEB_CLASSES) & set(b.WEB3_CLASSES))


def test_styles_and_tokens_reused():
    assert b.STYLES == ("raw", "curl")
    assert b.FORBIDDEN_TOKENS == FORBIDDEN_TOKENS


def test_output_cap_reused():
    from raven.reqlab import http_poc
    assert b.MAX_OUTPUT_CHARS == http_poc.MAX_OUTPUT_CHARS == 500_000


def test_web_web3_accessors():
    assert b.web_classes() == b.WEB_CLASSES
    assert b.web3_classes() == b.WEB3_CLASSES


# --------------------------------------------------------------------------- routing

@pytest.mark.parametrize("cls", list(b.WEB_CLASSES))
def test_track_for_web(cls):
    assert b.track_for(cls) == "web"


@pytest.mark.parametrize("cls", list(b.WEB3_CLASSES))
def test_track_for_web3(cls):
    assert b.track_for(cls) == "web3"


@pytest.mark.parametrize("bad", ["sqli", "xss", "", "   ", 7, None, ["reentrancy"]])
def test_track_for_unknown_raises(bad):
    with pytest.raises(ValueError):
        b.track_for(bad)


def test_web_finding_routes_to_http():
    pkg = b.build_poc_package(_idor())
    assert pkg.track == "web"
    assert pkg.reproduction_kind == "http"
    assert isinstance(pkg.reproduction, PocSection)


def test_web3_finding_routes_to_foundry():
    pkg = b.build_poc_package(_web3())
    assert pkg.track == "web3"
    assert pkg.reproduction_kind == "foundry"
    assert isinstance(pkg.reproduction, FoundryPocResult)


def test_class_via_finding_class_key_accepted():
    pkg = b.build_poc_package({"finding_class": "auth-bypass"})
    assert pkg.finding_class == "auth-bypass"
    assert pkg.track == "web"


# --------------------------------------------------------------------------- every web class

@pytest.mark.parametrize("cls", list(b.WEB_CLASSES))
def test_every_web_class_builds_and_renders(cls):
    pkg = b.build_poc_package({"class": cls, "asset": "the endpoint"})
    assert pkg.track == "web"
    md = pkg.to_markdown()
    for heading in ("## Preconditions", "## Reproduction", "## Proof", "## Impact", "## Suggested CVSS"):
        assert heading in md
    assert md.startswith("# PoC package")
    assert pkg.impact_supported is True
    assert pkg.cvss is not None and pkg.cvss["vector"].startswith("CVSS:3.1/")


@pytest.mark.parametrize("cls", list(b.WEB_CLASSES))
def test_web_capability_is_neutral_sentence(cls):
    pkg = b.build_poc_package({"class": cls})
    assert pkg.capability.startswith("As an attacker")
    assert pkg.capability.endswith(".")


# --------------------------------------------------------------------------- every web3 class

@pytest.mark.parametrize("cls", list(b.WEB3_CLASSES))
def test_every_web3_class_builds_and_renders(cls):
    pkg = b.build_poc_package({"class": cls})
    assert pkg.track == "web3"
    assert pkg.reproduction_kind == "foundry"
    md = pkg.to_markdown()
    assert "## Reproduction" in md
    assert "```solidity" in md
    assert md.startswith("# PoC package")


@pytest.mark.parametrize("cls", list(b.WEB3_CLASSES))
def test_web3_no_forbidden_token(cls):
    for fork in (False, True):
        md = b.build_poc_package({"class": cls, "fork": fork}).to_markdown()
        assert all(token not in md for token in FORBIDDEN_TOKENS)


@pytest.mark.parametrize("cls", list(b.WEB3_CLASSES))
def test_web3_no_nonzero_address(cls):
    import re
    md = b.build_poc_package({"class": cls, "fork": True}).to_markdown()
    for match in re.finditer(r"0x[0-9A-Fa-f]{40}", md):
        assert match.group(0).lower() == "0x" + "0" * 40


# --------------------------------------------------------------------------- impact class aliasing

def test_ssrf_observed_maps_to_ssrf_impact():
    pkg = b.build_poc_package({"class": "ssrf-observed", "asset": "the fetch feature"})
    assert pkg.impact_supported is True
    # ssrf impact profile is CWE-918 / scope-changed starting vector.
    assert pkg.impact["weakness_id"] == "CWE-918"
    assert pkg.cvss is not None


def test_uninitialized_alias_maps_to_impact():
    pkg = b.build_poc_package({"class": "uninitialized-proxy-or-initializer", "contract": "Impl"})
    assert pkg.impact_supported is True
    assert pkg.cvss is not None
    assert pkg.impact["smart_contract_id"] == "SC-13"


# --------------------------------------------------------------------------- classes with no impact template

@pytest.mark.parametrize("cls", ["unchecked-external-call", "erc-approval-race"])
def test_class_without_impact_template_degrades(cls):
    pkg = b.build_poc_package({"class": cls, "contract": "Pool"})
    assert pkg.impact_supported is False
    assert pkg.impact is None
    assert pkg.cvss is None
    md = pkg.to_markdown()
    assert "no impact template" in md.lower()
    assert "## Suggested CVSS" in md
    assert "score it by hand" in md.lower()
    # still a usable capability line, neutral.
    assert pkg.capability.startswith("As an attacker")


@pytest.mark.parametrize("cls", ["unchecked-external-call", "erc-approval-race"])
def test_no_impact_class_still_has_scaffold(cls):
    pkg = b.build_poc_package({"class": cls})
    assert isinstance(pkg.reproduction, FoundryPocResult)
    assert "```solidity" in pkg.to_markdown()


# --------------------------------------------------------------------------- redaction

def _all_text(finding, **kw):
    pkg = b.build_poc_package(finding, **kw)
    return pkg.to_markdown() + "\n" + repr(pkg.to_dict())


def test_no_bearer_in_output():
    assert _BEARER not in _all_text(_idor(), scope=SCOPE)


def test_no_cookie_in_output():
    assert _COOKIE not in _all_text(_idor(), scope=SCOPE)


def test_no_password_in_output():
    f = _idor()
    f["requests"][0]["essential"] = True
    assert _PASSWORD not in _all_text(f, scope=SCOPE)


def test_no_query_token_in_output():
    f = _idor()
    f["requests"][1]["url"] = "https://api.example.com/api/orders/777?token=" + _QUERY_TOKEN
    assert _QUERY_TOKEN not in _all_text(f, scope=SCOPE)


def test_no_json_token_in_output():
    f = _idor()
    f["requests"][1]["body"] = '{"token":"' + _JSON_TOKEN + '"}'
    assert _JSON_TOKEN not in _all_text(f, scope=SCOPE)


def test_observed_effect_secret_redacted():
    f = _idor(observed_effect="leaked bearer " + _BEARER)
    pkg = b.build_poc_package(f, scope=SCOPE)
    assert _BEARER not in pkg.to_markdown()


def test_web3_title_redacted():
    pkg = b.build_poc_package(_web3(title="finding with token=" + _JSON_TOKEN))
    assert _JSON_TOKEN not in pkg.title
    assert _JSON_TOKEN not in pkg.to_markdown()


# --------------------------------------------------------------------------- title

def test_web_title_from_section():
    pkg = b.build_poc_package(_idor())
    assert pkg.to_markdown().startswith("# PoC package \u2014 ")
    assert pkg.title


def test_web3_default_title_when_absent():
    pkg = b.build_poc_package({"class": "reentrancy"})
    assert pkg.title == "reentrancy finding"


def test_long_title_clipped():
    pkg = b.build_poc_package(_web3(title="x" * 5000))
    assert len(pkg.title) <= b.MAX_TITLE_CHARS


# --------------------------------------------------------------------------- proof

def test_web_proof_complete_and_sourced():
    pkg = b.build_poc_package(_idor())
    assert pkg.proof["complete"] is True
    assert pkg.proof["source"] == "http_poc"
    assert "account_A" in pkg.proof["statement"] and "account_B" in pkg.proof["statement"]


def test_web_proof_incomplete_flagged_in_markdown():
    pkg = b.build_poc_package(_idor(evidence_fields=[]))
    assert pkg.proof["complete"] is False
    assert "incomplete" in pkg.to_markdown().lower()


def test_web3_proof_marked_incomplete_scaffold():
    pkg = b.build_poc_package(_web3())
    assert pkg.proof["complete"] is False
    assert pkg.proof["source"] == "foundry_poc"
    assert "forge test" in pkg.proof["check"]


# --------------------------------------------------------------------------- preconditions

def test_web_preconditions_list_identities():
    pkg = b.build_poc_package(_idor())
    assert pkg.preconditions
    joined = " ".join(pkg.preconditions)
    assert "account_A" in joined and "account_B" in joined


def test_web3_preconditions_include_local_reminder():
    pkg = b.build_poc_package(_web3())
    assert pkg.preconditions
    joined = " ".join(pkg.preconditions).lower()
    assert "local" in joined


def test_preconditions_capped():
    f = _idor(preconditions=["p%d" % i for i in range(40)])
    pkg = b.build_poc_package({"class": "reentrancy", "preconditions": ["p%d" % i for i in range(40)]})
    assert len(pkg.preconditions) <= b.MAX_PRECONDITIONS


# --------------------------------------------------------------------------- impact / cvss surface

def test_web_impact_markdown_has_capability_and_worst_case():
    md = b.build_poc_package(_idor()).impact_markdown
    assert "**Attacker capability.**" in md
    assert "**Worst case (bounded by this finding)" in md


def test_cvss_metrics_from_finding_fields():
    pkg = b.build_poc_package(_idor(privileges_required="low", confidentiality="high"))
    assert pkg.cvss is not None
    assert "/PR:L/" in pkg.cvss["vector"] and "/C:H/" in pkg.cvss["vector"]


def test_web3_cvss_note_mentions_smart_contract():
    pkg = b.build_poc_package(_web3())
    assert pkg.cvss is not None
    assert "smart-contract" in pkg.cvss["note"]


# --------------------------------------------------------------------------- foundry options forwarded

def test_contract_and_target_function_in_scaffold():
    md = b.build_poc_package({
        "class": "access-control-missing",
        "contract": "Lending",
        "target_function": "liquidate",
    }).to_markdown()
    assert "contract LendingPocTest is Test {" in md
    assert "`liquidate`" in md


def test_fork_warning_present_when_fork_true():
    md = b.build_poc_package(_web3(fork=True)).to_markdown()
    assert "LOCAL SIMULATION" in md
    assert "NOTHING MAY BE BROADCAST" in md


def test_no_fork_has_no_fork_cheatcode():
    md = b.build_poc_package(_web3(fork=False)).to_markdown()
    assert "createSelectFork" not in md


def test_foundry_nested_mapping_overrides():
    pkg = b.build_poc_package({"class": "reentrancy", "foundry": {"contract": "Nested"}})
    assert "contract NestedPocTest is Test {" in pkg.to_markdown()


def test_bad_foundry_contract_raises():
    with pytest.raises(ValueError):
        b.build_poc_package(_web3(contract="has space"))


def test_bad_foundry_actor_raises():
    with pytest.raises(ValueError):
        b.build_poc_package(_web3(actors=["eve", "eve"]))


# --------------------------------------------------------------------------- input validation

def test_finding_must_be_mapping():
    with pytest.raises(ValueError):
        b.build_poc_package(["not", "a", "mapping"])


def test_missing_class_raises():
    with pytest.raises(ValueError):
        b.build_poc_package({"requests": []})


def test_unknown_class_raises():
    with pytest.raises(ValueError):
        b.build_poc_package({"class": "sql-injection"})


def test_unknown_style_raises():
    with pytest.raises(ValueError):
        b.build_poc_package(_idor(), style="python")


def test_bad_now_type_raises():
    with pytest.raises(ValueError):
        b.build_poc_package(_idor(), now=123456)


def test_impact_field_validation_propagates():
    # ownership_checked must be a bool; impact_statement rejects a string.
    with pytest.raises(ValueError):
        b.build_poc_package(_idor(ownership_checked="yes"))


def test_http_request_validation_propagates():
    with pytest.raises(ValueError):
        b.build_poc_package({"class": "idor-bola", "requests": [{"url": 5}]})


# --------------------------------------------------------------------------- style / now

def test_curl_style_reaches_reproduction():
    md = b.build_poc_package(_idor(), style="curl").to_markdown()
    assert "curl" in md


def test_raw_style_default():
    md = b.build_poc_package(_idor()).to_markdown()
    assert "HTTP/1.1" in md


def test_now_recorded_in_markdown():
    pkg = b.build_poc_package(_idor(), now="2026-12-18T10:00:00Z")
    assert pkg.generated_at == "2026-12-18T10:00:00Z"
    assert "Prepared for review: 2026-12-18T10:00:00Z" in pkg.to_markdown()


def test_now_absent_no_prepared_line():
    pkg = b.build_poc_package(_idor())
    assert pkg.generated_at is None
    assert "Prepared for review" not in pkg.to_markdown()


# --------------------------------------------------------------------------- scope

def test_scope_checked_for_web():
    pkg = b.build_poc_package(_idor(), scope=SCOPE)
    assert pkg.reproduction.scope_checked is True


def test_out_of_scope_request_omitted():
    f = _idor()
    f["requests"][0]["essential"] = True
    f["requests"][0]["url"] = "https://evil.test/login"
    pkg = b.build_poc_package(f, scope=SCOPE)
    assert len(pkg.reproduction.omitted) == 1


def test_scope_mapping_form_accepted():
    pkg = b.build_poc_package(_idor(), scope={"include": ["*.example.com"]})
    assert pkg.reproduction.scope_checked is True


def test_scope_ignored_for_web3_with_note():
    pkg = b.build_poc_package(_web3(), scope=SCOPE)
    assert any("Scope filtering does not apply" in n for n in pkg.notes)


# --------------------------------------------------------------------------- guards (no forbidden token, no secret)

def test_guard_allows_plain_text():
    assert b._guard("nothing forbidden here") == "nothing forbidden here"


@pytest.mark.parametrize("token", list(FORBIDDEN_TOKENS))
def test_guard_rejects_forbidden_token(token):
    with pytest.raises(ValueError):
        b._guard("setup(); " + token + "();")


@pytest.mark.parametrize("cls", list(b.SUPPORTED_CLASSES))
def test_every_class_markdown_has_no_forbidden_token(cls):
    pkg = b.build_poc_package({"class": cls})
    md = pkg.to_markdown()
    assert all(token not in md for token in FORBIDDEN_TOKENS)


@pytest.mark.parametrize("cls", list(b.SUPPORTED_CLASSES))
def test_no_tool_hype_wording(cls):
    md = b.build_poc_package({"class": cls}).to_markdown().lower()
    for word in _HYPE:
        assert word not in md, (cls, word)


# --------------------------------------------------------------------------- to_dict surface

def test_to_dict_keys_present():
    d = b.build_poc_package(_idor(), now="t").to_dict()
    for key in ("finding_class", "track", "title", "preconditions", "reproduction_kind",
                "reproduction_text", "reproduction", "proof", "capability",
                "impact_supported", "impact_markdown", "impact", "cvss", "notes",
                "truncated", "generated_at", "markdown"):
        assert key in d


def test_to_dict_nests_reproduction_web():
    d = b.build_poc_package(_idor()).to_dict()
    assert isinstance(d["reproduction"], dict)
    assert d["reproduction"]["vuln_class"] == "idor-bola"
    assert d["markdown"].startswith("# PoC package")


def test_to_dict_nests_reproduction_web3():
    d = b.build_poc_package(_web3()).to_dict()
    assert isinstance(d["reproduction"], dict)
    assert d["reproduction"]["klass"] == "reentrancy"


def test_to_dict_impact_none_for_unsupported():
    d = b.build_poc_package({"class": "erc-approval-race"}).to_dict()
    assert d["impact"] is None
    assert d["cvss"] is None
    assert d["impact_supported"] is False


# --------------------------------------------------------------------------- determinism / caps / robustness

def test_determinism_web():
    f = _idor()
    assert b.build_poc_package(f).to_dict() == b.build_poc_package(f).to_dict()


def test_determinism_web3():
    f = _web3(fork=True, notes=["commit abc"])
    assert b.build_poc_package(f).to_dict() == b.build_poc_package(f).to_dict()


def test_output_within_cap_web():
    pkg = b.build_poc_package(_idor(), scope=SCOPE)
    assert len(pkg.to_markdown()) <= b.MAX_OUTPUT_CHARS


def test_output_within_cap_web3():
    for cls in b.WEB3_CLASSES:
        assert len(b.build_poc_package({"class": cls, "fork": True}).to_markdown()) <= b.MAX_OUTPUT_CHARS


def test_huge_body_does_not_leak_and_stays_bounded():
    f = _idor()
    f["requests"][1]["body"] = '{"blob":"' + "a" * 1_000_000 + '"}'
    pkg = b.build_poc_package(f, scope=SCOPE)
    md = pkg.to_markdown()
    assert "a" * 1_000_000 not in md
    assert len(md) <= b.MAX_OUTPUT_CHARS


def test_minimal_web_finding_builds():
    pkg = b.build_poc_package({"class": "auth-bypass"})
    assert pkg.track == "web"
    assert pkg.to_markdown()


def test_minimal_web3_finding_builds():
    pkg = b.build_poc_package({"class": "arithmetic-rounding"})
    assert pkg.track == "web3"
    assert pkg.to_markdown()


def test_notes_are_strings_and_mention_draft():
    pkg = b.build_poc_package(_idor())
    assert all(isinstance(n, str) for n in pkg.notes)
    assert any("review before any submission" in n.lower() for n in pkg.notes)


def test_performance_many_small_requests():
    reqs = [{"url": "https://api.example.com/%d" % i, "essential": True,
             "headers": {"Authorization": "Bearer " + _BEARER}} for i in range(200)]
    start = time.monotonic()
    pkg = b.build_poc_package({"class": "idor-bola", "requests": reqs}, scope=SCOPE)
    assert time.monotonic() - start < 3.0
    assert _BEARER not in pkg.to_markdown()


# --------------------------------------------------------------------------- no forbidden imports

def test_module_imports_no_forbidden_stdlib():
    import raven.reportkit.poc_builder as mod
    src = __import__("inspect").getsource(mod)
    for bad in ("eval(", "exec(", "subprocess", "os.system", "socket.", "urllib",
                "import requests", "requests.", "pickle", "__import__(", "compile("):
        assert bad not in src, bad
