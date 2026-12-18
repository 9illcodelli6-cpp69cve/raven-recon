"""Foundry PoC scaffolds: per-class rendering, injection rejection, caps, determinism."""
import time

import pytest

from raven.reportkit import foundry_poc as mod
from raven.reportkit.foundry_poc import (
    CLASSES,
    FORBIDDEN_TOKENS,
    MAX_ACTORS,
    MAX_IMPORTS,
    MAX_NOTE_CHARS,
    MAX_NOTES,
    MAX_OUTPUT_CHARS,
    FoundryPocResult,
    checklist,
    foundry_poc,
    list_classes,
)

ALL_CLASSES = [name for name, _ in list_classes()]
COMPANION_CLASSES = {"reentrancy", "price-oracle-manipulation"}
ASSERTS = ("assertEq(", "assertTrue(", "assertGt(")

# A 20-byte address literal, assembled from pieces so no literal here looks real.
NONZERO_ADDRESS = "0x" + "dead" + "beef" * 9


def _brace_balanced(text: str) -> bool:
    depth = 0
    for ch in text:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


def _no_forbidden(text: str) -> bool:
    return all(token not in text for token in FORBIDDEN_TOKENS)


# --------------------------------------------------------------------------- catalogue

def test_list_classes_matches_classes():
    names = [name for name, _ in list_classes()]
    assert names == list(CLASSES)
    assert len(names) == 8


def test_list_classes_descriptions_are_neutral():
    for _, desc in list_classes():
        assert desc and isinstance(desc, str)
        assert "vulnerable to" not in desc.lower()
        assert "exploit" not in desc.lower()


def test_list_classes_returns_fresh_tuple():
    assert list_classes() == list_classes()
    assert isinstance(list_classes(), tuple)


# --------------------------------------------------------------------------- per-class render

@pytest.mark.parametrize("klass", ALL_CLASSES)
def test_class_renders_plausible_solidity(klass):
    r = foundry_poc(klass)
    text = str(r)
    assert text.startswith("// SPDX-License-Identifier: UNLICENSED\n")
    assert "pragma solidity ^0.8.20;" in text
    assert 'import "forge-std/Test.sol";' in text
    assert "contract TargetContractPocTest is Test {" in text
    assert "function setUp() public {" in text
    assert "function test_poc() public {" in text
    assert "makeAddr(" in text
    assert _brace_balanced(text)
    assert text.endswith("\n")


@pytest.mark.parametrize("klass", ALL_CLASSES)
def test_class_has_arrange_act_assert_sections(klass):
    text = str(foundry_poc(klass))
    assert "// arrange:" in text
    assert "// act:" in text
    assert "// assert:" in text


@pytest.mark.parametrize("klass", ALL_CLASSES)
def test_class_has_real_assert_line(klass):
    text = str(foundry_poc(klass))
    assert any(a in text for a in ASSERTS)


@pytest.mark.parametrize("klass", ALL_CLASSES)
def test_class_has_deploy_reference_todo(klass):
    text = str(foundry_poc(klass))
    assert "// TODO: deploy or reference TargetContract here" in text


@pytest.mark.parametrize("klass", ALL_CLASSES)
def test_no_forbidden_broadcast_token(klass):
    for fork in (False, True):
        text = str(foundry_poc(klass, fork=fork))
        assert _no_forbidden(text)


@pytest.mark.parametrize("klass", ALL_CLASSES)
def test_no_nonzero_address_in_output(klass):
    import re
    text = str(foundry_poc(klass, fork=True))
    for m in re.finditer(r"0x[0-9A-Fa-f]{40}", text):
        assert m.group(0).lower() == "0x" + "0" * 40


@pytest.mark.parametrize("klass", ALL_CLASSES)
def test_companion_flag_and_result_shape(klass):
    r = foundry_poc(klass)
    assert isinstance(r, FoundryPocResult)
    assert r.klass == klass
    assert r.companion is (klass in COMPANION_CLASSES)
    d = r.to_dict()
    assert set(d) == {"text", "klass", "companion", "notes", "truncated"}
    assert d["text"] == str(r)
    assert d["klass"] == klass
    assert d["companion"] is (klass in COMPANION_CLASSES)
    assert d["truncated"] is False
    assert isinstance(d["notes"], list) and d["notes"]


def test_reentrancy_has_stub_with_empty_receive_and_todo():
    text = str(foundry_poc("reentrancy"))
    assert "contract TargetContractReentrancyStub {" in text
    assert "receive() external payable {" in text
    assert "fallback() external payable {" in text
    assert "// TODO (you verified this by hand): the re-entrant call you verified" in text
    assert "assertGt(" in text


def test_price_oracle_has_mock_and_no_manipulation_logic():
    text = str(foundry_poc("price-oracle-manipulation"))
    assert "contract TargetContractMockOracle {" in text
    assert "function setAnswer(int256 answer_) external {" in text
    assert "function latestAnswer() external view returns (int256) {" in text
    assert "no price manipulation" in text


def test_non_companion_classes_have_no_extra_contract():
    for klass in ALL_CLASSES:
        if klass in COMPANION_CLASSES:
            continue
        text = str(foundry_poc(klass))
        decls = [ln for ln in text.splitlines() if ln.startswith("contract ")]
        assert len(decls) == 1


def test_signature_replay_keeps_signature_as_todo():
    text = str(foundry_poc("signature-replay"))
    assert "YOUR OWN test keys" in text
    assert "bytes memory signedMessage;" in text
    assert "assertTrue(secondUseAccepted" in text


def test_access_control_uses_prank_and_asserteq():
    text = str(foundry_poc("access-control-missing"))
    assert "vm.prank(attacker);" in text
    assert "assertEq(observedValue, baselineValue" in text


def test_uninitialized_uses_true_and_eq():
    text = str(foundry_poc("uninitialized-proxy-or-initializer"))
    assert "assertTrue(initializerSucceeded" in text
    assert "assertEq(observedOwner, attacker" in text


def test_approval_race_uses_assertgt():
    text = str(foundry_poc("erc-approval-race"))
    assert "assertGt(totalMoved, singleApproval" in text


def test_unchecked_call_uses_asserttrue():
    text = str(foundry_poc("unchecked-external-call"))
    assert "assertTrue(stateAdvanced" in text


def test_arithmetic_uses_asserteq():
    text = str(foundry_poc("arithmetic-rounding"))
    assert "assertEq(producedValue, specifiedValue" in text


# --------------------------------------------------------------------------- class input

def test_class_normalisation_underscore_and_space():
    a = str(foundry_poc("access_control_missing"))
    b = str(foundry_poc("access-control-missing"))
    c = str(foundry_poc("  Access Control Missing  "))
    assert a == b == c


@pytest.mark.parametrize("bad", ["", "nope", "sqli", "xss", 1, None, ["reentrancy"]])
def test_unknown_class_raises(bad):
    with pytest.raises(ValueError):
        foundry_poc(bad)


# --------------------------------------------------------------------------- fork mode

def test_fork_mode_carries_local_simulation_warning():
    text = str(foundry_poc("access-control-missing", fork=True))
    assert "LOCAL SIMULATION" in text
    assert "RPC_URL must point at a node you are allowed to use" in text
    assert "NOTHING MAY BE BROADCAST" in text
    assert 'vm.createSelectFork(vm.envString("RPC_URL"));' in text


def test_no_fork_has_no_fork_cheatcode():
    text = str(foundry_poc("access-control-missing", fork=False))
    assert "createSelectFork" not in text
    assert "RPC_URL" not in text


def test_fork_flag_must_be_bool():
    with pytest.raises(ValueError):
        foundry_poc("reentrancy", fork="yes")


def test_fork_adds_result_note():
    r = foundry_poc("reentrancy", fork=True)
    assert any("Fork mode" in n for n in r.notes)


# --------------------------------------------------------------------------- version

@pytest.mark.parametrize("version", ["^0.8.20", "0.8.24", ">=0.8.0 <0.9.0", "~0.8.19", "=0.8.1"])
def test_valid_versions(version):
    text = str(foundry_poc("reentrancy", solidity_version=version))
    assert f"pragma solidity {version};" in text


@pytest.mark.parametrize("version", [
    "0.8.20; contract Evil {}",
    "0.8.20\n}",
    "latest",
    "0.8",
    "1.0.0",
    "^0.8.20 || 0.7.0",
    "0.8.20 }",
    "",
    42,
])
def test_invalid_versions_raise(version):
    with pytest.raises(ValueError):
        foundry_poc("reentrancy", solidity_version=version)


# --------------------------------------------------------------------------- identifiers

@pytest.mark.parametrize("name", ["Vault", "ERC20Token", "_Internal", "A", "a1_b2"])
def test_valid_contract_names(name):
    text = str(foundry_poc("reentrancy", contract=name))
    assert f"contract {name}PocTest is Test {{" in text
    assert f"contract {name}ReentrancyStub {{" in text


@pytest.mark.parametrize("name", [
    "Evil { } contract X",
    "Vault;",
    "0Token",
    "with-dash",
    "has space",
    "名前",
    "x" * 65,
    "",
    "contract",
    "address",
    123,
])
def test_invalid_contract_names_raise(name):
    with pytest.raises(ValueError):
        foundry_poc("reentrancy", contract=name)


def test_reserved_word_contract_raises():
    for word in ("Test", "vm", "setUp", "assertEq", "startBroadcast"):
        with pytest.raises(ValueError):
            foundry_poc("reentrancy", contract=word)


def test_test_name_prefixed_and_validated():
    assert "function test_myCase() public {" in str(foundry_poc("reentrancy", test_name="myCase"))
    assert "function test_flow() public {" in str(foundry_poc("reentrancy", test_name="test_flow"))


@pytest.mark.parametrize("bad", ["my case", "a();", "", None, "test-flow"])
def test_bad_test_name_raises(bad):
    if bad == "":
        # empty uses the default function name
        assert "function test_poc() public {" in str(foundry_poc("reentrancy", test_name=bad))
    else:
        with pytest.raises(ValueError):
            foundry_poc("reentrancy", test_name=bad)


def test_target_function_appears_in_comment():
    text = str(foundry_poc("access-control-missing", target_function="withdrawAll"))
    assert "`withdrawAll`" in text


@pytest.mark.parametrize("bad", ["with()", "a b", "0x", "drain;", 9])
def test_bad_target_function_raises(bad):
    with pytest.raises(ValueError):
        foundry_poc("access-control-missing", target_function=bad)


# --------------------------------------------------------------------------- actors

def test_actors_render_as_addresses_and_makeaddr():
    text = str(foundry_poc("reentrancy", actors=["eve", "bob", "carol"]))
    for a in ("eve", "bob", "carol"):
        assert f"address internal {a};" in text
        assert f'{a} = makeAddr("{a}");' in text


def test_single_actor_allowed():
    text = str(foundry_poc("reentrancy", actors=["solo"]))
    assert "address internal solo;" in text


@pytest.mark.parametrize("actors", [[], ["a"] * (MAX_ACTORS + 1)])
def test_actor_count_bounds_raise(actors):
    with pytest.raises(ValueError):
        foundry_poc("reentrancy", actors=actors)


def test_duplicate_actors_raise():
    with pytest.raises(ValueError):
        foundry_poc("reentrancy", actors=["eve", "eve"])


def test_actor_colliding_with_names_raises():
    with pytest.raises(ValueError):
        foundry_poc("reentrancy", contract="Vault", actors=["VaultPocTest", "x"])
    with pytest.raises(ValueError):
        foundry_poc("reentrancy", contract="Vault", actors=["VaultReentrancyStub"])


@pytest.mark.parametrize("bad", ["notalist", ("a", 1), ["a b"], ["Test"], (b"x",)])
def test_bad_actors_raise(bad):
    with pytest.raises(ValueError):
        foundry_poc("reentrancy", actors=bad)


# --------------------------------------------------------------------------- imports

def test_plain_import_added():
    text = str(foundry_poc("reentrancy", imports=["src/Vault.sol"]))
    assert 'import "src/Vault.sol";' in text


def test_import_mapping_with_symbols():
    text = str(foundry_poc("reentrancy", imports=[{"path": "src/IVault.sol", "symbols": ["IVault", "IERC20"]}]))
    assert 'import {IVault, IERC20} from "src/IVault.sol";' in text


def test_default_import_not_duplicated():
    text = str(foundry_poc("reentrancy", imports=["forge-std/Test.sol"]))
    assert text.count('import "forge-std/Test.sol";') == 1


def test_duplicate_imports_collapsed():
    text = str(foundry_poc("reentrancy", imports=["src/A.sol", "src/A.sol"]))
    assert text.count('import "src/A.sol";') == 1


@pytest.mark.parametrize("bad", [
    "../etc/passwd.sol",
    "/abs/Vault.sol",
    "src//Vault.sol",
    "src/Vault.txt",
    "src/Vault",
    'src/Vault.sol"; contract Evil {}//',
    "src/\u202eVault.sol",
])
def test_bad_import_paths_raise(bad):
    with pytest.raises(ValueError):
        foundry_poc("reentrancy", imports=[bad])


def test_too_many_imports_raise():
    with pytest.raises(ValueError):
        foundry_poc("reentrancy", imports=[f"src/A{i}.sol" for i in range(MAX_IMPORTS + 1)])


def test_imports_must_be_list():
    with pytest.raises(ValueError):
        foundry_poc("reentrancy", imports="src/A.sol")


def test_import_symbol_must_be_identifier():
    with pytest.raises(ValueError):
        foundry_poc("reentrancy", imports=[{"path": "src/A.sol", "symbols": ["Ok", "bad sym"]}])


def test_import_mapping_unknown_key_raises():
    with pytest.raises(ValueError):
        foundry_poc("reentrancy", imports=[{"path": "src/A.sol", "extra": 1}])


# --------------------------------------------------------------------------- notes

def test_notes_render_as_comments():
    text = str(foundry_poc("reentrancy", notes=["commit abc123", "fork block 19000000"]))
    assert "// note: commit abc123" in text
    assert "// note: fork block 19000000" in text


def test_note_with_newline_raises():
    with pytest.raises(ValueError):
        foundry_poc("reentrancy", notes=["line one\nline two"])


def test_note_with_bidi_override_raises():
    with pytest.raises(ValueError):
        foundry_poc("reentrancy", notes=["safe\u202emalicious"])


def test_too_long_note_raises():
    with pytest.raises(ValueError):
        foundry_poc("reentrancy", notes=["x" * (MAX_NOTE_CHARS + 1)])


def test_too_many_notes_raise():
    with pytest.raises(ValueError):
        foundry_poc("reentrancy", notes=["n"] * (MAX_NOTES + 1))


def test_empty_notes_skipped():
    text = str(foundry_poc("reentrancy", notes=["   ", ""]))
    assert "// note:" not in text


def test_note_cannot_inject_broadcast_token():
    with pytest.raises(ValueError):
        foundry_poc("reentrancy", notes=["use vm.broadcast here"])


def test_notes_must_be_list():
    with pytest.raises(ValueError):
        foundry_poc("reentrancy", notes="just one")


# --------------------------------------------------------------------------- address / injection guard

def test_import_path_that_is_an_address_raises():
    addr_path = "0x" + "a" * 40 + ".sol"
    with pytest.raises(ValueError):
        foundry_poc("reentrancy", imports=[addr_path])


def test_literal_address_sample_would_be_rejected_by_guard():
    with pytest.raises(ValueError):
        mod._guard("address a = " + NONZERO_ADDRESS + ";")


def test_guard_allows_zero_address():
    assert mod._guard("address a = address(0);") == "address a = address(0);"


def test_guard_rejects_broadcast_token():
    with pytest.raises(ValueError):
        mod._guard("vm.startBroadcast();")


# --------------------------------------------------------------------------- determinism and caps

@pytest.mark.parametrize("klass", ALL_CLASSES)
def test_deterministic(klass):
    a = str(foundry_poc(klass, fork=True, contract="Vault", actors=["eve", "bob"],
                        notes=["commit 1", "commit 2"], target_function="pull"))
    b = str(foundry_poc(klass, fork=True, contract="Vault", actors=["eve", "bob"],
                        notes=["commit 1", "commit 2"], target_function="pull"))
    assert a == b


def test_output_within_cap():
    for klass in ALL_CLASSES:
        assert len(str(foundry_poc(klass, fork=True))) <= MAX_OUTPUT_CHARS


def test_result_notes_are_present_and_safe():
    r = foundry_poc("reentrancy")
    assert any("Text only" in n for n in r.notes)
    assert any("companion stub" in n for n in r.notes)


def test_str_and_text_agree():
    r = foundry_poc("arithmetic-rounding")
    assert str(r) == r.text == r.to_dict()["text"]


# --------------------------------------------------------------------------- checklist

def test_checklist_shape_and_content():
    items = checklist()
    assert isinstance(items, tuple) and len(items) >= 5
    joined = " ".join(items).lower()
    assert "local" in joined
    assert "broadcast" in joined
    assert "commit" in joined
    assert "accounts you control" in joined


def test_checklist_deterministic():
    assert checklist() == checklist()


# --------------------------------------------------------------------------- performance

def test_performance_many_notes_and_imports():
    notes = [f"observation number {i} about the reproduction" for i in range(MAX_NOTES)]
    imports = [f"src/dir{i}/Contract{i}.sol" for i in range(MAX_IMPORTS)]
    start = time.perf_counter()
    for _ in range(200):
        foundry_poc("reentrancy", fork=True, notes=notes, imports=imports,
                    actors=["eve", "bob", "carol"], contract="BigVault")
    assert time.perf_counter() - start < 2.0
