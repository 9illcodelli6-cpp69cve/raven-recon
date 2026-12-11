"""Tests for raven.analyzers.solidity_lint (inline data only, no network, no files)."""
from __future__ import annotations

import json
import time

import pytest

from raven.analyzers.base import MAX_INPUT_CHARS, SEVERITIES, Signal
from raven.analyzers.solidity_lint import (
    DETECTORS,
    SolFile,
    lex_solidity,
    lint_many,
    lint_solidity,
    parse_solidity,
    summarize_contracts,
)

P = "pragma solidity 0.8.20;\n"

# Fake secrets are assembled from pieces so that no credential-shaped literal exists in this file.
FAKE_KEY = "sk_" "live_" + "a1B2c3D4" * 4
FAKE_AWS = "AK" + "IA" + "1234567890ABCDEF"
FAKE_HEX = "9f" * 32


def hits(source, suffix, **kwargs):
    return [s for s in lint_solidity(source, **kwargs) if s.kind == "solidity." + suffix]


def functions_hit(source, suffix):
    return sorted(s.detail.get("function", "") for s in hits(source, suffix))


VAULT = P + """
contract Vault {
    mapping(address => uint256) public balances;
    address public owner;
    IERC20 public token;

    modifier onlyOwner() { require(msg.sender == owner, "not owner"); _; }

    function deposit() external payable { balances[msg.sender] += msg.value; }

    function withdraw(uint256 amount) external {
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        balances[msg.sender] -= amount;
    }

    function setOwner(address next) external { owner = next; }

    function setToken(IERC20 next) external onlyOwner { token = next; }
}
"""


# --------------------------------------------------------------------------- lexer

def test_lexer_classifies_tokens_and_units():
    lex = lex_solidity('uint x = 5 ether + 0x1F; string s = "a\\"b"; bytes h = hex"00ff";')
    kinds = [tok.kind for tok in lex.tokens()]
    texts = [tok.text for tok in lex.tokens()]
    assert texts[:4] == ["uint", "x", "=", "5"]
    assert kinds[texts.index("5")] == "number"
    assert kinds[texts.index("ether")] == "unit"
    assert kinds[texts.index("0x1F")] == "number"
    assert '"a\\"b"' in texts
    assert "hex_string" in kinds
    assert lex.count == len(texts)


def test_lexer_drops_comments_and_keeps_positions():
    lex = lex_solidity("// tx.origin\n/* selfdestruct */ uint a;\n  uint b;")
    assert [tok.text for tok in lex.tokens()] == ["uint", "a", ";", "uint", "b", ";"]
    assert lex.comments == 2
    assert lex.line_col(0) == (2, 20)
    assert lex.line_col(3) == (3, 3)


def test_lexer_comment_markers_inside_strings_are_not_comments():
    lex = lex_solidity('string s = "// not a comment"; uint a; /* real */')
    assert lex.comments == 1
    assert any(tok.text == '"// not a comment"' for tok in lex.tokens())


def test_lexer_bracket_matching_and_unbalanced_count():
    lex = lex_solidity("f(a[1], {x: 2})")
    texts = lex.texts[:lex.count]
    open_paren = texts.index("(")
    assert texts[lex.match[open_paren]] == ")"
    assert lex.match[lex.match[open_paren]] == open_paren
    assert lex.unbalanced == 0
    assert lex_solidity("f(a[1)]}").unbalanced > 0


def test_lexer_tolerates_unterminated_string_comment_and_unknown_chars():
    for source in ('"never closed', "/* never closed", "'\\", "\x00\x01 \u00a7 #", ""):
        lex = lex_solidity(source)
        assert lex.count >= 0
        json.dumps(lex.to_dict())


def test_lexer_records_assembly_and_unchecked_regions():
    lex = lex_solidity("function f() { assembly { let x := 1 } unchecked { a++; } }")
    assert len(lex.asm_end) == 1
    assert len(lex.unchecked_at) == 1


def test_lexer_accepts_bytes_and_rejects_other_types():
    assert lex_solidity(b"uint a;").count == 3
    for bad in (None, 5, ["uint a;"]):
        with pytest.raises(TypeError):
            lex_solidity(bad)


# --------------------------------------------------------------------------- parser

def test_parse_pragmas_and_imports():
    sf = parse_solidity(
        "pragma solidity >=0.7.0 <0.9.0;\npragma abicoder v2;\n"
        'import "./A.sol";\nimport * as B from "./B.sol";\n'
        'import {C as D, E} from "./C.sol";\nimport "./F.sol" as F;\n'
    )
    assert [p.name for p in sf.pragmas] == ["solidity", "abicoder"]
    assert sf.solidity_pragma == ">=0.7.0 <0.9.0"
    assert sf.pragmas[1].value == "v2" and sf.pragmas[1].line == 2
    assert [i.path for i in sf.imports] == ["./A.sol", "./B.sol", "./C.sol", "./F.sol"]
    assert sf.imports[1].alias == "B"
    assert set(sf.imports[2].symbols) >= {"C", "E"}
    assert sf.imports[3].alias == "F"
    assert [i.line for i in sf.imports] == [3, 4, 5, 6]


def test_parse_contract_kinds_and_inheritance():
    sf = parse_solidity(
        P + "interface IA { function f() external; }\n"
        "library L { function g() internal pure {} }\n"
        "abstract contract B is IA { }\n"
        "contract C is B, Ownable(msg.sender), ns.Base { }\n"
    )
    assert [(c.name, c.kind) for c in sf.contracts] == [
        ("IA", "interface"), ("L", "library"), ("B", "abstract contract"), ("C", "contract")]
    assert sf.contract("B").bases == ("IA",)
    assert sf.contract("C").bases == ("B", "Ownable", "ns.Base")
    assert sf.contract("missing") is None
    assert sf.contract("C").line == 5


def test_parse_state_variables():
    sf = parse_solidity(
        P + "contract A {\n"
        "  uint256 public constant MAX = 10;\n"
        "  address private immutable weth;\n"
        "  mapping(address => mapping(uint => bool)) internal seen;\n"
        "  uint[] list;\n"
        "  bytes32 slot = keccak256('x');\n"
        "}\n"
    )
    by_name = {v.name: v for v in sf.contract("A").state_vars}
    assert list(by_name) == ["MAX", "weth", "seen", "list", "slot"]
    assert (by_name["MAX"].visibility, by_name["MAX"].mutability) == ("public", "constant")
    assert (by_name["weth"].visibility, by_name["weth"].mutability) == ("private", "immutable")
    assert by_name["seen"].type.startswith("mapping")
    assert by_name["list"].visibility == "internal"
    assert by_name["slot"].has_initializer and not by_name["list"].has_initializer
    assert by_name["list"].line == 6


def test_parse_function_header_details():
    sf = parse_solidity(
        P + "contract A {\n"
        "  function swap(address to, uint256[] calldata amounts, bytes memory data)\n"
        "    public payable virtual override nonReentrant onlyRole(ADMIN) returns (uint256 out, bool ok)\n"
        "  { out = 1; ok = true; }\n"
        "  function peek() external view returns (uint) { return 1; }\n"
        "  function later(uint x) external;\n"
        "  function quiet() { }\n"
        "}\n"
    )
    swap, peek, later, quiet = sf.contract("A").functions
    assert swap.name == "swap" and swap.kind == "function"
    assert [(p.type, p.name, p.location) for p in swap.params] == [
        ("address", "to", ""), ("uint256[]", "amounts", "calldata"), ("bytes", "data", "memory")]
    assert [p.name for p in swap.returns] == ["out", "ok"]
    assert (swap.visibility, swap.mutability) == ("public", "payable")
    assert swap.modifiers == ("nonReentrant", "onlyRole")
    assert swap.is_virtual and swap.is_override and swap.has_body
    assert swap.signature == "swap(address,uint256[],bytes)"
    assert swap.body_end > swap.body_start > swap.header_start
    assert peek.mutability == "view" and peek.visibility == "external"
    assert not later.has_body
    assert quiet.visibility == "public" and not quiet.visibility_explicit
    assert swap.to_dict()["body_tokens"] == [swap.body_start, swap.body_end]


def test_parse_constructor_receive_fallback_modifiers_events():
    sf = parse_solidity(
        P + "contract A {\n"
        "  event Moved(address indexed from, uint amount);\n"
        "  error Nope(uint code);\n"
        "  struct S { uint a; }\n"
        "  enum E { X, Y }\n"
        "  modifier onlyOwner() { require(msg.sender == owner); _; }\n"
        "  modifier plain { _; }\n"
        "  constructor(address o) payable { owner = o; }\n"
        "  receive() external payable { }\n"
        "  fallback() external { }\n"
        "  address owner;\n"
        "}\n"
    )
    a = sf.contract("A")
    assert [f.kind for f in a.functions] == ["constructor", "receive", "fallback"]
    assert a.functions[0].mutability == "payable"
    assert [m.name for m in a.modifiers] == ["onlyOwner", "plain"]
    assert a.events[0].name == "Moved"
    assert [(p.name, p.indexed) for p in a.events[0].params] == [("from", True), ("amount", False)]
    assert a.errors == ["Nope"] and a.structs == ["S"] and a.enums == ["E"]
    assert [v.name for v in a.state_vars] == ["owner"]


def test_parse_using_for_unchecked_and_assembly_blocks():
    sf = parse_solidity(
        P + "using Math for uint256 global;\n"
        "contract A {\n"
        "  using SafeERC20 for IERC20;\n"
        "  function f(uint a) external returns (uint r) {\n"
        "    unchecked { r = a + 1; }\n"
        "    assembly { r := sload(0) }\n"
        "  }\n"
        "}\n"
    )
    assert sf.using_for[0].library == "Math" and sf.using_for[0].is_global
    using = sf.contract("A").using_for[0]
    assert (using.library, using.target) == ("SafeERC20", "IERC20")
    assert len(sf.unchecked_blocks) == 1
    assert (sf.unchecked_blocks[0].contract, sf.unchecked_blocks[0].function) == ("A", "f")
    assert len(sf.assembly_blocks) == 1
    assert "sload" in sf.assembly_blocks[0].opcodes
    assert sf.assembly_blocks[0].line == 7


def test_parse_free_functions_and_file_level_types():
    sf = parse_solidity(
        P + "type Price is uint256;\nstruct Order { uint id; }\n"
        "function helper(uint a) pure returns (uint) { return a; }\n"
        "contract A { }\n"
    )
    assert [f.name for f in sf.free_functions] == ["helper"]
    assert {"Price", "Order"} <= set(sf.type_names)
    assert [c.name for c in sf.contracts] == ["A"]


def test_parse_legacy_constructor_and_unnamed_fallback():
    sf = parse_solidity(
        "pragma solidity ^0.4.18;\ncontract Old {\n"
        "  function Old() public { }\n  function () public payable { }\n}\n"
    )
    kinds = [f.kind for f in sf.contract("Old").functions]
    assert kinds == ["constructor", "fallback"]


def test_to_dict_is_json_serialisable_and_stable():
    first = json.dumps(parse_solidity(VAULT, filename="Vault.sol").to_dict(), sort_keys=True)
    second = json.dumps(parse_solidity(VAULT, filename="Vault.sol").to_dict(), sort_keys=True)
    assert first == second
    data = json.loads(first)
    assert data["filename"] == "Vault.sol"
    assert data["contracts"][0]["name"] == "Vault"
    assert data["stats"]["contracts"] == 1 and data["stats"]["truncated"] is False


@pytest.mark.parametrize("source", [
    "", " ", "contract", "contract A {", "}}}}", "function f(", "pragma solidity", "import",
    "contract A is {", "contract A { function }", "contract A { function f() external { for (",
    "contract A { uint }", "contract A { modifier m { _ }", "contract A { mapping(",
    "contract A { function f() { assembly { ", "unchecked {", "using for;", "contract A { event }",
    "contract A { constructor( } }", "import {a as b, c} from", "contract \u4e2d\u6587 { }",
])
def test_malformed_source_gives_a_clean_result(source):
    sf = parse_solidity(source)
    assert isinstance(sf, SolFile)
    signals = lint_solidity(sf)
    assert all(isinstance(s, Signal) for s in signals)
    json.dumps(sf.to_dict())
    json.dumps(summarize_contracts(sf))
    json.dumps([s.to_dict() for s in signals])


def test_malformed_source_is_explained_in_notes():
    assert any("unbalanced" in note for note in parse_solidity("contract A {").notes)
    assert parse_solidity("contract").contracts == []
    assert parse_solidity(P + "contract A { }").notes == []


def test_wrong_input_types_raise_type_error():
    for bad in (None, 5, ["contract A {}"]):
        with pytest.raises(TypeError):
            parse_solidity(bad)
        with pytest.raises(TypeError):
            lint_solidity(bad)
    with pytest.raises(TypeError):
        lint_many(["contract A {}"])


def test_oversized_input_is_truncated_and_flagged():
    source = "contract A { uint x; }\n" * (MAX_INPUT_CHARS // 23 + 50)
    assert len(source) > MAX_INPUT_CHARS
    sf = parse_solidity(source)
    assert sf.stats["truncated"] is True
    assert sf.stats["chars"] == MAX_INPUT_CHARS
    assert any("truncated" in note for note in sf.notes)


# --------------------------------------------------------------------------- detector contract

def test_every_signal_is_a_review_candidate_capped_at_medium():
    signals = lint_solidity(VAULT, filename="Vault.sol")
    assert signals
    documented = {d.kind for d in DETECTORS}
    for s in signals:
        assert s.analyzer == "solidity_lint"
        assert "review candidate" in s.title
        assert "vulnerable" not in s.title.lower()
        assert s.severity in ("info", "low", "medium")
        assert 0.0 < s.confidence <= 1.0
        assert s.kind in documented
        assert s.location.startswith("Vault.sol:")
        assert s.detail["line"] >= 1


def test_detector_catalogue_documents_matches_and_false_positives():
    assert len({d.kind for d in DETECTORS}) == len(DETECTORS) >= 25
    for doc in DETECTORS:
        assert doc.kind.startswith("solidity.")
        assert doc.max_severity in SEVERITIES and doc.max_severity != "high"
        assert len(doc.matches) > 20 and len(doc.false_positives) > 20
        json.dumps(doc.to_dict())


def test_lint_accepts_a_parsed_file_and_matches_source_lint():
    sf = parse_solidity(VAULT, filename="Vault.sol")
    from_file = [s.to_dict() for s in lint_solidity(sf)]
    from_text = [s.to_dict() for s in lint_solidity(VAULT, filename="Vault.sol")]
    assert from_file == from_text


def test_output_is_deterministic():
    runs = [json.dumps([s.to_dict() for s in lint_solidity(VAULT)], sort_keys=True) for _ in range(3)]
    assert runs[0] == runs[1] == runs[2]


def test_signals_are_sorted_by_severity():
    order = {"info": 0, "low": 1, "medium": 2, "high": 3}
    ranks = [order[s.severity] for s in lint_solidity(VAULT)]
    assert ranks == sorted(ranks, reverse=True)


def test_code_in_comments_and_strings_is_ignored():
    source = P + """
// selfdestruct(payable(msg.sender)); require(tx.origin == owner);
/* target.delegatecall(data); */
contract A {
    string note = "tx.origin == owner; selfdestruct(a); x.delegatecall(d)";
}
"""
    assert lint_solidity(source) == []


def test_clean_contract_has_no_signals():
    source = P + """
contract Counter {
    uint256 public count;
    event Bumped(uint256 value);
    function bump() external { count += 1; emit Bumped(count); }
    function read() external view returns (uint256) { return count; }
}
"""
    assert lint_solidity(source) == []


# --------------------------------------------------------------------------- detectors

def test_cei_call_before_write_is_flagged_with_both_lines():
    found = hits(VAULT, "cei-external-call-before-write")
    assert len(found) == 1
    assert found[0].detail["function"] == "withdraw"
    assert found[0].detail["write"] == "balances"
    assert found[0].detail["write_line"] > found[0].detail["line"]
    assert found[0].evidence.startswith("msg.sender.call")


def test_cei_respects_order_guards_and_views():
    source = P + """
contract A {
    mapping(address => uint) bal; IERC20 token; bool locked;
    modifier customLock() { require(!locked); locked = true; _; locked = false; }
    function effectsFirst(uint a) external { bal[msg.sender] -= a; (bool s,) = msg.sender.call{value: a}(""); require(s); }
    function guarded(uint a) external nonReentrant { token.transferFrom(msg.sender, address(this), a); bal[msg.sender] += a; }
    function inFileLock(uint a) external customLock { (bool s,) = msg.sender.call{value: a}(""); require(s); bal[msg.sender] = 0; }
    function viewCall() external { uint b = token.balanceOf(address(this)); bal[msg.sender] = b; }
    function localOnly(IERC20 t, address u) external { uint x = t.balanceOf(u); x = x + 1; }
}
"""
    assert hits(source, "cei-external-call-before-write") == []


def test_cei_follows_internal_calls_in_the_same_file():
    source = P + """
contract A {
    mapping(address => uint) bal;
    function pay(uint a) external { _send(a); bal[msg.sender] = 0; }
    function _send(uint a) internal { (bool s,) = msg.sender.call{value: a}(""); require(s); }
}
"""
    found = hits(source, "cei-external-call-before-write")
    assert [s.detail["function"] for s in found] == ["pay"]
    assert found[0].detail["call_via_internal"] == "_send"


def test_cei_sees_storage_pointer_writes_but_not_memory_copies():
    source = P + """
contract A {
    struct Info { uint amount; }
    mapping(uint => Info) infos;
    function viaStorage(IVault v, uint id) external { Info storage info = infos[id]; v.poke(); info.amount = 0; }
    function viaMemory(IVault v, uint id) external { Info memory info = infos[id]; v.poke(); info.amount = 0; }
}
"""
    assert functions_hit(source, "cei-external-call-before-write") == ["viaStorage"]


def test_unchecked_low_level_call_variants():
    source = P + """
contract A {
    function f(address t, bytes memory d) external returns (bool ok) {
        (bool a, ) = t.call(d); require(a);
        (bool b, ) = t.delegatecall(d); if (!b) revert();
        require(payable(t).send(1));
        (ok, ) = t.call(d);
        t.call(d);
        (bool z, ) = t.call(d);
        bool c = payable(t).send(1);
        (, bytes memory r) = t.staticcall(d);
    }
}
"""
    found = hits(source, "unchecked-low-level-call")
    titles = sorted(s.title.split(": ", 1)[1] for s in found)
    assert len(found) == 4
    assert any("result is discarded" in t for t in titles)
    assert any("success flag z is never read" in t for t in titles)
    assert any("success flag c is never read" in t for t in titles)
    assert any("staticcall" in t for t in titles)
    assert {s.detail["line"] for s in found} == {9, 10, 11, 12}


def test_delegatecall_target_origin():
    source = P + """
contract A {
    address immutable impl; address constant LIB = address(1); address mut;
    function a(bytes memory d) external {
        (bool s,) = impl.delegatecall(d); require(s);
        (s,) = LIB.delegatecall(d); require(s);
        (s,) = address(this).delegatecall(d); require(s);
        (s,) = mut.delegatecall(d); require(s);
    }
    function b(address t, bytes memory d) external { (bool s,) = t.delegatecall(d); require(s); }
}
"""
    found = hits(source, "delegatecall-nonconstant-target")
    assert sorted(s.title.split(": ", 1)[1] for s in found) == [
        "delegatecall target mut comes from storage in A.a()",
        "delegatecall target t comes from parameter in A.b()",
    ]


def test_tx_origin_comparison_and_eoa_gate():
    source = P + """
contract A {
    address owner;
    function a() external view { require(tx.origin == owner); }
    function b() external view { require(msg.sender == tx.origin, "eoa"); }
    function c() external { emit Log(tx.origin); }
}
"""
    found = hits(source, "tx-origin-comparison")
    by_fn = {s.detail["function"]: s for s in found}
    assert sorted(by_fn) == ["a", "b"]
    assert by_fn["a"].severity == "medium"
    assert by_fn["b"].severity == "low" and "EOA" in by_fn["b"].title


def test_selfdestruct_reachability_levels():
    source = P + """
contract A {
    address owner;
    modifier onlyOwner() { require(msg.sender == owner); _; }
    function open() external { _kill(); }
    function _kill() internal { selfdestruct(payable(owner)); }
    function restricted() external onlyOwner { selfdestruct(payable(owner)); }
    function _dead() private { selfdestruct(payable(owner)); }
}
"""
    found = hits(source, "selfdestruct-reachable")
    levels = sorted((s.severity, s.title.split(": ", 1)[1].split(" (")[0]) for s in found)
    assert ("medium", "selfdestruct reachable from A.open() with no access-control-looking check") in levels
    assert ("low", "selfdestruct reachable from A.restricted()") in levels
    assert any(sev == "info" and "_dead" in title for sev, title in levels)
    assert len(found) == 3


def test_selfdestruct_in_assembly_and_legacy_suicide():
    yul = P + "contract A { function f() external { assembly { selfdestruct(0) } } }"
    assert len(hits(yul, "selfdestruct-reachable")) == 1
    old = "pragma solidity 0.4.24;\ncontract A { address o; function kill() public { suicide(o); } }"
    assert hits(old, "selfdestruct-reachable")[0].severity == "medium"


def test_unprotected_privileged_write_positive_cases():
    source = P + """
contract A {
    address owner; mapping(address => bool) minters; address oracle; bool paused;
    function a(address o) external { owner = o; }
    function b(address m) public { minters[m] = true; }
    function c(address o) external { _setOracle(o); }
    function _setOracle(address o) internal { oracle = o; }
    function d() external whenNotPaused { paused = true; }
    function e() external { require(balances[msg.sender] > 0); paused = true; }
}
"""
    assert functions_hit(source, "unprotected-privileged-write") == ["a", "b", "c", "d", "e"]
    first = hits(source, "unprotected-privileged-write")[0]
    assert first.severity == "medium"
    assert first.detail["variables"]


def test_unprotected_privileged_write_negative_cases():
    source = P + """
contract A {
    address owner; address admin; uint fee; mapping(address => uint) fees;
    modifier onlyOwner() { require(msg.sender == owner); _; }
    modifier isGov() { _checkGov(); _; }
    function _checkGov() internal view { require(msg.sender == owner, "x"); }
    constructor() { owner = msg.sender; }
    function a(uint f) external onlyOwner { fee = f; }
    function b(uint f) external isGov { fee = f; }
    function c() external { if (msg.sender != owner) revert(); fee = 0; }
    function d(address o) external { require(_msgSender() == owner); admin = o; }
    function e(address o) external { require(hasRole(ROLE, msg.sender)); admin = o; }
    function f(address o) external onlyRole(ADMIN) { admin = o; }
    function g() external { fees[msg.sender] = 1; }
    function h(address o) external { address admin = o; admin; }
    function i() external view returns (address) { return owner; }
    function j(address o) external { _checkOwner(); admin = o; }
}
"""
    assert hits(source, "unprotected-privileged-write") == []


def test_initializer_without_guard():
    source = P + """
contract A is Initializable { address owner; function initialize(address o) external { owner = o; } }
contract B is Initializable {
    address owner; bool initialized;
    function initialize(address o) external initializer { owner = o; }
    function init(address o) external { require(!initialized); initialized = true; owner = o; }
    function __B_init() internal onlyInitializing { owner = msg.sender; }
}
"""
    found = hits(source, "initializer-unprotected")
    assert [(s.detail["contract"], s.detail["function"]) for s in found] == [("A", "initialize")]
    assert found[0].severity == "medium"


def test_upgradeable_constructor_writing_state():
    source = P + """
contract A is Initializable, UUPSUpgradeable {
    address immutable weth; uint x;
    constructor(address w) { weth = w; x = 1; _disableInitializers(); }
    function initialize() external initializer { x = 2; }
}
contract B is UUPSUpgradeable {
    address immutable weth;
    constructor(address w) { weth = w; _disableInitializers(); }
}
contract Plain { uint x; constructor() { x = 1; } }
"""
    found = hits(source, "upgradeable-constructor-state")
    assert [s.detail["contract"] for s in found] == ["A"]
    assert found[0].detail["variables"] == ["x"]


def test_unprotected_upgrade_functions():
    source = P + """
contract A is UUPSUpgradeable {
    function _authorizeUpgrade(address) internal override {}
    function upgradeTo(address i) external { _setImplementation(i); }
}
contract B is UUPSUpgradeable {
    function _authorizeUpgrade(address) internal override onlyOwner {}
    function upgradeToAndCall(address i, bytes memory d) external onlyOwner { }
}
"""
    found = hits(source, "unprotected-upgrade")
    assert sorted((s.detail["contract"], s.detail["function"]) for s in found) == [
        ("A", "_authorizeUpgrade"), ("A", "upgradeTo")]


def test_unchecked_block_arithmetic_and_counter_pattern():
    source = P + """
contract A {
    uint total;
    function a(uint x, uint y) external { unchecked { total += x * y; } }
    function b(uint n) external { for (uint i; i < n; ) { total = i; unchecked { ++i; } } }
    function c() external { unchecked { } }
}
"""
    found = hits(source, "unchecked-arithmetic")
    by_fn = {s.detail["function"]: s for s in found}
    assert sorted(by_fn) == ["a", "b"]
    assert by_fn["a"].severity == "low" and by_fn["a"].detail["count"] == 2
    assert by_fn["b"].severity == "info" and by_fn["b"].detail["counter_pattern"] is True


def test_pre_08_arithmetic_depends_on_safemath():
    body = "contract A { uint t; function a(uint x) external { t = t + x; } }"
    raw = hits("pragma solidity ^0.7.6;\n" + body, "pre-0.8-arithmetic")
    assert len(raw) == 1 and raw[0].severity == "medium"
    with_lib = hits(
        "pragma solidity ^0.7.6;\nimport './SafeMath.sol';\n"
        "contract A { using SafeMath for uint; uint t; function a(uint x) external { t = t + x; } }",
        "pre-0.8-arithmetic")
    assert len(with_lib) == 1 and with_lib[0].severity == "info"
    assert hits(P + body, "pre-0.8-arithmetic") == []


def test_divide_before_multiply_shapes():
    source = P + """
contract A {
    function a(uint x, uint y) external pure returns (uint) { return x / y * 3; }
    function b(uint x, uint y, uint z) external pure returns (uint) { return (x / y) * z; }
    function c(uint x, uint y, uint z) external pure returns (uint) { uint q = x / y; return q * z; }
    function d(uint x, uint y, uint z) external pure returns (uint) { return x * y / z; }
    function e(uint x, uint y, uint z) external pure returns (uint) { return x / (y * z); }
}
"""
    assert functions_hit(source, "divide-before-multiply") == ["a", "b", "c"]
    assert all(s.severity == "low" for s in hits(source, "divide-before-multiply"))


def test_weak_randomness_sources():
    source = P + """
contract A {
    uint deadline;
    function a() external view returns (uint) { return uint(keccak256(abi.encodePacked(block.timestamp, msg.sender))) % 10; }
    function b() external view returns (uint) { return block.prevrandao % 6; }
    function c(uint seed) external view returns (uint w) { w = uint(blockhash(block.number - 1)) % seed; }
    function d() external view { require(block.timestamp >= deadline, "early"); }
    function e() external { deadline = block.timestamp; }
}
"""
    assert functions_hit(source, "weak-randomness") == ["a", "b", "c"]
    assert {s.detail["source"] for s in hits(source, "weak-randomness")} == {
        "block.timestamp", "block.prevrandao", "blockhash"}


def test_block_value_strict_equality():
    source = P + """
contract A {
    uint deadline;
    function a() external view { require(block.timestamp == deadline); }
    function b() external view { require(block.timestamp >= deadline); }
    function c() external view { if (block.number != deadline) revert(); }
}
"""
    assert functions_hit(source, "block-value-equality") == ["a", "c"]


def test_spot_price_reads():
    source = P + """
contract A {
    IUniswapV2Pair pair; IERC20 token; uint totalShares;
    function a() external view returns (uint) { (uint r0, uint r1,) = pair.getReserves(); return r1 * 1e18 / r0; }
    function b() external view returns (uint) { return token.balanceOf(address(this)) * 1e18 / totalShares; }
    function c() external view returns (uint) { return token.balanceOf(address(this)); }
    function d() external view returns (uint) { uint b = token.balanceOf(msg.sender); return b * 2; }
    function e() external view returns (uint) { return oracle.consult(address(token), 1e18); }
}
"""
    found = hits(source, "spot-price-read")
    assert sorted(s.detail["function"] for s in found) == ["a", "b"]
    assert all(s.severity in ("low", "medium") for s in found)


def test_erc20_return_ignored_and_raw_calls():
    source = P + """
contract A {
    IERC20 token;
    function a(address to, uint v) external { token.transfer(to, v); }
    function b(address to, uint v) external { require(token.transfer(to, v)); }
    function c(address to, uint v) external { bool ok = token.transferFrom(msg.sender, to, v); require(ok); }
    function d(address to, uint v) external { token.safeTransfer(to, v); }
    function e(address to, uint v) external { payable(to).transfer(v); }
}
"""
    assert functions_hit(source, "erc20-return-ignored") == ["a"]
    assert functions_hit(source, "erc20-raw-call") == ["b", "c"]
    assert all(s.severity == "info" for s in hits(source, "erc20-raw-call"))


def test_approve_zero_first_is_informational():
    source = P + """
contract A {
    IERC20 token;
    function a(address to, uint v) external { require(token.approve(to, v)); }
    function b(address to, uint v) external { require(token.approve(to, 0)); require(token.approve(to, v)); }
}
"""
    found = hits(source, "approve-not-zero-first")
    assert [s.detail["function"] for s in found] == ["a"]
    assert found[0].severity == "info"


def test_unbounded_loops():
    source = P + """
contract A {
    address[] users; mapping(address => uint) bal; uint[10] fixedArr; uint total; IERC20 token;
    function a() external { for (uint i = 0; i < users.length; i++) { payable(users[i]).transfer(1); } }
    function b() external { for (uint i; i < users.length; ++i) { bal[users[i]] = 0; } }
    function c() external view returns (uint s) { for (uint i; i < users.length; ++i) { s += bal[users[i]]; } }
    function d() external { for (uint i; i < fixedArr.length; ++i) { total += fixedArr[i]; } }
    function e(address[] calldata list) external { for (uint i; i < list.length; ++i) { require(token.transfer(list[i], 1)); } }
    function f() external { for (uint i; i < 10; ++i) { total += 1; } }
    function g() external { uint i; while (i < users.length) { total += 1; i++; } }
}
"""
    found = hits(source, "loop-unbounded")
    by_fn = {s.detail["function"]: s for s in found}
    assert sorted(by_fn) == ["a", "b", "e", "g"]
    assert by_fn["a"].severity == "medium" and by_fn["a"].detail["external_calls"] == 1
    assert by_fn["b"].severity == "low" and by_fn["b"].detail["bound_origin"] == "storage"
    assert by_fn["e"].detail["bound_origin"] == "parameter"


def test_ecrecover_zero_address_check():
    source = P + """
contract A {
    address signer; mapping(address => uint) nonces;
    function a(bytes32 h, uint8 v, bytes32 r, bytes32 s) external view { address who = ecrecover(h, v, r, s); require(who == signer); }
    function b(bytes32 h, uint8 v, bytes32 r, bytes32 s) external view { address who = ecrecover(h, v, r, s); require(who != address(0) && who == signer); }
}
"""
    assert functions_hit(source, "ecrecover-zero-address") == ["a"]


def test_signature_replay_hints():
    source = P + """
contract A {
    address signer; mapping(address => uint) nonces; bytes32 DOMAIN_SEPARATOR;
    function a(bytes32 h, bytes calldata sig) external { require(ECDSA.recover(h, sig) == signer); }
    function b(uint amt, bytes calldata sig) external {
        bytes32 h = keccak256(abi.encode(block.chainid, address(this), amt, nonces[msg.sender]++));
        require(ECDSA.recover(h, sig) == signer);
    }
    function c(uint amt, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 h = keccak256(abi.encode(DOMAIN_SEPARATOR, msg.sender, amt, nonces[msg.sender]++));
        address who = ecrecover(h, v, r, s); require(who != address(0));
    }
}
"""
    assert functions_hit(source, "signature-replay") == ["a"]


def test_encode_packed_collision_needs_two_dynamic_args_and_a_hash():
    source = P + """
contract A {
    function a(string memory x, string memory y) external pure returns (bytes32) { return keccak256(abi.encodePacked(x, y)); }
    function b(string memory x, uint y) external pure returns (bytes32) { return keccak256(abi.encodePacked(x, y)); }
    function c(string memory x, string memory y) external pure returns (bytes memory) { return abi.encodePacked(x, y); }
    function d(string memory x, string memory y) external pure returns (bytes32) { return keccak256(abi.encode(x, y)); }
    function e(bytes memory x, uint[] memory y) external pure returns (bytes32) { return sha256(abi.encodePacked(x, y)); }
}
"""
    assert functions_hit(source, "encodepacked-collision") == ["a", "e"]


@pytest.mark.parametrize("pragma, expected", [
    ("pragma solidity 0.8.20;", []),
    ("pragma solidity =0.8.24;", []),
    ("pragma solidity ^0.8.0;", ["pragma-floating"]),
    ("pragma solidity >=0.4.22 <0.9.0;", ["pragma-floating", "pragma-old"]),
    ("pragma solidity 0.4.24;", ["pragma-old"]),
    ("", ["pragma-missing"]),
])
def test_pragma_detectors(pragma, expected):
    kinds = sorted(s.kind.split(".", 1)[1] for s in lint_solidity(pragma + "\ncontract A { }"))
    assert kinds == expected


def test_shadowed_state_variable_across_in_file_inheritance():
    source = P + """
contract Base { address internal owner; uint private secret; }
contract Mid is Base { uint y; }
contract Top is Mid { address owner; uint secret; uint z; function f() external pure { uint y = 1; y; } }
"""
    found = hits(source, "shadowed-state-variable")
    titles = sorted(s.title.split(": ", 1)[1] for s in found)
    assert titles == [
        "Top.owner shadows the state variable declared in Base",
        "Top.secret shadows the state variable declared in Base",
    ]
    assert found[0].evidence == "address owner;"


def test_missing_event_on_privileged_setter_is_info():
    source = P + """
contract A {
    address owner; uint fee;
    event FeeSet(uint f);
    modifier onlyOwner() { require(msg.sender == owner); _; }
    function quiet(uint f) external onlyOwner { fee = f; }
    function loud(uint f) external onlyOwner { fee = f; emit FeeSet(f); }
}
"""
    found = hits(source, "missing-event")
    assert [s.detail["function"] for s in found] == ["quiet"]
    assert found[0].severity == "info"


def test_assembly_inventory_lists_notable_opcodes():
    source = P + """
contract A {
    function a() external view returns (uint r) { assembly { r := sload(0) } }
    function b(address t) external { assembly ("memory-safe") { pop(delegatecall(gas(), t, 0, 0, 0, 0)) } }
}
"""
    found = hits(source, "assembly-inventory")
    assert len(found) == 1 and found[0].severity == "info"
    blocks = found[0].detail["blocks"]
    assert [b["line"] for b in blocks] == [4, 5]
    assert blocks[0]["opcodes"] == ["sload"] and blocks[1]["flags"] == ["memory-safe"]
    assert "delegatecall" in found[0].title
    assert hits(P + "contract A { uint x; }", "assembly-inventory") == []


def test_payable_without_msg_value():
    source = P + """
contract A {
    uint total;
    function a() external payable { total += 1; }
    function b() external payable { total += msg.value; }
    function c() external payable { _acc(); }
    function _acc() internal { total += msg.value; }
    function d() external payable { assembly { sstore(0, callvalue()) } }
    receive() external payable { }
    constructor() payable { }
    function e() external payable virtual;
}
interface I { function p() external payable; }
"""
    assert functions_hit(source, "payable-no-msg-value") == ["a"]


def test_msg_value_inside_loop_and_payable_multicall():
    source = P + """
contract A {
    address[] users; mapping(address => uint) bal;
    function a() external payable { for (uint i; i < users.length; ++i) { bal[users[i]] += msg.value; } }
    function b(bytes[] calldata data) external payable {
        for (uint i; i < data.length; ++i) { (bool ok, ) = address(this).delegatecall(data[i]); require(ok); }
    }
    function c() external payable { bal[msg.sender] += msg.value; for (uint i; i < 3; ++i) { } }
}
"""
    found = hits(source, "msg-value-in-loop")
    assert sorted((s.detail["function"], s.detail["variant"]) for s in found) == [
        ("a", "msg.value"), ("b", "delegatecall")]


def test_legacy_source_is_handled():
    source = """pragma solidity ^0.4.18;
contract Old {
    address owner; uint bal;
    function Old() public { owner = msg.sender; }
    function () public payable { bal += msg.value; }
    function w() public { msg.sender.call.value(bal)(); bal = 0; }
    modifier onlyOwner { if (msg.sender != owner) throw; _; }
    function x(address o) onlyOwner { owner = o; }
    function y(address o) { owner = o; }
}
"""
    assert functions_hit(source, "cei-external-call-before-write") == ["w"]
    assert functions_hit(source, "unprotected-privileged-write") == ["y"]
    assert functions_hit(source, "unchecked-low-level-call") == ["w"]
    assert len(hits(source, "pragma-old")) == 1


def test_per_detector_cap_is_reported():
    source = P + "contract A { function f(address a) external {" + ' a.call("");' * 500 + " } }"
    signals = lint_solidity(source)
    assert len([s for s in signals if s.kind == "solidity.unchecked-low-level-call"]) == 120
    capped = [s for s in signals if s.kind == "solidity.scan-capped"]
    assert len(capped) == 1 and capped[0].severity == "info"
    assert capped[0].detail["dropped"] == {"solidity.unchecked-low-level-call": 380}


# --------------------------------------------------------------------------- redaction

def _secret_source():
    return (
        "pragma solidity 0.8.20; // key %s\n"
        'import "https://user:%s@example.com/x.sol?token=%s";\n'
        "/* %s */\n"
        "contract A {\n"
        '  string constant KEY = "%s"; bytes32 constant PK = 0x%s; string k2 = \'%s\';\n'
        "  address owner;\n"
        '  function set(address o) external { owner = o; o.call(abi.encodeWithSignature("x(string)", "%s")); }\n'
        '  function h(address o) external { o.call(hex"%s"); o.call(abi.encode(0x%s)); }\n'
        "}\n"
    ) % (FAKE_KEY, FAKE_KEY, FAKE_KEY, FAKE_KEY, FAKE_KEY, FAKE_HEX, FAKE_AWS + "abcdefgh",
         FAKE_KEY, FAKE_HEX + "00", FAKE_HEX)


def test_secrets_never_appear_in_signals():
    signals = lint_solidity(_secret_source(), filename="a.sol")
    blob = json.dumps([s.to_dict() for s in signals])
    assert len(hits(_secret_source(), "unchecked-low-level-call")) == 3
    for raw in (FAKE_KEY, FAKE_AWS, FAKE_HEX, FAKE_KEY[:16]):
        assert raw not in blob
    assert "redacted" in blob


def test_secrets_never_appear_in_parse_summary_or_lint_many_output():
    source = _secret_source()
    sf = parse_solidity(source, filename="a.sol")
    blob = (json.dumps(sf.to_dict()) + json.dumps(summarize_contracts(sf))
            + json.dumps(lint_many({"a.sol": source})))
    for raw in (FAKE_KEY, FAKE_AWS, FAKE_HEX, FAKE_KEY[:16]):
        assert raw not in blob
    assert sf.imports[0].path == "https://***@example.com/x.sol"


def test_evidence_is_bounded_for_huge_literals():
    source = P + 'contract A { function f(address a) external { a.call("' + "Zq9" * 50_000 + '"); } }'
    signals = lint_solidity(source)
    assert signals
    assert all(len(s.evidence) <= 320 for s in signals)
    assert "Zq9" * 8 not in json.dumps([s.to_dict() for s in signals])


# --------------------------------------------------------------------------- summaries

SURFACE = P + """
contract V is Ownable {
    uint public total; address internal a; mapping(address => uint) public bal;
    constructor() { }
    receive() external payable { }
    function deposit() external payable { bal[msg.sender] += msg.value; }
    function withdraw(uint x) public nonReentrant { payable(msg.sender).transfer(x); }
    function peek() external view returns (uint) { return total; }
    function sweep(IERC20 t) external onlyOwner { t.safeTransfer(msg.sender, 1); }
    function _i() internal { }
    function p() private { }
}
interface IV { function deposit() external payable; }
"""


def test_summarize_contracts_external_surface():
    summary = summarize_contracts(parse_solidity(SURFACE))
    assert sorted(summary) == ["IV", "V"]
    v = summary["V"]
    rows = {row["function"]: row for row in v["external_surface"]}
    assert list(rows) == ["receive", "deposit", "withdraw", "peek", "sweep"]
    assert rows["deposit"]["mutability"] == "payable" and rows["deposit"]["moves_value"] is True
    assert rows["withdraw"]["modifiers"] == ["nonReentrant"] and rows["withdraw"]["moves_value"] is True
    assert rows["withdraw"]["signature"] == "withdraw(uint)"
    assert rows["peek"]["mutability"] == "view" and rows["peek"]["moves_value"] is False
    assert rows["sweep"]["modifiers"] == ["onlyOwner"] and rows["sweep"]["moves_value"] is True
    assert v["bases"] == ["Ownable"] and v["has_constructor"] is True
    assert v["internal_functions"] == 2 and v["payable"] == 2
    assert v["public_state"] == ["total", "bal"] and v["state_variables"] == 3
    assert summary["IV"]["kind"] == "interface"
    assert summary["IV"]["external_surface"][0]["has_body"] is False
    json.dumps(summary)


def test_summarize_contracts_handles_duplicates_and_bad_input():
    summary = summarize_contracts(parse_solidity("contract A { } contract A { }"))
    assert len(summary) == 2 and "A" in summary
    assert summarize_contracts(parse_solidity("")) == {}
    from_text = summarize_contracts("contract A { function f() external { } }")
    assert from_text["A"]["external_surface"][0]["function"] == "f"
    with pytest.raises(TypeError):
        summarize_contracts(5)


def test_lint_many_report_shape_and_totals():
    report = lint_many({
        "b.sol": "contract B { function f() external { selfdestruct(payable(msg.sender)); } }",
        "a.sol": P + "contract A { }",
        "c.sol": 5,
    })
    assert list(report["files"]) == ["a.sol", "b.sol", "c.sol"]
    assert report["files"]["a.sol"]["signals"] == []
    assert report["files"]["c.sol"]["error"] and report["files"]["c.sol"]["signals"] == []
    b = report["files"]["b.sol"]
    assert b["error"] == "" and "B" in b["contracts"]
    assert {s["kind"] for s in b["signals"]} >= {"solidity.selfdestruct-reachable", "solidity.pragma-missing"}
    assert all(s["location"].startswith("b.sol:") for s in b["signals"])
    totals = report["totals"]
    assert totals["files"] == 3
    assert totals["signals"] == len(b["signals"]) == sum(totals["by_severity"].values())
    assert totals["by_kind"]["solidity.selfdestruct-reachable"] == 1
    assert "high" not in [k for k, v in totals["by_severity"].items() if v]
    json.dumps(report)


def test_lint_many_is_order_independent_and_empty_safe():
    files = {"z.sol": VAULT, "a.sol": SURFACE}
    forward = json.dumps(lint_many(files), sort_keys=True)
    backward = json.dumps(lint_many(dict(reversed(list(files.items())))), sort_keys=True)
    assert forward == backward
    empty = lint_many({})
    assert empty["files"] == {} and empty["totals"]["signals"] == 0


# --------------------------------------------------------------------------- performance

def _synthetic_megabyte():
    template = """
contract Pool%d is Base%d {
    mapping(address => uint256) public balances;
    address public owner;
    IERC20 public token;
    address[] public users;

    modifier onlyOwner() { require(msg.sender == owner, "no"); _; }

    function deposit() external payable { balances[msg.sender] += msg.value; }

    function withdraw(uint256 amount) external {
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        balances[msg.sender] -= amount;
    }

    function setOwner(address next) external { owner = next; }

    function price() external view returns (uint256) {
        return token.balanceOf(address(this)) * 1e18 / users.length;
    }

    function payout() external onlyOwner {
        for (uint256 i = 0; i < users.length; i++) { token.transfer(users[i], 1); }
    }
}
"""
    chunks = [P]
    size = len(P)
    index = 0
    while size < 1_000_000:
        chunk = template % (index, index)
        chunks.append(chunk)
        size += len(chunk)
        index += 1
    return "".join(chunks)


def test_performance_guard_on_one_megabyte_synthetic_source():
    source = _synthetic_megabyte()
    assert len(source) >= 1_000_000
    started = time.perf_counter()
    sf = parse_solidity(source, filename="big.sol")
    signals = lint_solidity(sf)
    summary = summarize_contracts(sf)
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0
    assert len(sf.contracts) > 1000 and len(summary) == len(sf.contracts)
    assert any(s.kind == "solidity.scan-capped" for s in signals)
    assert all(s.severity != "high" for s in signals)


@pytest.mark.parametrize("unit, repeat", [
    ("(", 1_000_000),
    ("}", 1_000_000),
    ("/* ", 333_334),
    ('"', 1_000_000),
    ("a.call();", 111_112),
])
def test_performance_guard_on_hostile_megabyte(unit, repeat):
    source = unit * repeat
    assert len(source) >= 1_000_000
    started = time.perf_counter()
    signals = lint_solidity(source)
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0
    assert len(signals) <= 500
