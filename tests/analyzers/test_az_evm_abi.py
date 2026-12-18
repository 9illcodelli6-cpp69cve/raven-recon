"""EVM ABI reader: Keccak vectors, parsing, review candidates, comparison, selector lookup, hostile input."""
import hashlib
import json
import time

import pytest

from raven.analyzers import evm_abi
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.evm_abi import (
    MAX_ENTRIES,
    MAX_HASH_BYTES,
    MAX_PARAMS,
    MAX_SIGNATURE_CHARS,
    MAX_TUPLE_DEPTH,
    AbiComparison,
    AbiParse,
    AbiReview,
    compare_abis,
    decode_selector,
    event_topic,
    find_selector_collisions,
    function_selector,
    keccak256,
    lookup_selector,
    parse_abi,
    review_abi,
    surface_table,
    to_markdown,
    to_signals,
)

TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
FORBIDDEN_WORDS = ("vulnerable", "exploitable", "confirmed")


def fn(name, inputs=(), outputs=(), mut="nonpayable", **extra):
    entry = {"type": "function", "name": name, "inputs": [{"name": "", "type": t} for t in inputs],
             "outputs": [{"name": "", "type": t} for t in outputs], "stateMutability": mut}
    entry.update(extra)
    return entry


def ev(name, inputs=(), anonymous=False):
    return {"type": "event", "name": name, "anonymous": anonymous,
            "inputs": [{"name": "", "type": t, "indexed": i == 0} for i, t in enumerate(inputs)]}


def from_signature(signature, mut="nonpayable", kind="function"):
    """Entry for a flat signature such as ``transfer(address,uint256)`` (no tuples)."""
    name, _, rest = signature.partition("(")
    types = [t for t in rest[:-1].split(",") if t]
    return ev(name, types) if kind == "event" else fn(name, types, mut=mut)


ERC20_FUNCTIONS = [
    fn("totalSupply", outputs=["uint256"], mut="view"),
    fn("balanceOf", ["address"], ["uint256"], "view"),
    fn("transfer", ["address", "uint256"], ["bool"]),
    fn("allowance", ["address", "address"], ["uint256"], "view"),
    fn("approve", ["address", "uint256"], ["bool"]),
    fn("transferFrom", ["address", "address", "uint256"], ["bool"]),
]
ERC20_EVENTS = [ev("Transfer", ["address", "address", "uint256"]), ev("Approval", ["address", "address", "uint256"])]
ERC20 = ERC20_FUNCTIONS + ERC20_EVENTS


def kinds(review):
    return [(c.kind, c.signature) for c in review.candidates]


def interface(review, name):
    return next((m for m in review.interfaces if m.name == name), None)


# --------------------------------------------------------------------------- Keccak-256

def test_keccak_empty_vector():
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert keccak256("") == keccak256(b"")


@pytest.mark.parametrize("signature,selector", [
    ("transfer(address,uint256)", "0xa9059cbb"),
    ("balanceOf(address)", "0x70a08231"),
    ("approve(address,uint256)", "0x095ea7b3"),
    ("Error(string)", "0x08c379a0"),
    ("Panic(uint256)", "0x4e487b71"),
])
def test_known_selectors(signature, selector):
    assert function_selector(signature) == selector


def test_transfer_event_topic():
    assert event_topic("Transfer(address,address,uint256)") == TRANSFER_TOPIC


def test_keccak_is_not_sha3_256():
    assert keccak256(b"") != hashlib.sha3_256(b"").digest()
    assert keccak256(b"abc") != hashlib.sha3_256(b"abc").digest()


def test_permutation_and_absorb_match_hashlib_when_sha3_padding_is_used():
    # Same sponge with the SHA-3 domain byte must equal hashlib; covers block boundaries.
    for length in list(range(0, 140)) + [271, 272, 273, 408, 1000]:
        data = bytes((i * 7 + length) % 256 for i in range(length))
        assert evm_abi._sponge(data, 0x06) == hashlib.sha3_256(data).digest(), length


def test_keccak_multi_block_input_differs_per_length():
    digests = {keccak256(b"x" * n) for n in (135, 136, 137, 272)}
    assert len(digests) == 4


def test_keccak_accepts_str_bytes_bytearray():
    assert keccak256("abc") == keccak256(b"abc") == keccak256(bytearray(b"abc")) == keccak256(memoryview(b"abc"))
    assert len(keccak256("abc")) == 32


def test_keccak_input_is_capped():
    assert keccak256(b"a" * MAX_HASH_BYTES)
    with pytest.raises(ValueError):
        keccak256(b"a" * (MAX_HASH_BYTES + 1))
    with pytest.raises(ValueError):
        keccak256("a" * (MAX_HASH_BYTES + 1))


@pytest.mark.parametrize("bad", [None, 5, ["a"], {"a": 1}])
def test_keccak_rejects_other_types(bad):
    with pytest.raises(ValueError):
        keccak256(bad)


@pytest.mark.parametrize("bad", ["", "a" * (MAX_SIGNATURE_CHARS + 1), None, 7, b"transfer()"])
def test_selector_helpers_reject_bad_signatures(bad):
    with pytest.raises(ValueError):
        function_selector(bad)
    with pytest.raises(ValueError):
        event_topic(bad)


def test_keccak_hashes_5000_signatures_quickly():
    evm_abi._cached_hash_hex.cache_clear()
    start = time.perf_counter()
    selectors = {function_selector(f"perfGuard{i}(address,uint256,bytes)") for i in range(5000)}
    assert time.perf_counter() - start < 2.0
    assert len(selectors) > 4990


# --------------------------------------------------------------------------- parse_abi

def test_parse_json_text_and_list_agree():
    from_text = parse_abi(json.dumps(ERC20))
    from_list = parse_abi(ERC20)
    assert isinstance(from_text, AbiParse)
    assert from_text.to_dict() == from_list.to_dict()
    assert [f.name for f in from_list.functions] == [
        "allowance", "approve", "balanceOf", "totalSupply", "transfer", "transferFrom"]
    assert from_list.entries_seen == 8 and from_list.skipped == 0 and not from_list.truncated


def test_parse_bytes_input():
    assert parse_abi(json.dumps(ERC20).encode()).to_dict() == parse_abi(ERC20).to_dict()


@pytest.mark.parametrize("artifact", [
    {"abi": ERC20, "bytecode": {"object": "0x6080"}, "methodIdentifiers": {}},          # Foundry
    {"_format": "hh-sol-artifact-1", "contractName": "Token", "abi": ERC20, "bytecode": "0x"},  # Hardhat
    {"contractName": "Token", "abi": ERC20, "networks": {}, "schemaVersion": "3"},     # Truffle
    {"contractName": "Token", "abi": json.dumps(ERC20)},                                # ABI kept as a string
    {"language": "Solidity", "output": {"abi": ERC20}},                                 # solc metadata
])
def test_parse_build_artifact_shapes(artifact):
    parsed = parse_abi(artifact)
    assert len(parsed.functions) == 6 and len(parsed.events) == 2
    assert parsed.contract_name in ("", "Token")
    assert parse_abi(json.dumps(artifact)).to_dict() == parsed.to_dict()


def test_parse_returns_same_object_for_parsed_input():
    parsed = parse_abi(ERC20)
    assert parse_abi(parsed) is parsed


def test_tuple_components_are_expanded():
    entry = {"type": "function", "name": "foo", "stateMutability": "nonpayable", "outputs": [], "inputs": [
        {"name": "items", "type": "tuple[]", "components": [
            {"name": "amount", "type": "uint256"}, {"name": "who", "type": "address"}]},
        {"name": "data", "type": "bytes"}]}
    parsed = parse_abi([entry])
    f = parsed.functions[0]
    assert f.signature == "foo((uint256,address)[],bytes)"
    assert f.selector == function_selector("foo((uint256,address)[],bytes)")
    assert [p.name for p in f.inputs] == ["items", "data"]


def test_nested_tuples_and_fixed_arrays():
    entry = {"type": "function", "name": "bar", "inputs": [
        {"type": "tuple[2][]", "components": [
            {"type": "tuple", "components": [{"type": "bytes32[3]"}, {"type": "bool"}]},
            {"type": "string"}]}]}
    assert parse_abi([entry]).functions[0].signature == "bar(((bytes32[3],bool),string)[2][])"


def test_type_aliases_are_canonical():
    parsed = parse_abi([fn("f", ["uint", "int", "fixed", "ufixed", "address payable", "uint8[]", "bytes4"])])
    assert parsed.functions[0].signature == "f(uint256,int256,fixed128x18,ufixed128x18,address,uint8[],bytes4)"


def test_legacy_constant_and_payable_flags():
    legacy = [
        {"type": "function", "name": "getX", "constant": True, "inputs": [], "outputs": [{"type": "uint256"}]},
        {"type": "function", "name": "pay", "payable": True, "inputs": []},
        {"type": "function", "name": "poke", "constant": False, "payable": False, "inputs": []},
        {"type": "fallback", "payable": True},
    ]
    parsed = parse_abi(legacy)
    assert {f.name: f.mutability for f in parsed.functions} == {"getX": "view", "pay": "payable", "poke": "nonpayable"}
    assert parsed.has_fallback and parsed.fallback_payable


def test_state_mutability_wins_over_legacy_flags_and_unknown_is_noted():
    parsed = parse_abi([
        {"type": "function", "name": "a", "stateMutability": "pure", "payable": True, "inputs": []},
        {"type": "function", "name": "b", "stateMutability": "sideways", "constant": True, "inputs": []},
    ])
    assert {f.name: f.mutability for f in parsed.functions} == {"a": "pure", "b": "view"}
    assert any("unknown stateMutability" in note for note in parsed.notes)


def test_missing_type_defaults_to_function():
    parsed = parse_abi([{"name": "ping", "inputs": [], "outputs": []}])
    assert parsed.functions[0].signature == "ping()" and parsed.functions[0].mutability == "nonpayable"


def test_event_topic0_indexed_and_anonymous():
    parsed = parse_abi([ev("Transfer", ["address", "address", "uint256"]), ev("Quiet", ["uint256"], anonymous=True)])
    quiet, transfer = parsed.events
    assert transfer.topic0 == TRANSFER_TOPIC and transfer.inputs[0].indexed and not transfer.inputs[1].indexed
    assert quiet.anonymous and quiet.topic0 == "" and quiet.signature_hash == event_topic("Quiet(uint256)")
    assert quiet.to_dict()["topic0"] == ""


def test_custom_error_selectors():
    parsed = parse_abi([{"type": "error", "name": "Error", "inputs": [{"type": "string"}]},
                        {"type": "error", "name": "Unauthorized", "inputs": []}])
    assert {e.signature: e.selector for e in parsed.errors} == {
        "Error(string)": "0x08c379a0", "Unauthorized()": function_selector("Unauthorized()")}


def test_constructor_receive_fallback():
    parsed = parse_abi([
        {"type": "constructor", "inputs": [{"name": "owner_", "type": "address"}], "stateMutability": "payable"},
        {"type": "receive", "stateMutability": "payable"},
        {"type": "fallback", "stateMutability": "nonpayable"},
        {"type": "constructor", "inputs": []},
    ])
    assert parsed.constructor.signature == "constructor(address)" and parsed.constructor.selector == ""
    assert parsed.constructor.mutability == "payable"
    assert parsed.has_receive and parsed.has_fallback and not parsed.fallback_payable
    assert any("extra constructor" in note for note in parsed.notes)


@pytest.mark.parametrize("bad", [
    "", "not json", "{", "[1,2", "42", '"text"', "null", '{"abi": 5}', '{"contractName": "X"}',
    None, 42, 3.5, {"abi": "not json"}, {"abi": {"type": "function"}}, ("tuple",), {"output": {"abi": None}},
])
def test_malformed_top_level_raises_value_error(bad):
    with pytest.raises(ValueError):
        parse_abi(bad)


def test_oversize_text_is_rejected():
    with pytest.raises(ValueError):
        parse_abi("[" + " " * evm_abi.MAX_ABI_CHARS + "]")
    with pytest.raises(ValueError):
        parse_abi(b" " * (evm_abi.MAX_ABI_CHARS + 1))


def test_deeply_nested_json_is_a_clean_error():
    with pytest.raises(ValueError):
        parse_abi("[" * 200_000)
    with pytest.raises(ValueError):
        parse_abi("[" * 100_000 + "]" * 100_000 + "x")


def test_invalid_entries_are_skipped_and_counted():
    parsed = parse_abi([
        5, "text", None, [],
        {"type": "function", "name": "bad name", "inputs": []},
        {"type": "function", "name": 7, "inputs": []},
        {"type": "function", "name": "f", "inputs": "nope"},
        {"type": "function", "name": "g", "inputs": [5]},
        {"type": "function", "name": "h", "inputs": [{"name": "x"}]},
        {"type": "teapot", "name": "t"},
        {"type": ["function"], "name": "t"},
        fn("ok"),
    ])
    assert [f.name for f in parsed.functions] == ["ok"]
    assert parsed.skipped == 11 and parsed.entries_seen == 12 and not parsed.truncated
    assert parsed.notes and all(note.startswith("entries skipped") for note in parsed.notes)


@pytest.mark.parametrize("bad_type", [
    "uint7", "uint0", "uint264", "int08", "bytes0", "bytes33", "uint256[", "uint256[]]", "uint256[-1]",
    "fixed8", "ufixed128x81", "uint256 ", " uint256", "uint256;drop", "tuple", "(uint256)", "", "bytes32x2",
    "a" * 500, "uint256" + "[]" * 17,
])
def test_invalid_parameter_types_are_skipped(bad_type):
    parsed = parse_abi([{"type": "function", "name": "f", "inputs": [{"type": bad_type}]}])
    assert parsed.functions == () and parsed.skipped == 1


def test_strict_mode_raises_with_index_and_no_echo():
    marker = "zz-marker-" + "q" * 20
    with pytest.raises(ValueError) as info:
        parse_abi([fn("ok"), {"type": "function", "name": marker + " x", "inputs": []}], strict=True)
    assert "ABI entry 1" in str(info.value) and marker not in str(info.value)


def nested_tuple(levels):
    param = {"type": "uint256"}
    for _ in range(levels):
        param = {"type": "tuple", "components": [param]}
    return {"type": "function", "name": "deep", "inputs": [param]}


def test_tuple_nesting_cap():
    ok = parse_abi([nested_tuple(MAX_TUPLE_DEPTH)])
    assert ok.functions[0].signature == "deep" + "(" * (MAX_TUPLE_DEPTH + 1) + "uint256" + ")" * (MAX_TUPLE_DEPTH + 1)
    assert not ok.truncated
    capped = parse_abi([nested_tuple(MAX_TUPLE_DEPTH + 1), fn("ok")])
    assert [f.name for f in capped.functions] == ["ok"] and capped.truncated and capped.skipped == 1
    assert any("tuple nesting" in note for note in capped.notes)
    with pytest.raises(ValueError):
        parse_abi([nested_tuple(MAX_TUPLE_DEPTH + 1)], strict=True)


def test_self_referencing_components_do_not_recurse_forever():
    param = {"type": "tuple", "components": []}
    param["components"].append(param)
    parsed = parse_abi([{"type": "function", "name": "loop", "inputs": [param]}])
    assert parsed.functions == () and parsed.truncated


def test_parameter_count_cap():
    ok = parse_abi([fn("wide", ["bool"] * MAX_PARAMS)])
    assert len(ok.functions[0].inputs) == MAX_PARAMS
    capped = parse_abi([fn("wide", ["bool"] * (MAX_PARAMS + 1))])
    assert capped.functions == () and capped.truncated
    huge = parse_abi([fn("wide", ["bool"] * 50_000)])
    assert huge.functions == () and huge.truncated


def test_signature_length_cap():
    capped = parse_abi([fn("long", ["uint256[1234567890][1234567890]"] * 200), fn("ok")])
    assert [f.name for f in capped.functions] == ["ok"] and capped.truncated
    assert any(str(MAX_SIGNATURE_CHARS) in note for note in capped.notes)


def test_entry_cap_sets_truncated():
    small = parse_abi([fn(f"f{i}") for i in range(6)], max_entries=4)
    assert len(small.functions) == 4 and small.truncated and small.entries_seen == 4
    assert any("first 4 of 6" in note for note in small.notes)
    # Repeated signatures keep this cheap; the hard cap still applies.
    many = parse_abi([fn(f"f{i % 7}") for i in range(MAX_ENTRIES + 25)])
    assert many.truncated and many.entries_seen == MAX_ENTRIES and len(many.functions) == 7
    with pytest.raises(ValueError):
        parse_abi(ERC20, max_entries="5")


def test_duplicate_signatures_are_merged():
    parsed = parse_abi([fn("f", ["uint256"]), fn("f", ["uint"]), fn("f", ["address"])])
    assert [f.signature for f in parsed.functions] == ["f(address)", "f(uint256)"]
    assert any("repeat a signature" in note for note in parsed.notes)


def test_output_order_does_not_depend_on_entry_order():
    forward = parse_abi(ERC20 + [fn("setFee", ["uint256"]), fn("Zed"), fn("alpha")])
    backward = parse_abi(list(reversed(ERC20 + [fn("setFee", ["uint256"]), fn("Zed"), fn("alpha")])))
    assert forward.to_dict() == backward.to_dict()
    assert review_abi(forward).to_dict() == review_abi(backward).to_dict()
    assert to_markdown(forward) == to_markdown(backward)


def test_library_types_are_kept_and_noted():
    parsed = parse_abi([fn("add", ["EnumerableSet.AddressSet storage", "address"]), fn("use", ["contract IERC20"])])
    assert parsed.functions[0].signature == "add(EnumerableSet.AddressSet storage,address)"
    assert parsed.functions[0].selector == function_selector("add(EnumerableSet.AddressSet storage,address)")
    assert any("non-elementary" in note for note in parsed.notes)


def test_surface_table_rows():
    rows = surface_table(json.dumps(ERC20))
    row = next(r for r in rows if r["name"] == "transfer")
    assert row == {
        "name": "transfer", "signature": "transfer(address,uint256)", "selector": "0xa9059cbb",
        "stateMutability": "nonpayable",
        "inputs": [{"name": "", "type": "address", "indexed": False}, {"name": "", "type": "uint256", "indexed": False}],
        "outputs": [{"name": "", "type": "bool", "indexed": False}],
    }
    assert len(rows) == 6


def test_parameter_names_are_kept_only_when_plain():
    parsed = parse_abi([{"type": "function", "name": "f", "inputs": [
        {"name": "amount", "type": "uint256"}, {"name": "<b>x</b>|y", "type": "address"}, {"name": 5, "type": "bool"}]}])
    assert [p.name for p in parsed.functions[0].inputs] == ["amount", "", ""]


def test_secrets_in_artifact_or_rejected_entries_never_come_out():
    secret = "sk_" + "live_" + "A1b2C3d4" * 3
    token = "gh" + "p_" + "Z9y8X7w6" * 4
    artifact = {
        "contractName": "Vault",
        "deployer": {"privateKey": secret, "note": token},
        "metadata": json.dumps({"api_key": secret}),
        "abi": ERC20 + [
            {"type": "function", "name": secret + " " + token, "inputs": []},
            {"type": "function", "name": "f", "inputs": [{"name": secret + "!", "type": token + "!"}]},
            {"type": token, "name": "g"},
            fn("setKey", ["bytes32"], apiKey=secret),
        ],
    }
    parsed = parse_abi(artifact)
    review = review_abi(artifact)
    blob = json.dumps([
        parsed.to_dict(), review.to_dict(), [s.to_dict() for s in to_signals(artifact)], to_markdown(artifact),
        surface_table(artifact), compare_abis(artifact, ERC20).to_dict(),
    ])
    assert secret not in blob and token not in blob and secret[:12] not in blob and token[:12] not in blob
    assert parsed.skipped == 3
    with pytest.raises(ValueError) as info:
        parse_abi(artifact, strict=True)
    assert secret not in str(info.value) and token not in str(info.value)
    with pytest.raises(ValueError) as info:
        parse_abi('{"abi": [' + secret)
    assert secret not in str(info.value)


# --------------------------------------------------------------------------- review candidates

@pytest.mark.parametrize("name,category,severity", [
    ("setFee", "config", "low"),
    ("updateOracle", "config", "low"),
    ("set_fee", "config", "low"),
    ("upgradeTo", "upgrade", "medium"),
    ("upgradeToAndCall", "upgrade", "medium"),
    ("upgradeBeacon", "upgrade", "medium"),
    ("setImplementation", "upgrade", "medium"),
    ("setBeaconLogic", "upgrade", "medium"),
    ("pause", "pause", "low"),
    ("unpause", "pause", "low"),
    ("mint", "funds", "low"),
    ("burnFrom", "funds", "low"),
    ("withdrawAll", "funds", "low"),
    ("sweep", "funds", "low"),
    ("rescueTokens", "funds", "low"),
    ("transferOwnership", "ownership", "low"),
    ("grantRole", "ownership", "low"),
    ("revokeRole", "ownership", "low"),
    ("setOwner", "ownership", "low"),
    ("execute", "generic-call", "medium"),
    ("multicall", "multicall", "low"),
    ("delegateBySig", "delegate", "low"),
    ("delegatecall", "generic-call", "medium"),
    ("kill", "destroy", "medium"),
    ("destroy", "destroy", "medium"),
    ("selfDestruct", "destroy", "medium"),
    ("emergencySelfdestruct", "destroy", "medium"),
])
def test_privileged_looking_names(name, category, severity):
    review = review_abi([fn(name, ["uint256"])])
    found = [c for c in review.candidates if c.kind == "privileged-name"]
    assert len(found) == 1
    assert (found[0].category, found[0].severity) == (category, severity)
    assert "read the access control of this function in the source" in found[0].reason
    assert found[0].selector == function_selector(name + "(uint256)")


@pytest.mark.parametrize("name", ["settle", "setup", "minted", "updated", "burned", "skill", "executor", "initial",
                                  "transfer", "deposit", "swap", "x", "_", "$"])
def test_ordinary_names_are_not_privileged_candidates(name):
    review = review_abi([fn(name, ["uint256"])])
    assert review.candidates == ()


def test_view_and_pure_functions_are_never_candidates():
    review = review_abi([fn("setFee", ["uint256"], mut="view"), fn("upgradeTo", ["address"], mut="pure"),
                         fn("execute", ["address", "bytes"], mut="view")])
    assert review.candidates == ()


def test_payable_functions_are_listed():
    review = review_abi([fn("deposit", mut="payable"), fn("swap", ["uint256"])])
    assert kinds(review) == [("payable-function", "deposit()")]
    assert review.candidates[0].severity == "low"


def test_initializer_on_upgradeable_looking_abi():
    abi = [fn("initialize", ["address"]), fn("upgradeToAndCall", ["address", "bytes"], mut="payable"),
           fn("proxiableUUID", outputs=["bytes32"], mut="view"), ev("Upgraded", ["address"]), ev("Initialized", ["uint64"])]
    review = review_abi(abi)
    init = next(c for c in review.candidates if c.kind == "initializer")
    assert init.severity == "medium" and "cannot be called twice or by anyone" in init.reason
    assert "upgradeToAndCall(address,bytes)" in review.upgradeable_markers
    assert "Initialized(uint64) event" in review.upgradeable_markers
    assert review.candidates[0].kind == "privileged-name" and review.candidates[0].category == "upgrade"


def test_initializer_without_upgradeable_markers_is_low():
    review = review_abi([fn("initialize", ["address"]), fn("__Ownable_init"), fn("init"), fn("reinitialize", ["uint8"])])
    found = [c for c in review.candidates if c.kind == "initializer"]
    assert len(found) == 4 and {c.severity for c in found} == {"low"}
    assert all("no constructor arguments" in c.reason for c in found)
    with_ctor = review_abi([fn("initialize"), {"type": "constructor", "inputs": [{"type": "address"}]}])
    assert "no constructor arguments" not in with_ctor.candidates[0].reason


def test_generic_call_shape():
    review = review_abi([
        fn("forward", ["address", "uint256", "bytes"]),
        {"type": "function", "name": "batch", "stateMutability": "nonpayable",
         "inputs": [{"type": "tuple[]", "components": [{"type": "address"}, {"type": "bytes"}]}]},
        fn("execute", ["address", "bytes"]),
        fn("store", ["bytes"]),
        fn("pay", ["address"]),
        fn("tag", ["address", "bytes32"]),
    ])
    shaped = {c.signature: c.severity for c in review.candidates if c.kind == "generic-call-shape"}
    assert shaped == {"forward(address,uint256,bytes)": "low", "batch((address,bytes)[])": "low",
                      "execute(address,bytes)": "medium"}


def test_token_transfer_shapes_are_not_generic_calls():
    review = review_abi([
        fn("safeTransferFrom", ["address", "address", "uint256", "bytes"]),
        fn("safeTransferFrom", ["address", "address", "uint256", "uint256", "bytes"]),
        fn("safeBatchTransferFrom", ["address", "address", "uint256[]", "uint256[]", "bytes"]),
        fn("onERC721Received", ["address", "address", "uint256", "bytes"]),
    ])
    assert [c for c in review.candidates if c.kind == "generic-call-shape"] == []


def test_receive_and_fallback_candidates():
    review = review_abi([{"type": "receive", "stateMutability": "payable"},
                         {"type": "fallback", "stateMutability": "payable"}])
    by_kind = {c.kind: c for c in review.candidates}
    assert by_kind["receive-present"].severity == "info"
    assert by_kind["fallback-present"].severity == "low" and "payable" in by_kind["fallback-present"].title
    quiet = review_abi([{"type": "fallback", "stateMutability": "nonpayable"}])
    assert quiet.candidates[0].severity == "info" and "not payable" in quiet.candidates[0].title


def test_erc20_full_interface_detected():
    review = review_abi(ERC20)
    match = interface(review, "ERC-20")
    assert match.status == "full" and match.present == match.required == 6
    assert match.missing_functions == () and match.missing_events == ()
    assert [m.name for m in review.interfaces] == ["ERC-20"]
    assert review.candidates == ()


def test_erc20_without_approval_event_is_partial():
    review = review_abi(ERC20_FUNCTIONS + [ERC20_EVENTS[0]])
    match = interface(review, "ERC-20")
    assert match.status == "partial" and match.missing_events == ("Approval(address,address,uint256)",)
    partial = next(c for c in review.candidates if c.kind == "partial-interface")
    assert partial.severity == "low" and "Approval(address,address,uint256) event" in partial.reason


def test_erc20_missing_one_function_is_partial_and_half_is_not_listed():
    review = review_abi(ERC20_FUNCTIONS[:5] + ERC20_EVENTS)
    match = interface(review, "ERC-20")
    assert match.status == "partial" and match.missing_functions == ("transferFrom(address,address,uint256)",)
    assert interface(review_abi(ERC20_FUNCTIONS[:3]), "ERC-20") is None


ERC721 = [from_signature(s, "view" if s.split("(")[0] in ("balanceOf", "ownerOf", "getApproved", "isApprovedForAll")
                         else "nonpayable") for s in (
    "balanceOf(address)", "ownerOf(uint256)", "safeTransferFrom(address,address,uint256,bytes)",
    "safeTransferFrom(address,address,uint256)", "transferFrom(address,address,uint256)", "approve(address,uint256)",
    "setApprovalForAll(address,bool)", "getApproved(uint256)", "isApprovedForAll(address,address)")] + [
    ev("Transfer", ["address", "address", "uint256"]), ev("Approval", ["address", "address", "uint256"]),
    ev("ApprovalForAll", ["address", "address", "bool"])]


def test_erc721_is_not_reported_as_partial_erc20():
    review = review_abi(ERC721)
    assert [(m.name, m.status) for m in review.interfaces] == [("ERC-721", "full")]


@pytest.mark.parametrize("name,functions,events", [
    ("Ownable", ["owner()", "transferOwnership(address)"], ["OwnershipTransferred(address,address)"]),
    ("AccessControl",
     ["hasRole(bytes32,address)", "getRoleAdmin(bytes32)", "grantRole(bytes32,address)",
      "revokeRole(bytes32,address)", "renounceRole(bytes32,address)"],
     ["RoleGranted(bytes32,address,address)", "RoleRevoked(bytes32,address,address)",
      "RoleAdminChanged(bytes32,bytes32,bytes32)"]),
    ("UUPS", ["proxiableUUID()", "upgradeToAndCall(address,bytes)"], ["Upgraded(address)"]),
    ("Pausable", ["paused()"], ["Paused(address)", "Unpaused(address)"]),
    ("ERC-1155",
     ["balanceOf(address,uint256)", "balanceOfBatch(address[],uint256[])", "setApprovalForAll(address,bool)",
      "isApprovedForAll(address,address)", "safeTransferFrom(address,address,uint256,uint256,bytes)",
      "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)"],
     ["TransferSingle(address,address,address,uint256,uint256)",
      "TransferBatch(address,address,address,uint256[],uint256[])", "ApprovalForAll(address,address,bool)",
      "URI(string,uint256)"]),
    ("ERC-4626",
     ["asset()", "totalAssets()", "convertToShares(uint256)", "convertToAssets(uint256)", "maxDeposit(address)",
      "previewDeposit(uint256)", "deposit(uint256,address)", "maxMint(address)", "previewMint(uint256)",
      "mint(uint256,address)", "maxWithdraw(address)", "previewWithdraw(uint256)",
      "withdraw(uint256,address,address)", "maxRedeem(address)", "previewRedeem(uint256)",
      "redeem(uint256,address,address)"],
     ["Deposit(address,address,uint256,uint256)", "Withdraw(address,address,address,uint256,uint256)"]),
])
def test_other_interfaces_full_and_partial(name, functions, events):
    abi = [from_signature(s) for s in functions] + [from_signature(s, kind="event") for s in events]
    assert interface(review_abi(abi), name).status == "full"
    without_events = review_abi([from_signature(s) for s in functions])
    assert interface(without_events, name).status == "partial"
    assert set(interface(without_events, name).missing_events) == set(events)


def test_uups_without_upgrade_function_is_partial():
    match = interface(review_abi([fn("proxiableUUID", outputs=["bytes32"], mut="view"), ev("Upgraded", ["address"])]),
                      "UUPS")
    assert match.status == "partial"
    assert match.missing_functions == ("upgradeTo(address) or upgradeToAndCall(address,bytes)",)


def test_setter_without_matching_event_is_info():
    review = review_abi([fn("setFee", ["uint256"]), fn("setOracle", ["address"]), ev("OracleUpdated", ["address"])])
    weak = [c for c in review.candidates if c.kind == "setter-without-event"]
    assert [(c.signature, c.severity) for c in weak] == [("setFee(uint256)", "info")]
    assert weak[0].confidence <= 0.3
    assert review.candidates[-1].kind == "setter-without-event"


def test_candidates_are_ranked_and_capped():
    abi = [fn("setFee", ["uint256"]), fn("upgradeTo", ["address"]), fn("deposit", mut="payable"),
           fn("execute", ["address", "bytes"]), {"type": "receive", "stateMutability": "payable"}]
    review = review_abi(abi)
    order = {"medium": 0, "low": 1, "info": 2}
    ranks = [(order[c.severity], -c.score) for c in review.candidates]
    assert ranks == sorted(ranks) and review.candidates[0].signature == "upgradeTo(address)"
    assert not review.truncated
    capped = review_abi(abi, max_candidates=2)
    assert len(capped.candidates) == 2 and capped.truncated
    assert capped.candidates == review.candidates[:2]
    assert any("first 2 of" in note for note in capped.notes)
    with pytest.raises(ValueError):
        review_abi(abi, max_candidates=None)


def test_review_carries_measured_notes_limits_and_neutral_wording():
    abi = ERC20 + [fn("upgradeTo", ["address"]), fn("initialize"), fn("execute", ["address", "bytes"], mut="payable"),
                   fn("burn", ["uint256"]), fn("collate_propagate_storage", ["bytes16"]), 5,
                   {"type": "fallback", "stateMutability": "payable"}]
    review = review_abi(abi)
    assert isinstance(review, AbiReview) and review.measured and review.limits and review.notes
    assert parse_abi(abi).measured and parse_abi(abi).limits
    text = json.dumps([review.to_dict(), [s.to_dict() for s in to_signals(review)],
                       compare_abis(abi, ERC20).to_dict(), to_markdown(abi)]).lower()
    assert not any(word in text for word in FORBIDDEN_WORDS)
    assert all(c.severity in ("info", "low", "medium") for c in review.candidates)


# --------------------------------------------------------------------------- collisions and comparison

def test_find_selector_collisions_inside_one_abi():
    assert function_selector("burn(uint256)") == function_selector("collate_propagate_storage(bytes16)") == "0x42966c68"
    abi = [fn("burn", ["uint256"]), fn("collate_propagate_storage", ["bytes16"]), fn("transfer", ["address", "uint256"])]
    collisions = find_selector_collisions(abi)
    assert len(collisions) == 1
    assert collisions[0].to_dict() == {"selector": "0x42966c68", "kind": "function",
                                       "signatures": ["burn(uint256)", "collate_propagate_storage(bytes16)"]}
    review = review_abi(abi)
    assert review.candidates[0].kind == "selector-collision" and review.candidates[0].severity == "medium"
    assert find_selector_collisions(ERC20) == ()


def test_compare_finds_proxy_implementation_selector_clash():
    proxy = [fn("many_msg_babbage", ["bytes1"]), fn("admin", outputs=["address"], mut="view"),
             fn("upgradeTo", ["address"])]
    result = compare_abis(proxy, ERC20, label_a="proxy", label_b="implementation")
    assert isinstance(result, AbiComparison)
    assert [c.to_dict() for c in result.clashes] == [{
        "selector": "0xa9059cbb", "signatures_a": ["many_msg_babbage(bytes1)"],
        "signatures_b": ["transfer(address,uint256)"]}]
    signals = to_signals(result)
    assert signals[0].kind == "evm_abi.selector-clash" and signals[0].severity == "medium"
    assert "proxy" in signals[0].title and "implementation" in signals[0].title


def test_compare_shared_signatures_are_listed_not_clashes():
    result = compare_abis(ERC20 + [fn("owner", outputs=["address"], mut="view")], ERC20)
    assert result.clashes == () and len(result.shared) == 6
    assert [c.signature for c in result.removed] == ["owner()"]


def test_compare_upgrade_diff():
    v1 = ERC20 + [
        fn("getFee", outputs=["uint256"], mut="view"),
        fn("setFee", ["uint256"]),
        fn("legacy", ["uint256"]),
        fn("quote", ["uint256"], ["uint256"], "view"),
        ev("FeeSet", ["uint256"]),
        {"type": "error", "name": "Old", "inputs": []},
    ]
    v2 = ERC20 + [
        fn("getFee", outputs=["uint256"]),                      # view -> nonpayable
        fn("setFee", ["uint256", "address"]),                   # inputs changed
        fn("quote", ["uint256"], ["uint256", "uint256"], "view"),  # outputs changed
        fn("sweep", ["address"]),                               # added
        ev("FeeChanged", ["uint256"]),
        {"type": "error", "name": "New", "inputs": [{"type": "uint256"}]},
    ]
    result = compare_abis(v1, v2, label_a="v1", label_b="v2")
    assert [(c.signature, c.before, c.after) for c in result.changed_mutability] == [("getFee()", "view", "nonpayable")]
    assert [(c.name, c.before, c.after) for c in result.changed_inputs] == [
        ("setFee", "setFee(uint256)", "setFee(uint256,address)")]
    assert [(c.signature, c.before, c.after) for c in result.changed_outputs] == [
        ("quote(uint256)", "uint256", "uint256,uint256")]
    assert [c.signature for c in result.added] == ["sweep(address)"]
    assert [c.signature for c in result.removed] == ["legacy(uint256)"]
    assert result.events_added == ("FeeChanged(uint256)",) and result.events_removed == ("FeeSet(uint256)",)
    assert result.errors_added == ("New(uint256)",) and result.errors_removed == ("Old()",)
    assert result.clashes == () and not result.truncated and result.measured and result.limits
    by_kind = {s.kind: s for s in to_signals(result)}
    assert by_kind["evm_abi.mutability-changed"].severity == "low"
    assert by_kind["evm_abi.function-added"].severity == "low" and "funds" in by_kind["evm_abi.function-added"].title
    assert by_kind["evm_abi.function-removed"].severity == "info"
    assert {"evm_abi.inputs-changed", "evm_abi.outputs-changed"} <= set(by_kind)


def test_compare_overload_changes_stay_added_and_removed():
    result = compare_abis([fn("f", ["uint256"]), fn("f", ["address"])], [fn("f", ["bytes"])])
    assert result.changed_inputs == ()
    assert [c.signature for c in result.removed] == ["f(address)", "f(uint256)"]
    assert [c.signature for c in result.added] == ["f(bytes)"]


def test_compare_identical_abis_is_empty_and_accepts_mixed_input():
    result = compare_abis(json.dumps(ERC20), {"abi": ERC20})
    data = result.to_dict()
    assert data["label_a"] == "a" and data["label_b"] == "b" and len(data["shared"]) == 6
    for key in ("clashes", "added", "removed", "changed_mutability", "changed_inputs", "changed_outputs",
                "events_added", "events_removed", "errors_added", "errors_removed"):
        assert data[key] == []
    assert to_signals(result) == []


def test_compare_row_cap_and_bad_input():
    result = compare_abis([], [fn(f"f{i % 5}", ["uint%d" % (8 * (i // 5 + 1))]) for i in range(20)], max_rows=3)
    assert len(result.added) == 3 and result.truncated
    assert any(note.startswith("added: only the first 3") for note in result.notes)
    assert to_signals(result)[-1].kind == "evm_abi.truncated"
    with pytest.raises(ValueError):
        compare_abis(ERC20, "not json")
    with pytest.raises(ValueError):
        compare_abis(ERC20, ERC20, max_rows=True)


# --------------------------------------------------------------------------- selector lookup

@pytest.mark.parametrize("selector", ["0xa9059cbb", "a9059cbb", "0XA9059CBB", "A9059CBB"])
def test_lookup_selector_forms(selector):
    matches = lookup_selector(ERC20, selector)
    assert [m.to_dict() for m in matches] == [{
        "kind": "function", "name": "transfer", "signature": "transfer(address,uint256)", "selector": "0xa9059cbb"}]


def test_lookup_selector_errors_events_and_misses():
    abi = ERC20 + [{"type": "error", "name": "Error", "inputs": [{"type": "string"}]}]
    assert [(m.kind, m.signature) for m in lookup_selector(abi, "0x08c379a0")] == [("error", "Error(string)")]
    assert [(m.kind, m.signature) for m in lookup_selector(abi, TRANSFER_TOPIC)] == [
        ("event", "Transfer(address,address,uint256)")]
    assert lookup_selector(abi, "0xdeadbeef") == ()
    both = lookup_selector([fn("burn", ["uint256"]), fn("collate_propagate_storage", ["bytes16"])], "42966c68")
    assert [m.signature for m in both] == ["burn(uint256)", "collate_propagate_storage(bytes16)"]


@pytest.mark.parametrize("bad", ["", "0x", "a9059c", "0xa9059cbb00", "zzzzzzzz", "0xa9059cbg", None, 0xa9059cbb,
                                 b"a9059cbb", "a9059cbb\n", " a9059cbb", "a" * 5000])
def test_lookup_selector_rejects_bad_selectors(bad):
    with pytest.raises(ValueError):
        lookup_selector(ERC20, bad)


def test_decode_selector_reads_only_the_first_four_bytes():
    recipient = "000000000000000000000000" + "5a" + "c0ffee1234" * 3 + "abcdef12"
    amount = "%064x" % 123456789123456789
    assert len(recipient) == 64
    result = decode_selector(ERC20, "0xa9059cbb" + recipient + amount)
    assert result.selector == "0xa9059cbb"
    assert [m.signature for m in result.matches] == ["transfer(address,uint256)"]
    assert result.argument_bytes == 64 and result.whole_words
    blob = json.dumps(result.to_dict())
    assert "c0ffee1234" not in blob and amount[-10:] not in blob and "abcdef12" not in blob
    assert result.measured and result.limits


def test_decode_selector_edge_cases():
    assert decode_selector(ERC20, "").selector == "" and "empty calldata" in decode_selector(ERC20, "0x").notes[0]
    assert "shorter than four bytes" in decode_selector(ERC20, "0xa905").notes[0]
    bare = decode_selector(ERC20, "A9059CBB")
    assert bare.selector == "0xa9059cbb" and bare.argument_bytes == 0 and bare.matches
    ragged = decode_selector(ERC20, "0xa9059cbb00")
    assert ragged.argument_bytes == 1 and not ragged.whole_words
    as_bytes = decode_selector(ERC20, bytes.fromhex("70a08231") + b"\x00" * 32)
    assert [m.name for m in as_bytes.matches] == ["balanceOf"] and as_bytes.argument_bytes == 32
    miss = decode_selector(ERC20 + [{"type": "fallback", "stateMutability": "nonpayable"}], "0xdeadbeef")
    assert miss.matches == () and "fallback() is present" in miss.notes[0]
    shared = decode_selector([fn("burn", ["uint256"]), fn("collate_propagate_storage", ["bytes16"])], "0x42966c68")
    assert len(shared.matches) == 2 and "share the selector" in shared.notes[0]


@pytest.mark.parametrize("bad", ["0xa9059cb", "0xzz059cbb", "a9059cbb 00", "0x0xa9059cbb", None, 12, ["a9059cbb"],
                                 "0x" + "a" * (evm_abi.MAX_CALLDATA_CHARS + 2),
                                 b"\x00" * (evm_abi.MAX_CALLDATA_CHARS // 2 + 1)])
def test_decode_selector_rejects_bad_calldata(bad):
    with pytest.raises(ValueError):
        decode_selector(ERC20, bad)


def test_decode_selector_error_does_not_echo_calldata():
    secret_hex = "feedfacecafebeef" * 4
    with pytest.raises(ValueError) as info:
        decode_selector(ERC20, "0xa9059cbb" + secret_hex + "zz")
    assert secret_hex not in str(info.value) and "feedface" not in str(info.value)


# --------------------------------------------------------------------------- signals, Markdown, performance

def test_to_signals_sorted_bounded_and_typed():
    abi = ERC20 + [fn("upgradeTo", ["address"]), fn("setFee", ["uint256"]), fn("deposit", mut="payable"),
                   fn("execute", ["address", "bytes"])]
    signals = to_signals(abi)
    assert signals and all(isinstance(s, Signal) and s.analyzer == "evm_abi" for s in signals)
    assert signals == sort_signals(signals)
    assert all(s.kind.startswith("evm_abi.") and s.severity in ("info", "low", "medium") for s in signals)
    assert any(s.kind == "evm_abi.interface-observed" and "ERC-20" in s.title for s in signals)
    assert signals == to_signals(review_abi(abi)) == to_signals(json.dumps(abi)) == to_signals(parse_abi(abi))
    json.dumps([s.to_dict() for s in signals])
    top = next(s for s in signals if s.kind == "evm_abi.privileged-name")
    assert top.detail["review_candidate"] is True and top.detail["reason"] and top.location.startswith("0x")
    capped = to_signals(abi, max_signals=3)
    assert len(capped) == 3 and capped[-1].kind == "evm_abi.truncated" and capped[:2] == signals[:2]
    with pytest.raises(ValueError):
        to_signals(abi, max_signals="3")
    with pytest.raises(ValueError):
        to_signals(object())


def test_to_signals_marks_a_truncated_parse():
    signals = to_signals(parse_abi([fn("setFee", ["uint256"]), fn("b"), fn("c")], max_entries=1))
    assert signals[-1].kind == "evm_abi.truncated"


def test_everything_serialises_to_json():
    abi = ERC20 + [fn("burn", ["uint256"]), {"type": "constructor", "inputs": [{"type": "address"}]}]
    for obj in (parse_abi(abi), review_abi(abi), compare_abis(abi, ERC20), decode_selector(abi, "0x42966c68"),
                find_selector_collisions(abi + [fn("collate_propagate_storage", ["bytes16"])])[0],
                lookup_selector(abi, "42966c68")[0]):
        assert json.loads(json.dumps(obj.to_dict())) == obj.to_dict()


def test_markdown_surface_table():
    text = to_markdown({"contractName": "Token", "abi": ERC20 + [
        fn("deposit", mut="payable"), {"type": "receive", "stateMutability": "payable"},
        {"type": "constructor", "inputs": [{"type": "string"}]}, "junk"]})
    lines = text.splitlines()
    assert lines[0] == "### ABI surface: Token"
    assert "7 functions, 2 events, 0 errors; receive: yes; fallback: no" in text
    assert "| `transfer(address,uint256)` | `0xa9059cbb` | nonpayable | bool |" in lines
    table = [line for line in lines if line.startswith("| `")]
    assert table[0].startswith("| `deposit()`") and len(table) == 7
    assert "Constructor: `constructor(string)`" in text and "skipped entries=1" in text
    assert all(line.count("|") == 5 for line in table)
    short = to_markdown(ERC20, max_rows=2)
    assert "4 more functions not shown" in short and short.startswith("### ABI surface: contract")
    assert to_markdown([]).count("| `") == 0


def test_empty_abi_gives_empty_results():
    parsed = parse_abi("[]")
    assert parsed.functions == () and parsed.constructor is None and not parsed.truncated
    review = review_abi([])
    assert review.candidates == () and review.interfaces == () and review.collisions == ()
    assert to_signals([]) == [] and surface_table([]) == []


def test_hostile_megabyte_inputs_finish_quickly():
    junk_entry = {"type": "function", "name": "a" * 4000, "inputs": [{"type": "(" * 300, "components": "x" * 200}]}
    hostile = json.dumps([junk_entry] * 240 + [{"type": "x" * 3000}] * 10)
    assert 900_000 < len(hostile) <= evm_abi.MAX_ABI_CHARS
    start = time.perf_counter()
    parsed = parse_abi(hostile)
    with pytest.raises(ValueError):
        parse_abi("{" * 1_000_000)
    with pytest.raises(ValueError):
        parse_abi('[{"type":"function","name":"' + "A" * 1_500_000)
    with pytest.raises(ValueError):
        decode_selector([], "0x" + "g" * 1_000_000)
    decode_selector([], "0x" + "ab" * 900_000)
    review_abi(parsed)
    assert time.perf_counter() - start < 2.0
    assert parsed.functions == () and parsed.skipped == 250


def test_full_size_abi_is_parsed_and_reviewed_within_budget():
    abi = [fn(f"setValue{i}", ["address", "uint256"]) for i in range(1500)]
    start = time.perf_counter()
    parsed = parse_abi(json.dumps(abi))
    review = review_abi(parsed)
    compare_abis(parsed, parsed)
    to_markdown(parsed)
    assert time.perf_counter() - start < 2.0
    assert len(parsed.functions) == 1500 and len(review.candidates) == evm_abi.MAX_CANDIDATES and review.truncated
