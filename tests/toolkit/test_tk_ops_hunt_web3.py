"""Tests for raven.toolkit.ops_hunt_web3 (contract ABI and storage layout review operations).

Everything runs offline on inline data.  The registry is isolated so only the
module under test is loaded.  Fake secrets are built from pieces so that no
credential-shaped literal appears in this file.
"""
from __future__ import annotations

import builtins
import copy
import json
import os
import re
import socket
import subprocess
import time

import pytest

from raven import toolkit
from raven.analyzers import evm_abi, storage_layout
from raven.toolkit import OpContext, ops_hunt_web3

OPS = ops_hunt_web3.operations()
OP_IDS = [op.id for op in OPS]
BY_ID = {op.id: op for op in OPS}
WRAPPED = ("evm_abi", "storage_layout")

A_SURFACE = "analyzers.evm_abi_surface"
A_REVIEW = "analyzers.evm_abi_review"
A_SIGNALS = "analyzers.evm_abi_signals"
A_COMPARE = "analyzers.evm_abi_compare"
A_SELECTOR = "analyzers.evm_abi_selector"
A_LOOKUP = "analyzers.evm_abi_lookup"
A_MARKDOWN = "analyzers.evm_abi_markdown"
L_SLOTS = "analyzers.storage_layout_slots"
L_REVIEW = "analyzers.storage_layout_review"
L_SIGNALS = "analyzers.storage_layout_signals"
L_DIFF = "analyzers.storage_layout_diff"
L_MARKDOWN = "analyzers.storage_layout_markdown"
ABI_OPS = [A_SURFACE, A_REVIEW, A_SIGNALS, A_LOOKUP, A_MARKDOWN]
LAYOUT_OPS = [L_SLOTS, L_REVIEW, L_SIGNALS, L_MARKDOWN]

# Every (operation, text parameter, json parameter) pair that carries a document.
DOCUMENTS = (
    [(op_id, "text", "json") for op_id in ABI_OPS + LAYOUT_OPS]
    + [(A_COMPARE, "a_text", "a_json"), (A_COMPARE, "b_text", "b_json"),
       (L_DIFF, "old_text", "old_json"), (L_DIFF, "new_text", "new_json"),
       (L_MARKDOWN, "new_text", "new_json")])
DOCUMENT_IDS = ["%s-%s" % (op_id.split(".")[1], text) for op_id, text, _ in DOCUMENTS]

# Fake secrets, built from pieces.
GH_KEY = "gh" + "p_" + "A1b2C3d4" * 5
JWT = ".".join(("eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiIxMjM0NSJ9", "c2ln" + "bmF0dXJlMTIzNDU2"))
SECRETS = (GH_KEY, JWT)
ARGUMENTS = "c0ffee" + "ab12" * 30 + "9f"            # 64 bytes of made-up calldata arguments
CANARY = "Zq7CanaryKp0Lm3Xv9Rt"

TRANSFER = "0xa9059cbb"
TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
SHARED_SELECTOR = "0x42966c68"                        # burn(uint256) and the signature below
VERDICT_WORDS = re.compile(r"vulnerab|exploit|confirmed", re.IGNORECASE)
ADDRESS_SHAPE = re.compile(r"0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")


def fn(name, mutability="nonpayable", inputs=(), outputs=()):
    return {"type": "function", "name": name, "stateMutability": mutability,
            "inputs": [{"name": label, "type": kind} for label, kind in inputs],
            "outputs": [{"name": "", "type": kind} for kind in outputs]}


ABI = BY_ID[A_REVIEW].example["json"]
ABI_NEW = BY_ID[A_COMPARE].example["b_json"]
BURN = fn("burn", inputs=[("amount", "uint256")])
LOOKALIKE = fn("collate_propagate_storage", inputs=[("x", "bytes16")])
RICH_ABI = {"contractName": "Vault", "abi": ABI + [
    {"type": "constructor", "stateMutability": "nonpayable", "inputs": [{"name": "o", "type": "address"}]},
    {"type": "receive", "stateMutability": "payable"},
    {"type": "fallback", "stateMutability": "payable"},
    {"type": "error", "name": "NotOwner", "inputs": []},
    fn("initialize"), BURN, LOOKALIKE]}

LAYOUT = BY_ID[L_DIFF].example["old_json"]
LAYOUT_NEW = BY_ID[L_DIFF].example["new_json"]
VAULT = "src/Vault.sol:Vault"


def var(label, slot, type_id, offset=0, contract=VAULT):
    return {"astId": 100 + slot, "contract": contract, "label": label, "offset": offset,
            "slot": str(slot), "type": type_id}


def rich_layout():
    data = copy.deepcopy(LAYOUT)
    data["types"]["t_struct(Config)5_storage"] = {
        "encoding": "inplace", "label": "struct Vault.Config", "numberOfBytes": "64",
        "members": [var("fee", 0, "t_uint256"),
                    var("ledger", 1, "t_mapping(t_address,t_uint256)")]}
    data["types"]["t_array(t_uint256)2000_storage"] = {
        "encoding": "inplace", "label": "uint256[2000]", "numberOfBytes": "64000",
        "base": "t_uint256"}
    data["storage"].append(var("config", 51, "t_struct(Config)5_storage"))
    data["storage"].append(var("history", 53, "t_array(t_uint256)2000_storage"))
    return data


def secret_layout():
    data = rich_layout()
    data["storage"][2]["contract"] = "src/" + GH_KEY + ".sol:Vault"
    data["storage"][3]["label"] = "bal ances " + GH_KEY
    data["types"]["t_uint256"]["label"] = "uint256 token=" + GH_KEY
    data["types"]["t_address"]["label"] = "address " + JWT
    return data


def secret_abi():
    return {"contractName": GH_KEY, "abi": ABI + [
        fn(GH_KEY, inputs=[(GH_KEY, "address")]),
        {"type": "event", "name": GH_KEY, "inputs": []},
        {"type": "error", "name": GH_KEY, "inputs": []},
        fn("spaced name " + JWT)]}


def big_layout(count):
    types = {"t_uint256": LAYOUT["types"]["t_uint256"]}
    return {"storage": [var("v%d" % index, index, "t_uint256") for index in range(count)],
            "types": types}


HOSTILE = {
    "nul": "\x00" * 5000,
    "control": "".join(chr(index) for index in range(1, 32)) * 300,
    "brackets": "[" * 100000,
    "braces": "{" * 100000,
    "nested-json": "[" * 5000 + "]" * 5000,
    "nested-object": '{"a":' * 5000 + "1" + "}" * 5000,
    "nested-layout": '{"storageLayout":' * 900 + "{}" + "}" * 900,
    "padding": " " * 150000 + "x",
    "letters": "a" * 150001,
    "bidi": "\u202e\u2066" * 5000 + "example.com",
    "number": "1e999",
    "string": '"' + CANARY + '"',
    "null-abi": '{"abi": null, "storage": null}',
    "wrong-types": '{"abi": [1, "x", null, [], {"type": 7}], "storage": [1]}',
}


@pytest.fixture(autouse=True)
def isolated_registry(monkeypatch):
    monkeypatch.setattr(toolkit, "BUILTIN_MODULES", ("ops_hunt_web3",))
    toolkit.reset_registry()
    yield
    toolkit.reset_registry()


def run(op_id, params=None, scope=None, now=None):
    out = toolkit.run_operation(op_id, params, context=OpContext(scope=scope, now=now))
    json.dumps(out)
    return out


def ok(op_id, params=None, scope=None, now=None):
    out = run(op_id, params, scope, now)
    assert out["ok"] is True, out
    assert "truncated" not in out
    return out["result"]


def fail(op_id, params=None, code="invalid_input"):
    out = run(op_id, params)
    assert out["ok"] is False, out
    assert out["error"]["code"] == code, out
    assert "result" not in out
    return out["error"]["message"]


def dump(value):
    return json.dumps(value, ensure_ascii=False)


def assert_no_secret(value):
    text = dump(value)
    for secret in SECRETS:
        assert secret not in text


def example(op_id):
    return copy.deepcopy(dict(BY_ID[op_id].example))


def with_document(op_id, text_name, json_name, value, as_text=True):
    """The example of ``op_id`` with one document replaced by ``value``."""
    params = example(op_id)
    params.pop(text_name, None)
    params.pop(json_name, None)
    params[text_name if as_text else json_name] = value
    if op_id == L_MARKDOWN and text_name == "new_text":
        params.setdefault("text", dump(LAYOUT))
    return params


def kinds(rows):
    return [row["kind"] for row in rows]


# --------------------------------------------------------------------------- the catalogue

def test_module_exposes_only_operations():
    assert ops_hunt_web3.__all__ == ["operations"]
    assert [op.id for op in ops_hunt_web3.operations()] == OP_IDS


def test_ids_are_unique_and_cover_both_modules():
    assert len(OP_IDS) == len(set(OP_IDS)) == 12
    for module in WRAPPED:
        assert any(op_id.startswith("analyzers.%s_" % module) for op_id in OP_IDS)


def test_registry_loads_the_module_cleanly():
    assert toolkit.load_errors() == {}
    assert [op.id for op in toolkit.list_operations()] == sorted(OP_IDS)
    assert [op.id for op in toolkit.list_operations("analyzers")] == sorted(OP_IDS)
    assert toolkit.list_operations("reqlab") == []


@pytest.mark.parametrize("op_id", OP_IDS)
def test_id_format_prefix_and_group(op_id):
    op = BY_ID[op_id]
    assert re.fullmatch(r"analyzers\.[a-z][a-z0-9_]*", op_id)
    assert op.group == "analyzers"
    assert op_id.split(".", 1)[1].startswith(tuple(module + "_" for module in WRAPPED))
    assert op.returns in ("json", "text", "signals")


@pytest.mark.parametrize("op_id", OP_IDS)
def test_title_summary_and_tags(op_id):
    op = BY_ID[op_id]
    assert 3 <= len(op.title) <= 40
    summary = op.summary
    assert summary.endswith(".") and len(summary) <= 420
    for phrase in ("offline", "never talks to a chain", "no transaction or calldata",
                   "review candidate"):
        assert phrase in summary, phrase
    assert not VERDICT_WORDS.search(op.title + " " + summary)
    assert 2 <= len(op.tags) <= 5
    assert all(re.fullmatch(r"[a-z][a-z0-9]*", tag) for tag in op.tags)


@pytest.mark.parametrize("op_id", OP_IDS)
def test_parameter_declarations(op_id):
    op = BY_ID[op_id]
    names = [param.name for param in op.params]
    for param in op.params:
        assert param.type in toolkit.PARAM_TYPES
        assert param.description and "\n" not in param.description
        if param.type in ("text", "string", "json"):
            assert 0 < param.max_chars <= toolkit.MAX_INPUT_CHARS, param.name
        if param.name.endswith("text"):
            assert param.type == "text" and not param.required
            assert param.name[:-4] + "json" in names
        if param.name.endswith("json"):
            assert param.type == "json" and not param.required
    assert set(op.example) <= set(names)


@pytest.mark.parametrize("op_id", OP_IDS)
def test_describe_is_json_serialisable(op_id):
    described = toolkit.describe(BY_ID[op_id])
    assert json.loads(json.dumps(described))["id"] == op_id
    assert described["example"] == json.loads(json.dumps(dict(BY_ID[op_id].example)))
    assert not VERDICT_WORDS.search(dump(described))


@pytest.mark.parametrize("op_id", OP_IDS)
def test_example_runs_and_is_small_and_harmless(op_id):
    op = BY_ID[op_id]
    out = run(op_id, example(op_id))
    assert out["ok"] is True, out
    assert out["returns"] == op.returns
    result = out["result"]
    assert result
    if op.returns == "text":
        assert isinstance(result, str) and result.count("\n") >= 4
    elif op.returns == "signals":
        assert isinstance(result, list) and all(row["analyzer"] in WRAPPED for row in result)
    else:
        assert result["measured"] and result["limits"] and isinstance(result["notes"], list)
        assert result["output_cuts"] == {"items": 0, "strings": 0}
        assert "offline" in result["note"]
    shown = dump(dict(op.example))
    assert len(shown) < 4000
    assert not ADDRESS_SHAPE.search(shown)
    assert not VERDICT_WORDS.search(dump(result))


@pytest.mark.parametrize("op_id", OP_IDS)
def test_missing_input_is_an_error_envelope(op_id):
    for params in (None, {}):
        out = run(op_id, params)
        assert out["ok"] is False
        assert out["error"]["code"] == "missing_parameter"
        assert out["operation"] == op_id


@pytest.mark.parametrize("op_id", OP_IDS)
def test_unknown_parameter_is_rejected(op_id):
    params = example(op_id)
    params["path"] = "/etc/hostname"
    assert "path" in fail(op_id, params, "unknown_parameter")


@pytest.mark.parametrize("op_id", OP_IDS)
def test_output_is_deterministic_and_ignores_scope_and_clock(op_id):
    params = example(op_id)
    before = copy.deepcopy(params)
    first = ok(op_id, params)
    second = ok(op_id, params, scope=object(), now=1.0)
    assert first == second
    assert params == before


# --------------------------------------------------------------------------- text and json forms

@pytest.mark.parametrize("op_id,text_name,json_name", DOCUMENTS, ids=DOCUMENT_IDS)
def test_text_and_json_forms_agree(op_id, text_name, json_name):
    document = (ABI if "abi" in op_id else LAYOUT_NEW if text_name == "new_text" else LAYOUT)
    as_text = ok(op_id, with_document(op_id, text_name, json_name, dump(document)))
    as_json = ok(op_id, with_document(op_id, text_name, json_name, document, as_text=False))
    assert as_text == as_json


@pytest.mark.parametrize("op_id,text_name,json_name", DOCUMENTS, ids=DOCUMENT_IDS)
def test_both_forms_together_are_rejected(op_id, text_name, json_name):
    document = ABI if "abi" in op_id else LAYOUT
    params = with_document(op_id, text_name, json_name, dump(document))
    params[json_name] = document
    message = fail(op_id, params)
    assert text_name in message and json_name in message and "not both" in message


@pytest.mark.parametrize("op_id,text_name,json_name", DOCUMENTS, ids=DOCUMENT_IDS)
def test_decoded_document_of_the_wrong_kind_is_rejected(op_id, text_name, json_name):
    for value in ('"' + CANARY + '"', 17, True):
        message = fail(op_id, with_document(op_id, text_name, json_name, value, as_text=False))
        assert "JSON object" in message and CANARY not in message
    if "abi" not in op_id:
        fail(op_id, with_document(op_id, text_name, json_name, [LAYOUT], as_text=False))


@pytest.mark.parametrize("op_id,text_name,json_name", DOCUMENTS, ids=DOCUMENT_IDS)
def test_decoded_document_is_measured_before_use(op_id, text_name, json_name, monkeypatch):
    key = "abi" if "abi" in op_id else "storage"
    deep = {}
    node = deep
    for _ in range(80):
        node[key] = [{}]
        node = node[key][0]
    # Sent as JSON text, so the wrapper's own check answers and not the registry's.
    assert "nested too deeply" in fail(
        op_id, with_document(op_id, text_name, json_name, dump(deep), as_text=False), "too_large")
    monkeypatch.setattr(ops_hunt_web3, "_ABI_CAP", 200)
    monkeypatch.setattr(ops_hunt_web3, "_LAYOUT_CAP", 200)
    document = ABI if "abi" in op_id else LAYOUT
    message = fail(op_id, with_document(op_id, text_name, json_name, document, as_text=False),
                   "too_large")
    assert "too large" in message and "200" in message


def test_text_longer_than_the_cap_is_refused_by_the_registry():
    padded = dump(ABI) + " " * evm_abi.MAX_ABI_CHARS
    assert "too long" in fail(A_SURFACE, {"text": padded}, "too_large")
    assert "too long" in fail(A_LOOKUP, {"text": dump(ABI), "calldata": "ab" * 100001}, "too_large")
    assert "too long" in fail(A_SELECTOR, {"signature": "f(" + "uint256," * 600 + "bool)"},
                              "too_large")


# --------------------------------------------------------------------------- evm_abi: surface

def test_surface_lists_selectors_topics_and_counts():
    result = ok(A_SURFACE, {"text": dump(ABI)})
    by_name = {row["name"]: row for row in result["functions"]}
    assert by_name["transfer"]["selector"] == TRANSFER
    assert by_name["transfer"]["signature"] == "transfer(address,uint256)"
    assert by_name["balanceOf"]["stateMutability"] == "view"
    assert result["events"][0]["topic0"] == TRANSFER_TOPIC
    assert result["counts"] == {"functions": 3, "events": 1, "errors": 0}
    assert result["page"]["returned"] == result["page"]["total"] == result["counts"]
    assert result["constructor"] is None and result["truncated"] is False


def test_surface_reads_a_build_artifact():
    result = ok(A_SURFACE, {"json": RICH_ABI})
    assert result["contract_name"] == "Vault"
    assert result["constructor"]["signature"] == "constructor(address)"
    assert (result["has_receive"], result["has_fallback"], result["fallback_payable"]) == (True,) * 3
    assert [row["signature"] for row in result["errors"]] == ["NotOwner()"]
    assert result["counts"]["functions"] == 6


def test_surface_pages_through_the_functions():
    names = []
    for offset in range(0, 6, 2):
        page = ok(A_SURFACE, {"json": RICH_ABI, "offset": offset, "limit": 2})
        assert page["page"]["returned"]["functions"] == 2
        assert page["page"]["total"]["functions"] == 6
        names += [row["name"] for row in page["functions"]]
    assert len(set(names)) == 6
    beyond = ok(A_SURFACE, {"json": RICH_ABI, "offset": 50})
    assert beyond["functions"] == [] and beyond["counts"]["functions"] == 6


@pytest.mark.parametrize("name,value", [("limit", 0), ("limit", 501), ("offset", -1),
                                        ("offset", 10**7), ("limit", "many")])
def test_surface_rejects_paging_out_of_range(name, value):
    message = fail(A_SURFACE, {"text": dump(ABI), name: value})
    assert name in message


def test_surface_counts_invalid_entries_without_repeating_them():
    entries = ABI + [{"type": CANARY}, {"type": "function", "name": "bad name " + CANARY},
                     CANARY, None]
    result = ok(A_SURFACE, {"json": entries})
    assert result["skipped"] == 4 and result["counts"]["functions"] == 3
    assert any("skipped" in note for note in result["notes"])
    assert CANARY not in dump(result)


# --------------------------------------------------------------------------- evm_abi: review and signals

def test_review_ranks_candidates_with_reasons():
    result = ok(A_REVIEW, {"json": RICH_ABI})
    assert kinds(result["candidates"])[0] == "selector-collision"
    assert {"privileged-name", "initializer", "fallback-present", "receive-present"} <= set(
        kinds(result["candidates"]))
    assert all(row["reason"] and row["severity"] in ("info", "low", "medium")
               for row in result["candidates"])
    assert result["collisions"] == [{"selector": SHARED_SELECTOR, "kind": "function",
                                     "signatures": ["burn(uint256)",
                                                    "collate_propagate_storage(bytes16)"]}]
    assert result["counts"] == {"interfaces": 0, "collisions": 1, "candidates": 6}


def test_review_caps_candidates_and_says_so():
    result = ok(A_REVIEW, {"json": RICH_ABI, "max_candidates": 2})
    assert len(result["candidates"]) == 2 and result["truncated"] is True
    assert any("first 2" in note for note in result["notes"])
    for bad in (0, evm_abi.MAX_CANDIDATES + 1):
        assert "max_candidates" in fail(A_REVIEW, {"json": RICH_ABI, "max_candidates": bad})


def test_abi_signals_are_bounded_review_signals():
    rows = ok(A_SIGNALS, {"json": RICH_ABI})
    assert rows[0]["kind"] == "evm_abi.selector-collision" and rows[0]["severity"] == "medium"
    assert all(row["analyzer"] == "evm_abi" and 0.0 <= row["confidence"] <= 1.0 for row in rows)
    capped = ok(A_SIGNALS, {"json": RICH_ABI, "max_signals": 3})
    assert len(capped) == 3 and capped[-1]["kind"] == "evm_abi.truncated"
    assert "max_signals" in fail(A_SIGNALS, {"json": RICH_ABI, "max_signals": 201})


# --------------------------------------------------------------------------- evm_abi: compare

def test_compare_lists_what_differs_between_two_versions():
    result = ok(A_COMPARE, example(A_COMPARE))
    assert (result["label_a"], result["label_b"]) == ("v1", "v2")
    assert [(row["name"], row["before"], row["after"]) for row in result["changed_mutability"]] == [
        ("transfer", "nonpayable", "payable")]
    assert [row["signature"] for row in result["removed"]] == ["setOwner(address)"]
    assert [row["signature"] for row in result["added"]] == ["setFeeRecipient(address)"]
    assert result["shared"] == ["balanceOf(address)", "transfer(address,uint256)"]
    assert result["listed"]["added"] == 1 and result["listed"]["clashes"] == 0
    assert {"evm_abi.mutability-changed", "evm_abi.function-added",
            "evm_abi.function-removed"} <= set(kinds(result["signals"]))
    assert result["abi_a"]["functions"] == result["abi_b"]["functions"] == 3


def test_compare_reports_a_selector_clash_between_proxy_and_implementation():
    result = ok(A_COMPARE, {"a_json": [LOOKALIKE], "b_text": dump([BURN, ABI[0]]),
                            "label_a": "proxy", "label_b": "implementation"})
    assert result["clashes"] == [{"selector": SHARED_SELECTOR,
                                  "signatures_a": ["collate_propagate_storage(bytes16)"],
                                  "signatures_b": ["burn(uint256)"]}]
    clash = [row for row in result["signals"] if row["kind"] == "evm_abi.selector-clash"]
    assert len(clash) == 1 and "proxy" in clash[0]["title"]


@pytest.mark.parametrize("label", ["a|b", "<script>", "x" * 41, "tab\there", " lead", "new\nline"])
def test_compare_accepts_plain_labels_only(label):
    params = example(A_COMPARE)
    params["label_a"] = label
    message = fail(A_COMPARE, params, "too_large" if len(label) > 40 else "invalid_input")
    assert "label_a" in message


def test_compare_needs_both_documents_and_caps_rows():
    assert "a_text" in fail(A_COMPARE, {"b_json": ABI}, "missing_parameter")
    assert "b_text" in fail(A_COMPARE, {"a_json": ABI}, "missing_parameter")
    many = [fn("f%d" % index) for index in range(12)]
    result = ok(A_COMPARE, {"a_json": [], "b_json": many, "max_rows": 5})
    assert len(result["added"]) == 5 and result["truncated"] is True
    assert "max_rows" in fail(A_COMPARE, {"a_json": [], "b_json": many, "max_rows": 0})


# --------------------------------------------------------------------------- evm_abi: selector and lookup

@pytest.mark.parametrize("signature,selector", [
    ("transfer(address,uint256)", TRANSFER),
    ("balanceOf(address)", "0x70a08231"),
    ("burn(uint256)", SHARED_SELECTOR),
    ("collate_propagate_storage(bytes16)", SHARED_SELECTOR),
    ("  setOwner(address)\n", "0x13af4035"),
])
def test_selector_of_a_canonical_signature(signature, selector):
    result = ok(A_SELECTOR, {"signature": signature})
    assert result["function_selector"] == selector
    assert result["event_topic"].startswith(selector) and len(result["event_topic"]) == 66
    assert result["canonical_shape"] is True
    assert result["signature"] == signature.strip()


def test_selector_matches_the_wrapped_module_for_an_event():
    result = ok(A_SELECTOR, {"signature": "Transfer(address,address,uint256)"})
    assert result["event_topic"] == TRANSFER_TOPIC == evm_abi.event_topic(
        "Transfer(address,address,uint256)")
    assert result["measured"] and len(result["limits"]) == 3


def test_selector_notes_a_text_that_is_not_canonical():
    result = ok(A_SELECTOR, {"signature": "transfer(address to, uint amount)"})
    assert result["canonical_shape"] is False
    assert result["function_selector"] != TRANSFER
    notes = " ".join(result["notes"])
    assert "space" in notes and "uint256" in notes


@pytest.mark.parametrize("signature", [
    "", "   ", "transfer", "transfer(address", "transfer)address(", "(address)", "9lives(bool)",
    "f(a;b)", "f(\x00)", "f(" + CANARY + "{})", "f(bool))", "f((bool)", "drop table(users)--"])
def test_selector_rejects_text_that_is_not_a_signature(signature):
    out = run(A_SELECTOR, {"signature": signature})
    assert out["ok"] is False
    assert out["error"]["code"] in ("invalid_input", "missing_parameter")
    assert CANARY not in out["error"]["message"]


def test_lookup_names_the_signature_of_a_selector():
    for selector in (TRANSFER, TRANSFER[2:].upper(), " 0XA9059CBB "):
        result = ok(A_LOOKUP, {"json": ABI, "selector": selector})
        assert result["input"] == "selector" and result["selector"] == TRANSFER
        assert result["matches"] == [{"kind": "function", "name": "transfer",
                                      "signature": "transfer(address,uint256)",
                                      "selector": TRANSFER}]
        assert result["match_count"] == 1 and result["abi"]["functions"] == 3


def test_lookup_names_an_event_for_a_topic():
    result = ok(A_LOOKUP, {"text": dump(ABI), "selector": TRANSFER_TOPIC})
    assert result["input"] == "topic"
    assert [(row["kind"], row["signature"]) for row in result["matches"]] == [
        ("event", "Transfer(address,address,uint256)")]


def test_lookup_reads_only_the_selector_of_calldata():
    result = ok(A_LOOKUP, {"json": ABI, "calldata": TRANSFER + ARGUMENTS})
    assert result["input"] == "calldata" and result["selector"] == TRANSFER
    assert result["matches"][0]["signature"] == "transfer(address,uint256)"
    assert result["argument_bytes"] == 64 and result["whole_words"] is True
    shown = dump(result)
    assert ARGUMENTS not in shown and ARGUMENTS[:16] not in shown and ARGUMENTS[-16:] not in shown
    assert "never decoded" in result["note"]


def test_lookup_reports_what_is_not_seen():
    unseen = ok(A_LOOKUP, {"json": RICH_ABI, "selector": "0x01020304"})
    assert unseen["matches"] == [] and unseen["match_count"] == 0
    assert "not seen in this ABI" in unseen["notes"][0] and "fallback" in unseen["notes"][0]
    shared = ok(A_LOOKUP, {"json": RICH_ABI, "selector": SHARED_SELECTOR})
    assert shared["match_count"] == 2 and "share the selector" in shared["notes"][0]
    short = ok(A_LOOKUP, {"json": ABI, "calldata": "0x12"})
    assert short["selector"] == "" and short["matches"] == []


@pytest.mark.parametrize("params,code", [
    ({}, "missing_parameter"),
    ({"selector": TRANSFER, "calldata": TRANSFER}, "invalid_input"),
    ({"selector": "0x1234"}, "invalid_input"),
    ({"selector": "transfer"}, "invalid_input"),
    ({"selector": "0x" + "g" * 8}, "invalid_input"),
    ({"calldata": "0xabc"}, "invalid_input"),
    ({"calldata": "zz" + CANARY}, "invalid_input"),
    ({"calldata": TRANSFER + "\x00\x00"}, "invalid_input"),
])
def test_lookup_rejects_bad_selector_input(params, code):
    message = fail(A_LOOKUP, dict(params, json=ABI), code)
    assert CANARY not in message


# --------------------------------------------------------------------------- evm_abi: markdown

def test_abi_markdown_table_lists_state_changing_functions_first():
    text = ok(A_MARKDOWN, {"json": RICH_ABI})
    rows = [line for line in text.splitlines() if line.startswith("| `")]
    assert len(rows) == 6 and "balanceOf(address)" in rows[-1]
    assert "| `transfer(address,uint256)` | `%s` | nonpayable | bool |" % TRANSFER in text
    assert text.startswith("### ABI surface: Vault") and "Constructor: `constructor(address)`" in text
    assert "read access control and behaviour in the source" in text


def test_abi_markdown_caps_rows():
    text = ok(A_MARKDOWN, {"json": RICH_ABI, "max_rows": 2})
    assert len([line for line in text.splitlines() if line.startswith("| `")]) == 2
    assert "4 more functions not shown" in text
    for bad in (0, 1001):
        assert "max_rows" in fail(A_MARKDOWN, {"json": RICH_ABI, "max_rows": bad})


# --------------------------------------------------------------------------- storage_layout: slots

def test_slots_resolve_positions_packing_and_gaps():
    result = ok(L_SLOTS, {"text": dump(LAYOUT)})
    assert result["total_slots"] == 51 and result["variable_count"] == 5
    by_label = {row["label"]: row for row in result["variables"]}
    owner = by_label["owner"]
    assert (owner["slot"], owner["offset"], owner["bytes"]) == (0, 1, 20)
    assert by_label["balances"]["kind"] == "mapping" and by_label["__gap"]["is_gap"] is True
    packed = result["slots"][0]
    assert [row["label"] for row in packed["variables"]] == ["_initialized", "owner"]
    assert packed["unused_bytes"] == 11
    assert result["gaps"] == [{"contract": VAULT, "label": "__gap", "slot": 3, "gap_slots": 48,
                               "type": "uint256[48]"}]
    assert result["contracts"][0]["name"] == "Vault" and result["contracts"][0]["used_slots"] == 3
    assert result["page"]["total"] == {"contracts": 1, "gaps": 1, "variables": 5, "slots": 4}


def test_slots_expand_struct_members_by_depth():
    expanded = ok(L_SLOTS, {"json": rich_layout()})
    config = [row for row in expanded["variables"] if row["label"] == "config"][0]
    assert [(child["label"], child["slot"]) for child in config["children"]] == [
        ("config.fee", 51), ("config.ledger", 52)]
    flat = ok(L_SLOTS, {"json": rich_layout(), "expand_depth": 0})
    assert "children" not in [row for row in flat["variables"] if row["label"] == "config"][0]
    assert flat["expand_depth"] == 0
    for bad in (-1, 17):
        assert "expand_depth" in fail(L_SLOTS, {"json": rich_layout(), "expand_depth": bad})


def test_slots_accept_compiler_output_shapes():
    header = "======= src/Vault.sol:Vault =======\nContract Storage Layout:\n"
    plain = ok(L_SLOTS, {"json": LAYOUT})
    assert ok(L_SLOTS, {"text": header + dump(LAYOUT)}) == plain
    assert ok(L_SLOTS, {"json": {"storageLayout": LAYOUT}}) == plain
    assert ok(L_SLOTS, {"json": {"storage": [], "types": None}})["variable_count"] == 0


def test_slots_page_and_keep_large_numbers_json_safe():
    page = ok(L_SLOTS, {"json": LAYOUT, "offset": 3, "limit": 1})
    assert [row["label"] for row in page["variables"]] == ["balances"]
    assert page["page"]["returned"] == {"contracts": 0, "gaps": 0, "variables": 1, "slots": 1}
    far = copy.deepcopy(LAYOUT)
    far["storage"] = [var("pointer", 0, "t_uint256")]
    far["storage"][0]["slot"] = str(2 ** 200)
    result = ok(L_SLOTS, {"json": far})
    assert result["variables"][0]["slot"] == str(2 ** 200)
    assert isinstance(result["total_slots"], str)


@pytest.mark.parametrize("mutate,expected", [
    (lambda data: data["storage"][0].pop("label"), "label"),
    (lambda data: data["storage"][1].update(slot="-" + CANARY), "slot"),
    (lambda data: data["storage"][2].update(offset=99), "offset"),
    (lambda data: data.update(storage={"a": 1}), "storage"),
    (lambda data: data.pop("storage"), "storage"),
])
def test_slots_reject_a_malformed_layout_without_repeating_it(mutate, expected):
    data = copy.deepcopy(LAYOUT)
    mutate(data)
    message = fail(L_SLOTS, {"json": data})
    assert expected in message and CANARY not in message


# --------------------------------------------------------------------------- storage_layout: review

def test_layout_review_lists_observations_and_what_to_verify():
    result = ok(L_REVIEW, example(L_REVIEW))
    found = kinds(result["items"])
    assert found[0] == "unstructured-slot-overlap"
    assert {"initializer-flag", "sensitive-name-packed"} <= set(found)
    overlap = result["items"][0]
    assert overlap["label"] == "balances" and overlap["detail"]["slot_hex"] == "0x2"
    assert "pasted.config.slot" in overlap["title"]
    assert all(item["verify"] and item["priority"] in ("info", "low", "medium", "high")
               for item in result["items"])
    assert result["page"]["total"] == {"contracts": 1, "items": len(result["items"])}


def test_layout_review_threshold_for_large_arrays():
    default = kinds(ok(L_REVIEW, {"json": rich_layout()})["items"])
    assert "large-static-array" in default and "struct-contains-mapping" in default
    raised = kinds(ok(L_REVIEW, {"json": rich_layout(), "large_array_slots": 5000})["items"])
    assert "large-static-array" not in raised
    for bad in (0, -3, 10**10):
        assert "large_array_slots" in fail(L_REVIEW, {"json": LAYOUT, "large_array_slots": bad})


def test_layout_review_pages_items():
    everything = ok(L_REVIEW, {"json": rich_layout()})["items"]
    page = ok(L_REVIEW, {"json": rich_layout(), "offset": 1, "limit": 2})
    assert page["items"] == everything[1:3]
    assert page["page"]["returned"]["items"] == 2 and page["page"]["total"]["items"] == len(everything)


@pytest.mark.parametrize("known,expected", [
    ("slot 2", "JSON"),
    ({"name": "a", "slot": 1}, "list"),
    ([["a", 1]], "known_slots[0]"),
    ([{"name": "token=" + CANARY, "slot": 1}], "name"),
    ([{"name": "", "slot": 1}], "name"),
    ([{"name": "x" * 81, "slot": 1}], "name"),
    ([{"name": "a", "slot": "0xzz" + CANARY}], "slot"),
    ([{"name": "a", "slot": True}], "slot"),
    ([{"name": "a", "slot": -1}], "slot"),
    ([{"name": "a", "slot": 1.5}], "slot"),
    ([{"name": "a"}], "slot"),
    ([{"name": "a", "slot": 1}] * 257, "at most 256"),
])
def test_layout_review_checks_known_slots(known, expected):
    for op_id in (L_REVIEW, L_SIGNALS):
        message = fail(op_id, {"json": LAYOUT, "known_slots": known})
        assert expected in message and CANARY not in message


def test_layout_signals_are_bounded_review_signals():
    rows = ok(L_SIGNALS, {"json": rich_layout(), "known_slots": [{"name": "pasted", "slot": 2}]})
    assert rows[0]["kind"] == "storage_layout.review.unstructured-slot-overlap"
    assert all(row["analyzer"] == "storage_layout" and row["title"].startswith("Observed: ")
               and row["detail"]["verify"] for row in rows)
    assert len(ok(L_SIGNALS, {"json": rich_layout(), "max_signals": 2})) == 2
    for bad in (0, 201):
        assert "max_signals" in fail(L_SIGNALS, {"json": LAYOUT, "max_signals": bad})


# --------------------------------------------------------------------------- storage_layout: diff

def test_layout_diff_lists_an_inserted_variable_and_what_moved():
    result = ok(L_DIFF, example(L_DIFF))
    assert result["identical"] is False and result["append_only"] is False
    assert (result["old_total_slots"], result["new_total_slots"]) == (51, 52)
    by_kind = {}
    for row in result["candidates"]:
        by_kind.setdefault(row["kind"], []).append(row)
    assert [row["label"] for row in by_kind["variable-inserted"]] == ["feeRate"]
    assert [row["label"] for row in by_kind["variable-moved"]] == ["totalSupply", "balances"]
    assert by_kind["gap-not-reduced"][0]["detail"]["expected_new_gap_slots"] == 47
    assert all(row["verify"] and row["reason"] for row in result["candidates"])
    assert result["candidate_count"] == 4 and result["summary"]["moved"] == 2
    assert kinds(result["signals"])[0] == "storage_layout.diff.variable-inserted"
    assert all(row["title"].startswith("Review candidate: ") for row in result["signals"])


def test_layout_diff_of_identical_layouts_is_empty():
    result = ok(L_DIFF, {"old_text": dump(LAYOUT), "new_json": LAYOUT})
    assert result["identical"] is True
    assert result["candidates"] == [] and result["signals"] == [] and result["candidate_count"] == 0


def test_layout_diff_of_a_variable_added_inside_the_gap():
    newer = copy.deepcopy(LAYOUT)
    newer["types"]["t_array(t_uint256)47_storage"] = {
        "encoding": "inplace", "label": "uint256[47]", "numberOfBytes": "1504", "base": "t_uint256"}
    newer["storage"][4] = var("__gap", 4, "t_array(t_uint256)47_storage")
    newer["storage"].insert(4, var("feeRate", 3, "t_uint256"))
    result = ok(L_DIFF, {"old_json": LAYOUT, "new_json": newer})
    assert set(kinds(result["candidates"])) == {"gap-reduced-as-expected", "variable-added-in-gap"}
    assert {row["priority"] for row in result["candidates"]} == {"info"}
    assert result["summary"]["moved"] == 0 and result["summary"]["added"] == 1


def test_layout_diff_caps_candidates_and_needs_both_layouts():
    result = ok(L_DIFF, dict(example(L_DIFF), max_candidates=1))
    assert len(result["candidates"]) == 1 and result["truncated"] is True
    for bad in (0, storage_layout.MAX_CANDIDATES + 1):
        assert "max_candidates" in fail(L_DIFF, dict(example(L_DIFF), max_candidates=bad))
    assert "old_text" in fail(L_DIFF, {"new_json": LAYOUT}, "missing_parameter")
    assert "new_text" in fail(L_DIFF, {"old_json": LAYOUT}, "missing_parameter")


# --------------------------------------------------------------------------- storage_layout: markdown

def test_layout_markdown_slot_table():
    text = ok(L_MARKDOWN, {"json": LAYOUT})
    assert text.splitlines()[0] == "| Slot | Offset | Bytes | Variable | Type | Contract | Note |"
    assert "| 0 | 1 | 20 | `owner` | address | Vault | packed, 11 bytes unused |" in text
    assert "| 3-50 | 0 | 1536 | `__gap` | uint256[48] | Vault | gap, 48 slots |" in text
    assert "Total slots used: 51. Variables: 5." in text


def test_layout_markdown_diff_table_when_a_newer_layout_is_given():
    text = ok(L_MARKDOWN, {"json": LAYOUT, "new_text": dump(LAYOUT_NEW)})
    assert text.splitlines()[0] == "| Priority | Kind | Variable | Old | New | Reason |"
    assert "| high | variable-inserted | `feeRate` | - | slot 1+0 uint256 (32B) |" in text
    assert "Candidates are places to read, not findings." in text
    same = ok(L_MARKDOWN, {"json": LAYOUT, "new_json": LAYOUT})
    assert "no differences observed" in same


def test_layout_markdown_caps_rows():
    text = ok(L_MARKDOWN, {"json": LAYOUT, "max_rows": 2})
    assert "3 more rows not shown" in text
    diff = ok(L_MARKDOWN, {"json": LAYOUT, "new_json": LAYOUT_NEW, "max_rows": 1})
    assert "3 more candidates not shown" in diff
    for bad in (0, storage_layout.MAX_TABLE_ROWS + 1):
        assert "max_rows" in fail(L_MARKDOWN, {"json": LAYOUT, "max_rows": bad})


# --------------------------------------------------------------------------- redaction

@pytest.mark.parametrize("op_id", LAYOUT_OPS)
def test_credential_shaped_text_in_a_layout_never_comes_out(op_id):
    out = run(op_id, {"json": secret_layout()})
    assert out["ok"] is True, out
    assert_no_secret(out)
    assert "redacted" in dump(out)
    if isinstance(out["result"], dict):
        assert out["result"]["masked_values"] >= 1


def test_credential_shaped_text_in_a_layout_diff_never_comes_out():
    result = ok(L_DIFF, {"old_json": rich_layout(), "new_text": dump(secret_layout())})
    assert_no_secret(result)
    assert result["masked_values"] >= 1 and result["candidates"] and result["signals"]
    assert_no_secret(ok(L_MARKDOWN, {"json": rich_layout(), "new_json": secret_layout()}))


@pytest.mark.parametrize("op_id", ABI_OPS)
def test_credential_shaped_names_in_an_abi_never_come_out(op_id):
    params = {"json": secret_abi()}
    if op_id == A_LOOKUP:
        params["selector"] = evm_abi.function_selector(GH_KEY + "(address)")
    out = run(op_id, params)
    assert out["ok"] is True, out
    assert_no_secret(out)
    if op_id == A_LOOKUP:
        assert out["result"]["match_count"] == 1 and out["result"]["masked_values"] >= 1


def test_credential_shaped_names_in_an_abi_comparison_never_come_out():
    result = ok(A_COMPARE, {"a_json": ABI, "b_json": secret_abi()})
    assert_no_secret(result)
    assert result["listed"]["added"] == 1 and result["masked_values"] >= 1


def test_calldata_arguments_never_come_out_even_when_they_hold_a_token():
    arguments = (GH_KEY + JWT).encode("ascii").hex()
    for calldata in (TRANSFER + arguments, "0x01020304" + arguments, arguments):
        out = run(A_LOOKUP, {"json": ABI, "calldata": calldata})
        assert out["ok"] is True, out
        shown = dump(out)
        assert arguments not in shown and arguments[8:40] not in shown
    message = fail(A_LOOKUP, {"json": ABI, "calldata": TRANSFER + arguments + "zz"})
    assert arguments[:32] not in message


def test_error_messages_do_not_repeat_the_input():
    for op_id, text_name, json_name in DOCUMENTS:
        for text in ('{"abi": "%s", "storage": "%s"}' % (GH_KEY, GH_KEY), GH_KEY + " {" + JWT,
                     '{"storageLayout": {"x": "%s"}}' % JWT):
            out = run(op_id, with_document(op_id, text_name, json_name, text))
            assert_no_secret(out)
            assert CANARY not in dump(out)


def test_an_unexpected_failure_of_a_wrapped_module_stays_generic(monkeypatch):
    def broken(*args, **kwargs):
        raise KeyError(CANARY + GH_KEY)

    monkeypatch.setattr(evm_abi, "review_abi", broken)
    monkeypatch.setattr(storage_layout, "review_layout", broken)
    for op_id in (A_REVIEW, A_SIGNALS, L_REVIEW, L_SIGNALS):
        message = fail(op_id, example(op_id))
        assert "unexpected shape" in message
        assert CANARY not in message and GH_KEY not in message


def test_a_rejection_of_a_wrapped_module_is_passed_on_masked(monkeypatch):
    def rejecting(*args, **kwargs):
        raise ValueError("bad entry near token=" + GH_KEY + " " + "y" * 600)

    monkeypatch.setattr(evm_abi, "to_markdown", rejecting)
    message = fail(A_MARKDOWN, example(A_MARKDOWN))
    assert message.startswith("bad entry near") and GH_KEY not in message
    assert len(message) <= 301


# --------------------------------------------------------------------------- hostile input

@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_hostile_text_gives_a_clean_envelope(name):
    text = HOSTILE[name]
    targets = list(DOCUMENTS) + [(A_LOOKUP, "calldata", "selector"), (A_LOOKUP, "selector", "calldata"),
                                 (A_SELECTOR, "signature", "json")]
    for op_id, text_name, json_name in targets:
        out = run(op_id, with_document(op_id, text_name, json_name, text))
        assert "truncated" not in out
        assert CANARY not in dump(out)
        if out["ok"]:
            # A document without usable entries still gives a bounded, empty result.
            assert len(dump(out)) < 20_000, (op_id, text_name)
        else:
            assert out["error"]["code"] in ("invalid_input", "too_large", "missing_parameter"), out
            assert len(out["error"]["message"]) <= 301


def test_hostile_names_and_types_inside_an_abi_are_skipped():
    entries = [
        fn("ok"),
        fn("ctl\x00\x1b[31m" + CANARY),
        fn("rtl\u202e" + CANARY),
        fn("x" * 5000),
        fn("typed", inputs=[("a", "uint256); drop(" + CANARY)]),
        fn("deep", inputs=[("a", "tuple")]),
        {"type": "function", "name": "wide", "inputs": [{"name": "a", "type": "uint256"}] * 5000},
        {"type": "event", "name": ["list", CANARY]},
    ]
    for op_id in ABI_OPS:
        params = {"json": entries}
        if op_id == A_LOOKUP:
            params["selector"] = TRANSFER
        out = run(op_id, params)
        assert out["ok"] is True, out
        assert CANARY not in dump(out)
    surface = ok(A_SURFACE, {"json": entries})
    assert [row["name"] for row in surface["functions"]] == ["ok"]
    assert surface["skipped"] == 7


def test_a_hostile_label_in_a_layout_is_masked_by_length():
    data = copy.deepcopy(LAYOUT)
    data["storage"][2]["label"] = "| `x` | <img src=x> " + CANARY + " \x00\x1b[0m"
    for op_id in LAYOUT_OPS:
        out = run(op_id, {"json": data})
        assert out["ok"] is True, out
        assert CANARY not in dump(out) and "<img" not in dump(out)


def test_a_large_abi_gives_a_paged_and_bounded_result():
    entries = [fn("setValue%d" % index, inputs=[("value%d" % slot, "uint256") for slot in range(6)])
               for index in range(700)]
    result = ok(A_SURFACE, {"text": dump(entries), "limit": 500})
    assert result["counts"]["functions"] == 700
    assert result["page"]["returned"]["functions"] == 500
    assert len(dump(result)) < toolkit.MAX_OUTPUT_CHARS
    review = ok(A_REVIEW, {"json": entries, "max_candidates": 500})
    assert len(review["candidates"]) == 500 and review["truncated"] is True
    text = ok(A_MARKDOWN, {"json": entries, "max_rows": 1000})
    assert text.count("\n| `") == 700


def test_a_result_larger_than_the_budget_is_cut_and_counted():
    data = copy.deepcopy(LAYOUT)
    members = [var("m%d" % index, index, "t_uint256") for index in range(1500)]
    data["types"]["t_struct(Wide)9_storage"] = {
        "encoding": "inplace", "label": "struct Vault.Wide", "numberOfBytes": str(32 * 1500),
        "members": members}
    data["storage"] = [var("wide%d" % index, index * 1500, "t_struct(Wide)9_storage")
                       for index in range(40)]
    out = run(L_SLOTS, {"json": data, "limit": 500, "expand_depth": 2})
    assert out["ok"] is True and "truncated" not in out
    result = out["result"]
    assert len(dump(result)) < toolkit.MAX_OUTPUT_CHARS
    assert result["output_cuts"]["items"] > 0
    assert result["page"]["returned"]["variables"] < result["page"]["total"]["variables"] == 40
    assert result["total_slots"] == 60000 and result["limits"] and result["note"]


def test_long_strings_are_cut_and_counted():
    signature = "f(" + ",".join(["uint256"] * 300) + ")"
    result = ok(A_SELECTOR, {"signature": signature})
    assert result["function_selector"] == evm_abi.function_selector(signature)
    assert len(result["signature"]) < 1100 and result["signature"].endswith("chars]")
    assert result["output_cuts"]["strings"] == 1
    inputs = [("a%d" % index, "uint256") for index in range(200)]
    wide = ok(A_SURFACE, {"json": [fn("wide", inputs=inputs)]})
    assert wide["functions"][0]["signature"].endswith("chars]")
    assert len(wide["functions"][0]["inputs"]) == 200 and wide["output_cuts"]["strings"] == 1


def test_a_large_layout_diff_stays_bounded():
    old = big_layout(3000)
    new = big_layout(3000)
    for entry in new["storage"]:
        entry["slot"] = str(int(entry["slot"]) + 1)
    out = run(L_DIFF, {"old_json": old, "new_text": dump(new), "max_candidates": 2000})
    assert out["ok"] is True and "truncated" not in out
    result = out["result"]
    assert result["truncated"] is True and 0 < len(result["candidates"]) <= 2000
    assert len(result["signals"]) <= 50
    assert len(dump(result)) < toolkit.MAX_OUTPUT_CHARS


def test_operations_do_not_touch_files_network_processes_or_environment(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("an offline operation reached outside")

    class Sealed(dict):
        def __getitem__(self, key):
            forbidden()

        get = __contains__ = __iter__ = forbidden

    calls = [(op_id, example(op_id)) for op_id in OP_IDS]
    calls += [(L_SLOTS, {"json": secret_layout()}), (A_SURFACE, {"json": secret_abi()}),
              (A_LOOKUP, {"json": ABI, "calldata": TRANSFER + ARGUMENTS})]
    with monkeypatch.context() as patch:
        patch.setattr(socket, "socket", forbidden)
        patch.setattr(socket, "create_connection", forbidden)
        patch.setattr(socket, "getaddrinfo", forbidden)
        patch.setattr(subprocess, "Popen", forbidden)
        patch.setattr(os, "system", forbidden)
        patch.setattr(os, "environ", Sealed())
        patch.setattr(builtins, "open", forbidden)
        outs = [toolkit.run_operation(op_id, params) for op_id, params in calls]
    assert all(out["ok"] is True for out in outs), [out for out in outs if not out["ok"]]


def test_all_examples_together_are_fast():
    started = time.perf_counter()
    for _ in range(3):
        for op_id in OP_IDS:
            assert run(op_id, example(op_id))["ok"] is True
    assert time.perf_counter() - started < 2.0


def test_large_documents_are_read_quickly():
    layout = dump(big_layout(8000))
    entries = dump([fn("setRole%d" % index, inputs=[("who", "address")]) for index in range(1500)])
    started = time.perf_counter()
    assert ok(L_SLOTS, {"text": layout})["variable_count"] == 8000
    assert ok(L_REVIEW, {"text": layout})["variable_count"] == 8000
    assert ok(A_REVIEW, {"text": entries})["counts"]["candidates"] == 100
    assert ok(A_LOOKUP, {"text": entries, "calldata": "0x" + "ab" * 90000})["argument_bytes"] == 89996
    assert time.perf_counter() - started < 4.0
