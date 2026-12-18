"""Storage layout reader and differ: slot map, upgrade diff, single review, hostile input."""
import ast
import copy
import json
import time

import pytest

from raven.analyzers import storage_layout as sl
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.storage_layout import (
    MAX_ENTRIES,
    MAX_SIGNALS,
    MAX_STRUCT_DEPTH,
    MAX_TYPES,
    LayoutDiff,
    LayoutReview,
    StorageLayout,
    diff_layouts,
    diff_table_markdown,
    parse_layout,
    review_layout,
    slot_table_markdown,
    to_signals,
)

OZ = "@openzeppelin/contracts-upgradeable/"
INIT = OZ + "proxy/utils/Initializable.sol:Initializable"
CTX = OZ + "utils/ContextUpgradeable.sol:ContextUpgradeable"
OWN = OZ + "access/OwnableUpgradeable.sol:OwnableUpgradeable"
TOK = "src/Token.sol:Token"

ELEMENTARY = {"uint256": 32, "int256": 32, "uint128": 16, "int128": 16, "uint64": 8,
              "uint16": 2, "uint8": 1, "bool": 1, "address": 20, "bytes32": 32}
CONFIG = ("struct Token.Config", [("rate", "uint128"), ("cap", "uint128"), ("oracle", "address")])
BANNED_WORDS = ("vulnerable", "exploitable", "confirmed", "exploit")


class Builder:
    """Tiny allocator that lays variables out the way the compiler does."""

    def __init__(self):
        self.types = {}
        self.counter = 100

    def type_of(self, spec):
        """Return (type id, bytes, starts_new_slot)."""
        if isinstance(spec, tuple):
            label, members = spec
            type_id = "t_struct(%s)%d_storage" % (label.split(".")[-1], len(members))
            rows, slots = self.allocate([(n, t, None) for n, t in members])
            for row in rows:
                row.pop("contract")
            self.types[type_id] = {"encoding": "inplace", "label": label,
                                   "numberOfBytes": str(32 * slots), "members": rows}
            return type_id, 32 * slots, True
        if spec in ELEMENTARY:
            type_id = "t_" + spec
            self.types[type_id] = {"encoding": "inplace", "label": spec,
                                   "numberOfBytes": str(ELEMENTARY[spec])}
            return type_id, ELEMENTARY[spec], False
        if spec == "string":
            self.types["t_string_storage"] = {"encoding": "bytes", "label": "string", "numberOfBytes": "32"}
            return "t_string_storage", 32, True
        if spec.startswith("enum "):
            type_id = "t_enum(%s)77" % spec.split(".")[-1]
            self.types[type_id] = {"encoding": "inplace", "label": spec, "numberOfBytes": "1"}
            return type_id, 1, False
        if spec.startswith("contract "):
            type_id = "t_contract(%s)88" % spec.split(" ")[1]
            self.types[type_id] = {"encoding": "inplace", "label": spec, "numberOfBytes": "20"}
            return type_id, 20, False
        if spec.startswith("mapping("):
            key, value = spec[len("mapping("):-1].split(" => ", 1)
            key_id, value_id = self.type_of(key)[0], self.type_of(value)[0]
            type_id = "t_mapping(%s,%s)" % (key_id, value_id)
            self.types[type_id] = {"encoding": "mapping", "label": spec, "numberOfBytes": "32",
                                   "key": key_id, "value": value_id}
            return type_id, 32, True
        if spec.endswith("[]"):
            base_id = self.type_of(spec[:-2])[0]
            type_id = "t_array(%s)dyn_storage" % base_id
            self.types[type_id] = {"encoding": "dynamic_array", "label": spec,
                                   "numberOfBytes": "32", "base": base_id}
            return type_id, 32, True
        if spec.endswith("]"):
            base, count = spec[:-1].rsplit("[", 1)
            base_id, base_size, _ = self.type_of(base)
            per_slot = max(32 // base_size, 1)
            slots = -(-int(count) // per_slot) if base_size <= 32 else int(count) * (base_size // 32)
            type_id = "t_array(%s)%s_storage" % (base_id, count)
            self.types[type_id] = {"encoding": "inplace", "label": spec,
                                   "numberOfBytes": str(32 * slots), "base": base_id}
            return type_id, 32 * slots, True
        raise AssertionError("unknown test type " + spec)

    def allocate(self, variables):
        rows, slot, offset = [], 0, 0
        for label, spec, contract in variables:
            type_id, size, fresh = self.type_of(spec)
            if fresh or offset + size > 32:
                if offset:
                    slot, offset = slot + 1, 0
            self.counter += 1
            rows.append({"astId": self.counter, "contract": contract, "label": label,
                         "offset": offset, "slot": str(slot), "type": type_id})
            if fresh:
                slot, offset = slot + size // 32, 0
            else:
                offset += size
        return rows, slot + (1 if offset else 0)


def mk(variables):
    builder = Builder()
    rows, _ = builder.allocate(variables)
    return {"storage": rows, "types": builder.types}


def v1_vars():
    return [
        ("_initialized", "uint8", INIT),
        ("_initializing", "bool", INIT),
        ("__gap", "uint256[50]", CTX),
        ("_owner", "address", OWN),
        ("__gap", "uint256[49]", OWN),
        ("_balances", "mapping(address => uint256)", TOK),
        ("_totalSupply", "uint256", TOK),
        ("_name", "string", TOK),
        ("feeBps", "uint16", TOK),
        ("paused", "bool", TOK),
        ("treasury", "address", TOK),
        ("config", CONFIG, TOK),
        ("status", "enum Token.Status", TOK),
        ("__gap", "uint256[44]", TOK),
    ]


def edit(variables, label, contract=TOK, **change):
    """Return a copy with the named variable replaced, removed, or with a variable inserted."""
    out = []
    for name, spec, owner in variables:
        hit = name == label and owner == contract
        if hit and "before" in change:
            out.append(change["before"])
        if hit and change.get("remove"):
            continue
        if hit and "spec" in change:
            out.append((change.get("rename", name), change["spec"], owner))
        elif hit and "rename" in change:
            out.append((change["rename"], spec, owner))
        else:
            out.append((name, spec, owner))
        if hit and "after" in change:
            out.append(change["after"])
    return out


def by_label(layout, label, contract=None):
    hits = [v for v in layout.variables if v.label == label and (contract is None or v.contract == contract)]
    assert len(hits) == 1, (label, len(hits))
    return hits[0]


def kinds(diff, minimum="info"):
    rank = {"info": 0, "low": 1, "medium": 2, "high": 3}
    return sorted({c.kind for c in diff.candidates if rank[c.priority] >= rank[minimum]})


def one(diff, kind, label=None):
    hits = [c for c in diff.candidates if c.kind == kind and (label is None or c.label == label)]
    assert len(hits) == 1, (kind, label, [(c.kind, c.label) for c in diff.candidates])
    return hits[0]


def all_text(obj):
    return json.dumps(obj, sort_keys=True, default=str)


SOLC_TEXT = """
======= src/Vault.sol:Vault =======
Contract Storage Layout:
{"storage":[
 {"astId":3,"contract":"src/Vault.sol:Vault","label":"owner","offset":0,"slot":"0","type":"t_address"},
 {"astId":5,"contract":"src/Vault.sol:Vault","label":"locked","offset":20,"slot":"0","type":"t_bool"},
 {"astId":9,"contract":"src/Vault.sol:Vault","label":"deposits","offset":0,"slot":"1","type":"t_mapping(t_address,t_uint256)"},
 {"astId":12,"contract":"src/Vault.sol:Vault","label":"queue","offset":0,"slot":"2","type":"t_array(t_uint256)dyn_storage"}
],"types":{
 "t_address":{"encoding":"inplace","label":"address","numberOfBytes":"20"},
 "t_bool":{"encoding":"inplace","label":"bool","numberOfBytes":"1"},
 "t_uint256":{"encoding":"inplace","label":"uint256","numberOfBytes":"32"},
 "t_array(t_uint256)dyn_storage":{"base":"t_uint256","encoding":"dynamic_array","label":"uint256[]","numberOfBytes":"32"},
 "t_mapping(t_address,t_uint256)":{"encoding":"mapping","key":"t_address","label":"mapping(address => uint256)","numberOfBytes":"32","value":"t_uint256"}
}}
"""


# --------------------------------------------------------------------------- parsing

def test_parse_solc_text_with_header():
    layout = parse_layout(SOLC_TEXT)
    assert [v.label for v in layout.variables] == ["owner", "locked", "deposits", "queue"]
    assert layout.total_slots == 3
    assert by_label(layout, "locked").offset == 20
    assert by_label(layout, "owner").contract_name == "Vault"


def test_parse_dict_text_and_bytes_agree():
    data = mk(v1_vars())
    text = json.dumps(data)
    assert parse_layout(data).to_dict() == parse_layout(text).to_dict() == parse_layout(text.encode()).to_dict()


def test_parse_build_artifact_and_alternate_keys():
    data = mk(v1_vars())
    expected = parse_layout(data).to_dict()
    assert parse_layout({"abi": [], "storageLayout": data}).to_dict() == expected
    assert parse_layout({"storage-layout": json.dumps(data)}).to_dict() == expected


def test_slot_as_int_or_string():
    data = mk(v1_vars())
    numeric = copy.deepcopy(data)
    for row in numeric["storage"]:
        row["slot"] = int(row["slot"])
    assert parse_layout(numeric).to_dict() == parse_layout(data).to_dict()


def test_v1_slot_map_matches_compiler_rules():
    layout = parse_layout(mk(v1_vars()))
    got = {(v.contract_name, v.label): (v.slot, v.offset, v.size, v.slots) for v in layout.variables}
    assert got[("Initializable", "_initialized")] == (0, 0, 1, 1)
    assert got[("Initializable", "_initializing")] == (0, 1, 1, 1)
    assert got[("ContextUpgradeable", "__gap")] == (1, 0, 1600, 50)
    assert got[("OwnableUpgradeable", "_owner")] == (51, 0, 20, 1)
    assert got[("OwnableUpgradeable", "__gap")] == (52, 0, 49 * 32, 49)
    assert got[("Token", "_balances")] == (101, 0, 32, 1)
    assert got[("Token", "feeBps")] == (104, 0, 2, 1)
    assert got[("Token", "treasury")] == (104, 3, 20, 1)
    assert got[("Token", "config")] == (105, 0, 64, 2)
    assert got[("Token", "status")] == (107, 0, 1, 1)
    assert got[("Token", "__gap")] == (108, 0, 44 * 32, 44)
    assert layout.total_slots == 152
    assert not layout.truncated


def test_packing_view_lists_sharers_and_unused_bytes():
    layout = parse_layout(mk(v1_vars()))
    views = {s.slot: s for s in layout.slots}
    assert [v.label for v in views[104].variables] == ["feeBps", "paused", "treasury"]
    assert (views[104].used_bytes, views[104].unused_bytes) == (23, 9)
    assert views[0].unused_bytes == 30
    assert views[51].unused_bytes == 12
    assert views[1].spans == 50 and views[1].unused_bytes == 0
    assert not any(s.overlap for s in layout.slots)


def test_struct_members_expanded_one_level_with_absolute_slots():
    config = by_label(parse_layout(mk(v1_vars())), "config")
    assert config.kind == "struct"
    assert [(c.path, c.slot, c.offset, c.size) for c in config.children] == [
        ("config.rate", 105, 0, 16), ("config.cap", 105, 16, 16), ("config.oracle", 106, 0, 20)]
    assert "children" in config.to_dict()


def test_expand_depth_zero_and_nested():
    inner = ("struct Token.Inner", [("a", "uint64"), ("b", "uint64")])
    outer = ("struct Token.Outer", [("head", "uint256"), ("inner", inner)])
    data = mk([("x", "uint256", TOK), ("box", outer, TOK)])
    assert by_label(parse_layout(data, expand_depth=0), "box").children == ()
    one_level = by_label(parse_layout(data), "box")
    assert [c.label for c in one_level.children] == ["head", "inner"]
    assert one_level.children[1].children == ()
    two = by_label(parse_layout(data, expand_depth=2), "box")
    assert [(c.path, c.slot, c.offset) for c in two.children[1].children] == [
        ("box.inner.a", 2, 0), ("box.inner.b", 2, 8)]


def test_static_array_extent():
    layout = parse_layout(mk([("x", "uint256", TOK), ("table", "uint64[10]", TOK), ("y", "bool", TOK)]))
    table = by_label(layout, "table")
    assert table.kind == "static_array" and table.slots == 3
    assert table.extent == {"length": 10, "first_slot": 1, "last_slot": 3, "slots": 3,
                            "element_type": "uint64", "element_bytes": 8}
    assert by_label(layout, "y").slot == 4


def test_mapping_dynamic_array_and_string_take_one_slot():
    layout = parse_layout(SOLC_TEXT)
    assert (by_label(layout, "deposits").kind, by_label(layout, "deposits").slots) == ("mapping", 1)
    assert (by_label(layout, "queue").kind, by_label(layout, "queue").slots) == ("dynamic_array", 1)
    name = by_label(parse_layout(mk(v1_vars())), "_name")
    assert (name.kind, name.slots, name.size) == ("bytes", 1, 32)


def test_gaps_per_contract_in_inheritance_order():
    layout = parse_layout(mk(v1_vars()))
    assert [c.name for c in layout.contracts] == [
        "Initializable", "ContextUpgradeable", "OwnableUpgradeable", "Token"]
    assert [(c.name, c.gap_slots, c.used_slots) for c in layout.contracts] == [
        ("Initializable", 0, 1), ("ContextUpgradeable", 50, 0),
        ("OwnableUpgradeable", 49, 1), ("Token", 44, 7)]
    assert [(g.contract_name, g.slot, g.slots) for g in layout.gaps] == [
        ("ContextUpgradeable", 1, 50), ("OwnableUpgradeable", 52, 49), ("Token", 108, 44)]
    assert [g["gap_slots"] for g in layout.to_dict()["gaps"]] == [50, 49, 44]


def test_gap_named_variable_that_is_not_an_array_is_regular():
    layout = parse_layout(mk([("__gap", "uint256", TOK)]))
    assert layout.gaps == ()
    assert any("named like a gap" in n for n in layout.notes)


def test_empty_layout_and_null_types():
    for source in ({"storage": [], "types": None}, '{"storage": null}', {"storageLayout": {"storage": []}}):
        layout = parse_layout(source)
        assert layout.variables == () and layout.total_slots == 0
        assert layout.to_dict()["variables"] == []


def test_missing_types_table_infers_elementary_sizes():
    rows = [{"label": "a", "slot": 0, "offset": 0, "type": "t_uint128"},
            {"label": "b", "slot": 0, "offset": 16, "type": "t_uint64"},
            {"label": "c", "slot": 1, "offset": 0, "type": "t_bool"},
            {"label": "d", "slot": 2, "type": "t_struct(Odd)9_storage"}]
    layout = parse_layout({"storage": rows})
    assert [(v.label, v.size) for v in layout.variables] == [("a", 16), ("b", 8), ("c", 1), ("d", 32)]
    assert by_label(layout, "d").kind == "unknown"
    assert any("absent from the types table" in n for n in layout.notes)


def test_parsed_layout_passes_through():
    layout = parse_layout(mk(v1_vars()))
    assert parse_layout(layout) is layout
    assert isinstance(layout, StorageLayout)


def test_layout_reports_measured_and_limits():
    out = parse_layout(mk(v1_vars())).to_dict()
    assert out["measured"]
    assert any("ERC-7201" in line for line in out["limits"])
    assert any("hash-derived" in line for line in out["limits"])
    json.dumps(out)


def test_slot_table_markdown():
    layout = parse_layout(mk(v1_vars()))
    table = slot_table_markdown(layout)
    assert table == layout.to_markdown()
    lines = table.splitlines()
    assert lines[0].startswith("| Slot | Offset | Bytes |")
    assert any("`feeBps`" in line and "packed, 9 bytes unused" in line for line in lines)
    assert any("1-50" in line and "gap, 50 slots" in line for line in lines)
    assert any("`config.oracle`" in line for line in lines)
    assert lines[-1].startswith("Total slots used: 152.")
    short = slot_table_markdown(layout, max_rows=3)
    assert "more rows not shown" in short and len(short.splitlines()) < len(lines)


# --------------------------------------------------------------------------- malformed and hostile input

@pytest.mark.parametrize("source", [
    "", "   ", "not json at all", "[]", "{", '{"storage": [}', 123, None, 4.5, ["x"],
    {"foo": 1},
    {"storageLayout": 7},
    {"storage": {}},
    {"storage": [1]},
    {"storage": [{"slot": 0, "type": "t_bool"}]},
    {"storage": [{"label": "", "slot": 0}]},
    {"storage": [{"label": 5, "slot": 0}]},
    {"storage": [{"label": "a"}]},
    {"storage": [{"label": "a", "slot": -1}]},
    {"storage": [{"label": "a", "slot": "abc"}]},
    {"storage": [{"label": "a", "slot": "0x10"}]},
    {"storage": [{"label": "a", "slot": 1.5}]},
    {"storage": [{"label": "a", "slot": True}]},
    {"storage": [{"label": "a", "slot": [1]}]},
    {"storage": [{"label": "a", "slot": 0, "offset": 32}]},
    {"storage": [{"label": "a", "slot": 0, "offset": "x"}]},
    {"storage": [{"label": "a", "slot": 0, "type": 7}]},
    {"storage": [{"label": "a", "slot": 0, "contract": 7}]},
    {"storage": [], "types": []},
    {"storage": [], "types": {"t_x": 5}},
    {"storage": [], "types": {"t_x": {"numberOfBytes": "many"}}},
    {"storage": [], "types": {"t_x": {"numberOfBytes": 0}}},
    {"storage": [], "types": {"t_x": {"numberOfBytes": -4}}},
    {"storage": [], "types": {"t_x": {"numberOfBytes": "32", "members": "no"}}},
    {"storage": [], "types": {"t_x": {"numberOfBytes": "32", "members": [3]}}},
    {"storage": [], "types": {"t_x": {"numberOfBytes": "32", "members": [{"label": "m", "slot": 0}]}}},
    {"storage": [], "types": {"t_x": {"numberOfBytes": "32", "base": 9}}},
    {"storage": [{"label": "a", "slot": 0, "offset": 20, "type": "t_uint256"}]},
    {"storage": [{"label": "a", "slot": 0, "offset": 4, "type": "t_big"}],
     "types": {"t_big": {"encoding": "inplace", "label": "uint256[2]", "numberOfBytes": "64"}}},
])
def test_malformed_input_raises_value_error(source):
    with pytest.raises(ValueError):
        parse_layout(source)


def test_slot_digit_and_range_bounds():
    def with_slot(slot):
        return {"storage": [{"label": "a", "slot": slot, "type": "t_bool"}]}

    top = 2**256 - 1
    assert parse_layout(with_slot(str(top))).variables[0].slot == top
    assert parse_layout(with_slot(top)).to_dict()["variables"][0]["slot"] == str(top)
    for bad in (str(top + 1), top + 1, "9" * 80, "9" * 81, "1" * 5000, 10**400):
        with pytest.raises(ValueError):
            parse_layout(with_slot(bad))


def test_number_of_bytes_is_bounded():
    data = {"storage": [{"label": "a", "slot": 0, "type": "t_big"}],
            "types": {"t_big": {"encoding": "inplace", "label": "uint256[9]", "numberOfBytes": "9" * 79}}}
    with pytest.raises(ValueError):
        parse_layout(data)
    data["types"]["t_big"]["numberOfBytes"] = "8" * 200
    with pytest.raises(ValueError):
        parse_layout(data)
    data["types"]["t_big"]["numberOfBytes"] = str(32 * 2**200)
    layout = parse_layout(data)
    assert layout.variables[0].slots == 2**200
    assert layout.to_dict()["total_slots"] == str(2**200)
    json.dumps(layout.to_dict())


def test_variable_cannot_extend_past_last_slot():
    data = {"storage": [{"label": "a", "slot": str(2**256 - 1), "type": "t_big"}],
            "types": {"t_big": {"encoding": "inplace", "label": "uint256[2]", "numberOfBytes": "64"}}}
    with pytest.raises(ValueError):
        parse_layout(data)


def test_deeply_nested_and_huge_number_json_text_is_a_clean_error():
    with pytest.raises(ValueError):
        parse_layout('{"storage":' + "[" * 200_000)
    with pytest.raises(ValueError):
        parse_layout('{"storage":[{"label":"a","slot":' + "7" * 6000 + "}]}")
    with pytest.raises(ValueError):
        parse_layout(" " * (sl.MAX_LAYOUT_CHARS + 1))


def test_error_messages_do_not_echo_input():
    marker = "ZZ-private-marker-value-ZZ"
    for source in ('{"storage": [' + marker,
                   {"storage": [{"label": "a", "slot": marker}]},
                   {"storage": [{"label": "a", "slot": 0, "offset": marker}]},
                   {"storage": [], "types": {"t_x": {"numberOfBytes": marker}}}):
        with pytest.raises(ValueError) as caught:
            parse_layout(source)
        assert marker not in str(caught.value)
        assert len(str(caught.value)) < 200


def test_entry_and_type_caps_set_truncated():
    rows = [{"label": "v%d" % i, "slot": i, "type": "t_uint256"} for i in range(MAX_ENTRIES + 5)]
    layout = parse_layout({"storage": rows})
    assert len(layout.variables) == MAX_ENTRIES and layout.truncated
    types = {"t_%d" % i: {"encoding": "inplace", "label": "uint256", "numberOfBytes": "32"}
             for i in range(MAX_TYPES + 3)}
    capped = parse_layout({"storage": [], "types": types})
    assert len(capped.types) == MAX_TYPES and capped.truncated


def test_self_referencing_struct_does_not_loop():
    types = {"t_struct(Loop)1_storage": {
        "encoding": "inplace", "label": "struct Loop", "numberOfBytes": "64",
        "members": [{"label": "head", "slot": "0", "offset": 0, "type": "t_uint256"},
                    {"label": "again", "slot": "1", "offset": 0, "type": "t_struct(Loop)1_storage"}]},
        "t_uint256": {"encoding": "inplace", "label": "uint256", "numberOfBytes": "32"}}
    data = {"storage": [{"label": "loop", "slot": "0", "type": "t_struct(Loop)1_storage"}], "types": types}
    deep = parse_layout(data, expand_depth=99)
    assert deep.truncated
    depth, node = 0, deep.variables[0]
    while node.children:
        depth, node = depth + 1, node.children[-1]
    assert depth == MAX_STRUCT_DEPTH
    assert parse_layout(data).truncated is False
    assert diff_layouts(data, data).identical
    assert review_layout(data).items == ()


def test_struct_chain_deeper_than_cap_is_flagged_in_diff():
    def chain(leaf):
        types = {"t_uint256": {"encoding": "inplace", "label": "uint256", "numberOfBytes": "32"},
                 "t_uint128": {"encoding": "inplace", "label": "uint128", "numberOfBytes": "16"}}
        for level in range(30):
            inner = "t_struct(S%d)_storage" % (level + 1) if level < 29 else leaf
            types["t_struct(S%d)_storage" % level] = {
                "encoding": "inplace", "label": "struct S%d" % level, "numberOfBytes": "32",
                "members": [{"label": "m", "slot": "0", "offset": 0, "type": inner}]}
        return {"storage": [{"label": "root", "slot": "0", "type": "t_struct(S0)_storage"}], "types": types}

    diff = diff_layouts(chain("t_uint256"), chain("t_uint128"))
    assert diff.truncated
    assert any("depth cap" in n for n in diff.notes)


def test_wide_shared_struct_graph_stays_fast():
    types = {"t_uint256": {"encoding": "inplace", "label": "uint256", "numberOfBytes": "32"}}
    for level in range(16):
        inner = "t_struct(W%d)_storage" % (level + 1) if level < 15 else "t_uint256"
        types["t_struct(W%d)_storage" % level] = {
            "encoding": "inplace", "label": "struct W%d" % level, "numberOfBytes": "64",
            "members": [{"label": "a", "slot": "0", "offset": 0, "type": inner},
                        {"label": "b", "slot": "1", "offset": 0, "type": inner}]}
    data = {"storage": [{"label": "w", "slot": "0", "type": "t_struct(W0)_storage"}], "types": types}
    started = time.perf_counter()
    layout = parse_layout(data, expand_depth=16)
    diff_layouts(layout, data)
    review_layout(layout)
    assert time.perf_counter() - started < 2.0
    assert layout.truncated


def test_hostile_pile_of_entries_in_one_slot_stays_fast():
    def pile(type_id):
        return {"storage": [{"label": "owner", "slot": 0, "offset": 0, "type": type_id}
                            for _ in range(MAX_ENTRIES)]}

    first, second = pile("t_uint256"), pile("t_int256")
    third = {"storage": [{"label": "n%d" % i, "slot": 0, "offset": 0, "type": "t_bool"}
                         for i in range(MAX_ENTRIES)]}
    started = time.perf_counter()
    old, new = parse_layout(first), parse_layout(second)
    diff = diff_layouts(old, new)
    other = diff_layouts(old, third)
    review = review_layout(old)
    assert time.perf_counter() - started < 2.0
    assert old.slots[0].overlap and len(old.slots) == 1
    assert diff.summary["type_changed"] == MAX_ENTRIES and diff.truncated
    assert other.summary["replaced"] == 1 and other.summary["removed"] == MAX_ENTRIES - 1
    assert review.truncated and len(review.items) == sl.MAX_REVIEW_ITEMS


def test_non_identifier_labels_and_unrelated_secrets_never_appear():
    token = "gh" + "p_" + "A1b2C3d4" * 5
    hostile_label = "Bearer " + token
    secret = "sk_" + "live_" + "q" * 24
    data = mk([("x", "uint256", TOK), ("y", "uint256", TOK)])
    data["storage"][1]["label"] = hostile_label
    artifact = {"storageLayout": data, "deployerKey": secret, "rpc": "https://user:" + secret + "@node.invalid"}
    layout = parse_layout(artifact)
    review = review_layout(artifact, [{"name": "impl", "slot": "7", "note": secret}])
    diff = diff_layouts(artifact, mk([("x", "uint256", TOK)]))
    blob = "\n".join([
        all_text(layout.to_dict()), layout.to_markdown(), all_text(review.to_dict()),
        all_text(diff.to_dict()), diff.to_markdown(),
        all_text([s.to_dict() for s in to_signals(diff)]),
        all_text([s.to_dict() for s in to_signals(review)])])
    assert token not in blob and hostile_label not in blob and secret not in blob
    assert "redacted" in layout.variables[1].label


def test_markdown_cells_cannot_break_the_table():
    data = mk([("x", "uint256", "src/a|b.sol:A|B")])
    data["types"]["t_uint256"]["label"] = "uint256 | `oops`\n| injected |"
    table = parse_layout(data).to_markdown()
    row = [line for line in table.splitlines() if "`x`" in line][0]
    assert row.count("|") == 8
    assert "injected" in row and "\n" not in row


def test_overlapping_entries_are_noted_not_fatal():
    rows = [{"label": "a", "slot": 0, "offset": 0, "type": "t_uint256"},
            {"label": "b", "slot": 0, "offset": 0, "type": "t_uint256"}]
    layout = parse_layout({"storage": rows})
    assert layout.slots[0].overlap
    review = review_layout(layout)
    assert [i.kind for i in review.items] == ["layout-overlap"]


# --------------------------------------------------------------------------- diff

def test_identical_layouts_have_no_candidates():
    diff = diff_layouts(mk(v1_vars()), mk(v1_vars()))
    assert isinstance(diff, LayoutDiff)
    assert diff.candidates == () and diff.identical and not diff.append_only
    assert diff.summary["unchanged"] == 11
    assert "no differences observed" in diff.to_markdown()


def test_append_only_is_reported_at_info_level():
    old = [("owner", "address", TOK), ("total", "uint256", TOK)]
    new = old + [("cap", "uint256", TOK), ("fee", "uint64", TOK)]
    diff = diff_layouts(mk(old), mk(new))
    assert diff.append_only and not diff.identical
    assert kinds(diff) == ["append-only", "variable-appended"]
    assert {c.priority for c in diff.candidates} == {"info"}
    summary = one(diff, "append-only")
    assert "append-only, the pattern upgrades expect" in summary.reason
    assert diff.summary["added"] == 2 and diff.summary["unchanged"] == 2
    assert (diff.old_total_slots, diff.new_total_slots) == (2, 4)


def test_append_into_unused_bytes_of_last_slot_is_still_append_only():
    old = [("total", "uint256", TOK), ("owner", "address", TOK)]
    diff = diff_layouts(mk(old), mk(old + [("live", "bool", TOK)]))
    assert diff.append_only
    packing = one(diff, "packing-changed")
    assert packing.priority == "info" and packing.detail["old_unused_bytes"] == 12


def test_insert_in_middle_lists_shifted_variables():
    new = edit(v1_vars(), "_totalSupply", before=("_cap", "uint256", TOK))
    diff = diff_layouts(mk(v1_vars()), mk(new))
    inserted = one(diff, "variable-inserted", "_cap")
    assert inserted.priority == "high" and inserted.old is None
    assert inserted.new["slot"] == 102
    assert inserted.detail["shifted_count"] == 7
    assert inserted.detail["shifted"][:2] == ["_totalSupply", "_name"]
    moved = {c.label: c for c in diff.candidates if c.kind == "variable-moved"}
    assert set(moved) == {"_totalSupply", "_name", "feeBps", "paused", "treasury", "config", "status"}
    assert (moved["_totalSupply"].old["slot"], moved["_totalSupply"].new["slot"]) == (102, 103)
    assert moved["config"].detail["slot_delta"] == 1
    assert "by hand" in moved["config"].verify
    assert not diff.append_only
    assert "_balances" not in moved and "_owner" not in moved


def test_gap_not_reduced_in_derived_contract_shows_arithmetic():
    new = edit(v1_vars(), "_totalSupply", before=("_cap", "uint256", TOK))
    gap = one(diff_layouts(mk(v1_vars()), mk(new)), "gap-not-reduced")
    assert gap.priority == "medium" and gap.contract == TOK
    assert gap.detail["old_gap_slots"] == 44 and gap.detail["new_gap_slots"] == 44
    assert gap.detail["newly_consumed_slots"] == 1 and gap.detail["expected_new_gap_slots"] == 43
    assert gap.detail["arithmetic"] == ("old: 7 used + 44 gap = 51 slots; new: 8 used + 44 gap = 52 slots; "
                                        "expected new gap = 44 - (1) = 43")


def test_gap_reduced_correctly_in_base_contract_keeps_derived_slots():
    new = edit(v1_vars(), "_owner", OWN, after=("_pendingOwner", "address", OWN))
    new = edit(new, "__gap", OWN, spec="uint256[48]")
    diff = diff_layouts(mk(v1_vars()), mk(new))
    assert kinds(diff, "low") == []
    assert kinds(diff) == ["gap-reduced-as-expected", "variable-added-in-gap"]
    gap = one(diff, "gap-reduced-as-expected")
    assert gap.detail["newly_consumed_slots"] == 1 and gap.detail["new_gap_slots"] == 48
    assert one(diff, "variable-added-in-gap").new["slot"] == 52
    assert diff.summary["moved"] == 0 and not diff.append_only


def test_gap_not_reduced_in_base_contract_moves_derived_variables():
    new = edit(v1_vars(), "_owner", OWN, after=("_pendingOwner", "address", OWN))
    diff = diff_layouts(mk(v1_vars()), mk(new))
    gap = one(diff, "gap-not-reduced")
    assert gap.contract == OWN and gap.detail["expected_new_gap_slots"] == 48
    assert "49" in gap.reason and "48" in gap.reason
    moved = [c for c in diff.candidates if c.kind == "variable-moved"]
    assert len(moved) == 8 and all(c.priority == "high" for c in moved)
    assert all(c.contract == TOK for c in moved)
    assert diff.candidates[0].priority == "high"


def test_gap_grown_and_gap_removed_and_gap_added():
    grown = diff_layouts(mk(v1_vars()), mk(edit(v1_vars(), "__gap", OWN, spec="uint256[50]")))
    assert one(grown, "gap-grown").detail["new_gap_slots"] == 50
    removed = diff_layouts(mk(v1_vars()), mk(edit(v1_vars(), "__gap", TOK, remove=True)))
    assert one(removed, "gap-removed").priority == "medium"
    assert one(removed, "fewer-slots").detail == {"old_total_slots": 152, "new_total_slots": 108}
    added = diff_layouts(mk(edit(v1_vars(), "__gap", TOK, remove=True)), mk(v1_vars()))
    assert one(added, "gap-added").priority == "info"
    assert kinds(added, "low") == []


def test_removed_variable_without_gap_adjustment():
    new = edit(v1_vars(), "_totalSupply", remove=True)
    diff = diff_layouts(mk(v1_vars()), mk(new))
    removed = one(diff, "variable-removed", "_totalSupply")
    assert removed.priority == "high" and removed.new is None and removed.old["slot"] == 102
    assert diff.summary["removed"] == 1 and diff.summary["moved"] == 6
    smaller = one(diff, "gap-footprint-smaller")
    assert smaller.detail["newly_consumed_slots"] == -1
    assert one(diff, "fewer-slots").priority == "medium"


def test_removed_variable_replaced_by_same_position_rename_is_info():
    new = edit(v1_vars(), "_totalSupply", rename="_supply")
    diff = diff_layouts(mk(v1_vars()), mk(new))
    assert kinds(diff) == ["variable-renamed"]
    renamed = one(diff, "variable-renamed")
    assert renamed.priority == "info"
    assert (renamed.old["label"], renamed.new["label"]) == ("_totalSupply", "_supply")
    assert diff.summary["renamed"] == 1 and not diff.identical


def test_same_position_different_name_and_type_is_a_replacement():
    new = edit(v1_vars(), "_totalSupply", spec="bytes32", rename="_root")
    diff = diff_layouts(mk(v1_vars()), mk(new))
    replaced = one(diff, "variable-replaced")
    assert replaced.priority == "high"
    assert (replaced.old["type"], replaced.new["type"]) == ("uint256", "bytes32")
    assert diff.summary["replaced"] == 1 and diff.summary["removed"] == 0 and diff.summary["added"] == 0


@pytest.mark.parametrize("label,spec,change,priority", [
    ("_totalSupply", "int256", "signedness-changed", "medium"),
    ("_totalSupply", "mapping(address => uint256)", "encoding-changed", "high"),
    ("_totalSupply", "bytes32", "type-label-changed", "medium"),
    ("status", "uint8", "enum-integer", "low"),
    ("status", "enum Token.Phase", "type-label-changed", "medium"),
    ("_balances", "mapping(bytes32 => uint256)", "mapping-key-changed", "high"),
    ("_balances", "mapping(address => int256)", "mapping-value-changed", "medium"),
    ("treasury", "contract ITreasury", "size-compatible", "info"),
    ("_name", "uint256", "encoding-changed", "high"),
])
def test_type_change_at_same_position(label, spec, change, priority):
    diff = diff_layouts(mk(v1_vars()), mk(edit(v1_vars(), label, spec=spec)))
    candidate = one(diff, "type-changed", label)
    assert candidate.detail["change"] == change
    assert candidate.priority == priority
    assert candidate.detail["same_position"] is True
    assert candidate.old["slot"] == candidate.new["slot"]
    assert diff.summary["type_changed"] == 1 and diff.summary["moved"] == 0


def test_enum_to_uint_wording_says_size_compatible_semantics_differ():
    diff = diff_layouts(mk(v1_vars()), mk(edit(v1_vars(), "status", spec="uint8")))
    reason = one(diff, "type-changed").reason
    assert "size is compatible" in reason and "semantics differ" in reason


def test_size_change_reports_both_sizes_and_following_shift():
    old = [("a", "uint128", TOK), ("b", "uint128", TOK), ("c", "uint256", TOK)]
    new = [("a", "uint256", TOK), ("b", "uint128", TOK), ("c", "uint256", TOK)]
    diff = diff_layouts(mk(old), mk(new))
    changed = one(diff, "type-changed", "a")
    assert changed.detail["change"] == "size-changed" and changed.priority == "high"
    assert (changed.detail["old_bytes"], changed.detail["new_bytes"]) == (16, 32)
    assert {c.label for c in diff.candidates if c.kind == "variable-moved"} == {"b", "c"}
    assert one(diff, "packing-changed").priority == "medium"


def test_struct_member_list_changes():
    appended = ("struct Token.Config", CONFIG[1] + [("extra", "uint256")])
    reordered = ("struct Token.Config", [CONFIG[1][1], CONFIG[1][0], CONFIG[1][2]])
    retyped = ("struct Token.Config", [("rate", "uint128"), ("cap", "int128"), ("oracle", "address")])
    renamed_only = ("struct TokenV2.Settings", list(CONFIG[1]))

    diff = diff_layouts(mk(v1_vars()), mk(edit(v1_vars(), "config", spec=appended)))
    grown = one(diff, "type-changed", "config")
    assert grown.detail["change"] == "struct-members-appended" and grown.priority == "high"
    assert grown.detail["appended_members"] == ["extra"]

    diff = diff_layouts(mk(v1_vars()), mk(edit(v1_vars(), "config", spec=reordered)))
    changed = one(diff, "type-changed", "config")
    assert changed.detail["change"] == "struct-members-changed"
    assert changed.detail["first_differing_member"] == 0 and changed.priority == "high"

    diff = diff_layouts(mk(v1_vars()), mk(edit(v1_vars(), "config", spec=retyped)))
    assert one(diff, "type-changed", "config").detail["first_differing_member"] == 1

    assert diff_layouts(mk(v1_vars()), mk(edit(v1_vars(), "config", spec=renamed_only))).candidates == ()


def test_struct_behind_mapping_with_appended_member_is_medium():
    small = ("struct Token.Pos", [("amount", "uint256")])
    large = ("struct Token.Pos", [("amount", "uint256"), ("since", "uint64")])
    old = [("positions", ("struct Token.Wrap", [("p", small)]), TOK)]
    new = [("positions", ("struct Token.Wrap", [("p", large)]), TOK)]
    assert one(diff_layouts(mk(old), mk(new)), "type-changed").detail["change"] == "struct-members-changed"
    same_size_old = ("struct Token.Pair", [("a", "uint128")])
    same_size_new = ("struct Token.Pair", [("a", "uint128"), ("b", "uint128")])
    diff = diff_layouts(mk([("pair", same_size_old, TOK)]), mk([("pair", same_size_new, TOK)]))
    candidate = one(diff, "type-changed")
    assert candidate.detail["change"] == "struct-members-appended" and candidate.priority == "medium"


def test_order_swapped_is_reported_once_for_the_pair():
    new = v1_vars()
    i, j = 6, 7
    new[i], new[j] = new[j], new[i]
    diff = diff_layouts(mk(v1_vars()), mk(new))
    swap = one(diff, "order-swapped")
    assert swap.priority == "high" and swap.label == "_totalSupply" and swap.detail["other"] == "_name"
    assert (swap.old["slot"], swap.new["slot"]) == (102, 103)
    assert [c for c in diff.candidates if c.kind == "variable-moved"] == []
    assert diff.summary["swapped"] == 2


def test_packing_changed_inside_slot():
    new = edit(v1_vars(), "paused", before=("frozen", "bool", TOK))
    diff = diff_layouts(mk(v1_vars()), mk(new))
    packing = one(diff, "packing-changed")
    assert packing.priority == "medium" and packing.detail["slot"] == 104
    assert [v["label"] for v in packing.detail["new"]] == ["feeBps", "frozen", "paused", "treasury"]
    assert {c.label for c in diff.candidates if c.kind == "variable-moved"} == {"paused", "treasury"}
    assert one(diff, "variable-inserted", "frozen").detail["shifted_count"] == 2


def test_new_variable_in_slot_padding_between_existing_variables():
    new = edit(v1_vars(), "treasury", after=("frozen", "bool", TOK))
    diff = diff_layouts(mk(v1_vars()), mk(new))
    between = one(diff, "variable-added-between", "frozen")
    assert between.priority == "low" and (between.new["slot"], between.new["offset"]) == (104, 23)
    assert one(diff, "packing-changed").priority == "info"
    assert diff.summary["moved"] == 0 and not diff.append_only


def test_inheritance_order_change_is_inferred_from_contract_sequence():
    old = v1_vars()
    new = old[:2] + old[3:5] + [old[2]] + old[5:]
    diff = diff_layouts(mk(old), mk(new))
    order = one(diff, "inheritance-order-changed")
    assert order.priority == "high"
    assert order.detail["old_order"] == ["Initializable", "ContextUpgradeable", "OwnableUpgradeable", "Token"]
    assert order.detail["new_order"] == ["Initializable", "OwnableUpgradeable", "ContextUpgradeable", "Token"]
    owner = one(diff, "variable-moved", "_owner").new
    assert (owner["slot"], owner["offset"]) == (0, 2)
    assert "linearisation" in order.verify


def test_contract_rename_alone_is_info_only():
    v2 = "src/TokenV2.sol:TokenV2"
    new = [(n, s, v2 if c == TOK else c) for n, s, c in v1_vars()]
    diff = diff_layouts(mk(v1_vars()), mk(new))
    assert kinds(diff) == ["contract-renamed"]
    renamed = one(diff, "contract-renamed")
    assert renamed.detail == {"old_contract": "Token", "new_contract": "TokenV2"}
    assert diff.summary["unchanged"] == 11


def test_new_base_contract_before_existing_ones():
    guard = OZ + "utils/ReentrancyGuardUpgradeable.sol:ReentrancyGuardUpgradeable"
    old = v1_vars()
    new = old[:5] + [("_status", "uint256", guard), ("__gap", "uint256[49]", guard)] + old[5:]
    diff = diff_layouts(mk(old), mk(new))
    added = one(diff, "contract-added-before-existing")
    assert added.priority == "medium" and added.detail["footprint_slots"] == 50
    assert one(diff, "variable-moved", "_balances").detail["slot_delta"] == 50
    tail = diff_layouts(mk(old), mk(old + [("_status", "uint256", guard)]))
    assert one(tail, "contract-added-at-end").priority == "info"
    assert tail.append_only


def test_removed_base_contract():
    old = v1_vars()
    new = old[:3] + old[5:]
    diff = diff_layouts(mk(old), mk(new))
    assert one(diff, "contract-removed").label == "OwnableUpgradeable"
    assert one(diff, "variable-removed", "_owner").priority == "high"
    assert one(diff, "fewer-slots").detail["new_total_slots"] == 102


def test_static_array_length_change_is_a_size_change():
    old = [("slots", "uint256[4]", TOK), ("after", "uint256", TOK)]
    new = [("slots", "uint256[6]", TOK), ("after", "uint256", TOK)]
    diff = diff_layouts(mk(old), mk(new))
    assert one(diff, "type-changed", "slots").detail["change"] == "size-changed"
    assert one(diff, "variable-moved", "after").detail["slot_delta"] == 2


def test_diff_accepts_mixed_inputs_and_rejects_bad_ones():
    data = mk(v1_vars())
    expected = diff_layouts(data, data).to_dict()
    assert diff_layouts(json.dumps(data), parse_layout(data)).to_dict() == expected
    assert diff_layouts({"storageLayout": data}, json.dumps(data).encode()).to_dict() == expected
    for bad in (None, "nope", {"x": 1}):
        with pytest.raises(ValueError):
            diff_layouts(data, bad)
    with pytest.raises(ValueError):
        diff_layouts(data, data, max_candidates="5")


def test_diff_to_dict_is_json_ready_and_carries_limits():
    new = edit(v1_vars(), "_totalSupply", before=("_cap", "uint256", TOK))
    out = diff_layouts(mk(v1_vars()), mk(new)).to_dict()
    json.dumps(out)
    assert out["measured"] and out["limits"] and out["truncated"] is False
    assert any("ERC-7201" in line for line in out["limits"])
    for candidate in out["candidates"]:
        assert set(candidate) >= {"kind", "priority", "reason", "verify", "old", "new", "detail"}
        assert candidate["priority"] in ("info", "low", "medium", "high")
        assert candidate["reason"] and candidate["verify"]


def test_diff_candidates_are_sorted_by_priority_then_position():
    new = edit(v1_vars(), "_totalSupply", before=("_cap", "uint256", TOK))
    diff = diff_layouts(mk(v1_vars()), mk(new))
    rank = {"info": 0, "low": 1, "medium": 2, "high": 3}
    ranks = [rank[c.priority] for c in diff.candidates]
    assert ranks == sorted(ranks, reverse=True)
    moved_slots = [c.new["slot"] for c in diff.candidates if c.kind == "variable-moved"]
    assert moved_slots == sorted(moved_slots)


def test_diff_markdown_table():
    new = edit(v1_vars(), "_totalSupply", spec="uint128")
    diff = diff_layouts(mk(v1_vars()), mk(new))
    table = diff_table_markdown(diff)
    assert table == diff.to_markdown()
    lines = table.splitlines()
    assert lines[0] == "| Priority | Kind | Variable | Old | New | Reason |"
    assert any(line.startswith("| high | type-changed | `_totalSupply` | slot 102+0 uint256 (32B) | "
                               "slot 102+0 uint128 (16B) |") for line in lines)
    assert "not findings" in lines[-1]
    with pytest.raises(ValueError):
        diff_table_markdown({"candidates": []})


def test_candidate_cap_sets_truncated():
    old = [("v%d" % i, "uint256", TOK) for i in range(50)]
    new = [("first", "uint256", TOK)] + old
    full = diff_layouts(mk(old), mk(new))
    assert full.summary["moved"] == 50 and not full.truncated
    cut = diff_layouts(mk(old), mk(new), max_candidates=10)
    assert len(cut.candidates) == 10 and cut.truncated
    assert cut.summary["moved"] == 50
    assert any("cut to 10" in n for n in cut.notes)
    assert all(c.priority == "high" for c in cut.candidates)


def test_same_label_in_two_contracts_is_matched_per_contract():
    base = "src/Base.sol:Base"
    old = [("value", "uint256", base), ("value", "uint256", TOK)]
    new = [("value", "uint256", base), ("value", "uint128", TOK)]
    diff = diff_layouts(mk(old), mk(new))
    changed = one(diff, "type-changed")
    assert changed.contract == TOK and changed.old["slot"] == 1
    assert diff.summary["unchanged"] == 1 and diff.summary["type_changed"] == 1 and diff.summary["moved"] == 0


def test_variable_moved_to_another_contract_same_position():
    base = "src/Base.sol:Base"
    old = [("a", "uint256", base), ("b", "uint256", TOK), ("c", "uint256", TOK)]
    new = [("a", "uint256", base), ("b", "uint256", base), ("c", "uint256", TOK)]
    diff = diff_layouts(mk(old), mk(new))
    assert kinds(diff) == ["declaring-contract-changed"]
    assert one(diff, "declaring-contract-changed").priority == "info"


# --------------------------------------------------------------------------- single review

def test_review_reports_initializer_flags_and_their_slot():
    review = review_layout(mk(v1_vars()))
    assert isinstance(review, LayoutReview)
    flags = {i.label: i for i in review.items if i.kind == "initializer-flag"}
    assert set(flags) == {"_initialized", "_initializing"}
    assert (flags["_initialized"].slot, flags["_initialized"].offset) == (0, 0)
    assert (flags["_initializing"].slot, flags["_initializing"].offset) == (0, 1)
    assert flags["_initializing"].detail["type"] == "bool"
    assert flags["_initialized"].priority == "info"
    assert "by hand" in flags["_initialized"].verify
    assert review.total_slots == 152 and review.variable_count == 14


def test_review_notes_when_no_initializer_flag_is_present():
    review = review_layout(mk([("total", "uint256", TOK)]))
    assert review.items == ()
    assert any("initialized" in n and "namespaced" in n for n in review.notes)


def test_review_sensitive_name_sharing_a_packed_slot():
    layout = mk([("owner", "address", TOK), ("paused", "bool", TOK), ("nonce", "uint64", TOK),
                 ("admin", "address", TOK), ("implementation", "address", TOK), ("live", "bool", TOK)])
    review = review_layout(layout)
    packed = {i.label: i for i in review.items if i.kind == "sensitive-name-packed"}
    assert set(packed) == {"owner", "implementation"}
    assert packed["owner"].priority == "info"
    assert [n["label"] for n in packed["owner"].detail["shares_slot_with"]] == ["paused", "nonce"]
    assert packed["owner"].detail["unused_bytes"] == 3
    alone = review_layout(mk(v1_vars()))
    assert "_owner" not in {i.label for i in alone.items if i.kind == "sensitive-name-packed"}


def test_review_large_static_array_and_threshold():
    layout = mk([("x", "uint256", TOK), ("table", "uint256[5000]", TOK), ("__gap", "uint256[50]", TOK)])
    review = review_layout(layout)
    big = [i for i in review.items if i.kind == "large-static-array"]
    assert [(i.label, i.detail["slots"], i.priority) for i in big] == [("table", 5000, "low")]
    lower = review_layout(layout, large_array_slots=50)
    assert {i.label for i in lower.items if i.kind == "large-static-array"} == {"table", "__gap"}
    with pytest.raises(ValueError):
        review_layout(layout, large_array_slots=0)


def test_review_struct_containing_mapping_direct_and_nested():
    ledger = ("struct Token.Ledger", [("total", "uint256"), ("byUser", "mapping(address => uint256)")])
    outer = ("struct Token.Outer", [("id", "uint64"), ("ledger", ledger)])
    plain = ("struct Token.Plain", [("a", "uint256")])
    layout = mk([("ledger", ledger, TOK), ("outer", outer, TOK), ("plain", plain, TOK)])
    review = review_layout(layout)
    found = {i.label: i.detail["member_path"] for i in review.items if i.kind == "struct-contains-mapping"}
    assert found == {"ledger": "byUser", "outer": "ledger.byUser"}
    assert all(i.priority == "low" for i in review.items if i.kind == "struct-contains-mapping")


def test_review_supplied_unstructured_slot_far_above_layout_is_stated_plainly():
    pasted = hex(2**255 + 0xABCDEF)
    review = review_layout(mk(v1_vars()), [{"name": "erc1967.implementation", "slot": pasted}])
    item = [i for i in review.items if i.kind == "unstructured-slot-clear"][0]
    assert item.priority == "info"
    assert item.detail["overlap"] is False
    assert item.detail["slot_hex"] == pasted and item.detail["layout_end_slot"] == 152
    assert "2**64" in item.detail["explanation"] and "none is inferred" in item.detail["explanation"]
    assert not [i for i in review.items if i.kind == "unstructured-slot-overlap"]
    json.dumps(review.to_dict())


def test_review_supplied_slot_inside_a_variable_region():
    review = review_layout(mk(v1_vars()), [{"name": "pasted", "slot": "60"}, {"name": "cfg", "slot": 106},
                                           {"name": "free", "slot": 152}])
    hits = {i.detail["name"]: i for i in review.items if i.kind == "unstructured-slot-overlap"}
    assert set(hits) == {"pasted", "cfg"}
    assert hits["pasted"].priority == "medium"
    assert hits["pasted"].detail["variable"]["label"] == "__gap"
    assert hits["cfg"].detail["variable"]["label"] == "config"
    assert [i.detail["name"] for i in review.items if i.kind == "unstructured-slot-clear"] == ["free"]


def test_review_supplied_slot_in_a_non_sequential_layout():
    rows = [{"label": "ns", "slot": str(2**200), "type": "t_uint256"}]
    review = review_layout({"storage": rows}, [{"name": "other", "slot": str(2**201)}])
    item = [i for i in review.items if i.kind == "unstructured-slot-clear"][0]
    assert "not a plain sequential layout" in item.detail["explanation"]
    assert any("2**64" in n for n in review.notes)


@pytest.mark.parametrize("known", [
    "0x10", {"name": "a", "slot": 1}, [5], [{"slot": 1}], [{"name": "", "slot": 1}],
    [{"name": "a"}], [{"name": "a", "slot": "0x" + "f" * 65}], [{"name": "a", "slot": "zz"}],
    [{"name": "a", "slot": -1}], [{"name": "a", "slot": 2**256}],
])
def test_review_rejects_malformed_known_slots(known):
    with pytest.raises(ValueError):
        review_layout(mk(v1_vars()), known)


def test_review_known_slot_cap_sets_truncated():
    known = [{"name": "s%d" % i, "slot": 10_000 + i} for i in range(sl.MAX_KNOWN_SLOTS + 4)]
    review = review_layout(mk(v1_vars()), known)
    assert review.truncated
    assert len([i for i in review.items if i.kind == "unstructured-slot-clear"]) == sl.MAX_KNOWN_SLOTS


def test_review_to_dict_carries_measured_and_limits():
    out = review_layout(mk(v1_vars())).to_dict()
    json.dumps(out)
    assert out["measured"] and any("ERC-7201" in line for line in out["limits"])
    assert [c["name"] for c in out["contracts"]] == [
        "Initializable", "ContextUpgradeable", "OwnableUpgradeable", "Token"]


# --------------------------------------------------------------------------- signals, wording, determinism

def test_to_signals_for_diff_is_sorted_and_bounded():
    old = [("v%d" % i, "uint256", TOK) for i in range(300)]
    new = [("first", "uint256", TOK)] + old
    diff = diff_layouts(mk(old), mk(new))
    signals = to_signals(diff)
    assert len(signals) == MAX_SIGNALS and all(isinstance(s, Signal) for s in signals)
    assert signals == sort_signals(signals) == diff.to_signals()
    assert len(to_signals(diff, limit=5)) == 5 and to_signals(diff, limit=0) == []
    first = signals[0]
    assert first.analyzer == "storage_layout" and first.kind.startswith("storage_layout.diff.")
    assert first.severity == "high" and first.title.startswith("Review candidate: ")
    assert first.detail["verify"] and "old:" in first.evidence


def test_to_signals_for_review_and_for_raw_layout():
    data = mk(v1_vars())
    review = review_layout(data)
    signals = to_signals(review)
    assert signals == review.to_signals() == to_signals(data) == to_signals(parse_layout(data))
    assert {s.kind for s in signals} == {"storage_layout.review.initializer-flag",
                                         "storage_layout.review.sensitive-name-packed"}
    assert all(s.title.startswith("Observed: ") and s.severity == "info" for s in signals)
    assert signals[0].location.startswith("Initializable.")
    for bad in (None, 5, [review]):
        with pytest.raises(ValueError):
            to_signals(bad)
    with pytest.raises(ValueError):
        to_signals(review, limit="3")


def test_wording_is_neutral_everywhere():
    variants = [
        edit(v1_vars(), "_totalSupply", before=("_cap", "uint256", TOK)),
        edit(v1_vars(), "_totalSupply", remove=True),
        edit(v1_vars(), "_totalSupply", spec="mapping(address => uint256)"),
        edit(v1_vars(), "status", spec="uint8"),
        edit(v1_vars(), "__gap", OWN, spec="uint256[60]"),
        v1_vars()[:2] + v1_vars()[3:5] + [v1_vars()[2]] + v1_vars()[5:],
        v1_vars() + [("extra", "uint256", TOK)],
    ]
    blob = []
    for variant in variants:
        diff = diff_layouts(mk(v1_vars()), mk(variant))
        blob += [all_text(diff.to_dict()), diff.to_markdown(), all_text([s.to_dict() for s in to_signals(diff)])]
    review = review_layout(mk(v1_vars()), [{"name": "impl", "slot": "60"}, {"name": "far", "slot": hex(2**250)}])
    blob += [all_text(review.to_dict()), all_text([s.to_dict() for s in to_signals(review)]),
             all_text(parse_layout(mk(v1_vars())).to_dict())]
    text = "\n".join(blob).lower()
    for word in BANNED_WORDS:
        assert word not in text


def test_output_is_deterministic_and_input_is_not_mutated():
    old, new = mk(v1_vars()), mk(edit(v1_vars(), "_totalSupply", before=("_cap", "uint256", TOK)))
    old_copy, new_copy = copy.deepcopy(old), copy.deepcopy(new)
    runs = []
    for _ in range(3):
        diff = diff_layouts(old, new)
        review = review_layout(new, [{"name": "impl", "slot": "9"}])
        runs.append(all_text([parse_layout(old).to_dict(), diff.to_dict(), review.to_dict(),
                              diff.to_markdown(), parse_layout(new).to_markdown(),
                              [s.to_dict() for s in to_signals(diff)],
                              [s.to_dict() for s in to_signals(review)]]))
    assert runs[0] == runs[1] == runs[2]
    assert old == old_copy and new == new_copy


def test_storage_order_in_input_does_not_change_the_slot_map():
    data = mk(v1_vars())
    shuffled = copy.deepcopy(data)
    shuffled["storage"] = shuffled["storage"][7:] + shuffled["storage"][:7]
    assert [(v.slot, v.offset, v.label) for v in parse_layout(shuffled).variables] == [
        (v.slot, v.offset, v.label) for v in parse_layout(data).variables]


def test_module_is_pure_standard_library():
    with open(sl.__file__, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in ("eval", "exec", "open", "__import__", "compile")
    assert imported == {"__future__", "json", "re", "bisect", "dataclasses", "typing", "raven.analyzers.base"}
    for name in sl.__all__:
        assert hasattr(sl, name)


def test_performance_guard_with_twenty_thousand_entries():
    types = {"t_uint256": {"encoding": "inplace", "label": "uint256", "numberOfBytes": "32"},
             "t_address": {"encoding": "inplace", "label": "address", "numberOfBytes": "20"},
             "t_bool": {"encoding": "inplace", "label": "bool", "numberOfBytes": "1"}}

    def rows(shift):
        out = []
        for i in range(MAX_ENTRIES // 2):
            contract = "src/C%d.sol:C%d" % (i // 500, i // 500)
            out.append({"astId": 2 * i, "contract": contract, "label": "who%d" % i, "offset": 0,
                        "slot": str(i + shift), "type": "t_address"})
            out.append({"astId": 2 * i + 1, "contract": contract, "label": "flag%d" % i, "offset": 20,
                        "slot": str(i + shift), "type": "t_bool"})
        return out

    old = {"storage": rows(0), "types": types}
    new = {"storage": [{"label": "first", "slot": "0", "offset": 0, "type": "t_uint256",
                        "contract": "src/C0.sol:C0"}] + rows(1)[:MAX_ENTRIES - 1], "types": types}
    text = json.dumps(old)
    started = time.perf_counter()
    layout = parse_layout(text)
    diff = diff_layouts(layout, new)
    review = review_layout(layout, [{"name": "impl", "slot": hex(2**255)}])
    signals = to_signals(diff) + to_signals(review)
    table = layout.to_markdown()
    out = diff.to_dict()
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0, elapsed
    assert len(layout.variables) == MAX_ENTRIES and not layout.truncated
    assert diff.summary["moved"] == MAX_ENTRIES - 1 and diff.truncated
    assert len(out["candidates"]) == sl.MAX_CANDIDATES
    assert len(signals) <= 2 * MAX_SIGNALS and "more rows not shown" in table
