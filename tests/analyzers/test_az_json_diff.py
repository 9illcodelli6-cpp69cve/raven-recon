"""Semantic JSON-path diff: parsing, alignment, ignore rules, redaction, bounds."""
import ast
import json
import random
import time

import pytest

from raven.analyzers.json_diff import (
    ARRAY_MODES,
    KINDS,
    VERDICTS,
    AccessDiffVerdict,
    DiffOptions,
    JsonDiff,
    JsonDiffError,
    classify_access_difference,
    classify_access_text,
    diff_json,
    diff_json_text,
    parse_json_lenient,
    summarize,
)

JWT = ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
       "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")


def _diff(a, b, **kw):
    return diff_json(a, b, options=DiffOptions(**kw))


def _kinds(diff):
    return [(e.kind, e.path) for e in diff.entries]


def _dump(diff):
    """Everything a caller could display or serialise."""
    return json.dumps(diff.to_dict(), ensure_ascii=False) + "\n" + summarize(diff)


# ---------------------------------------------------------------------------
# parse_json_lenient
# ---------------------------------------------------------------------------

def test_parse_plain_document():
    assert parse_json_lenient('{"a": [1, "x", null]}') == {"a": [1, "x", None]}


@pytest.mark.parametrize("prefix", [
    ")]}',\n", ")]}'\n", ")]}\n", "while(1);", "while (1) ;", "while(true);",
    "for(;;);", "for (;;);", "{}&&", "throw 1; <dont be evil> ", "&&&START&&&",
])
def test_parse_strips_xssi_prefixes(prefix):
    assert parse_json_lenient(prefix + '{"a": 1}') == {"a": 1}


def test_parse_empty_object_is_not_mistaken_for_a_prefix():
    assert parse_json_lenient("{}") == {}
    assert parse_json_lenient(" [] ") == []


def test_parse_handles_bom_in_text_and_bytes():
    assert parse_json_lenient("\ufeff{\"a\": 1}") == {"a": 1}
    assert parse_json_lenient(b"\xef\xbb\xbf{\"a\": 1}") == {"a": 1}
    assert parse_json_lenient('{"a": "é"}'.encode("utf-16")) == {"a": "é"}
    assert parse_json_lenient(bytearray(b'[1]')) == [1]


def test_parse_preserves_big_integers_exactly():
    big = 2 ** 200 + 1
    parsed = parse_json_lenient('{"n": %d, "m": 9007199254740993}' % big)
    assert parsed["n"] == big and type(parsed["n"]) is int
    assert parsed["m"] == 9007199254740993


def test_parse_distinguishes_int_float_and_bool():
    one, one_f, true = parse_json_lenient("[1, 1.0, true]")
    assert type(one) is int and type(one_f) is float and true is True


@pytest.mark.parametrize("text", [
    "", "   \n", "{", '{"a": }', "<html><body>403</body></html>", "undefined",
    "NaN", "[Infinity]", "[-Infinity]", '{"a": 1} trailing', ")]}'",
])
def test_parse_rejects_malformed_with_clean_error(text):
    with pytest.raises(JsonDiffError):
        parse_json_lenient(text)


def test_parse_error_is_valueerror_and_does_not_echo_body():
    secret_body = '{"token": "' + JWT + '" oops'
    with pytest.raises(ValueError) as info:
        parse_json_lenient(secret_body)
    assert JWT not in str(info.value)
    assert "line 1" in str(info.value)


def test_parse_rejects_deep_nesting_cleanly():
    with pytest.raises(JsonDiffError):
        parse_json_lenient("[" * 200_000)
    with pytest.raises(JsonDiffError):
        parse_json_lenient('{"a":' * 100_000)


def test_parse_rejects_oversized_and_wrong_types():
    with pytest.raises(JsonDiffError):
        parse_json_lenient(" " * 2_000_001)
    for bad in (None, 5, 1.5, ["{}"], {"a": 1}):
        with pytest.raises(JsonDiffError):
            parse_json_lenient(bad)


def test_parse_rejects_invalid_utf8_and_absurd_numbers():
    with pytest.raises(JsonDiffError):
        parse_json_lenient(b"\xff\xff\xff")
    with pytest.raises(JsonDiffError):
        parse_json_lenient("1" * 6000)


# ---------------------------------------------------------------------------
# Basic entries, pointers and paths
# ---------------------------------------------------------------------------

def test_identical_documents_have_no_entries():
    doc = {"a": [1, {"b": None}], "c": "x"}
    diff = diff_json(doc, json.loads(json.dumps(doc)))
    assert diff.entries == () and diff.total == 0
    assert diff.identical and diff.similarity == 1.0
    assert diff.counts == {kind: 0 for kind in KINDS}


def test_added_removed_changed_entries():
    diff = diff_json({"a": 1, "b": 2, "c": 3}, {"a": 1, "b": 20, "d": 4})
    assert _kinds(diff) == [("changed", "b"), ("removed", "c"), ("added", "d")]
    by_kind = {e.kind: e for e in diff.entries}
    assert by_kind["changed"].old == "2" and by_kind["changed"].new == "20"
    assert by_kind["removed"].old == "3" and by_kind["removed"].new == ""
    assert by_kind["added"].new == "4" and by_kind["added"].old_type == ""
    assert diff.counts == {"added": 1, "removed": 1, "changed": 1, "type-changed": 0}
    assert not diff.identical


def test_type_changed_between_string_and_number():
    entry = diff_json({"age": "30"}, {"age": 30}).entries[0]
    assert entry.kind == "type-changed"
    assert (entry.old_type, entry.new_type) == ("string", "integer")
    assert entry.old == '"30"' and entry.new == "30"


def test_boolean_is_never_a_number():
    assert diff_json({"v": 1}, {"v": True}).entries[0].kind == "type-changed"
    assert diff_json([0], [False]).entries[0].kind == "type-changed"
    assert diff_json({"v": None}, {"v": False}).entries[0].kind == "type-changed"


def test_int_and_float_equal_unless_strict():
    assert diff_json({"v": 1}, {"v": 1.0}).identical
    strict = _diff({"v": 1}, {"v": 1.0}, strict_number_types=True)
    assert strict.entries[0].kind == "type-changed"
    assert (strict.entries[0].old_type, strict.entries[0].new_type) == ("integer", "number")


def test_container_versus_scalar_is_type_changed():
    diff = diff_json({"v": {"a": 1, "b": 2}}, {"v": None})
    assert _kinds(diff) == [("type-changed", "v")]
    assert diff.entries[0].old_type == "object" and diff.entries[0].new_type == "null"
    assert diff_json({"v": []}, {"v": {}}).entries[0].kind == "type-changed"


def test_root_scalar_difference_uses_empty_pointer():
    entry = diff_json("a", "b").entries[0]
    assert entry.pointer == "" and entry.path == "$" and entry.kind == "changed"


def test_pointer_is_rfc6901_escaped_and_path_is_readable():
    a = {"a/b": {"c~d": 1}, "we ird": {"x": 1}, "items": [{"id": 1}, {"id": 2}]}
    b = {"a/b": {"c~d": 2}, "we ird": {"x": 2}, "items": [{"id": 1}, {"id": 3}]}
    entries = {e.pointer: e.path for e in diff_json(a, b).entries}
    assert entries == {
        "/a~1b/c~0d": '["a/b"]["c~d"]',
        "/we ird/x": '["we ird"].x',
        "/items/1/id": "items[1].id",
    }


def test_nested_array_path_matches_dotted_example():
    a = {"items": [{"id": i} for i in range(5)]}
    b = {"items": [{"id": i} for i in range(5)]}
    b["items"][3]["id"] = 99
    entry = diff_json(a, b).entries[0]
    assert entry.path == "items[3].id" and entry.pointer == "/items/3/id"


def test_key_order_is_irrelevant():
    assert diff_json({"a": 1, "b": {"x": 1, "y": 2}}, {"b": {"y": 2, "x": 1}, "a": 1}).identical


def test_empty_containers():
    assert diff_json({"a": {}, "b": []}, {"a": {}, "b": []}).identical
    diff = diff_json({"a": []}, {"a": [1]})
    assert _kinds(diff) == [("added", "a[0]")]
    assert _kinds(diff_json([1, 2], [])) == [("removed", "[0]"), ("removed", "[1]")]


def test_control_characters_in_keys_are_escaped_for_display():
    diff = diff_json({"a\x1b[31m\nb": 1}, {"a\x1b[31m\nb": 2})
    out = _dump(diff)
    assert "\x1b" not in diff.entries[0].pointer and "\x1b" not in summarize(diff)
    assert "\\u001b" in out


# ---------------------------------------------------------------------------
# Array alignment
# ---------------------------------------------------------------------------

def test_lcs_single_insertion_marks_only_one_element():
    a = [{"n": i} for i in range(30)]
    b = a[:7] + [{"n": "new"}] + a[7:]
    diff = diff_json(a, b)
    assert _kinds(diff) == [("added", "[7]")]
    assert diff.counts["changed"] == 0


def test_lcs_single_deletion_and_later_change():
    a = [{"n": i, "v": "x"} for i in range(20)]
    b = [dict(item) for item in a]
    del b[4]
    b[15]["v"] = "y"           # element 16 of a
    diff = diff_json(a, b)
    assert ("removed", "[4]") in _kinds(diff)
    changed = [e for e in diff.entries if e.kind == "changed"]
    assert len(changed) == 1
    assert changed[0].pointer == "/16/v" and changed[0].new_pointer == "/15/v"
    assert diff.total == 2


def test_lcs_alignment_of_scalars():
    diff = diff_json([1, 2, 3, 4, 5], [0, 1, 2, 4, 5, 6])
    assert _kinds(diff) == [("added", "[0]"), ("removed", "[2]"), ("added", "[5]")]


def test_large_arrays_with_few_changes_are_still_aligned():
    a = [{"n": i} for i in range(20_000)]
    b = a[:150] + [{"n": "new"}] + a[150:17_000] + a[17_001:]
    diff = diff_json(a, b)
    assert _kinds(diff) == [("added", "[150]"), ("removed", "[17000]")]
    assert not diff.incomplete and not diff.notes


def test_disjoint_arrays_are_compared_by_position():
    a = list(range(0, 2000, 2))
    b = list(range(1, 2001, 2))
    diff = diff_json(a, b)
    assert diff.counts["changed"] == 1000
    assert diff.truncated and len(diff.entries) == 500
    assert diff.entries[0].pointer == "/0" and diff.entries[0].new_pointer == ""


def test_alignment_budget_falls_back_to_positional_comparison():
    a = list(range(4000))
    b = list(reversed(a))
    diff = diff_json(a, b)
    assert any("compared by position" in note for note in diff.notes)
    assert diff.counts["changed"] == 4000 and not diff.incomplete
    assert diff.counts["added"] == diff.counts["removed"] == 0


def test_myers_alignment_agrees_with_the_lcs_table():
    from raven.analyzers import json_diff as module

    rng = random.Random(20261211)
    for _ in range(400):
        x = [rng.randint(0, 5) for _ in range(rng.randint(0, 14))]
        y = [rng.randint(0, 5) for _ in range(rng.randint(0, 14))]
        pairs, _work = module._myers_pairs(x, y, 10 ** 6)
        assert len(pairs) == len(module._lcs_pairs(x, y))
        assert all(x[i] == y[j] for i, j in pairs)
        assert pairs == sorted(set(pairs))
        assert all(p[0] < q[0] and p[1] < q[1] for p, q in zip(pairs, pairs[1:]))
    assert module._myers_pairs(list(range(500)), list(range(500, 0, -1)), 1000)[0] is None


def test_array_length_balance_holds_for_index_alignment():
    rng = random.Random(7)
    for _ in range(300):
        x = [rng.randint(0, 4) for _ in range(rng.randint(0, 12))]
        y = [rng.randint(0, 4) for _ in range(rng.randint(0, 12))]
        counts = diff_json(x, y).counts
        assert counts["added"] - counts["removed"] == len(y) - len(x)
        assert (diff_json(x, y).total == 0) == (x == y)


def test_integers_with_colliding_hashes_are_not_treated_as_equal():
    # hash(1) == hash(2**61) in CPython; alignment must not confuse them.
    assert hash(1) == hash(2 ** 61)
    for mode in ARRAY_MODES:
        diff = _diff([5, 1, 7], [5, 2 ** 61, 7], array_mode=mode)
        assert diff.total >= 1, mode


def test_set_mode_is_order_insensitive():
    a = {"tags": ["a", "b", "c"], "rows": [{"k": 1}, {"k": 2}]}
    b = {"tags": ["c", "a", "b"], "rows": [{"k": 2}, {"k": 1}]}
    assert _diff(a, b, array_mode="set").identical
    assert not diff_json(a, b).identical


def test_set_mode_is_a_multiset():
    diff = _diff([1, 1, 2], [1, 2, 2, 3], array_mode="set")
    assert _kinds(diff) == [("removed", "[1]"), ("added", "[2]"), ("added", "[3]")]


def test_set_mode_applies_to_nested_arrays():
    assert _diff([[1, 2], [3]], [[3], [2, 1]], array_mode="set").identical


def test_key_mode_matches_objects_by_id_regardless_of_order():
    a = [{"id": 1, "v": "a"}, {"id": 2, "v": "b"}, {"id": 3, "v": "c"}]
    b = [{"id": 3, "v": "c"}, {"id": 4, "v": "d"}, {"id": 1, "v": "A"}]
    diff = _diff(a, b, array_mode="key", array_key="id")
    assert _kinds(diff) == [("changed", "[0].v"), ("removed", "[1]"), ("added", "[1]")]
    changed = diff.entries[0]
    assert changed.pointer == "/0/v" and changed.new_pointer == "/2/v"
    assert "id" in diff.entries[1].note


def test_key_mode_distinguishes_string_and_integer_keys():
    diff = _diff([{"id": 1}], [{"id": "1"}], array_mode="key")
    assert sorted(e.kind for e in diff.entries) == ["added", "removed"]


def test_key_mode_falls_back_to_index_when_key_unusable():
    a = [{"id": 1, "v": 1}, {"id": 1, "v": 2}]          # duplicate key
    b = [{"id": 1, "v": 1}, {"id": 1, "v": 3}]
    diff = _diff(a, b, array_mode="key")
    assert _kinds(diff) == [("changed", "[1].v")]
    assert any("array_key" in note for note in diff.notes)


def test_auto_mode_detects_a_stable_key():
    a = {"users": [{"uuid": "u1", "n": 1}, {"uuid": "u2", "n": 2}]}
    b = {"users": [{"uuid": "u2", "n": 2}, {"uuid": "u1", "n": 5}]}
    diff = _diff(a, b, array_mode="auto")
    assert _kinds(diff) == [("changed", "users[0].n")]
    custom = _diff([{"order_id": 7, "s": "a"}, {"order_id": 8, "s": "b"}],
                   [{"order_id": 8, "s": "b"}, {"order_id": 7, "s": "z"}],
                   array_mode="auto")
    assert _kinds(custom) == [("changed", "[0].s")]


def test_auto_mode_without_a_key_uses_index_alignment():
    diff = _diff([1, 2, 3], [1, 3], array_mode="auto")
    assert _kinds(diff) == [("removed", "[1]")]
    assert not diff.notes


# ---------------------------------------------------------------------------
# Ignore rules
# ---------------------------------------------------------------------------

_A = {"meta": {"x": 1, "y": 2}, "data": {"stamp": 5, "items": [{"h": 1, "v": 1}, {"h": 2, "v": 2}]}}
_B = {"meta": {"x": 9, "z": 2}, "data": {"stamp": 6, "items": [{"h": 3, "v": 1}, {"h": 4, "v": 3}]}}


def test_without_ignores_every_difference_is_reported():
    assert diff_json(_A, _B).total == 7


@pytest.mark.parametrize("patterns,expected", [
    (("/meta/*",), 4),
    (("/meta",), 4),
    (("meta.*", "**.stamp"), 3),
    (("data.items[*].h",), 5),
    (("data.items[].h", "$.meta"), 2),
    (("$..h", "/data/stamp", "/meta/x", "/meta/y", "/meta/z"), 1),
    (("/data/items/0/h",), 6),
    (("data.st*",), 6),
    (("**",), 0),
    (('["meta"]', "/data/items/*/?"), 1),
])
def test_ignore_paths_patterns(patterns, expected):
    diff = _diff(_A, _B, ignore_paths=patterns)
    assert diff.total == expected
    assert diff.ignored_by_path > 0


def test_ignore_paths_counts_only_differing_locations():
    diff = _diff({"a": 1, "b": 1}, {"a": 1, "b": 2}, ignore_paths=("/a", "/b"))
    assert diff.total == 0 and diff.ignored_by_path == 1


def test_ignore_paths_accepts_a_single_string():
    assert _diff({"a": 1}, {"a": 2}, ignore_paths="/a").total == 0


@pytest.mark.parametrize("pattern", ["", "   ", "a[", 5, None, "x" * 600, "/" + "a/" * 100])
def test_invalid_ignore_patterns_are_rejected(pattern):
    with pytest.raises(JsonDiffError):
        DiffOptions(ignore_paths=(pattern,))


def test_volatile_keys_and_values_are_ignored_by_default():
    a = {"timestamp": 1765432100, "X-Request-Id": "aaa", "nonce": "n1", "csrf_token": "c1",
         "etag": '"v1"', "_": 1, "created": "2026-12-01T10:00:00Z",
         "date": "Tue, 01 Dec 2026 10:00:00 GMT", "weak": 'W/"abc"', "name": "bob"}
    b = {"timestamp": 1765432199, "X-Request-Id": "bbb", "nonce": "n2", "csrf_token": "c2",
         "etag": '"v2"', "_": 2, "created": "2026-12-01T10:00:07.123+02:00",
         "date": "Tue, 01 Dec 2026 10:00:09 GMT", "weak": 'W/"def"', "name": "bob"}
    diff = diff_json(a, b)
    assert diff.total == 0 and diff.ignored_volatile == 9
    assert diff.similarity == 1.0


def test_volatile_differences_are_reported_when_disabled():
    a = {"timestamp": 1, "created": "2026-12-01T10:00:00Z"}
    b = {"timestamp": 2, "created": "2026-12-01T10:00:07Z"}
    diff = _diff(a, b, ignore_volatile=False)
    assert diff.total == 2 and diff.ignored_volatile == 0


def test_volatile_rules_do_not_hide_real_data():
    a = {"id": "123e4567-e89b-12d3-a456-426614174000", "day": "2026-12-01", "when": "2026-12-01T10:00:00Z"}
    b = {"id": "123e4567-e89b-12d3-a456-426614174999", "day": "2026-12-02", "when": "soon"}
    assert diff_json(a, b).total == 3


def test_volatile_fields_do_not_break_array_alignment():
    a = [{"n": i, "updated": "2026-12-01T10:00:%02dZ" % i, "trace_id": "t%d" % i} for i in range(12)]
    b = [{"n": i, "updated": "2026-12-02T11:00:%02dZ" % i, "trace_id": "u%d" % i} for i in range(12)]
    b.insert(3, {"n": "new", "updated": "2026-12-02T11:00:00Z", "trace_id": "x"})
    for mode in ("index", "set"):
        diff = _diff(a, b, array_mode=mode)
        assert _kinds(diff) == [("added", "[3]")], mode
        assert diff.ignored_volatile == 24, mode


def test_numeric_tolerance():
    a = {"p": 1.0001, "q": 5, "r": 10}
    b = {"p": 1.0002, "q": 5.5, "r": 10.0005}
    assert diff_json(a, b).total == 3
    diff = _diff(a, b, numeric_tolerance=0.001)
    assert _kinds(diff) == [("changed", "q")]
    assert _diff([2 ** 70], [2 ** 70 + 1], numeric_tolerance=0.5).total == 1


def test_case_insensitive_keys():
    a = {"Id": 1, "Name": "x", "Extra": True}
    b = {"id": 1, "NAME": "y"}
    assert diff_json(a, b).total == 5
    diff = _diff(a, b, case_insensitive_keys=True)
    assert _kinds(diff) == [("changed", "Name"), ("removed", "Extra")]
    assert diff.entries[0].new_pointer == "/NAME"
    assert _diff(a, b, case_insensitive_keys=True, ignore_paths=("/name",)).total == 1


# ---------------------------------------------------------------------------
# Bounds
# ---------------------------------------------------------------------------

def _nest(depth, leaf):
    value = leaf
    for _ in range(depth):
        value = {"k": value}
    return value


def test_max_depth_compares_deeper_subtrees_as_opaque_values():
    diff = _diff(_nest(12, [1, 2, 3]), _nest(12, [1, 3]), max_depth=5)
    assert len(diff.entries) == 1
    entry = diff.entries[0]
    assert entry.kind == "changed" and entry.path == "k.k.k.k.k"
    assert "max_depth" in entry.note
    assert _diff(_nest(12, 1), _nest(12, 1.0), max_depth=5).identical


def test_default_depth_cap_handles_very_deep_values_without_recursion_errors():
    a, b = _nest(600, 1), _nest(600, 2)
    diff = diff_json(a, b)
    assert diff.total == 1 and "max_depth" in diff.entries[0].note
    verdict = classify_access_difference(a, b)
    assert verdict.verdict in VERDICTS


def test_max_entries_truncates_the_list_but_not_the_counts():
    a = {"k%d" % i: i for i in range(50)}
    b = {"k%d" % i: i + 1 for i in range(50)}
    diff = _diff(a, b, max_entries=7)
    assert len(diff.entries) == 7 and diff.truncated
    assert diff.counts["changed"] == 50 and diff.total == 50
    assert "43 more not shown" in summarize(diff)


def test_max_nodes_marks_the_result_incomplete():
    a = list(range(5000))
    b = [n + 1 for n in a]
    diff = _diff(a, b, max_nodes=2000)
    assert diff.incomplete and not diff.identical
    assert any("max_nodes" in note for note in diff.notes)
    assert "work bound" in summarize(diff)


@pytest.mark.parametrize("kwargs", [
    {"array_mode": "fuzzy"}, {"array_key": ""}, {"numeric_tolerance": -1},
    {"numeric_tolerance": float("nan")}, {"numeric_tolerance": True},
    {"max_depth": 0}, {"max_depth": 10_000}, {"max_entries": 0}, {"max_nodes": "many"},
    {"ignore_paths": 5},
])
def test_invalid_options_are_rejected(kwargs):
    with pytest.raises(JsonDiffError):
        DiffOptions(**kwargs)


def test_options_argument_must_be_diff_options():
    with pytest.raises(JsonDiffError):
        diff_json({}, {"a": 1}, options={"array_mode": "set"})


@pytest.mark.parametrize("a,b", [
    (b"raw", {"a": 1}),
    ({"a": {1, 2}}, {"a": [1, 2]}),
    ({"a": object()}, {"a": 1}),
    ({1: "x"}, {"1": "x"}),
    ({"a": {("t",): 1}}, {"a": {"t": 1}}),
])
def test_non_json_values_raise_a_clean_error(a, b):
    with pytest.raises(JsonDiffError):
        diff_json(a, b)


def test_nan_and_huge_integers_do_not_crash():
    assert diff_json([float("nan")], [float("nan")]).identical
    diff = diff_json({"n": 10 ** 5000}, {"n": 10 ** 5000 + 1})
    assert diff.total == 1 and "bits" in diff.entries[0].old
    assert diff_json({"n": float("inf")}, {"n": 10 ** 400}).total == 1
    json.dumps(diff.to_dict())


def test_maximum_depth_setting_stays_within_the_interpreter_stack():
    a = b = None
    for leaf in (1, 2):
        value = leaf
        for _ in range(150):
            value = {"k": [value, {"z": 1}]}
        a, b = b, value
    for mode in ARRAY_MODES:
        diff = _diff(a, b, max_depth=100, array_mode=mode)
        assert diff.total >= 1 and not diff.incomplete, mode


def test_module_is_offline_and_standard_library_only():
    from raven.analyzers import json_diff as module

    with open(module.__file__, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "json", "re", "collections", "dataclasses",
                        "itertools", "operator", "typing", "raven"}
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"eval", "exec", "open", "compile", "__import__"}
    assert set(module.__all__) <= set(dir(module))


def test_tuples_are_treated_as_arrays():
    assert diff_json({"a": (1, 2)}, {"a": [1, 2]}).identical


# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------

def test_values_under_credential_keys_are_redacted():
    a = {"password": "correct-horse-battery", "api_key": "k-live-0123456789", "user": "bob"}
    b = {"password": "another-horse-staple", "api_key": "k-live-9876543210", "user": "eve"}
    diff = diff_json(a, b)
    out = _dump(diff)
    for raw in ("correct-horse-battery", "another-horse-staple", "k-live-0123456789",
                "k-live-9876543210"):
        assert raw not in out
    flags = {e.path: e.redacted for e in diff.entries}
    assert flags == {"password": True, "api_key": True, "user": False}
    assert '"bob"' in out and '"eve"' in out


def test_credential_shaped_values_are_redacted_under_innocent_keys():
    aws = "AK" "IAIOSFODNN7EXAMPLE"
    generic = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    a = {"note": JWT, "hdr": "Bearer abcdef0123456789abcdef", "blob": generic, "k": aws,
         "dsn": "postgres://admin:s3cr3tpw@db.internal/app"}
    diff = diff_json(a, {})
    out = _dump(diff)
    for raw in (JWT, "abcdef0123456789abcdef", generic, aws, "s3cr3tpw"):
        assert raw not in out
    assert all(e.redacted for e in diff.entries)


def test_credentials_embedded_in_text_are_masked():
    a = {"msg": "issued token " + JWT + " for bob",
         "url": "https://app.example/cb?code=1&token=tok-abcdef-123456&x=1"}
    out = _dump(diff_json(a, {"msg": "none", "url": "none"}))
    assert JWT not in out and "tok-abcdef-123456" not in out
    assert "issued" in out and "for bob" in out and "&x=1" in out


def test_nested_previews_and_inherited_sensitivity_are_redacted():
    a = {"profile": {"name": "bob", "secret": "hunter2hunter2"},
         "session": {"value": "abc123def", "meta": ["tok-one", 5]}}
    out = _dump(diff_json(a, {}))
    for raw in ("hunter2hunter2", "abc123def", "tok-one"):
        assert raw not in out
    assert "bob" in out


def test_numeric_secrets_are_redacted_only_under_secret_keys():
    a = {"pin": 482913, "otp": [771204], "total_tokens": 482913777, "count": 55}
    b = {"pin": 110022, "otp": [330044], "total_tokens": 482913778, "count": 56}
    out = _dump(diff_json(a, b))
    for raw in ("482913\"", "110022", "771204", "330044"):
        assert raw not in out.replace("482913777", "").replace("482913778", "")
    assert "482913777" in out and "55" in out


def test_credential_shaped_keys_are_masked_in_paths():
    diff = diff_json({JWT: 1, "ok": 1}, {JWT: 2, "ok": 2})
    out = _dump(diff)
    assert JWT not in out
    assert diff.entries[1].path == "ok"


def test_uuids_and_ordinary_text_are_not_redacted():
    a = {"id": "123e4567-e89b-12d3-a456-426614174000", "path": "/api/v1/users/12345/profile/settings/view",
         "text": "hello world"}
    diff = diff_json(a, {})
    assert not any(e.redacted for e in diff.entries)
    assert "123e4567-e89b-12d3-a456-426614174000" in _dump(diff)


def test_long_values_and_keys_are_clipped():
    diff = diff_json({"a": "x" * 100_000, "k" * 5000: 1}, {"a": "y" * 100_000})
    assert all(len(e.old) <= 200 and len(e.new) <= 200 for e in diff.entries)
    assert all(len(e.pointer) <= 200 and len(e.path) <= 200 for e in diff.entries)
    assert "100000 chars" in diff.entries[0].old or diff.entries[0].old.endswith("…")
    assert len(_dump(diff)) < 5000


# ---------------------------------------------------------------------------
# Similarity, determinism, serialisation, summary
# ---------------------------------------------------------------------------

def test_similarity_is_bounded_and_monotonic():
    base = {"k%d" % i: i for i in range(10)}
    scores = []
    for changed in (0, 1, 5, 10):
        other = dict(base)
        for i in range(changed):
            other["k%d" % i] = -1 - i
        scores.append(diff_json(base, other).similarity)
    assert scores[0] == 1.0 and scores[-1] == 0.0
    assert scores == sorted(scores, reverse=True)
    assert all(0.0 <= s <= 1.0 for s in scores)
    assert scores[1] == 0.9


def test_similarity_is_below_one_whenever_a_difference_is_reported():
    a = {"k%d" % i: i for i in range(100_000)}
    b = dict(a)
    b["k5"] = "changed"
    diff = diff_json(a, b)
    assert diff.total == 1 and 0.99 < diff.similarity < 1.0


def test_output_is_deterministic():
    a = {"b": [3, 1, {"z": 1, "a": [1, 2]}], "a": {"q": None}, "password": "p4ssw0rd-p4ssw0rd"}
    b = {"a": {"q": 1, "r": 2}, "b": [1, {"a": [2], "z": 2}, 4], "extra": True}
    for mode in ARRAY_MODES:
        first = _diff(a, b, array_mode=mode).to_dict()
        second = _diff(json.loads(json.dumps(a)), json.loads(json.dumps(b)), array_mode=mode).to_dict()
        assert first == second


def test_to_dict_is_json_serialisable_and_complete():
    diff = diff_json({"a": 1, "t": "2026-12-01T10:00:00Z"}, {"a": "1", "t": "2026-12-01T10:00:01Z"})
    data = json.loads(json.dumps(diff.to_dict()))
    assert set(data) == {"entries", "counts", "total", "similarity", "truncated", "incomplete",
                         "ignored_volatile", "ignored_by_path", "notes"}
    assert set(data["entries"][0]) == {"kind", "pointer", "path", "old", "new", "old_type",
                                       "new_type", "new_pointer", "redacted", "note"}
    assert data["total"] == 1 and data["ignored_volatile"] == 1
    assert json.loads(json.dumps(DiffOptions(ignore_paths=["/a"]).to_dict()))["ignore_paths"] == ["/a"]


def test_summarize_is_readable_and_multiline():
    diff = diff_json({"a": 1, "b": "x", "c": [1], "t": "2026-12-01T10:00:00Z"},
                     {"a": 2, "b": 5, "d": None, "t": "2026-12-01T10:00:01Z"})
    lines = summarize(diff).splitlines()
    assert lines[0].startswith("JSON diff: 4 differences (1 added, 1 removed, 1 changed, 1 type-changed)")
    assert "similarity" in lines[0]
    assert "  ~ a: 1 -> 2" in lines
    assert '  ! b: "x" (string) -> 5 (integer)' in lines
    assert "  - c: [1] (array)" in lines
    assert "  + d: null (null)" in lines
    assert lines[-1] == "ignored: 1 volatile, 0 by path pattern"
    assert summarize(diff, max_lines=1).count("\n") == 3
    assert summarize(JsonDiff()).startswith("JSON diff: no differences")
    with pytest.raises(JsonDiffError):
        summarize({"entries": []})


def test_diff_json_text_parses_both_sides():
    diff = diff_json_text(")]}',\n{\"a\": 1}", b'\xef\xbb\xbf{"a": 2}')
    assert _kinds(diff) == [("changed", "a")]
    with pytest.raises(JsonDiffError):
        diff_json_text("{}", "<html>")


# ---------------------------------------------------------------------------
# classify_access_difference
# ---------------------------------------------------------------------------

_OWNER = {"id": 7, "email": "owner@example.test", "orders": [{"id": 1, "total": 9.5}],
          "request_id": "r-1", "fetched": "2026-12-01T10:00:00Z"}


def test_verdict_identical():
    verdict = classify_access_difference(_OWNER, json.loads(json.dumps(_OWNER)))
    assert verdict.verdict == "identical" and verdict.similarity == 1.0
    assert isinstance(verdict, AccessDiffVerdict) and verdict.reasons


def test_verdict_identical_ignoring_volatile():
    other = dict(_OWNER, request_id="r-2", fetched="2026-12-01T10:00:05Z")
    verdict = classify_access_difference(_OWNER, other)
    assert verdict.verdict == "identical-ignoring-volatile"
    assert "2 volatile" in verdict.reasons[0]
    strict = classify_access_difference(_OWNER, other, options=DiffOptions(ignore_volatile=False))
    assert strict.verdict == "same-shape-different-data"


def test_verdict_same_shape_different_data():
    other = {"id": 8, "email": "other@example.test",
             "orders": [{"id": 4, "total": 1}, {"id": 5, "total": 2.25}],
             "request_id": "r-9", "fetched": "2026-12-01T10:00:05Z"}
    verdict = classify_access_difference(_OWNER, other)
    assert verdict.verdict == "same-shape-different-data"
    assert verdict.counts["changed"] >= 2 and 0.0 <= verdict.similarity < 1.0


def test_verdict_different_shape_for_error_body():
    verdict = classify_access_difference(_OWNER, {"error": "forbidden", "status": 403})
    assert verdict.verdict == "different-shape"
    text = " ".join(verdict.reasons)
    assert "only in owner: id" in text and "only in other: error" in text


def test_verdict_different_shape_for_masked_field_and_type_conflict():
    other = dict(_OWNER, email=None)
    verdict = classify_access_difference(_OWNER, other)
    assert verdict.verdict == "different-shape"
    assert verdict.reasons[0] == "type differs at email: string in owner, null in other"
    missing = {k: v for k, v in _OWNER.items() if k != "email"}
    assert classify_access_difference(_OWNER, missing).verdict == "different-shape"
    assert classify_access_difference([1], {"a": 1}).verdict == "different-shape"


def test_verdict_empty_array_on_one_side_is_not_a_shape_difference():
    other = dict(_OWNER, orders=[])
    verdict = classify_access_difference(_OWNER, other)
    assert verdict.verdict == "same-shape-different-data"
    assert any("empty on one side" in reason for reason in verdict.reasons)


def test_verdict_not_comparable_for_non_json_values():
    verdict = classify_access_difference(b"\x89PNG", {"a": 1})
    assert verdict.verdict == "not-comparable" and verdict.diff is None
    assert verdict.similarity == 0.0 and verdict.reasons


def test_classify_text_handles_unparseable_bodies():
    verdict = classify_access_text('{"a": 1}', "<html>Forbidden</html>")
    assert verdict.verdict == "not-comparable"
    assert verdict.reasons[0].startswith("other body is not JSON")
    both = classify_access_text("", "nope")
    assert len(both.reasons) == 2
    ok = classify_access_text(")]}',\n{\"a\": 1}", '{"a": 1}')
    assert ok.verdict == "identical"


def test_verdict_not_comparable_when_work_bound_hides_everything():
    a = {"rows": list(range(4000)), "tail": 1}
    b = {"rows": list(range(4000)), "tail": 2}
    verdict = classify_access_difference(a, b, options=DiffOptions(max_nodes=1000))
    assert verdict.verdict == "not-comparable"
    assert "work bound" in verdict.reasons[0]


def test_verdict_is_neutral_and_serialisable():
    for other in (_OWNER, {"error": "x"}, dict(_OWNER, id=8), b"x"):
        verdict = classify_access_difference(_OWNER, other)
        assert verdict.verdict in VERDICTS
        data = json.loads(json.dumps(verdict.to_dict()))
        assert "not an authorisation verdict" in data["disclaimer"]
        text = json.dumps(data).lower()
        for word in ("vulnerab", "idor", "bypass", "unauthori", "exploit"):
            assert word not in text


def test_verdict_does_not_leak_secrets():
    owner = {"token": JWT, "profile": {"password": "s3cr3t-p4ss-phrase"}}
    other = {"token": JWT[:-4] + "AAAA", "profile": None}
    verdict = classify_access_difference(owner, other)
    text = json.dumps(verdict.to_dict()) + repr(verdict)
    assert JWT not in text and "s3cr3t-p4ss-phrase" not in text


def test_verdict_respects_ignore_paths():
    other = dict(_OWNER, email="x@example.test")
    verdict = classify_access_difference(_OWNER, other, options=DiffOptions(ignore_paths=("/email",)))
    assert verdict.verdict == "identical-ignoring-volatile" or verdict.verdict == "identical"
    plain = classify_access_difference(_OWNER, other, options=DiffOptions(
        ignore_paths=("/email",), ignore_volatile=False))
    assert plain.verdict == "identical"
    assert any("ignored paths" in reason for reason in plain.reasons)


# ---------------------------------------------------------------------------
# Performance guards (hostile sizes)
# ---------------------------------------------------------------------------

def _timed(fn):
    start = time.perf_counter()
    result = fn()
    return result, time.perf_counter() - start


def test_performance_one_megabyte_documents():
    rows_a = [{"id": i, "name": "user-%d" % i, "tags": ["a", "b"], "t": "2026-12-01T10:00:00Z"}
              for i in range(14_000)]
    rows_b = [dict(row, t="2026-12-01T10:00:09Z") for row in rows_a]
    del rows_b[100]
    rows_b[9000] = dict(rows_b[9000], name="changed")
    text_a, text_b = json.dumps(rows_a), json.dumps(rows_b)
    assert len(text_a) > 1_000_000
    diff, elapsed = _timed(lambda: diff_json_text(text_a, text_b))
    assert elapsed < 2.0
    assert diff.counts == {"added": 0, "removed": 1, "changed": 1, "type-changed": 0}
    assert not diff.incomplete


def test_performance_hostile_wide_and_flat_inputs():
    wide_a = {"k%d" % i: i for i in range(64_000)}          # about 1 MB as JSON text
    wide_b = {"z%d" % i: i for i in range(64_000)}
    flat_a = list(range(150_000))                           # about 1 MB as JSON text
    flat_b = [n + 1 for n in flat_a]
    assert len(json.dumps(wide_a)) > 1_000_000 and len(json.dumps(flat_a)) > 1_000_000
    for a, b in ((wide_a, wide_b), (flat_a, flat_b)):
        for mode in ARRAY_MODES:
            diff, elapsed = _timed(lambda: _diff(a, b, array_mode=mode))
            assert elapsed < 2.0, mode
            assert diff.total > 0 and len(diff.entries) <= 500
    verdict, elapsed = _timed(lambda: classify_access_difference(wide_a, wide_b))
    assert elapsed < 2.0 and verdict.verdict == "different-shape"
    shuffled = list(flat_a)
    random.Random(3).shuffle(shuffled)
    diff, elapsed = _timed(lambda: diff_json(flat_a, shuffled))
    assert elapsed < 2.0 and diff.total > 0


def test_performance_hostile_text_is_rejected_or_bounded_quickly():
    hostile = [
        "[" * 1_000_000,                                    # nesting bomb
        '{"a":' * 200_000 + "1" + "}" * 200_000,
        "[" + "1," * 500_000 + "1]",                        # 1 MB flat array
        '{"k": "' + "\\u0041" * 160_000 + '"}',
        "9" * 1_000_000,                                    # absurd integer
        ")]}',\n" * 100_000,                                # repeated prefix
    ]
    for text in hostile:
        start = time.perf_counter()
        try:
            verdict = classify_access_text(text, text[:-1] + " ")
            assert verdict.verdict in VERDICTS
            diff_json_text(text, text)
        except JsonDiffError:
            pass
        assert time.perf_counter() - start < 2.0


def test_performance_hostile_strings_and_patterns():
    text = "a" * 31 + " " + ("A1b2" * 8 + "/") * 30_000            # ~1 MB, token-like runs
    a = {"blob": text, "k" * 500_000: 1, "p": "W/" + '"' * 100_000}
    b = {"blob": text + "!", "j" * 500_000: 1, "p": "W/" + "x" * 100_000}
    options = DiffOptions(ignore_paths=("**.*a*a*a*a*b", "/*/*/*/**/x?*"), case_insensitive_keys=True)
    diff, elapsed = _timed(lambda: diff_json(a, b, options=options))
    assert elapsed < 2.0 and diff.total == 4
    _, elapsed = _timed(lambda: summarize(diff))
    assert elapsed < 0.5
