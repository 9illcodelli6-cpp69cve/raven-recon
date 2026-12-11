"""API schema inference: types, formats, merging, diffing, review signals and bounds."""
import copy
import functools
import json
import time

import pytest

from raven.analyzers import api_schema as mod
from raven.analyzers.api_schema import (
    SchemaDiff,
    SchemaInferer,
    SchemaNode,
    analyze_schema,
    classify_field_name,
    compare_identities,
    diff_schemas,
    endpoint_family,
    flatten,
    guess_format,
    infer_schema,
    merge_schemas,
)
from raven.analyzers.base import Signal

JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI0MiIsInJvbGUiOiJhZG1pbiJ9.c2lnbmF0dXJlLXZhbHVl"
PASSWORD = "Sup3r-S3cret-Pa55w0rd!"
API_KEY = "sk_" "live_51Nabcdefghijklmnopqrstuvwxyz0123456789"


def _dump(obj) -> str:
    return json.dumps(obj, sort_keys=True, default=str)


def _all_output(schema: SchemaNode, signals=()) -> str:
    return "\n".join([
        _dump(schema.to_dict()),
        _dump(schema.to_json_schema()),
        _dump(flatten(schema)),
        _dump([s.to_dict() for s in signals]),
    ])


def _kinds(signals) -> list:
    return [s.kind for s in signals]


def _by_kind(signals, kind) -> list:
    return [s for s in signals if s.kind == kind]


# --------------------------------------------------------------------------- #
# Primitive types
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("value, expected", [
    (None, "null"),
    (True, "boolean"),
    (False, "boolean"),
    (0, "integer"),
    (-7, "integer"),
    (1.5, "number"),
    ("x", "string"),
    ([], "array"),
    ({}, "object"),
    ((1, 2), "array"),
])
def test_primitive_type_detection(value, expected):
    node = infer_schema(value)
    assert node.types == (expected,)
    assert node.count == 1


def test_bool_is_not_counted_as_integer():
    node = infer_schema([True, 1, False, 2])
    assert node.items.type_counts == {"boolean": 2, "integer": 2}
    assert (node.items.num_min, node.items.num_max) == (1, 2)


def test_non_json_python_values_are_typed_unknown():
    node = infer_schema({"a": object(), "b": {1, 2}, "c": b"bytes"})
    assert all(node.properties[k].types == ("unknown",) for k in "abc")
    assert "type" not in node.to_json_schema()["properties"]["a"]


def test_non_string_keys_become_printable_names():
    node = infer_schema({1: "a", None: "b", (1, 2): "c", 10 ** 5000: "d"})
    assert set(node.properties) == {"1", "null", "<tuple>", "<number>"}


# --------------------------------------------------------------------------- #
# String formats
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("text, expected", [
    ("550e8400-e29b-41d4-a716-446655440000", "uuid"),
    ("alice@example.com", "email"),
    ("https://api.example.com/v1/users", "url"),
    ("wss://stream.example.com/feed", "url"),
    ("2024-02-29T23:59:59Z", "date-time"),
    ("2024-02-29 23:59:59.123+02:00", "date-time"),
    ("2024-02-29", "date"),
    ("192.168.1.254", "ipv4"),
    (JWT, "jwt"),
    ("QWxhZGRpbjpvcGVuIHNlc2FtZQ==", "base64"),
    ("d41d8cd98f00b204e9800998ecf8427e", "hex"),
    ("0xdeadbeefdeadbeefdeadbeef", "hex"),
    ("+972 50-123-4567", "phone-like"),
    ("(555) 123-4567", "phone-like"),
    ("1234567890", "numeric-string"),
    ("-12.50", "numeric-string"),
])
def test_format_guesses(text, expected):
    assert guess_format(text) == expected


@pytest.mark.parametrize("text", [
    "", "hello world", "999.1.1.1", "not@an@email", "http://", "deadbeef", "eyJ",
    "abcdefghijklmnop", "1.2.3", "v1.2.3", "2024-01-01T25:00", 12345, None,
])
def test_format_guess_rejects_lookalikes(text):
    assert guess_format(text) == ""


def test_format_counts_and_single_format_in_summary():
    node = infer_schema(["a@b.io", "c@d.io"])
    assert node.items.formats == {"email": 2}
    assert node.items.type_summary() == "string<email>"
    mixed = infer_schema(["a@b.io", "plain"])
    assert mixed.items.single_format() == ""
    assert mixed.items.type_summary() == "string"


def test_overlong_string_gets_no_format_and_is_not_scanned():
    node = infer_schema("a" * (mod.MAX_FORMAT_CHARS + 1) + "@example.com")
    assert node.formats == {}
    assert node.len_max == mod.MAX_FORMAT_CHARS + 1 + len("@example.com")


# --------------------------------------------------------------------------- #
# Objects, arrays, ranges, enums
# --------------------------------------------------------------------------- #
def test_object_required_and_optional_tracking_in_array_items():
    node = infer_schema([{"id": 1, "name": "a"}, {"id": 2}, {"id": 3, "name": None}])
    item = node.items
    assert item.required_keys() == ["id"]
    assert item.optional_keys() == ["name"]
    assert item.properties["name"].nullable is True
    assert item.properties["name"].count == 2


def test_array_items_are_merged_and_lengths_tracked():
    node = infer_schema({"rows": [[1, 2, 3], [], [4.5]]})
    rows = node.properties["rows"]
    assert (rows.items_min, rows.items_max) == (3, 3)
    assert (rows.items.items_min, rows.items.items_max) == (0, 3)
    assert rows.items.items.types == ("integer", "number")
    assert (rows.items.items.num_min, rows.items.items.num_max) == (1, 4.5)


def test_numeric_range_ignores_non_finite_and_huge_values():
    node = infer_schema([3, float("nan"), float("inf"), -2.5, 2 ** 200])
    assert (node.items.num_min, node.items.num_max) == (-2.5, 3)
    json.dumps(node.to_dict(), allow_nan=False)


def test_string_length_range():
    node = infer_schema(["", "abc", "abcdefgh"])
    assert (node.items.len_min, node.items.len_max) == (0, 8)


def test_enum_candidates_for_low_cardinality_strings():
    node = infer_schema([{"status": s} for s in ["open", "closed", "open", "open", "closed"]])
    status = node.items.properties["status"]
    assert status.enum_candidates() == ("closed", "open")
    assert status.to_dict()["enum"] == ["closed", "open"]


def test_enum_needs_enough_observations_and_low_cardinality():
    few = infer_schema(["a", "b"])
    assert few.items.enum_candidates() == ()
    distinct = infer_schema([f"value-{i}" for i in range(40)])
    assert distinct.items.enum_overflow is True
    assert distinct.items.enum_candidates() == ()
    assert "enum" not in distinct.items.to_dict()


def test_examples_are_sorted_bounded_and_clipped():
    long_text = "word " * 100
    node = infer_schema(["delta", "alpha", "charlie", "bravo", long_text])
    examples = node.items.examples
    assert examples == sorted(examples) and len(examples) <= mod.MAX_EXAMPLES
    assert examples[:3] == ["alpha", "bravo", "charlie"]
    only_long = infer_schema(long_text)
    assert all(len(e) <= mod.MAX_EXAMPLE_CHARS for e in only_long.examples)
    assert only_long.examples and only_long.examples[0].endswith("…")


# --------------------------------------------------------------------------- #
# Sensitive values never stored
# --------------------------------------------------------------------------- #
def test_sensitive_fields_store_no_examples_enum_or_numeric_range():
    sample = [{
        "password": PASSWORD, "apiKey": API_KEY, "email": "victim@example.com",
        "cvv": 937, "balance": 1250.75, "ssn": "078-05-1120", "role": "superadmin",
    }] * 6
    node = infer_schema(sample)
    signals = analyze_schema(node, endpoint="GET /me")
    out = _all_output(node, signals)
    for raw in (PASSWORD, API_KEY, "victim@example.com", "937", "1250.75", "078-05-1120",
                "superadmin"):
        assert raw not in out
    item = node.items
    for key in ("password", "apiKey", "email", "cvv", "balance", "ssn", "role"):
        child = item.properties[key]
        assert child.examples == [] and child.enum_values == set()
        assert child.enum_candidates() == ()
    assert item.properties["cvv"].num_min is None
    assert item.properties["balance"].num_max is None


def test_suppression_is_inherited_by_nested_values_and_array_items():
    node = infer_schema({
        "credentials": {"value": "hunter2-hunter2", "meta": {"hint": "blue-door"}},
        "tokens": ["abc123", "def456"],
        "owner": {"nickname": "bobby-tables"},
    })
    out = _all_output(node, analyze_schema(node))
    for raw in ("hunter2-hunter2", "blue-door", "abc123", "def456", "bobby-tables"):
        assert raw not in out
    assert node.properties["tokens"].items.suppression == mod.SUPPRESS_VALUES
    assert node.properties["owner"].properties["nickname"].suppression == mod.SUPPRESS_EXAMPLES


def test_secret_looking_values_under_innocent_names_are_not_stored():
    node = infer_schema({
        "data": JWT,
        "blob": "QWxhZGRpbjpvcGVuIHNlc2FtZQ==",
        "ref": API_KEY,
        "contact": "someone@example.org",
        "callback": "https://user:hunter2@example.com/cb",
        "next": "https://example.com/reset/" + API_KEY,
    })
    out = _all_output(node, analyze_schema(node))
    for raw in (JWT, "QWxhZGRpbjpvcGVuIHNlc2FtZQ==", API_KEY, "someone@example.org", "hunter2"):
        assert raw not in out


def test_url_examples_drop_query_string_and_fragment():
    node = infer_schema({"link": "https://example.com/a/b?access_token=abc123secret#frag"})
    assert node.properties["link"].examples == ["https://example.com/a/b"]
    assert "abc123secret" not in _all_output(node)


def test_jwt_shaped_object_key_is_redacted_everywhere():
    node = infer_schema({JWT: {"seen": True}, "ok": 1})
    signals = analyze_schema(node)
    out = _all_output(node, signals)
    assert JWT not in out
    assert JWT[20:60] not in out
    assert any("redacted" in key for key in node.properties)


# --------------------------------------------------------------------------- #
# Merging
# --------------------------------------------------------------------------- #
SAMPLES = [
    {"id": 1, "name": "alpha", "tags": ["a", "b"], "meta": {"score": 1.5}},
    {"id": "2", "name": None, "tags": [], "extra": True},
    {"id": 3, "tags": [1, {"deep": "x"}], "meta": {"score": 2, "flag": False}},
    {"id": 4.0, "name": "beta", "email": "x@y.zz", "meta": None},
    [1, 2, 3],
]


def test_merge_unions_types_and_makes_missing_keys_optional():
    merged = merge_schemas(infer_schema(SAMPLES[0]), infer_schema(SAMPLES[1]))
    assert merged.properties["id"].types == ("integer", "string")
    assert merged.required_keys() == ["id", "name", "tags"]
    assert merged.optional_keys() == ["extra", "meta"]
    assert merged.properties["name"].nullable is True
    assert merged.count == 2


def test_merge_is_commutative():
    nodes = [infer_schema(s) for s in SAMPLES]
    for a in nodes:
        for b in nodes:
            assert merge_schemas(a, b) == merge_schemas(b, a)
            assert merge_schemas(a, b).to_dict() == merge_schemas(b, a).to_dict()


def test_merge_is_associative():
    nodes = [infer_schema(s) for s in SAMPLES]
    for a in nodes:
        for b in nodes:
            for c in nodes:
                left = merge_schemas(merge_schemas(a, b), c)
                right = merge_schemas(a, merge_schemas(b, c))
                assert left == right


def test_merge_numeric_tie_between_int_and_float_is_order_independent():
    a, b = infer_schema(1), infer_schema(1.0)
    assert merge_schemas(a, b).to_dict() == merge_schemas(b, a).to_dict()
    assert _dump(merge_schemas(a, b).to_dict()) == _dump(merge_schemas(b, a).to_dict())


def test_merge_does_not_mutate_inputs_and_result_is_independent():
    a, b = infer_schema(SAMPLES[0]), infer_schema(SAMPLES[2])
    before_a, before_b = copy.deepcopy(a), copy.deepcopy(b)
    merged = merge_schemas(a, b)
    merged.properties["id"].type_counts["string"] = 99
    merged.properties["tags"].items.examples.append("zzz")
    assert a == before_a and b == before_b


def test_merge_matches_incremental_inference():
    inferer = SchemaInferer()
    for sample in SAMPLES:
        assert inferer.add(sample) is True
    folded = functools.reduce(merge_schemas, [infer_schema(s) for s in SAMPLES])
    assert inferer.schema() == folded
    assert inferer.schema().to_dict() == folded.to_dict()


def test_merge_key_cap_is_order_independent_and_marks_truncation():
    cap = mod.MAX_OBJECT_KEYS
    a = infer_schema({f"k{i:05d}": i for i in range(0, cap)})
    b = infer_schema({f"k{i:05d}": i for i in range(cap - 10, cap + 300)})
    c = infer_schema({f"a{i:05d}": i for i in range(40)})
    ab, ba = merge_schemas(a, b), merge_schemas(b, a)
    assert ab == ba and len(ab.properties) == cap and ab.truncated is True
    assert max(ab.properties) == f"k{cap - 1:05d}"
    assert merge_schemas(merge_schemas(a, b), c) == merge_schemas(a, merge_schemas(b, c))
    inferer = SchemaInferer()
    for sample_node in ({f"k{i:05d}": i for i in range(cap - 10, cap + 300)},
                        {f"k{i:05d}": i for i in range(0, cap)}):
        inferer.add(sample_node)
    assert set(inferer.schema().properties) == set(ab.properties)


def test_merge_enum_and_examples_follow_suppression():
    plain = SchemaNode(type_counts={"string": 4}, enum_values={"a"}, examples=["a"])
    secret = infer_schema({"password": "x"}).properties["password"]
    merged = merge_schemas(plain, secret)
    assert merged.examples == [] and merged.enum_values == set()
    assert merged.sensitive == "credentials"
    assert merge_schemas(secret, plain) == merged


@pytest.mark.parametrize("bad", [None, {}, "schema", 3])
def test_merge_and_helpers_reject_non_schema_arguments(bad):
    node = infer_schema({})
    with pytest.raises(TypeError):
        merge_schemas(node, bad)
    with pytest.raises(TypeError):
        flatten(bad)
    with pytest.raises(TypeError):
        diff_schemas(bad, node)
    with pytest.raises(TypeError):
        analyze_schema(bad)
    with pytest.raises(TypeError):
        compare_identities(node, bad)


# --------------------------------------------------------------------------- #
# Bounds on hostile input
# --------------------------------------------------------------------------- #
def test_depth_cap_stops_descent_and_marks_truncation():
    value = current = {}
    for _ in range(200):
        current["n"] = {}
        current = current["n"]
    current["leaf"] = 1
    node = infer_schema(value, max_depth=5)
    paths = [p for p, _ in flatten(node)]
    assert max(p.count(".n") for p in paths) == 5
    assert any(n.truncated for _, n, _, _, _ in mod._walk(node))
    assert "leaf" not in _dump(node.to_dict())


def test_default_depth_cap_handles_deep_and_cyclic_structures():
    deep = []
    for _ in range(5000):
        deep = [deep, 1]
    assert infer_schema(deep).types == ("array",)
    cyclic = {"name": "loop"}
    cyclic["self"] = cyclic
    cyclic["list"] = [cyclic, cyclic]
    node = infer_schema(cyclic)
    assert len(flatten(node)) <= mod.MAX_NODES_PER_SAMPLE
    json.dumps(node.to_json_schema())


def test_max_depth_zero_and_clamping():
    node = infer_schema({"a": {"b": 1}}, max_depth=0)
    assert node.types == ("object",) and node.properties == {} and node.truncated
    assert infer_schema({"a": 1}, max_depth=10 ** 9).properties["a"].types == ("integer",)


@pytest.mark.parametrize("bad, exc", [
    (-1, ValueError), ("3", TypeError), (2.0, TypeError), (None, TypeError), (True, TypeError),
])
def test_invalid_max_depth_raises_documented_exception(bad, exc):
    with pytest.raises(exc):
        infer_schema({}, max_depth=bad)
    with pytest.raises(exc):
        SchemaInferer(max_depth=bad)


def test_object_key_cap_keeps_smallest_keys():
    node = infer_schema({f"key{i:06d}": i for i in range(5000)})
    assert len(node.properties) == mod.MAX_OBJECT_KEYS
    assert node.truncated is True
    assert min(node.properties) == "key000000"
    assert max(node.properties) == f"key{mod.MAX_OBJECT_KEYS - 1:06d}"


def test_array_sample_cap():
    values = list(range(10_000))
    node = infer_schema(values)
    assert node.items.count == mod.MAX_ARRAY_ITEMS
    assert node.items_max == 10_000 and node.truncated is True
    assert node.items.num_max == mod.MAX_ARRAY_ITEMS - 1


def test_node_budget_bounds_total_work():
    wide = [[[0] * 250 for _ in range(250)] for _ in range(250)]
    node = infer_schema(wide)
    visited = sum(n.count for _, n, _, _, _ in mod._walk(node))
    assert visited <= mod.MAX_NODES_PER_SAMPLE + 1
    assert any(n.truncated for _, n, _, _, _ in mod._walk(node))


def test_long_and_unprintable_keys_are_bounded():
    node = infer_schema({"k" * 5000: 1, "line\nbreak\x00": 2})
    assert all(len(k) <= mod.MAX_KEY_CHARS and k.isprintable() for k in node.properties)
    assert all(len(p) < 400 for p, _ in flatten(node))


# --------------------------------------------------------------------------- #
# Flatten and diff
# --------------------------------------------------------------------------- #
def test_flatten_paths_and_type_summaries():
    node = infer_schema({
        "user": {"id": 7, "email": "a@b.io"},
        "items": [{"sku": "x"}, {"sku": None}],
        "odd key!": 1,
    })
    assert flatten(node) == [
        ("$", "object"),
        ("$.items", "array"),
        ("$.items[]", "object"),
        ("$.items[].sku", "null|string"),
        ('$["odd key!"]', "integer"),
        ("$.user", "object"),
        ("$.user.email", "string<email>"),
        ("$.user.id", "integer"),
    ]
    assert flatten(SchemaNode()) == [("$", "empty")]


def test_diff_reports_paths_on_one_side_and_type_changes():
    a = infer_schema({"id": 1, "name": "x", "tags": ["a"], "secret": "s"})
    b = infer_schema({"id": "1", "name": "y", "tags": [1], "extra": {"k": True}})
    diff = diff_schemas(a, b)
    assert isinstance(diff, SchemaDiff) and diff.changed
    assert diff.only_in_a == ("$.secret",)
    assert diff.only_in_b == ("$.extra", "$.extra.k")
    assert diff.type_changes == (
        ("$.id", "integer", "string<numeric-string>"),
        ("$.tags[]", "string", "integer"),
    )
    payload = diff.to_dict()
    assert payload["type_changes"][0] == {"path": "$.id", "a": "integer", "b": "string<numeric-string>"}
    json.dumps(payload)


def test_diff_of_identical_schemas_is_empty_and_tracks_required_changes():
    a = infer_schema([{"x": 1, "y": 2}, {"x": 3, "y": 4}])
    assert diff_schemas(a, a).changed is False
    b = infer_schema([{"x": 1, "y": 2}, {"x": 3}])
    diff = diff_schemas(a, b)
    assert diff.required_changes == (("$[].y", True, False),)
    assert diff.only_in_a == () and diff.only_in_b == ()


# --------------------------------------------------------------------------- #
# Field-name classification
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name, category", [
    ("password", "credentials"), ("passwordHash", "credentials"), ("api_key", "credentials"),
    ("apiKey", "credentials"), ("APIKey", "credentials"), ("client_secret", "credentials"),
    ("refreshTokens", "credentials"), ("session-id", "credentials"),
    ("email", "personal"), ("e-mail", "personal"), ("phoneNumber", "personal"),
    ("SSN", "personal"), ("dob", "personal"), ("date_of_birth", "personal"),
    ("homeAddress", "personal"), ("national_id", "personal"),
    ("iban", "financial"), ("cardNumber", "financial"), ("CVV", "financial"),
    ("accountBalance", "financial"),
    ("internalNote", "internal"), ("debug", "internal"), ("isAdmin", "internal"),
    ("role", "internal"), ("permissions", "internal"), ("tenantId", "internal"),
    ("owner_id", "internal"),
    ("adminPassword", "credentials"), ("ownerEmail", "personal"), ("cardToken", "credentials"),
])
def test_sensitive_name_classification(name, category):
    assert classify_field_name(name)[0] == category


@pytest.mark.parametrize("name", [
    "hashtag", "panel", "cardinality", "pinned", "name", "title", "roleplay", "emailed",
    "", "日本語", "x" * 10_000, None, 42,
])
def test_classification_respects_word_boundaries_and_bad_input(name):
    assert classify_field_name(name) == ("", "")


# --------------------------------------------------------------------------- #
# analyze_schema
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("field_name, category, severity", [
    ("passwordHash", "credentials", "medium"),
    ("phone", "personal", "low"),
    ("iban", "financial", "low"),
    ("isAdmin", "internal", "low"),
])
def test_sensitive_field_signal_per_category(field_name, category, severity):
    node = infer_schema({"profile": {field_name: True if field_name == "isAdmin" else "v"}})
    found = _by_kind(analyze_schema(node, endpoint="GET /profile"),
                     f"api_schema.sensitive-field.{category}")
    assert len(found) == 1
    signal = found[0]
    assert isinstance(signal, Signal) and signal.analyzer == "api_schema"
    assert signal.severity == severity
    assert signal.location == f"$.profile.{field_name}"
    assert signal.detail["category"] == category
    assert signal.detail["endpoint"] == "GET /profile"
    assert signal.references


def test_boolean_flags_with_sensitive_words_are_not_reported_except_internal():
    node = infer_schema({"emailVerified": True, "hasPassword": False, "isAdmin": False})
    kinds = _kinds(analyze_schema(node))
    assert kinds == ["api_schema.sensitive-field.internal"]


def test_null_only_sensitive_field_is_reported_with_lower_confidence():
    signals = analyze_schema(infer_schema({"password": None}))
    assert len(signals) == 1 and signals[0].confidence < 0.5


def test_wide_object_signal():
    narrow = infer_schema({f"f{i}": i for i in range(mod.WIDE_OBJECT_KEYS - 1)})
    assert not _by_kind(analyze_schema(narrow), "api_schema.wide-object")
    wide = infer_schema({"user": {f"f{i}": i for i in range(mod.WIDE_OBJECT_KEYS)}})
    found = _by_kind(analyze_schema(wide), "api_schema.wide-object")
    assert len(found) == 1 and found[0].location == "$.user"
    assert found[0].severity == "info"
    assert found[0].detail["properties"] == mod.WIDE_OBJECT_KEYS
    very = infer_schema({f"f{i}": i for i in range(mod.VERY_WIDE_OBJECT_KEYS)})
    assert _by_kind(analyze_schema(very), "api_schema.wide-object")[0].severity == "low"


def test_user_identifier_in_list_items_only():
    listing = infer_schema({"results": [{"userId": "a1", "title": "t"}, {"userId": "b2"}]})
    found = _by_kind(analyze_schema(listing), "api_schema.user-identifier-in-list")
    assert [s.location for s in found] == ["$.results[].userId"]
    single = infer_schema({"userId": "a1", "title": "t"})
    assert not _by_kind(analyze_schema(single), "api_schema.user-identifier-in-list")
    arrays = infer_schema({"rows": [{"memberIds": ["m1", "m2"]}]})
    assert [s.location for s in
            _by_kind(analyze_schema(arrays), "api_schema.user-identifier-in-list")] == [
        "$.rows[].memberIds[]"]


def test_sequential_integer_ids_are_a_review_candidate():
    node = infer_schema([{"id": i, "label": "x"} for i in range(100, 120)])
    found = _by_kind(analyze_schema(node), "api_schema.sequential-id")
    assert len(found) == 1
    assert found[0].location == "$[].id"
    assert found[0].detail["minimum"] == 100 and found[0].detail["maximum"] == 119
    assert "review candidate" in found[0].title


def test_sparse_or_single_integer_id_is_lower_confidence_signal():
    sparse = infer_schema([{"id": i} for i in (5, 90_000, 77_000_000)])
    signals = analyze_schema(sparse)
    assert _kinds(signals) == ["api_schema.integer-id"]
    assert signals[0].confidence < 0.6
    constant = infer_schema([{"orderId": 7}] * 30)
    assert _kinds(analyze_schema(constant)) == ["api_schema.integer-id"]


def test_numeric_string_ids_and_non_id_integers():
    node = infer_schema({"id": "100234", "count": 3, "valid": 1, "paid": 2})
    signals = analyze_schema(node)
    assert _kinds(signals) == ["api_schema.integer-id"]
    assert signals[0].location == "$.id"
    assert "Numeric string" in signals[0].title
    assert analyze_schema(infer_schema({"id": "550e8400-e29b-41d4-a716-446655440000"})) == []


def test_inconsistent_types_signal_ignores_null_and_integer_number_mix():
    node = infer_schema([{"v": 1, "n": 1, "f": 1}, {"v": "1", "n": None, "f": 1.5},
                         {"v": [1], "n": 2, "f": 2}])
    found = _by_kind(analyze_schema(node), "api_schema.inconsistent-types")
    assert [s.location for s in found] == ["$[].v"]
    assert found[0].detail["type_counts"] == {"integer": 1, "string": 1, "array": 1}


def test_truncation_is_reported_as_info_signal():
    node = infer_schema(list(range(mod.MAX_ARRAY_ITEMS + 1)))
    found = _by_kind(analyze_schema(node), "api_schema.truncated")
    assert len(found) == 1 and found[0].severity == "info"
    assert found[0].detail["paths"] == ["$"]


def test_signals_are_sorted_deterministic_and_never_verdicts():
    sample = {"users": [{"id": i, "email": f"u{i}@example.com", "passwordHash": "x" * 60,
                         "role": "user", "ownerId": i + 10} for i in range(1, 9)]}
    first = analyze_schema(infer_schema(sample), endpoint="GET /users")
    second = analyze_schema(infer_schema(json.loads(json.dumps(sample))), endpoint="GET /users")
    assert [s.to_dict() for s in first] == [s.to_dict() for s in second]
    ranks = [s.rank for s in first]
    assert ranks == sorted(ranks, reverse=True)
    assert first[0].kind == "api_schema.sensitive-field.credentials"
    for signal in first:
        lowered = signal.title.lower()
        assert "vulnerab" not in lowered and "exploit" not in lowered
        assert signal.kind.startswith("api_schema.")
    assert "u1@example.com" not in _dump([s.to_dict() for s in first])


def test_key_order_does_not_change_output():
    a = infer_schema({"b": 1, "a": {"d": [1, "x"], "c": None}})
    b = infer_schema({"a": {"c": None, "d": [1, "x"]}, "b": 1})
    assert a == b
    assert _dump(a.to_dict()) == _dump(b.to_dict())
    assert json.dumps(a.to_json_schema()) == json.dumps(b.to_json_schema())
    assert flatten(a) == flatten(b)


def test_endpoint_label_drops_query_fragment_and_userinfo():
    node = infer_schema({"password": "x"})
    endpoint = "https://bob:hunter2@api.example.com/v1/me?access_token=tok_abcdef123456#frag"
    out = _dump([s.to_dict() for s in analyze_schema(node, endpoint=endpoint)])
    assert "tok_abcdef123456" not in out and "hunter2" not in out
    assert "https://api.example.com/v1/me" in out


def test_analyze_handles_empty_schema_and_caps_signal_count():
    assert analyze_schema(SchemaNode()) == []
    many = infer_schema({f"token_{i:04d}": "v" for i in range(mod.MAX_OBJECT_KEYS)})
    assert len(analyze_schema(many)) <= mod.MAX_SIGNALS


# --------------------------------------------------------------------------- #
# compare_identities
# --------------------------------------------------------------------------- #
OWNER_SAMPLE = {"id": 10, "email": "owner@example.com", "apiKey": API_KEY,
                "billing": {"iban": "DE89370400440532013000"}, "theme": "dark"}


def test_compare_identities_flags_identical_sensitive_structure():
    owner = infer_schema(OWNER_SAMPLE)
    other = infer_schema(dict(OWNER_SAMPLE, email="other@example.com"))
    signals = compare_identities(owner, other, endpoint="GET /accounts/{id}")
    kinds = _kinds(signals)
    assert kinds.count("api_schema.identity.identical-sensitive-structure") == 1
    assert "api_schema.identity.structure-differs" not in kinds
    identical = _by_kind(signals, "api_schema.identity.identical-sensitive-structure")[0]
    assert identical.detail["paths"] == ["$.apiKey", "$.billing.iban", "$.email"]
    assert identical.detail["whole_schema_identical"] is True
    assert identical.detail["categories"] == {"credentials": 1, "financial": 1, "personal": 1}
    assert "verification candidate" in identical.title
    out = _dump([s.to_dict() for s in signals])
    for raw in (API_KEY, "owner@example.com", "other@example.com", "DE89370400440532013000"):
        assert raw not in out


def test_compare_identities_lists_sensitive_fields_visible_to_second_identity():
    owner = infer_schema(OWNER_SAMPLE)
    other = infer_schema({"id": 10, "email": "owner@example.com", "theme": "dark",
                          "debugInfo": {"host": "db-1"}})
    signals = compare_identities(owner, other)
    visible = [s for s in signals if s.kind.startswith("api_schema.identity.sensitive-field-visible")]
    by_path = {s.location: s for s in visible}
    assert set(by_path) == {"$.email", "$.debugInfo"}
    assert by_path["$.email"].detail["in_owner_schema"] is True
    assert by_path["$.debugInfo"].detail["in_owner_schema"] is False
    assert by_path["$.email"].confidence > by_path["$.debugInfo"].confidence
    assert not _by_kind(signals, "api_schema.identity.identical-sensitive-structure")
    differs = _by_kind(signals, "api_schema.identity.structure-differs")
    assert len(differs) == 1 and differs[0].severity == "info"
    assert "$.apiKey" in differs[0].detail["only_owner"]
    assert "$.debugInfo" in differs[0].detail["only_other"]


def test_compare_identities_without_sensitive_fields_or_samples():
    plain_a = infer_schema({"title": "a", "n": 1})
    plain_b = infer_schema({"title": "b", "n": 2})
    assert compare_identities(plain_a, plain_b) == []
    assert compare_identities(infer_schema(OWNER_SAMPLE), SchemaNode()) == []
    assert compare_identities(SchemaNode(), infer_schema(OWNER_SAMPLE)) == []


def test_compare_identities_is_deterministic_and_wording_is_not_a_verdict():
    owner, other = infer_schema(OWNER_SAMPLE), infer_schema(OWNER_SAMPLE)
    first = [s.to_dict() for s in compare_identities(owner, other, endpoint="GET /a")]
    second = [s.to_dict() for s in compare_identities(owner, other, endpoint="GET /a")]
    assert first == second and first
    for entry in first:
        assert "vulnerab" not in entry["title"].lower()
        assert entry["severity"] in ("info", "low", "medium")


# --------------------------------------------------------------------------- #
# SchemaInferer and JSON Schema export
# --------------------------------------------------------------------------- #
def test_inferer_keeps_endpoint_families_apart():
    inferer = SchemaInferer()
    assert inferer.add({"id": 1}, endpoint="GET /users/{id}")
    assert inferer.add({"id": 2, "name": "n"}, endpoint="GET /users/{id}")
    assert inferer.add([{"sku": "x"}], endpoint="GET /items")
    assert inferer.endpoints() == ["GET /items", "GET /users/{id}"]
    assert inferer.sample_count("GET /users/{id}") == 2
    assert inferer.sample_count("GET /missing") == 0
    users = inferer.schema("GET /users/{id}")
    assert users.required_keys() == ["id"] and users.optional_keys() == ["name"]
    assert inferer.schema("GET /missing") == SchemaNode()
    users.properties.clear()
    assert inferer.schema("GET /users/{id}").properties


def test_inferer_add_json_accepts_text_and_bytes_and_rejects_bad_input():
    inferer = SchemaInferer()
    assert inferer.add_json('{"a": 1}') is True
    assert inferer.add_json(b'{"a": 2, "b": null}') is True
    for bad in ('{"a": ', "", "not json", "[" * 200_000, b"\xff\xfe\x00", 12, None,
                "9" * 10_000, "x" * (mod.MAX_INPUT_CHARS + 5)):
        assert inferer.add_json(bad) is False
    assert inferer.sample_count() == 2
    assert inferer.to_dict()["endpoints"][""]["rejected"] == 9


def test_inferer_accepts_nan_and_infinity_literals_without_breaking_export():
    inferer = SchemaInferer()
    assert inferer.add_json('{"x": NaN, "y": Infinity, "z": 1e999, "n": 2}')
    json.dumps(inferer.to_dict(), allow_nan=False)
    json.dumps(inferer.to_json_schema(), allow_nan=False)


def test_inferer_sample_and_family_caps():
    inferer = SchemaInferer(max_samples=3, max_families=2)
    assert [inferer.add({"i": i}, endpoint="a") for i in range(5)] == [True] * 3 + [False] * 2
    assert inferer.add(1, endpoint="b") is True
    assert inferer.add(1, endpoint="c") is False
    assert inferer.endpoints() == ["a", "b"]
    payload = inferer.to_dict()
    assert payload["endpoints"]["a"]["rejected"] == 2 and payload["rejected"] == 1
    with pytest.raises(ValueError):
        SchemaInferer(max_samples=0)


def test_inferer_bounds_schema_growth_across_hostile_samples(monkeypatch):
    monkeypatch.setattr(mod, "MAX_SCHEMA_NODES", 2000)
    inferer = SchemaInferer()
    accepted = [inferer.add({f"s{n}": {f"k{n}_{i}": i for i in range(400)}}) for n in range(50)]
    assert accepted.count(True) < 10 and accepted[-1] is False
    assert len(flatten(inferer.schema())) < 6000


def test_json_schema_export_is_draft_2020_12_shaped():
    inferer = SchemaInferer()
    for i in range(6):
        inferer.add({"id": i, "status": "open" if i % 2 else "closed", "note": None if i else "n",
                     "price": 1.5 * i, "tags": ["a"], "when": "2024-01-02T03:04:05Z",
                     "token": "tok"}, endpoint="GET /orders")
    schema = inferer.to_json_schema("GET /orders")
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["title"] == "GET /orders" and schema["type"] == "object"
    assert schema["required"] == ["id", "note", "price", "status", "tags", "token", "when"]
    props = schema["properties"]
    assert props["id"]["type"] == "integer"
    assert props["price"]["type"] == "number"
    assert props["note"]["type"] == ["null", "string"]
    assert props["tags"] == {
        "type": "array", "x-observed": {"count": 6, "minItems": 1, "maxItems": 1},
        "items": {"type": "string", "x-enumCandidates": ["a"], "examples": ["a"],
                  "x-observed": {"count": 6, "minLength": 1, "maxLength": 1}},
    }
    assert props["when"]["format"] == "date-time"
    assert props["status"]["x-enumCandidates"] == ["closed", "open"]
    assert "enum" not in props["status"]
    assert props["token"]["x-sensitive"] == "credentials" and "examples" not in props["token"]
    assert json.loads(json.dumps(schema)) == schema
    strict = inferer.to_json_schema("GET /orders", strict_enums=True)
    assert strict["properties"]["status"]["enum"] == ["closed", "open"]
    assert inferer.to_json_schema("GET /nothing") == {
        "$schema": "https://json-schema.org/draft/2020-12/schema", "title": "GET /nothing"}


def test_json_schema_nonstandard_format_and_mixed_types():
    node = infer_schema({"blob": "d41d8cd98f00b204e9800998ecf8427e", "v": [1, "a", None]})
    schema = node.to_json_schema()
    assert schema["properties"]["blob"]["x-format"] == "hex"
    assert "format" not in schema["properties"]["blob"]
    assert schema["properties"]["v"]["items"]["type"] == ["null", "integer", "string"]


def test_to_dict_is_json_serialisable_and_stable():
    inferer = SchemaInferer()
    for sample in SAMPLES:
        inferer.add(sample, endpoint="GET /mixed")
    first, second = inferer.to_dict(), inferer.to_dict()
    assert _dump(first) == _dump(second)
    entry = first["endpoints"]["GET /mixed"]
    assert entry["samples"] == len(SAMPLES)
    assert entry["schema"]["types"] == ["array", "object"]
    assert entry["schema"]["required"] == ["id"]
    assert first["limits"]["max_object_keys"] == mod.MAX_OBJECT_KEYS


def test_inferer_signals_per_endpoint_and_combined():
    inferer = SchemaInferer()
    inferer.add({"password": "p"}, endpoint="GET /a")
    inferer.add({"iban": "x"}, endpoint="GET /b")
    assert _kinds(inferer.signals("GET /a")) == ["api_schema.sensitive-field.credentials"]
    assert inferer.signals("GET /none") == []
    combined = inferer.signals()
    assert _kinds(combined) == ["api_schema.sensitive-field.credentials",
                                "api_schema.sensitive-field.financial"]
    assert [s.detail["endpoint"] for s in combined] == ["GET /a", "GET /b"]


@pytest.mark.parametrize("raw, method, expected", [
    ("/users/123/orders/550e8400-e29b-41d4-a716-446655440000", "get",
     "GET /users/{id}/orders/{uuid}"),
    ("https://u:p@api.example.com/v2/files/d41d8cd98f00b204e9800998ecf8427e?sig=abc#x", "",
     "/v2/files/{hex}"),
    ("/reset/" + API_KEY, "POST", "POST /reset/{token}"),
    ("/session/" + JWT, "", "/session/{token}"),
    ("/static/app.js", "GET /evil", "/static/app.js"),
    ("", "", ""),
    (None, "", ""),
])
def test_endpoint_family_normalisation(raw, method, expected):
    assert endpoint_family(raw, method) == expected


# --------------------------------------------------------------------------- #
# Performance guards
# --------------------------------------------------------------------------- #
def test_one_megabyte_hostile_json_is_processed_quickly():
    rows = [{"id": i, "token": "t" * 24, "nested": {"k%d" % (i % 700): [i, str(i), None]},
             "blob": "A" * 40 + "=" * (i % 3)} for i in range(9000)]
    text = json.dumps({"data": rows, "wide": {"key%d" % i: i for i in range(20_000)}})
    assert len(text) > 1_000_000
    inferer = SchemaInferer()
    started = time.perf_counter()
    assert inferer.add_json(text, endpoint="GET /big") is True
    signals = inferer.signals("GET /big")
    inferer.to_json_schema("GET /big")
    inferer.to_dict()
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0
    assert signals and len(signals) <= mod.MAX_SIGNALS


def test_backtracking_bait_strings_do_not_stall_format_guessing():
    size = mod.MAX_FORMAT_CHARS - 2
    bait = [
        "a" * size + "@",
        "a@" + "a." * (size // 2),
        "eyJ" + "." * size,
        "eyJ" + "a" * size,
        "https://" + "/" * size + " ",
        "0" * size + "x",
        "+" + "1 " * (size // 2),
        "A" * size + "!",
        "2024-01-01T" + "0" * size,
        "1." * (size // 2),
        "(" * size,
    ] * 20
    started = time.perf_counter()
    node = infer_schema({"values": bait, "keys": {b[:200]: 1 for b in bait}})
    analyze_schema(node)
    assert time.perf_counter() - started < 2.0
    assert node.properties["values"].items.count == len(bait)
