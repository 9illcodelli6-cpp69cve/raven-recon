"""Object property gap review: grouping, flattening, classes, candidates, redaction, bounds."""
import copy
import json
import time

import pytest

from raven.analyzers import mass_assignment as ma
from raven.analyzers.base import Signal
from raven.analyzers.mass_assignment import (
    CANDIDATE_KINDS,
    MAX_BODY_CHARS,
    MAX_DEPTH,
    MAX_EXCHANGES,
    MAX_FIELDS_PER_RESOURCE,
    MAX_RESOURCES,
    MAX_SAMPLE_CHARS,
    REVIEW_CLASSES,
    FieldClass,
    PropertyGapReport,
    classify_field,
    flatten_fields,
    resource_template,
    review_property_gaps,
    to_markdown,
    to_signals,
)

HOST = "https://api.example.test"
# Fake secrets are built from pieces so no credential-shaped literal is in this file.
API_KEY = "sk_" "live_" + "Zq9" * 8
PASSWORD = "correct-horse-" + "battery-staple-77"
SESSION = "ey" "J" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiI0MiJ9" + "." + "c2lnbmF0dXJl" * 2
BANNED_WORDS = ("vulnerable", "exploitable", "confirmed", "exploit")


def ex(method, path, request=None, response=None, status=200, identity=None, ctype=None):
    item = {"method": method, "url": HOST + path, "status": status}
    if request is not None:
        item["request_body"] = request
    if response is not None:
        item["response_body"] = response
    if identity is not None:
        item["identity"] = identity
    if ctype is not None:
        item["request_content_type"] = ctype
    return item


def users_capture():
    return [
        ex("POST", "/api/users",
           {"name": "Ann", "email": "ann@example.test", "password": PASSWORD},
           {"id": 7, "name": "Ann", "email": "ann@example.test", "role": "user",
            "is_admin": False, "owner_id": 3, "plan": "free", "api_key": API_KEY,
            "created_at": "2024-01-01T00:00:00Z"},
           status=201, identity="alice", ctype="application/json"),
        ex("PATCH", "/api/users/7", {"name": "Bea", "status": "active"},
           {"data": {"id": 7, "name": "Bea", "status": "pending", "role": "user"}},
           identity="alice"),
        ex("GET", "/api/users?page=1", None,
           {"users": [{"id": 7, "name": "Bea", "email": "ann@example.test",
                       "api_key": API_KEY}], "total": 1},
           identity="bob"),
    ]


def only(report):
    assert len(report.resources) == 1
    return report.resources[0]


def kinds(report, field):
    return sorted(c.kind for c in report.candidates if c.field == field)


def find(report, field, kind):
    hits = [c for c in report.candidates if c.field == field and c.kind == kind]
    assert len(hits) == 1, (field, kind, [c.to_dict() for c in report.candidates])
    return hits[0]


# -- path templates and grouping ---------------------------------------------

@pytest.mark.parametrize("url, expected", [
    ("https://api.example.test/api/users/42", "/api/users/{id}"),
    ("/api/users/42/orders/7", "/api/users/{id}/orders/{id}"),
    ("/v1/items/0b8a2c6e-1d2f-4a3b-9c4d-5e6f7a8b9c0d", "/v1/items/{id}"),
    ("/v1/docs/507f1f77bcf86cd799439011", "/v1/docs/{id}"),
    ("/v1/docs/deadbeef", "/v1/docs/deadbeef"),
    ("https://api.example.test/api/users?id=5#frag", "/api/users"),
    ("https://api.example.test", "/"),
])
def test_resource_template(url, expected):
    assert resource_template(url) == expected


def test_resource_template_collapses_token_shaped_segment():
    assert resource_template("/reset/" + API_KEY) == "/reset/{id}"
    assert API_KEY not in resource_template("/reset/" + API_KEY)


@pytest.mark.parametrize("bad", [None, 5, "", "   ", ["/a"], "http://[::1"])
def test_resource_template_rejects_bad_input(bad):
    with pytest.raises(ValueError):
        resource_template(bad)


def test_collection_and_item_urls_share_one_resource():
    report = review_property_gaps(users_capture())
    res = only(report)
    assert res.resource == "api.example.test/api/users"
    assert res.path == "/api/users"
    assert res.exchange_count == 3
    assert res.exchanges == (0, 1, 2)
    assert res.methods == ("GET", "PATCH", "POST")


def test_hosts_and_nested_resources_are_separate():
    report = review_property_gaps([
        ex("GET", "/api/users/1", None, {"id": 1}),
        ex("GET", "/api/users/1/orders/9", None, {"id": 9}),
        {"method": "GET", "url": "https://other.example.test/api/users/1", "status": 200,
         "response_body": {"id": 1}},
        {"method": "GET", "url": "/api/users/2", "status": 200, "response_body": {"id": 2}},
    ])
    assert [r.resource for r in report.resources] == [
        "/api/users",
        "api.example.test/api/users",
        "api.example.test/api/users/{id}/orders",
        "other.example.test/api/users",
    ]


def test_url_credentials_and_query_never_reach_output():
    item = {"method": "GET", "status": 200, "response_body": {"id": 1},
            "url": "https://admin:" + PASSWORD + "@api.example.test/api/users/1?token=" + API_KEY}
    blob = json.dumps(review_property_gaps([item]).to_dict())
    assert PASSWORD not in blob and API_KEY not in blob
    assert "api.example.test/api/users" in blob


# -- flattening ---------------------------------------------------------------

def test_flatten_fields_paths_and_types():
    flat = flatten_fields({"user": {"role": "x", "age": 3, "ratio": 0.5, "ok": True, "n": None},
                           "items": [{"price": 1}, {"price": 2.5}], "tags": ["a"], "empty": [],
                           "obj": {}})
    assert flat == {
        "empty[]": ("array",),
        "items[].price": ("integer", "number"),
        "obj": ("object",),
        "tags[]": ("string",),
        "user.age": ("integer",),
        "user.n": ("null",),
        "user.ok": ("boolean",),
        "user.ratio": ("number",),
        "user.role": ("string",),
    }


def test_flatten_fields_accepts_text_and_never_returns_values():
    flat = flatten_fields(json.dumps({"password": PASSWORD, "a": {"b": [1, 2]}}))
    assert flat == {"a.b[]": ("integer",), "password": ("string",)}
    assert PASSWORD not in repr(flat)


@pytest.mark.parametrize("bad", ["not json", "{broken", "[" * 50_000, "x" * (MAX_BODY_CHARS + 1)])
def test_flatten_fields_rejects_bad_text(bad):
    with pytest.raises(ValueError):
        flatten_fields(bad)


def test_flatten_fields_depth_cap():
    nested = leaf = {}
    for _ in range(MAX_DEPTH + 10):
        leaf["a"] = {}
        leaf = leaf["a"]
    leaf["deep"] = 1
    flat = flatten_fields(nested)
    assert list(flat) == [".".join(["a"] * MAX_DEPTH)]
    assert flat[".".join(["a"] * MAX_DEPTH)] == ("object",)


def test_flatten_collapses_identifier_shaped_keys():
    flat = flatten_fields({"sessions": {"12345": {"ip": "x"}, "67890": {"ip": "y"}},
                           API_KEY: 1, "address_line_1_secondary": "z"})
    assert set(flat) == {"sessions.{key}.ip", "{key}", "address_line_1_secondary"}


def test_flatten_fields_validates_options():
    with pytest.raises(ValueError):
        flatten_fields({}, max_depth=0)
    with pytest.raises(ValueError):
        flatten_fields({}, max_fields=True)
    assert len(flatten_fields({f"k{i}": i for i in range(50)}, max_fields=5)) == 5


# -- classification -----------------------------------------------------------

@pytest.mark.parametrize("name, expected", [
    ("role", "privilege"), ("is_admin", "privilege"), ("isAdmin", "privilege"),
    ("permissions[]", "privilege"), ("scopes", "privilege"), ("groups[].id", "privilege"),
    ("owner_id", "ownership"), ("user_id", "ownership"), ("accountId", "ownership"),
    ("org_id", "ownership"), ("tenant", "ownership"),
    ("status", "state"), ("verified", "state"), ("approved", "state"), ("enabled", "state"),
    ("locked", "state"), ("email_verified", "state"), ("kyc", "state"), ("mfa_enabled", "state"),
    ("price", "money"), ("items[].amount", "money"), ("balance", "money"), ("credit", "money"),
    ("discount", "money"), ("quota", "money"), ("plan", "money"), ("tier", "money"),
    ("password", "security"), ("passwordHash", "security"), ("mfa_secret", "security"),
    ("api_key", "security"), ("apiKey", "security"), ("token", "security"),
    ("client_secret", "security"), ("credentials.value", "security"),
    ("created_at", "audit"), ("updated_by", "audit"), ("internal_notes", "audit"),
    ("_id", "audit"), ("debug", "audit"), ("flags", "audit"), ("feature_beta", "audit"),
    ("email", "personal"), ("phone", "personal"), ("address.street", "personal"),
    ("dob", "personal"), ("ssn", "personal"), ("firstName", "personal"),
    ("name", "neutral"), ("title", "neutral"), ("description", "neutral"), ("", "neutral"),
])
def test_classify_field(name, expected):
    found = classify_field(name)
    assert isinstance(found, FieldClass)
    assert found.review_class == expected
    assert found.review_class in REVIEW_CLASSES
    assert bool(found.reason) == (expected != "neutral")
    assert found.to_dict()["review_class"] == expected


def test_classify_field_sensitive_and_metadata_flags():
    assert classify_field("password").sensitive_name
    assert classify_field("mfa_enabled").sensitive_name          # value still never shown
    assert classify_field("token_type").metadata_like
    assert not classify_field("role").sensitive_name
    with pytest.raises(ValueError):
        classify_field(None)


# -- request / response comparison -------------------------------------------

def test_request_and_response_field_lists():
    res = only(review_property_gaps(users_capture()))
    assert res.request_fields == ("email", "name", "password", "status")
    assert "role" in res.response_fields and "password" not in res.response_fields
    assert res.response_only == (
        "api_key", "created_at", "id", "is_admin", "owner_id", "plan", "role")
    assert res.request_only == ("password",)
    assert res.write_count == 2 and res.write_2xx_count == 2
    assert res.create_count == 1 and res.update_count == 1
    assert res.response_count == 3 and res.list_response_count == 1


def test_echo_not_reflected_and_differs():
    res = only(review_property_gaps(users_capture()))
    assert res.echoed == ("email", "name")
    assert res.not_reflected == ("password",)
    assert res.value_differs == ("status",)
    by_path = {f.path: f for f in res.fields}
    assert by_path["name"].reflection == "equal"
    assert by_path["role"].reflection == ""
    assert by_path["name"].request_types == ("string",)
    assert by_path["id"].response_types == ("integer",)


def test_mixed_reflection_when_echo_is_not_stable():
    report = review_property_gaps([
        ex("PUT", "/api/items/1", {"qty": 2}, {"qty": 2}),
        ex("PUT", "/api/items/2", {"qty": 5}, {"qty": 1}),
    ])
    res = only(report)
    assert {f.path: f.reflection for f in res.fields} == {"qty": "mixed"}
    assert res.echoed == () and res.value_differs == ("qty",)


def test_envelopes_are_unwrapped_on_both_sides():
    report = review_property_gaps([
        ex("POST", "/api/users", {"user": {"name": "a"}},
           {"status": "ok", "data": {"user": {"id": 1, "name": "a"}}}, status=201),
    ])
    res = only(report)
    assert res.request_fields == ("name",)
    assert res.response_fields == ("id", "name")
    assert res.echoed == ("name",)


def test_body_with_other_keys_is_not_unwrapped():
    res = only(review_property_gaps([
        ex("POST", "/api/orders", {"customer": "c", "items": [{"price": 1}]},
           {"id": 1, "customer": "c", "items": [{"price": 1, "sku": "s"}]}, status=201),
    ]))
    assert res.request_fields == ("customer", "items[].price")
    assert res.response_only == ("id", "items[].sku")
    assert res.echoed == ("customer", "items[].price")


def test_non_2xx_and_missing_status_are_not_accepted():
    report = review_property_gaps([
        ex("POST", "/api/users", {"role": "x"}, {"error": "denied"}, status=403),
        {"method": "POST", "url": HOST + "/api/users", "request_body": {"plan": "x"},
         "response_body": {"plan": "x"}},
        ex("POST", "/api/users", {"name": "a"}, {"name": "a"}, status="201"),
    ])
    res = only(report)
    by_path = {f.path: f for f in res.fields}
    assert by_path["role"].sent == 1 and by_path["role"].sent_2xx == 0
    assert by_path["plan"].sent_2xx == 0 and by_path["plan"].returned == 0
    assert by_path["name"].sent_2xx == 1                 # "201" as text is accepted
    assert "error" not in by_path
    assert report.stats["responses_not_2xx"] == 1 and report.stats["status_missing"] == 1
    assert any("no usable status" in note for note in report.notes)


def test_form_encoded_request_is_parsed():
    report = review_property_gaps([
        ex("POST", "/api/users", "user%5Bname%5D=Ann&user[role]=admin&user[tags][]=a&user[tags][]=b",
           {"id": 5, "name": "Ann", "role": "user", "tags": ["a", "b"]}, status=201,
           ctype="application/x-www-form-urlencoded; charset=utf-8"),
        ex("PUT", "/api/users/5", "age=5&name=Ann", {"age": 5, "name": "Ann"}),
    ])
    res = only(report)
    assert res.request_fields == ("age", "name", "role", "tags[]")
    by_path = {f.path: f for f in res.fields}
    assert by_path["role"].reflection == "differs"
    assert by_path["tags[]"].reflection == "equal"
    assert by_path["age"].reflection == "equal"          # "5" sent as text, 5 returned
    assert by_path["age"].request_types == ("string",)
    assert report.stats["form_request_bodies"] == 2
    assert any("form-encoded" in note for note in report.notes)


def test_non_json_bodies_are_counted_and_skipped():
    report = review_property_gaps([
        ex("POST", "/api/files", "<xml><a>1</a></xml>", "<html>ok</html>", status=201,
           ctype="application/xml"),
        ex("POST", "/api/files", '{"name": "a"', "plain text", status=201),
        ex("GET", "/api/files/1", None, b'{"id": 1, "name": "a"}'),
    ])
    res = only(report)
    assert report.stats["non_json_request_bodies"] == 2
    assert report.stats["non_json_response_bodies"] == 2
    assert res.skipped_bodies == 4
    assert res.response_fields == ("id", "name")         # bytes body was decoded
    assert any("non-JSON" in note for note in report.notes)
    assert any("skipped" in note for note in res.notes)


# -- candidates ---------------------------------------------------------------

def test_response_only_candidates_on_writable_resource():
    report = review_property_gaps(users_capture())
    cand = find(report, "role", "response-only-on-writable")
    assert cand.review_class == "privilege" and cand.priority == "medium"
    assert cand.exchanges == (0, 1)
    assert "ignores this property" in cand.verify
    scores = {c.field: c.score for c in report.candidates if c.kind == "response-only-on-writable"}
    assert scores == {"is_admin": 80, "role": 80, "owner_id": 70, "plan": 65}
    assert not [c for c in report.candidates if c.field in ("id", "created_at")]


def test_no_response_only_candidate_without_a_write():
    report = review_property_gaps([ex("GET", "/api/users/1", None, {"id": 1, "role": "user"})])
    assert report.candidates == ()
    assert only(report).response_only == ("id", "role")


def test_sensitive_value_returned_weights():
    base = review_property_gaps([ex("GET", "/api/me", None, {"api_key": API_KEY})])
    assert find(base, "api_key", "sensitive-value-returned").score == 75
    listed = review_property_gaps([ex("GET", "/api/keys", None, [{"api_key": API_KEY}])])
    assert find(listed, "api_key", "sensitive-value-returned").score == 85
    assert find(listed, "api_key", "sensitive-value-returned").list_endpoint
    both = find(review_property_gaps(users_capture()), "api_key", "sensitive-value-returned")
    assert both.score == 95 and both.priority == "high"
    assert both.list_endpoint and both.cross_identity
    assert "redacted" in both.reason and API_KEY not in both.reason


def test_flag_like_security_fields_rank_low():
    report = review_property_gaps([
        ex("GET", "/api/me", None, {"token_type": "Bearer", "mfa": True, "mfa_enabled": True}),
    ])
    assert find(report, "token_type", "sensitive-value-returned").score == 30
    assert find(report, "mfa", "sensitive-value-returned").score == 30
    assert kinds(report, "mfa_enabled") == []            # state class, no write observed


def test_personal_data_only_with_list_or_cross_identity():
    own = review_property_gaps([ex("GET", "/api/me", None, {"email": "a@example.test"})])
    assert own.candidates == ()
    listed = review_property_gaps([ex("GET", "/api/users", None, [{"email": "a@example.test"}])])
    cand = find(listed, "email", "personal-data-returned")
    assert cand.score == 45 and cand.priority == "low"


def test_documented_read_only_sent_and_accepted():
    capture = [
        ex("PATCH", "/api/users/7", {"role": "admin", "name": "x"}, {"role": "admin", "name": "x"}),
        ex("PATCH", "/api/users/8", {"plan": "pro"}, {"plan": "free"}),
        ex("PATCH", "/api/users/9", {"owner_id": 2}, {"error": "no"}, status=403),
    ]
    docs = [
        {"path": "role", "access": "read-only"},
        {"field": "plan", "read_only": True},
        {"name": "owner_id", "readOnly": True},
        {"path": "name", "writable": True},
    ]
    report = review_property_gaps(capture, docs)
    role = find(report, "role", "documented-read-only-sent")
    assert role.score == 90 and role.priority == "high" and role.exchanges == (0,)
    assert "reflected the sent value" in role.reason
    plan = find(report, "plan", "documented-read-only-sent")
    assert plan.score == 75 and "differs" in plan.reason
    assert kinds(report, "owner_id") == []               # sent, but answered 403
    assert kinds(report, "name") == []
    by_path = {f.path: f for f in only(report).fields}
    assert by_path["role"].documented == "read-only" and by_path["name"].documented == "writable"


@pytest.mark.parametrize("docs", [
    {"read_only": ["role"], "writable": ["name"]},
    {"role": "read-only", "name": "rw"},
    {"role": False, "name": True},
    [("role", "readonly"), ("name", "writable")],
    [{"path": "$.role", "access": "RO"}, {"path": "name", "access": "writable"}],
])
def test_documented_field_list_shapes(docs):
    report = review_property_gaps(
        [ex("PUT", "/api/users/1", {"role": "a", "name": "n"}, {"role": "a", "name": "n"})], docs)
    assert kinds(report, "role") == ["client-value-reflected", "documented-read-only-sent"]
    assert kinds(report, "name") == []


def test_documented_resource_filter_and_array_paths():
    capture = [
        ex("PUT", "/api/orders/1", {"items": [{"price": 1}]}, {"items": [{"price": 1}]}),
        ex("PUT", "/api/carts/1", {"items": [{"price": 1}]}, {"items": [{"price": 1}]}),
    ]
    docs = [{"path": "items[0].price", "access": "read-only", "resource": "/api/orders/{id}"}]
    report = review_property_gaps(capture, docs)
    hits = [c for c in report.candidates if c.kind == "documented-read-only-sent"]
    assert [(c.resource, c.field) for c in hits] == [("api.example.test/api/orders", "items[].price")]


@pytest.mark.parametrize("docs", [
    "role", 5, ["role"], [{"path": "role"}], [{"path": "role", "access": "maybe"}],
    [{"path": "", "access": "read-only"}], [{"path": "role", "read_only": "yes"}],
    {"read_only": ["role"], "other": "x"}, [{"path": "role", "access": "ro", "resource": 5}],
])
def test_documented_fields_bad_input(docs):
    with pytest.raises(ValueError):
        review_property_gaps([], docs)


def test_create_and_update_shape_difference():
    report = review_property_gaps([
        ex("POST", "/api/users", {"name": "a", "role": "user", "invite": "x"}, {"id": 1}, status=201),
        ex("PUT", "/api/users/1", {"name": "b", "status": "active"}, {"id": 1}),
    ])
    res = only(report)
    assert res.create_only == ("invite", "role")
    assert res.update_only == ("status",)
    assert find(report, "role", "create-only-field").score == 45
    assert find(report, "invite", "create-only-field").score == 25
    assert find(report, "status", "update-only-field").exchanges == (0, 1)
    assert kinds(report, "name") == []


def test_no_shape_difference_with_one_shape_only():
    report = review_property_gaps([
        ex("POST", "/api/users", {"name": "a", "role": "user"}, {"id": 1}, status=201)])
    assert only(report).create_only == () and only(report).update_only == ()
    assert not [c for c in report.candidates if c.kind.endswith("-only-field")]


def test_client_value_reflected_candidate():
    report = review_property_gaps([
        ex("PATCH", "/api/users/1", {"role": "admin", "plan": "pro", "name": "n"},
           {"role": "admin", "plan": "pro", "name": "n"})])
    assert find(report, "role", "client-value-reflected").score == 50
    assert find(report, "plan", "client-value-reflected").score == 45
    assert kinds(report, "name") == []
    documented = review_property_gaps(
        [ex("PATCH", "/api/users/1", {"plan": "pro"}, {"plan": "pro"})], {"plan": "writable"})
    assert documented.candidates == ()


def test_candidates_are_ranked_and_complete():
    report = review_property_gaps(users_capture(), [{"path": "status", "access": "read-only"}])
    scores = [c.score for c in report.candidates]
    assert scores == sorted(scores, reverse=True)
    for cand in report.candidates:
        data = cand.to_dict()
        assert data["kind"] in CANDIDATE_KINDS and data["priority"] in ("info", "low", "medium", "high")
        assert data["resource"] and data["field"] and data["reason"] and data["verify"]
        assert data["exchanges"] and all(isinstance(i, int) for i in data["exchanges"])
    assert only(report).candidates == report.candidates


# -- redaction ----------------------------------------------------------------

def test_secret_values_never_appear_in_any_output():
    capture = users_capture()
    capture.append(ex("GET", "/api/users/7", None,
                      {"password": PASSWORD, "session": SESSION, "note": API_KEY,
                       "credentials": {"value": PASSWORD}, "mfa_enabled": PASSWORD},
                      identity="alice"))
    for samples in (False, True):
        report = review_property_gaps(capture, include_samples=samples)
        blob = "\n".join([
            json.dumps(report.to_dict()), report.to_markdown(), repr(report),
            json.dumps([s.to_dict() for s in to_signals(report)]),
        ])
        for secret in (API_KEY, PASSWORD, SESSION, API_KEY[:12], PASSWORD[:10]):
            assert secret not in blob
    by_path = {f.path: f for f in only(report).fields}
    assert by_path["password"].redacted and by_path["password"].sample is None
    assert by_path["mfa_enabled"].redacted and by_path["credentials.value"].redacted
    assert by_path["note"].sample.startswith("…[redacted")    # credential-shaped value


def test_samples_are_off_by_default_and_clipped_when_on():
    capture = [ex("PUT", "/api/posts/1", {"title": "T" * 500, "email": "person@example.test"},
                  {"title": "T" * 500, "views": 12})]
    off = review_property_gaps(capture)
    assert all(f.sample is None for f in only(off).fields)
    assert "TTTT" not in json.dumps(off.to_dict()) and "sample |" not in off.to_markdown()
    on = review_property_gaps(capture, include_samples=True)
    by_path = {f.path: f for f in only(on).fields}
    assert len(by_path["title"].sample) <= MAX_SAMPLE_CHARS
    assert by_path["views"].sample == "12"
    assert "person@example.test" not in json.dumps(on.to_dict())   # personal data is masked
    assert "sample |" in on.to_markdown()


def test_credential_shaped_identity_label_is_aliased():
    report = review_property_gaps([
        ex("POST", "/api/notes", {"text": "a"}, {"id": 1}, status=201, identity=SESSION),
        ex("GET", "/api/notes/1", None, {"id": 1}, identity="Bearer " + API_KEY),
        ex("GET", "/api/notes/1", None, {"id": 1}, identity="tester-b"),
        ex("GET", "/api/notes/1", None, {"id": 1}, identity={"not": "a label"}),
    ])
    res = only(report)
    assert res.identities == ("redacted-identity-1", "redacted-identity-2", "tester-b")
    assert res.writer_identities == ("redacted-identity-1",)
    blob = json.dumps(report.to_dict())
    assert SESSION not in blob and API_KEY not in blob
    assert any("alias" in note for note in report.notes)


def test_token_used_as_json_key_is_not_output():
    report = review_property_gaps([
        ex("GET", "/api/sessions", None, {"active": {SESSION: {"ip": "x"}, API_KEY: {"ip": "y"}}})])
    blob = json.dumps(report.to_dict()) + report.to_markdown()
    assert SESSION not in blob and API_KEY not in blob
    assert "active.{key}.ip" in only(report).response_fields


# -- bounds, hostile and malformed input --------------------------------------

@pytest.mark.parametrize("bad", [None, "text", b"bytes", 5, {"method": "GET"}, iter([])])
def test_exchanges_must_be_a_list(bad):
    with pytest.raises(ValueError):
        review_property_gaps(bad)


def test_include_samples_must_be_bool():
    with pytest.raises(ValueError):
        review_property_gaps([], include_samples="yes")


def test_invalid_items_are_counted_not_fatal():
    report = review_property_gaps([
        None, 5, "GET /x", [], {}, {"url": 7}, {"url": ""}, {"url": "http://[::1"},
        {"url": "/api/a/1", "method": 9, "status": True, "response_body": {"id": 1}},
        {"url": "/api/a/1", "method": "get", "status": 200, "response_body": 12,
         "request_content_type": 4},
        {"url": "/api/a/2", "method": "G E T", "status": 99999, "response_body": {"id": 1}},
    ])
    assert report.stats["invalid_items"] == 8
    assert report.stats["exchanges_used"] == 3
    res = only(report)
    assert res.methods == ("?", "GET") and res.fields == ()
    assert any("skipped" in note for note in report.notes)


def test_empty_input_gives_clean_report():
    report = review_property_gaps([])
    assert isinstance(report, PropertyGapReport)
    assert report.resources == () and report.candidates == () and not report.truncated
    assert report.measured and report.limits
    assert any("nothing was compared" in note for note in report.notes)
    assert to_signals(report) == []
    assert "Object property gap review" in report.to_markdown()


def test_exchange_cap_sets_truncated():
    item = ex("GET", "/api/a/1", None, {"id": 1})
    report = review_property_gaps([item] * (MAX_EXCHANGES + 5))
    assert report.stats["exchanges_total"] == MAX_EXCHANGES + 5
    assert report.stats["exchanges_used"] == MAX_EXCHANGES
    assert report.truncated and any("MAX_EXCHANGES" in r for r in report.truncated_reasons)
    assert len(only(report).exchanges) <= ma.MAX_SUPPORT


def test_resource_cap_sets_truncated():
    capture = [{"method": "GET", "url": f"/api/r{i}x", "status": 200} for i in range(MAX_RESOURCES + 7)]
    report = review_property_gaps(capture)
    assert len(report.resources) == MAX_RESOURCES
    assert report.stats["dropped_by_resource_cap"] == 7
    assert report.truncated and any("MAX_RESOURCES" in r for r in report.truncated_reasons)


def test_field_cap_per_resource_sets_truncated():
    wide = {"data": [{f"f{i}x": i for i in range(1500)}, {f"g{i}x": i for i in range(1500)}]}
    report = review_property_gaps([ex("GET", "/api/wide", None, wide)])
    res = only(report)
    assert len(res.fields) == MAX_FIELDS_PER_RESOURCE
    assert res.truncated and report.truncated
    assert any("partial" in note for note in res.notes)


def test_oversized_body_is_skipped_with_flag():
    big = '{"a": "' + "x" * MAX_BODY_CHARS + '"}'
    report = review_property_gaps([ex("POST", "/api/a", big, big.encode(), status=201)])
    assert report.stats["oversized_bodies"] == 2
    assert only(report).fields == () and only(report).truncated
    assert report.truncated and any("MAX_BODY_CHARS" in r for r in report.truncated_reasons)


def test_deep_nesting_is_cut_not_fatal():
    deep = {"a": 1}
    for _ in range(200):
        deep = {"n": deep}
    report = review_property_gaps([
        ex("GET", "/api/deep/1", None, deep),
        ex("GET", "/api/deep/2", None, "[" * 100_000),
        ex("GET", "/api/deep/3", None, '{"a":' * 5_000 + "1" + "}" * 5_000),
    ])
    res = only(report)
    assert res.truncated and report.truncated
    assert all(f.path.count(".") < MAX_DEPTH for f in res.fields)
    assert report.stats["bodies_cut_short"] >= 1
    assert report.stats["non_json_response_bodies"] >= 1


def test_hostile_field_names_are_made_printable():
    report = review_property_gaps([
        ex("GET", "/api/x/1", None, {"a|b`c\nd\x00": 1, "": 2, "n" * 5000: 3})])
    res = only(report)
    for item in res.fields:
        assert item.path.isprintable() and len(item.path) <= ma.MAX_NAME_CHARS
    assert "(empty)" in res.response_fields
    table = res.to_markdown()
    assert "a\\|b'c d" in table and "\x00" not in table
    assert all(line.count("|") - line.count("\\|") == 8
               for line in table.splitlines() if line.startswith("| `"))


def test_performance_guard_on_hostile_megabyte():
    hostile = [
        ex("POST", "/api/p", "[" * 1_000_000, "{" * 1_000_000, status=201),
        ex("POST", "/api/p", "a=" + "%41" * 150_000, '{"k":' * 80_000, status=201),
        ex("POST", "/api/p", "&".join(f"k{i}=v" for i in range(60_000)), None, status=201,
           ctype="application/x-www-form-urlencoded"),
        ex("POST", "/api/p/" + "a" * 1_000_000 + "/" * 5000, {"x": [[0] * 300] * 300},
           {"y": {str(i): {"z": i} for i in range(30_000)}}, status=201),
        ex("GET", "/api/p", None, json.dumps([{"role": "r" * 50, "n": i} for i in range(8_000)])),
    ]
    start = time.perf_counter()
    report = review_property_gaps(hostile, include_samples=True)
    signals = to_signals(report)
    text = report.to_markdown()
    elapsed = time.perf_counter() - start
    assert elapsed < 2.0, elapsed
    assert report.truncated and signals and text


# -- determinism and output ---------------------------------------------------

def test_deterministic_and_input_not_mutated():
    capture = users_capture()
    before = copy.deepcopy(capture)
    first = review_property_gaps(capture, {"status": "read-only"}, include_samples=True)
    second = review_property_gaps(capture, {"status": "read-only"}, include_samples=True)
    assert capture == before
    assert json.dumps(first.to_dict(), sort_keys=True) == json.dumps(second.to_dict(), sort_keys=True)
    assert first.to_markdown() == second.to_markdown()
    assert [s.to_dict() for s in to_signals(first)] == [s.to_dict() for s in to_signals(second)]


def test_to_dict_is_json_serialisable_and_complete():
    data = review_property_gaps(users_capture()).to_dict()
    again = json.loads(json.dumps(data))
    assert again == data
    assert set(data) == {"analyzer", "measured", "resources", "candidates", "stats", "truncated",
                         "truncated_reasons", "notes", "limits"}
    assert data["analyzer"] == "mass_assignment" and data["limits"]
    field_row = data["resources"][0]["fields"][0]
    assert {"path", "review_class", "relation", "reflection", "sample", "redacted"} <= set(field_row)


def test_to_signals_from_report_dict_and_exchanges():
    report = review_property_gaps(users_capture())
    signals = to_signals(report)
    assert signals and all(isinstance(s, Signal) for s in signals)
    assert len(signals) == len(report.candidates)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    top = signals[0]
    assert top.analyzer == "mass_assignment" and top.severity == "high"
    assert top.kind == "mass_assignment.sensitive-value-returned"
    assert top.location == "api.example.test/api/users#api_key" and top.references
    assert top.detail["exchanges"] == [0, 2]
    same = [s.to_dict() for s in signals]
    assert [s.to_dict() for s in to_signals(report.to_dict())] == same
    assert [s.to_dict() for s in to_signals(users_capture())] == same
    assert [s.to_dict() for s in report.to_signals()] == same


def test_to_signals_is_bounded_and_marks_what_was_cut():
    report = review_property_gaps(users_capture())
    signals = to_signals(report, max_signals=3)
    assert len(signals) == 3
    cut = [s for s in signals if s.kind == "mass_assignment.truncated"]
    assert len(cut) == 1 and cut[0].severity == "info"
    assert cut[0].detail["candidates_not_shown"] == len(report.candidates) - 2
    assert len(to_signals(report, max_signals=10_000)) <= ma.MAX_SIGNALS


@pytest.mark.parametrize("bad", [None, 5, "x", {"candidates": "no"}, {"candidates": [5]},
                                 {"candidates": [{"kind": "made-up"}]}])
def test_to_signals_bad_input(bad):
    with pytest.raises(ValueError):
        to_signals(bad)
    with pytest.raises(ValueError):
        to_signals([], max_signals=0)


def test_wording_stays_neutral():
    report = review_property_gaps(users_capture(), [{"path": "status", "access": "read-only"}])
    text = "\n".join([
        json.dumps(report.to_dict()), report.to_markdown(),
        json.dumps([s.to_dict() for s in to_signals(report)]),
    ]).lower()
    for word in BANNED_WORDS:
        assert word not in text
    assert all(s.title.startswith("Review candidate:") for s in to_signals(report))


def test_markdown_table_per_resource():
    report = review_property_gaps(users_capture() + [ex("GET", "/api/teams/1", None, {"id": 1})])
    text = to_markdown(report)
    assert text == report.to_markdown() and text.endswith("\n")
    assert text.count("### `api.example.test/api/") == 2
    assert "| `role` | privilege | - | string | response-only | - | - |" in text
    assert "### Review candidates" in text and "- Limit:" in text
    one = report.resources[1].to_markdown(max_rows=2)
    assert "more field(s) not shown" in one
    assert to_markdown(report, max_resources=1).count("more resource(s) not shown") == 1
    with pytest.raises(ValueError):
        to_markdown({"resources": []})


def test_module_contract():
    assert ma.ANALYZER == "mass_assignment"
    for name in ma.__all__:
        assert hasattr(ma, name), name
    source = open(ma.__file__, encoding="utf-8").read()
    for forbidden in ("import socket", "import subprocess", "import os", "urlopen", "open("):
        assert forbidden not in source
