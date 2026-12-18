"""Tests for raven.analyzers.shadow_api (documented versus observed API comparison)."""
from __future__ import annotations

import copy
import json
import random
import time

import pytest

from raven.analyzers import shadow_api as sa
from raven.analyzers.base import SEVERITIES, Signal
from raven.importers.base import ImportedRequest
from raven.scope import Scope

HOST = "api.example.com"
BASE = f"https://{HOST}"
# Built from pieces so no credential-shaped literal exists in this file.
SECRET = "tok" + "Zq9" * 9 + "end"
SESSION = "sess" + "7Kp" * 6


def oas3(paths=None, **extra):
    doc = {
        "openapi": "3.0.3",
        "info": {"title": "Sample", "version": "1"},
        "servers": [{"url": f"{BASE}/v3"}],
        "paths": paths if paths is not None else {
            "/users": {"get": {}, "post": {}},
            "/users/{userId}": {"get": {}},
            "/users/{userId}/orders": {"get": {}},
            "/health": {"get": {"security": []}},
        },
    }
    doc.update(extra)
    return doc


def swagger2(paths=None, **extra):
    doc = {
        "swagger": "2.0",
        "host": HOST,
        "basePath": "/api/v1",
        "schemes": ["https"],
        "paths": paths if paths is not None else {
            "/pets": {"get": {}, "post": {}},
            "/pets/{petId}": {"get": {}, "delete": {"deprecated": True}},
        },
    }
    doc.update(extra)
    return doc


def obs(method, path, status=200, **extra):
    entry = {"method": method, "url": path if "://" in path else BASE + path, "status": status}
    entry.update(extra)
    return entry


def kinds(report):
    return [c.kind for c in report.candidates]


def of_kind(report, kind):
    return [c for c in report.candidates if c.kind == kind]


def dump(report):
    return json.dumps(report.to_dict(), sort_keys=True)


# ------------------------------------------------------------------ reader --
def test_openapi3_basic_read():
    api = sa.read_openapi(oas3())
    assert api.format == "openapi3"
    assert api.hosts == (HOST,)
    assert api.base_paths == ("/v3",)
    assert api.base_known is True
    assert [(o.method, o.path) for o in api.operations] == [
        ("GET", "/health"), ("GET", "/users"), ("POST", "/users"),
        ("GET", "/users/{userId}"), ("GET", "/users/{userId}/orders"),
    ]
    assert api.truncated is False


def test_swagger2_basic_read():
    api = sa.read_openapi(swagger2())
    assert api.format == "swagger2"
    assert api.hosts == (HOST,)
    assert api.base_paths == ("/api/v1",)
    assert {(o.method, o.path) for o in api.operations} == {
        ("GET", "/pets"), ("POST", "/pets"), ("GET", "/pets/{petId}"), ("DELETE", "/pets/{petId}"),
    }
    deprecated = [o for o in api.operations if o.deprecated]
    assert [(o.method, o.path) for o in deprecated] == [("DELETE", "/pets/{petId}")]


def test_security_labels_global_and_per_operation():
    doc = oas3({
        "/a": {"get": {}},
        "/b": {"get": {"security": []}},
        "/c": {"get": {"security": [{}, {"bearer": []}]}},
        "/d": {"get": {"security": [{"oauth": ["read"]}]}},
    }, security=[{"bearer": []}])
    labels = {o.path: o.auth for o in sa.read_openapi(doc).operations}
    assert labels == {
        "/a": sa.AUTH_REQUIRED, "/b": sa.AUTH_NONE, "/c": sa.AUTH_NONE, "/d": sa.AUTH_REQUIRED,
    }


def test_security_unspecified_without_global_default():
    doc = oas3({"/a": {"get": {}}, "/b": {"get": {"security": "yes"}}})
    api = sa.read_openapi(doc)
    assert {o.auth for o in api.operations} == {sa.AUTH_UNSPECIFIED}
    assert any("security" in note for note in api.notes)


def test_parameters_inline_and_shared_are_merged():
    doc = oas3({"/items": {
        "parameters": [{"in": "query", "name": "tenant"}, {"in": "header", "name": "X-Trace"}],
        "get": {"parameters": [{"in": "query", "name": "limit"}, {"in": "path", "name": "x"}]},
    }})
    (op,) = sa.read_openapi(doc).operations
    assert op.query_params == ("limit", "tenant")
    assert op.params_complete is True


def test_parameter_refs_are_not_resolved_and_mark_list_open():
    doc = oas3({
        "/a": {"get": {"parameters": [{"$ref": "#/components/parameters/limit"}]}},
        "/b": {"get": {"parameters": [{"in": "query", "name": "f", "schema": {"type": "object"}}]}},
        "/c": {"get": {}},
    }, components={"parameters": {"limit": {"in": "query", "name": "limit"}}})
    ops = {o.path: o for o in sa.read_openapi(doc).operations}
    assert ops["/a"].params_complete is False and ops["/a"].query_params == ()
    assert ops["/b"].params_complete is False
    assert ops["/c"].params_complete is False


def test_local_path_item_ref_is_followed():
    doc = oas3({"/users": {"$ref": "#/components/pathItems/Users"}},
               components={"pathItems": {"Users": {"get": {}, "put": {}}}})
    api = sa.read_openapi(doc)
    assert [(o.method, o.path) for o in api.operations] == [("GET", "/users"), ("PUT", "/users")]


def test_path_ref_escapes_and_external_refs():
    doc = oas3({
        "/alias": {"$ref": "#/paths/~1real"},
        "/real": {"get": {}},
        "/remote": {"$ref": "https://other.example/spec.json#/paths/x"},
        "/missing": {"$ref": "#/components/pathItems/Nope"},
    })
    api = sa.read_openapi(doc)
    assert [(o.method, o.path) for o in api.operations] == [("GET", "/alias"), ("GET", "/real")]
    assert any("external" in n for n in api.notes)
    assert any("not found" in n for n in api.notes)


def test_path_ref_cycle_is_capped():
    doc = oas3({"/a": {"$ref": "#/paths/~1b"}, "/b": {"$ref": "#/paths/~1a"}, "/ok": {"get": {}}})
    api = sa.read_openapi(doc)
    assert [(o.method, o.path) for o in api.operations] == [("GET", "/ok")]
    assert any("deeper than the cap" in n for n in api.notes)


def test_server_variables_default_and_enum():
    doc = oas3(servers=[{
        "url": "https://{region}.example.com/{base}",
        "variables": {"region": {"default": "eu", "enum": ["eu", "us"]}, "base": {"default": "v2"}},
    }])
    api = sa.read_openapi(doc)
    assert api.hosts == ("eu.example.com", "us.example.com")
    assert api.base_paths == ("/v2",)
    assert api.hosts_complete is True


def test_server_variable_without_default_becomes_wildcard():
    api = sa.read_openapi(oas3(servers=[{"url": "https://{tenant}.example.com/api"}]))
    assert api.hosts == ("*.example.com",)
    assert api.hosts_complete is True
    report = sa.compare(api, [
        {"method": "GET", "url": "https://acme.example.com/api/users", "status": 200},
        {"method": "GET", "url": "https://other.example.net/api/users", "status": 200},
    ])
    assert [c.host for c in of_kind(report, sa.KIND_UNLISTED_HOST)] == ["other.example.net"]


def test_unreadable_server_host_disables_host_comparison():
    api = sa.read_openapi(oas3(servers=[{"url": "https://{whole}/api"}, {"url": BASE}]))
    assert api.hosts_complete is False
    report = sa.compare(api, [obs("GET", "https://elsewhere.example.org/users")])
    assert of_kind(report, sa.KIND_UNLISTED_HOST) == []
    assert any("hosts are not compared" in n for n in report.notes)


def test_relative_server_url_gives_base_path_only():
    api = sa.read_openapi(oas3(servers=[{"url": "/api/v3"}]))
    assert api.hosts == () and api.base_paths == ("/api/v3",) and api.base_known is True


def test_plain_list_input():
    api = sa.read_openapi([
        {"method": "get", "path": "/users/:id", "auth": "authenticated"},
        {"method": "POST", "path": "https://docs.example.com/users?x=1", "deprecated": True,
         "query": ["limit"]},
        {"method": "GET", "path": "/users/{id}"},          # duplicate of the first
        {"method": "GET"},
        "nonsense",
    ])
    assert api.format == "list"
    assert [(o.method, o.path) for o in api.operations] == [("POST", "/users"), ("GET", "/users/:id")]
    assert api.operations[1].auth == sa.AUTH_REQUIRED
    assert api.operations[0].deprecated and api.operations[0].query_params == ("limit",)
    assert api.hosts == ("docs.example.com",)
    assert len(api.notes) >= 3


def test_json_text_input_and_bad_text():
    api = sa.read_openapi(json.dumps(oas3()))
    assert len(api.operations) == 5
    with pytest.raises(ValueError):
        sa.read_openapi("openapi: 3.0.0\npaths: {}\n")
    with pytest.raises(ValueError):
        sa.read_openapi("[" * 100_000)
    with pytest.raises(ValueError):
        sa.read_openapi(" " * (sa.MAX_INPUT_CHARS + 1))


@pytest.mark.parametrize("bad", [None, 7, 3.5, object(), {"openapi": "3.0.0"},
                                 {"paths": []}, {"paths": "x"}, {"paths": None}])
def test_hostile_document_types_raise_value_error(bad):
    with pytest.raises(ValueError):
        sa.read_openapi(bad)


def test_wrong_types_inside_document_give_partial_result_with_notes():
    doc = {
        "openapi": 3,
        "servers": "https://x",
        "security": {"a": 1},
        "host": ["a"],
        "basePath": 5,
        "paths": {
            7: {"get": {}},
            "no-slash": {"get": {}},
            "/bad-item": ["get"],
            "/bad-op": {"get": "x", "post": {"parameters": "nope", "security": 3}},
            "/ok": {"get": {"deprecated": "true", "parameters": [1, None, {"in": "query"}]}},
            "x-internal": {"anything": 1},
            "/" + "a" * 3000: {"get": {}},
        },
    }
    api = sa.read_openapi(doc)
    assert [(o.method, o.path) for o in api.operations] == [("POST", "/bad-op"), ("GET", "/ok")]
    assert all(o.deprecated is False and o.auth == sa.AUTH_UNSPECIFIED for o in api.operations)
    assert api.format == "unknown"
    assert len(api.notes) >= 5
    json.dumps(api.to_dict())


def test_deeply_nested_document_does_not_recurse():
    deep = {}
    node = deep
    for _ in range(5000):
        node["x"] = {}
        node = node["x"]
    doc = oas3({"/a": {"get": {"responses": deep, "parameters": [{"in": "query", "name": "q",
                                                                  "schema": deep}]}}})
    api = sa.read_openapi(doc)
    assert [(o.method, o.path) for o in api.operations] == [("GET", "/a")]


def test_documented_operations_cap_sets_truncated():
    paths = {f"/r{i}": {"get": {}, "post": {}} for i in range(3000)}
    api = sa.read_openapi(oas3(paths))
    assert len(api.operations) == sa.MAX_DOCUMENTED
    assert api.truncated is True
    report = sa.compare(api, [])
    assert report.truncated is True and "documented" in report.truncated_parts


def test_documented_api_passthrough_and_to_dict():
    api = sa.read_openapi(swagger2())
    assert sa.read_openapi(api) is api
    data = api.to_dict()
    assert json.loads(json.dumps(data))["format"] == "swagger2"
    assert data["operations"][0].keys() >= {"method", "path", "auth", "deprecated"}


# --------------------------------------------------------------- templates --
@pytest.mark.parametrize("documented,observed,expected", [
    ("/users/{id}/orders", "/users/42/orders", True),
    ("/users/{id}/orders", "/users/42/orders/", True),
    ("/users/{id}/orders", "/users/42/orders?page=2#top", True),
    ("/users/{id}/orders", "/users/42", False),
    ("/users/{id}/orders", "/users/42/invoices", False),
    ("/users/{id}", "/users/", False),
    ("/files/{name}.json", "/files/report.json", True),
    ("/files/{name}.json", "/files/.json", False),
    ("/files/{name}.json", "/files/report.xml", False),
    ("/users/:id", "/users/abc", True),
    ("/Users/{id}", "/users/1", False),
    ("/", "/", True),
    ("/a//b", "/a/b", True),
])
def test_match_template(documented, observed, expected):
    assert sa.match_template(documented, observed) is expected


def test_match_template_rejects_non_strings_and_oversize():
    with pytest.raises(ValueError):
        sa.match_template(None, "/a")
    with pytest.raises(ValueError):
        sa.match_template("/a", 5)
    assert sa.match_template("/a/{x}", "/a/" + "b" * 9000) is False


@pytest.mark.parametrize("path,expected", [
    ("/users/42/orders", "/users/{id}/orders"),
    ("/users/3f2b8c1e-9a4d-4e6f-8b7a-1c2d3e4f5a6b", "/users/{id}"),
    ("/blobs/5f4dcc3b5aa765d61d8327deb882cf99", "/blobs/{id}"),
    ("/objects/507f1f77bcf86cd7", "/objects/{id}"),
    ("/api/v1/users/7", "/api/v1/users/{id}"),
    ("/v2/users/7?x=1", "/v2/users/{id}"),
    ("/2023-10-01/charges/123", "/2023-10-01/charges/{id}"),
    ("/reports/2023-10-01", "/reports/{id}"),
    ("/people/jane%40example.com/profile", "/people/{id}/profile"),
    ("/invoices/1234.pdf", "/invoices/{id}.pdf"),
    ("/facade/decade/deadbeef", "/facade/decade/deadbeef"),
    ("/session;jsessionid=ABC123/list", "/session/list"),
    ("/", "/"),
    ("", "/"),
    ("//a///b/./c/", "/a/b/c"),
])
def test_collapse_path(path, expected):
    assert sa.collapse_path(path) == expected


def test_collapse_path_long_token_and_bad_input():
    assert sa.collapse_path("/reset/" + SECRET) == "/reset/{id}"
    assert sa.collapse_path("/t/" + "x" * 200) == "/t/{id}"
    with pytest.raises(ValueError):
        sa.collapse_path(12)
    with pytest.raises(ValueError):
        sa.collapse_path("/a" * 5000)


# ----------------------------------------------------------- candidate kinds --
def test_undocumented_endpoint_grouped_by_template():
    report = sa.compare(oas3(), [
        obs("GET", "/v3/reports/1"), obs("GET", "/v3/reports/2"), obs("GET", "/v3/reports/3"),
    ])
    (candidate,) = of_kind(report, sa.KIND_UNDOCUMENTED)
    assert candidate.template == "/v3/reports/{id}"
    assert candidate.host == HOST
    assert candidate.detail["count"] == 3
    assert candidate.detail["methods"] == ["GET"]
    assert candidate.verify and candidate.reason and candidate.evidence
    assert report.coverage.undocumented_templates == 1


def test_sensitive_path_words_rank_higher():
    report = sa.compare(oas3(), [
        obs("GET", "/v3/widgets", status=404),
        obs("GET", "/v3/admin/users", status=404),
        obs("GET", "/v3/actuator/env", status=404),
    ])
    found = of_kind(report, sa.KIND_UNDOCUMENTED)
    assert [c.template for c in found][-1] == "/v3/widgets"
    by_template = {c.template: c for c in found}
    assert by_template["/v3/admin/users"].score > by_template["/v3/widgets"].score
    assert by_template["/v3/admin/users"].detail["sensitive_word"] is True
    assert by_template["/v3/widgets"].detail["sensitive_word"] is False
    assert by_template["/v3/widgets"].priority == "info"


@pytest.mark.parametrize("word", ["admin", "internal", "debug", "actuator", "graphql", "export", "backup"])
def test_each_listed_word_is_weighted(word):
    report = sa.compare(oas3(), [obs("GET", f"/v3/{word}/thing"), obs("GET", "/v3/plain/thing")])
    by_template = {c.template: c for c in of_kind(report, sa.KIND_UNDOCUMENTED)}
    assert by_template[f"/v3/{word}/thing"].score > by_template["/v3/plain/thing"].score


def test_non_ui_sources_rank_higher_than_traffic():
    report = sa.compare(oas3(), [
        obs("GET", "/v3/alpha", status=None, source="traffic"),
        obs("GET", "/v3/beta", status=None, source="js"),
        obs("GET", "/v3/gamma", status=None, source="wayback"),
        obs("GET", "/v3/delta", status=None, source="mobile"),
    ])
    scores = {c.template: c.score for c in of_kind(report, sa.KIND_UNDOCUMENTED)}
    assert scores["/v3/beta"] == scores["/v3/gamma"] == scores["/v3/delta"] > scores["/v3/alpha"]


def test_documented_not_observed_and_coverage():
    report = sa.compare(oas3(), [obs("GET", "/v3/users"), obs("GET", "/v3/users/9")])
    missing = {(c.method, c.template) for c in of_kind(report, sa.KIND_NOT_OBSERVED)}
    assert missing == {("POST", "/v3/users"), ("GET", "/v3/users/{userId}/orders"), ("GET", "/v3/health")}
    cov = report.coverage
    assert (cov.documented_operations, cov.documented_seen, cov.documented_not_seen) == (5, 2, 3)
    assert cov.seen_ratio == 0.4
    assert cov.observed_entries == 2 and cov.undocumented_templates == 0
    assert all(c.priority == "info" for c in of_kind(report, sa.KIND_NOT_OBSERVED))


def test_method_gap_on_get_only_template():
    report = sa.compare(oas3(), [obs("DELETE", "/v3/users/9", status=204)])
    (candidate,) = of_kind(report, sa.KIND_METHOD_GAP)
    assert candidate.method == "DELETE" and candidate.template == "/v3/users/{userId}"
    assert candidate.detail["documented_methods"] == ["GET"]
    assert candidate.priority == "medium"
    assert of_kind(report, sa.KIND_UNDOCUMENTED) == []


@pytest.mark.parametrize("method,status", [
    ("DELETE", 404), ("DELETE", 405), ("DELETE", 401), ("DELETE", None),
    ("HEAD", 200), ("OPTIONS", 204),
])
def test_method_gap_not_raised(method, status):
    report = sa.compare(oas3(), [obs(method, "/v3/users/9", status=status)])
    assert of_kind(report, sa.KIND_METHOD_GAP) == []


def test_method_gap_with_redirect_only_scores_lower():
    ok = sa.compare(oas3(), [obs("PUT", "/v3/users/9", status=200)])
    redirect = sa.compare(oas3(), [obs("PUT", "/v3/users/9", status=302)])
    assert of_kind(redirect, sa.KIND_METHOD_GAP)[0].score < of_kind(ok, sa.KIND_METHOD_GAP)[0].score


def test_version_sibling_older_version_answering():
    report = sa.compare(oas3(), [obs("GET", "/v1/users/9"), obs("GET", "/v3/users/9")])
    (candidate,) = of_kind(report, sa.KIND_VERSION_SIBLING)
    assert candidate.template == "/v1/users/{userId}"
    assert candidate.detail["relation"] == "older_version_not_documented"
    assert candidate.detail["documented_versions"] == ["v3"]
    assert candidate.detail["observed_versions"] == ["v1", "v3"]
    assert candidate.priority == "medium"
    # The same template is not reported twice.
    assert of_kind(report, sa.KIND_UNDOCUMENTED) == []
    assert report.coverage.undocumented_templates == 1


def test_version_sibling_needs_a_2xx_and_knows_newer():
    quiet = sa.compare(oas3(), [obs("GET", "/v1/users/9", status=404)])
    assert of_kind(quiet, sa.KIND_VERSION_SIBLING) == []
    (plain,) = of_kind(quiet, sa.KIND_UNDOCUMENTED)
    assert plain.detail["documented_versions"] == ["v3"]
    newer = sa.compare(oas3(), [obs("GET", "/v4/users/9")])
    (candidate,) = of_kind(newer, sa.KIND_VERSION_SIBLING)
    assert candidate.detail["relation"] == "newer_version_not_documented"
    assert candidate.priority == "low"


def test_version_sibling_date_versions():
    doc = oas3({"/charges": {"get": {}}}, servers=[{"url": f"{BASE}/2024-06-01"}])
    report = sa.compare(doc, [obs("GET", "/2023-10-01/charges")])
    (candidate,) = of_kind(report, sa.KIND_VERSION_SIBLING)
    assert candidate.detail["relation"] == "older_version_not_documented"


def test_deprecated_version_observed_answering():
    doc = oas3({"/v1/users": {"get": {"deprecated": True}}, "/v2/users": {"get": {}}},
               servers=[{"url": BASE}])
    report = sa.compare(doc, [obs("GET", "/v1/users"), obs("GET", "/v2/users")])
    (candidate,) = of_kind(report, sa.KIND_VERSION_SIBLING)
    assert candidate.detail["relation"] == "deprecated_version_observed"
    assert candidate.template == "/v1/users"
    assert "v2" in candidate.reason
    assert report.coverage.deprecated_seen == 1
    silent = sa.compare(doc, [obs("GET", "/v1/users", status=410)])
    assert of_kind(silent, sa.KIND_VERSION_SIBLING) == []


def test_auth_label_mismatch_only_with_explicit_false_label():
    doc = oas3(security=[{"bearer": []}])
    report = sa.compare(doc, [obs("GET", "/v3/users/9", authenticated=False)])
    (candidate,) = of_kind(report, sa.KIND_AUTH_MISMATCH)
    assert candidate.priority == "high" and candidate.method == "GET"
    assert candidate.detail["unauthenticated_2xx"] == 1
    assert report.candidates[0] is candidate


@pytest.mark.parametrize("extra,status", [
    ({}, 200),                                # no label: never inferred
    ({"authenticated": True}, 200),
    ({"authenticated": "false"}, 200),        # only a real boolean counts
    ({"authenticated": 0}, 200),
    ({"authenticated": None}, 200),
    ({"authenticated": False}, 401),
    ({"authenticated": False}, 302),
    ({"authenticated": False}, None),
])
def test_auth_label_mismatch_not_inferred(extra, status):
    doc = oas3(security=[{"bearer": []}])
    report = sa.compare(doc, [obs("GET", "/v3/users/9", status=status, **extra)])
    assert of_kind(report, sa.KIND_AUTH_MISMATCH) == []


def test_auth_label_mismatch_skips_unauthenticated_and_unspecified_operations():
    doc = oas3(security=[{"bearer": []}])
    report = sa.compare(doc, [obs("GET", "/v3/health", authenticated=False)])
    assert of_kind(report, sa.KIND_AUTH_MISMATCH) == []
    report = sa.compare(oas3(), [obs("GET", "/v3/users/9", authenticated=False)])
    assert of_kind(report, sa.KIND_AUTH_MISMATCH) == []


def test_unlisted_host_candidate_and_host_table():
    report = sa.compare(oas3(), [
        obs("GET", "/v3/users"),
        obs("GET", "https://legacy.example.com/v3/users"),
        obs("GET", "https://legacy.example.com:8443/v3/other"),
    ])
    found = of_kind(report, sa.KIND_UNLISTED_HOST)
    assert [c.host for c in found] == ["legacy.example.com", "legacy.example.com:8443"]
    assert found[0].detail["matched_templates"] == 1
    table = {row["host"]: row for row in report.observed_hosts}
    assert table[HOST]["listed"] is True and table["legacy.example.com"]["listed"] is False
    assert all(row["in_scope"] is None for row in report.observed_hosts)


def test_no_host_candidates_when_document_lists_no_host():
    report = sa.compare([{"method": "GET", "path": "/users"}],
                        [obs("GET", "https://anything.example.org/users")])
    assert of_kind(report, sa.KIND_UNLISTED_HOST) == []
    assert report.observed_hosts[0]["listed"] is None


def test_parameter_gap_names_only():
    doc = oas3({"/search": {"get": {"parameters": [
        {"in": "query", "name": "q"}, {"in": "query", "name": "filter"},
    ]}}})
    report = sa.compare(doc, [
        obs("GET", f"/v3/search?q=1&debug={SECRET}&filter[status]=open&limit=5"),
        obs("GET", "/v3/search?q=2&limit=9"),
    ])
    (candidate,) = of_kind(report, sa.KIND_PARAM_GAP)
    assert candidate.detail["undocumented_params"] == ["debug", "limit"]
    assert candidate.detail["documented_params"] == ["filter", "q"]
    assert SECRET not in dump(report)


def test_parameter_gap_skipped_when_document_list_is_open():
    doc = oas3({
        "/a": {"get": {"parameters": [{"$ref": "#/components/parameters/p"}]}},
        "/b": {"get": {}},
    })
    report = sa.compare(doc, [obs("GET", "/v3/a?zzz=1"), obs("GET", "/v3/b?zzz=1")])
    assert of_kind(report, sa.KIND_PARAM_GAP) == []


# --------------------------------------------------------------- matching --
def test_static_documented_segment_wins_over_placeholder():
    doc = oas3({"/users/me": {"get": {}}, "/users/{id}": {"get": {}}})
    report = sa.compare(doc, [obs("GET", "/v3/users/me")])
    assert {(c.method, c.template) for c in of_kind(report, sa.KIND_NOT_OBSERVED)} == {
        ("GET", "/v3/users/{id}"),
    }


def test_prefix_is_relaxed_only_when_document_states_no_base_path():
    plain = [{"method": "GET", "path": "/users/{id}"}]
    relaxed = sa.compare(plain, [obs("GET", "/api/v1/users/7")])
    assert relaxed.coverage.documented_seen == 1
    assert of_kind(relaxed, sa.KIND_UNDOCUMENTED) == []
    assert any("differing base prefix" in n for n in relaxed.notes)
    strict = sa.compare(oas3(), [obs("GET", "/api/v3/users/7")])
    assert strict.coverage.documented_seen == 0
    (candidate,) = of_kind(strict, sa.KIND_UNDOCUMENTED)
    assert candidate.detail["documented_under_other_base"] is True


def test_swagger2_base_path_matching_and_deprecated_sibling():
    report = sa.compare(swagger2(), [
        obs("GET", "/api/v1/pets/5"), obs("DELETE", "/api/v1/pets/5", status=204),
        obs("PATCH", "/api/v1/pets/5", status=200),
    ])
    assert report.documented_format == "swagger2"
    assert report.coverage.documented_seen == 2
    assert [c.method for c in of_kind(report, sa.KIND_METHOD_GAP)] == ["PATCH"]
    assert [c.detail["relation"] for c in of_kind(report, sa.KIND_VERSION_SIBLING)] == [
        "deprecated_version_observed",
    ]


def test_relative_urls_and_imported_requests_are_accepted():
    report = sa.compare(oas3(), [
        {"method": "GET", "url": "/v3/users/5", "source": "js"},
        ImportedRequest(method="post", url=f"{BASE}/v3/users", response_status=201, source="har"),
    ])
    assert report.coverage.documented_seen == 2
    assert report.coverage.observed_entries == 2
    assert [row["host"] for row in report.observed_hosts] == [HOST]


def test_missing_method_counts_as_get_with_note():
    report = sa.compare(oas3(), [{"url": f"{BASE}/v3/users"}, {"method": "", "url": "/v3/health"}])
    assert report.coverage.documented_seen == 2
    assert any("without a method" in n for n in report.notes)


def test_static_assets_are_left_out():
    report = sa.compare(oas3(), [
        obs("GET", "/static/app.9f8e7d6c.js"), obs("GET", "/img/logo.PNG"), obs("GET", "/v3/data.json"),
    ])
    assert report.coverage.static_skipped == 2
    assert [c.template for c in of_kind(report, sa.KIND_UNDOCUMENTED)] == ["/v3/data.json"]


def test_malformed_observed_entries_are_skipped_not_fatal():
    entries = [
        None, 5, "GET /x", [], {"method": "GET"}, {"method": "GET", "url": 9},
        {"method": "GET", "url": "ftp://files.example.com/x"},
        {"method": "GET", "url": "api.example.com/no-scheme"},
        {"method": "G E T", "url": f"{BASE}/v3/users"},
        {"method": 7, "url": f"{BASE}/v3/users"},
        {"method": "GET", "url": "https://bad host/x"},
        {"method": "GET", "url": "https://[::1/x"},
        {"method": "GET", "url": f"{BASE}:99999/x"},
        {"method": "GET", "url": f"{BASE}/a\x00b"},
        {"method": "GET", "url": BASE + "/a" * 5000},
        {"method": "GET", "url": BASE + "/s" * 40},
        obs("GET", "/v3/users", status="200"),
        obs("GET", "/v3/users", status=True),
    ]
    report = sa.compare(oas3(), entries)
    assert report.coverage.observed_skipped == 16
    assert report.coverage.observed_entries == 2
    assert of_kind(report, sa.KIND_METHOD_GAP) == []
    assert any("malformed" in n for n in report.notes)


@pytest.mark.parametrize("bad", [None, "x", {"a": 1}, 5, iter([])])
def test_observed_must_be_a_list(bad):
    with pytest.raises(ValueError):
        sa.compare(oas3(), bad)


def test_bad_arguments_raise_value_error():
    with pytest.raises(ValueError):
        sa.compare(oas3(), [], scope="example.com")
    with pytest.raises(ValueError):
        sa.compare(oas3(), [], max_candidates="3")
    with pytest.raises(ValueError):
        sa.compare(42, [])


# ------------------------------------------------------------------ scope --
def test_scope_labels_hosts_and_never_changes_the_scope():
    scope = Scope(include=["*.example.com"], exclude=["legacy.example.com"], ports=[443])
    before = copy.deepcopy((scope.include, scope.exclude, scope.ports))
    report = sa.compare(oas3(), [
        obs("GET", "/v3/admin/panel"),
        obs("GET", "https://legacy.example.com/v3/admin/panel"),
        obs("GET", "https://cdn.example.net/v3/admin/panel"),
        obs("GET", "http://api.example.com/v3/admin/http-only"),
        {"method": "GET", "url": "/v3/relative/only"},
    ], scope=scope)
    assert (scope.include, scope.exclude, scope.ports) == before
    by_host = {}
    for candidate in of_kind(report, sa.KIND_UNDOCUMENTED):
        by_host.setdefault(candidate.host, candidate)
    assert by_host["legacy.example.com"].in_scope is False
    assert by_host["cdn.example.net"].in_scope is False
    assert by_host[""].in_scope is None
    # api.example.com was also seen over http on port 80, which the scope does not allow.
    assert by_host[HOST].in_scope is False
    out = by_host["legacy.example.com"]
    assert out.priority == "info" and "outside the supplied scope" in out.title
    assert "do not test" in out.verify
    table = {row["host"]: row["in_scope"] for row in report.observed_hosts}
    assert table == {HOST: False, "cdn.example.net": False, "legacy.example.com": False}


def test_in_scope_candidates_rank_above_out_of_scope_ones():
    scope = Scope(include=[HOST], exclude=[], ports=[443])
    report = sa.compare(oas3(), [
        obs("GET", "/v3/plain/thing", status=404),
        obs("GET", "https://other.example.org/v3/admin/export", source="js"),
    ], scope=scope)
    found = of_kind(report, sa.KIND_UNDOCUMENTED)
    assert [c.in_scope for c in found] == [True, False]
    assert found[0].host == HOST


# -------------------------------------------------------------- redaction --
def test_values_are_never_echoed_anywhere():
    password = "pw" + "Xy7" * 5
    entries = [
        {"method": "GET", "status": 200, "source": "js",
         "url": f"https://user:{password}@{HOST}/v3/reset/{SECRET}?token={SECRET}&sig={SESSION}#frag{SECRET}"},
        obs("GET", f"/v3/users;jsessionid={SESSION}/9?{SECRET}"),
        obs("GET", f"/v3/search?api_key={SECRET}&{SESSION}={SECRET}"),
        obs("POST", f"/v3/people/jane.doe%40example.com?session={SESSION}"),
        obs("GET", f"https://x.example.com/cb?code={SECRET}"),
    ]
    scope = Scope(include=[HOST], exclude=[], ports=[443])
    report = sa.compare(oas3(), entries, scope=scope)
    signals = sa.to_signals(report)
    text = "\n".join([
        dump(report), sa.render_markdown(report),
        json.dumps([s.to_dict() for s in signals]), repr(report),
    ])
    for raw in (SECRET, SESSION, password, "jane.doe"):
        assert raw not in text
    reset = [c for c in report.candidates if c.template == "/v3/reset/{id}"]
    assert reset and reset[0].detail["params"] == ["sig", "token"]
    assert any("looked like values" in n for n in report.notes)


# ------------------------------------------------------------ determinism --
def _mixed_entries():
    return [
        obs("GET", "/v3/users"), obs("GET", "/v3/users/1?debug=1"), obs("POST", "/v3/users/1"),
        obs("GET", "/v1/users/2"), obs("GET", "/v3/admin/export", source="js"),
        obs("GET", "https://b.example.com/v3/x", status=500),
        obs("GET", "https://a.example.com/v3/x", status=301),
        obs("DELETE", "/v3/users/3/orders", status=204, authenticated=False),
        obs("GET", "/v3/health", authenticated=False),
        obs("GET", "/v3/users/4", status=403), obs("GET", "/v3/users/5", status=200),
        obs("GET", "/v3/users/6/orders", authenticated=False),
    ]


def test_output_is_deterministic_and_order_independent():
    doc = oas3(security=[{"bearer": []}])
    entries = _mixed_entries()
    first = dump(sa.compare(doc, entries))
    assert dump(sa.compare(doc, entries)) == first
    shuffled = list(entries)
    random.Random(7).shuffle(shuffled)
    assert dump(sa.compare(doc, shuffled)) == first
    assert dump(sa.compare(json.loads(json.dumps(doc)), list(reversed(entries)))) == first


def test_candidates_are_ranked_by_priority_then_score():
    report = sa.compare(oas3(security=[{"bearer": []}]), _mixed_entries())
    ranks = [(-sa._PRIORITIES.index(c.priority), -c.score) for c in report.candidates]
    assert ranks == sorted(ranks)
    assert set(kinds(report)) <= set(sa.CANDIDATE_KINDS)
    assert kinds(report)[-1] == sa.KIND_NOT_OBSERVED
    data = report.to_dict()
    assert [row["rank"] for row in data["candidates"]] == list(range(1, len(report.candidates) + 1))


# ------------------------------------------------------------------- caps --
def test_observed_cap_sets_truncated():
    entries = [obs("GET", "/v3/users")] * (sa.MAX_OBSERVED + 5)
    report = sa.compare(oas3(), entries)
    assert report.coverage.observed_entries == sa.MAX_OBSERVED
    assert report.truncated is True and "observed" in report.truncated_parts


def test_template_cap_sets_truncated():
    entries = [obs("GET", f"/v3/thing{i}x/list", status=None) for i in range(sa.MAX_TEMPLATES + 50)]
    report = sa.compare(oas3(), entries)
    assert report.coverage.observed_templates == sa.MAX_TEMPLATES
    assert "templates" in report.truncated_parts
    assert len(report.candidates) <= sa.MAX_CANDIDATES
    assert "candidates" in report.truncated_parts


def test_candidate_output_cap_keeps_highest_ranked():
    report = sa.compare(oas3(security=[{"bearer": []}]), _mixed_entries(), max_candidates=3)
    assert len(report.candidates) == 3
    assert report.truncated is True and report.truncated_parts == ("candidates",)
    assert report.candidates[0].kind == sa.KIND_AUTH_MISMATCH
    assert len(sa.compare(oas3(), _mixed_entries(), max_candidates=-4).candidates) == 1


# ---------------------------------------------------------------- outputs --
def test_report_to_dict_shape_and_limits():
    report = sa.compare(oas3(), _mixed_entries())
    data = json.loads(dump(report))
    assert data["analyzer"] == "shadow_api"
    assert "nothing was requested" in data["measured"]
    assert len(data["limits"]) >= 5 and isinstance(data["notes"], list)
    assert data["coverage"]["documented_operations"] == 5
    assert data["truncated"] is False and data["truncated_parts"] == []
    row = data["candidates"][0]
    assert row.keys() >= {"kind", "title", "priority", "score", "reason", "evidence",
                          "verify", "method", "host", "template", "in_scope", "detail", "rank"}
    assert all(len(r["evidence"]) <= 300 for r in data["candidates"])


def test_to_signals_bounded_sorted_and_typed():
    report = sa.compare(oas3(security=[{"bearer": []}]), _mixed_entries())
    signals = sa.to_signals(report)
    assert signals and all(isinstance(s, Signal) for s in signals)
    assert all(s.analyzer == "shadow_api" and s.kind.startswith("shadow_api.") for s in signals)
    assert all(s.severity in SEVERITIES for s in signals)
    ranks = [(-s.rank, -s.confidence) for s in signals]
    assert ranks == sorted(ranks)
    assert signals[0].kind == "shadow_api.auth_label_mismatch"
    assert sum(s.kind == "shadow_api.coverage" for s in signals) == 1
    assert all(s.detail.get("verify") for s in signals if s.kind != "shadow_api.coverage")
    assert len(sa.to_signals(report, limit=3)) == 3
    assert len(sa.to_signals(report, limit=0)) == 1
    with pytest.raises(ValueError):
        sa.to_signals(report, limit="2")


def test_outputs_accept_the_dict_form():
    report = sa.compare(oas3(), _mixed_entries())
    data = json.loads(dump(report))
    assert [s.to_dict() for s in sa.to_signals(data)] == [s.to_dict() for s in sa.to_signals(report)]
    assert sa.render_markdown(data) == sa.render_markdown(report)
    for bad in (None, [], "x", {"candidates": "x"}, {"candidates": [5]},
                {"candidates": [{"kind": "nope", "priority": "low"}]},
                {"candidates": [{"kind": sa.KIND_METHOD_GAP, "priority": "urgent"}]}):
        with pytest.raises(ValueError):
            sa.to_signals(bad)
        with pytest.raises(ValueError):
            sa.render_markdown(bad)


def test_markdown_rendering_is_compact_and_escaped():
    doc = oas3({"/a|b/{id}": {"get": {}}})
    report = sa.compare(doc, [
        obs("GET", "/v3/x`y|z/<script>/1"), obs("GET", "/v3/users/1"),
    ])
    text = sa.render_markdown(report, max_rows=1)
    assert text.startswith("# Documented versus observed API\n")
    for heading in ("## Coverage", "## Review candidates (top 1 of 3)", "## Limits"):
        assert heading in text
    rows = [line for line in text.splitlines() if line.startswith("| 1 |")]
    assert len(rows) == 1 and rows[0].count(" | ") == 6
    assert "x`y" not in text and "y|z" not in text
    empty = sa.render_markdown(sa.compare([], []))
    assert "No difference" in empty
    with pytest.raises(ValueError):
        sa.render_markdown(report, max_rows=None)


def test_wording_stays_neutral():
    report = sa.compare(oas3(security=[{"bearer": []}]), _mixed_entries(),
                        scope=Scope(include=[HOST], exclude=[], ports=[443]))
    text = (dump(report) + sa.render_markdown(report)
            + json.dumps([s.to_dict() for s in sa.to_signals(report)])).lower()
    for word in ("vulnerab", "exploit", "confirmed", "bypass", "payload"):
        assert word not in text
    assert "by hand" in text


def test_empty_inputs_give_a_clean_report():
    report = sa.compare([], [])
    assert report.candidates == () and report.coverage.documented_operations == 0
    assert report.coverage.seen_ratio == 0.0
    assert sa.to_signals(report)[0].kind == "shadow_api.coverage"
    only_doc = sa.compare(oas3(), [])
    assert kinds(only_doc) == [sa.KIND_NOT_OBSERVED] * 5


# ------------------------------------------------------------ performance --
def test_performance_guard_20000_observed_entries():
    paths = {}
    for i in range(300):
        paths[f"/res{i}"] = {"get": {}, "post": {}}
        paths[f"/res{i}/{{id}}"] = {"get": {}, "put": {}, "delete": {}}
        paths[f"/res{i}/{{id}}/items/{{itemId}}"] = {"get": {"parameters": [{"in": "query", "name": "page"}]}}
    doc = oas3(paths, security=[{"bearer": []}])
    rng = random.Random(3)
    methods = ("GET", "POST", "PUT", "DELETE", "PATCH")
    entries = []
    for n in range(sa.MAX_OBSERVED):
        i = rng.randrange(330)
        shape = n % 4
        if shape == 0:
            path = f"/v3/res{i}"
        elif shape == 1:
            path = f"/v3/res{i}/{rng.randrange(10**6)}"
        elif shape == 2:
            path = f"/v3/res{i}/{rng.randrange(10**6)}/items/{rng.randrange(99)}?page=2&q={SECRET}"
        else:
            path = f"/v{1 + n % 3}/admin/res{i}/{rng.randrange(10**6):032x}"
        entries.append({
            "method": methods[n % 5], "url": f"https://h{n % 2}.example.com{path}",
            "status": (200, 204, 302, 403, 404)[n % 5], "source": ("traffic", "js")[n % 2],
            "authenticated": (None, False, True)[n % 3],
        })
    started = time.perf_counter()
    report = sa.compare(doc, entries)
    signals = sa.to_signals(report)
    text = sa.render_markdown(report)
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0, elapsed
    assert report.coverage.observed_entries == sa.MAX_OBSERVED
    assert len(report.candidates) <= sa.MAX_CANDIDATES and len(signals) <= 200
    assert SECRET not in dump(report) and SECRET not in text


def test_ambiguous_hostile_document_stays_bounded():
    paths = {}
    for i in range(400):
        segments = ["{p}" if (i >> bit) & 1 else "a" for bit in range(12)]
        paths["/" + "/".join(segments) + f"/end{i}"] = {"get": {}}
    paths["/{x}.{y}/{a}{b}/z"] = {"get": {}}
    doc = oas3(paths, servers=[{"url": f"{BASE}/" + "/".join(["{v}"] * 8), "variables": {}}])
    entries = [obs("GET", "/" + "/".join(["a"] * 21)) for _ in range(2000)]
    entries += [obs("GET", "/" + "/".join(["a"] * 20) + f"/nomatch{i}") for i in range(2000)]
    started = time.perf_counter()
    report = sa.compare(doc, entries)
    assert time.perf_counter() - started < 2.0
    assert report.coverage.observed_entries == 4000
    assert any("stopped early" in n for n in report.notes)
    json.dumps(report.to_dict())


def test_seeded_fuzz_only_raises_value_error():
    rng = random.Random(11)
    atoms = [None, True, False, 0, 7, -1, 3.5, "", "/", "/a/{b}", "get", "GET", "$ref",
             "#/paths/~1a", "https://x.example.com/v1?a=b", "x" * 3000, "\x00", "{", "}", "{}",
             "{a}{b}", "/%zz/../..", "http://[::1]:99999/", "\u00e9/\u00fc", "/v1/a", "security",
             "paths", "parameters", "query", "in", "name", "servers", "url", "deprecated", "host",
             "basePath", "swagger", "2.0", "openapi", "3.1.0", "method", "path", "status",
             "source", "authenticated", 200, 404]

    def rand(depth=0):
        roll = rng.random()
        if depth > 4 or roll < 0.45:
            return rng.choice(atoms)
        if roll < 0.75:
            return {
                (str(rng.choice(atoms)) if rng.random() < 0.9 else rng.choice([1, None, True])):
                    rand(depth + 1)
                for _ in range(rng.randrange(5))
            }
        return [rand(depth + 1) for _ in range(rng.randrange(5))]

    completed = 0
    for _ in range(1500):
        document = rand()
        if isinstance(document, dict) and rng.random() < 0.6:
            document["paths"] = rand(1)
        observed = [rand(1) for _ in range(rng.randrange(6))] if rng.random() < 0.7 else rand()
        try:
            report = sa.compare(document, observed)
        except ValueError:
            continue
        json.dumps(report.to_dict())
        sa.to_signals(report)
        sa.render_markdown(report)
        completed += 1
    assert completed > 100
