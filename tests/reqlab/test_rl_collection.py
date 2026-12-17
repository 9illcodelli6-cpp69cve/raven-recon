"""Tests for raven.reqlab.collection: the saved-request tree, its JSON form and its limits.

Everything here is inline data.  Credential-shaped values are built from pieces so
that no contiguous secret-looking literal exists in the repository.
"""
from __future__ import annotations

import ast
import builtins
import copy
import inspect
import json
import os
import socket
import subprocess
import time

import pytest

import raven.importers.postman  # noqa: F401  (loaded up front: to_postman imports it lazily)
from raven.importers.base import ImportedRequest, ImportResult
from raven.reqlab import collection as C
from raven.reqlab.variables import Extractor, TemplateError
from raven.scope import Scope

R = ImportedRequest

TOKEN = "tok-" + "z" * 24
ENV_TOKEN = "envtok-" + "y" * 24
API_KEY = "sk_" "live_" + "a" * 24
AWS_ID = "AK" + "IA" + "1234567890ABCDEF"
PASSWORD = "hunter2" + "-" + "x" * 9
SESSION = "sess" + "9" * 20
QUERY_KEY = "qk" + "7" * 18
USERINFO = "admin:" + "p" * 12

ALL_SECRETS = (TOKEN, ENV_TOKEN, API_KEY, AWS_ID, PASSWORD, SESSION, QUERY_KEY, "p" * 12)


def demo() -> C.Collection:
    """A small collection that holds one credential in every place the module knows."""
    c = C.Collection(name="Demo", created="2026-01-01", description="demo collection")
    c.add_folder(
        "Auth",
        description="login flow",
        variables={"token": TOKEN, "host": "api.example.com"},
        headers={"Authorization": "Bearer {{token}}", "X-Api-Key": API_KEY},
    )
    c.add_request(
        "Auth",
        R("post", f"https://{{{{host}}}}/login?api_key={QUERY_KEY}&page=1",
          {"Content-Type": "application/json", "Cookie": f"sid={SESSION}; theme=dark"},
          json.dumps({"password": PASSWORD, "user": "bob"})),
        name="Login",
        notes=f"seen once with {TOKEN} in a log",
        expected=f"200 and a body without {TOKEN}",
        extractors=[Extractor("sid", "body-json", "$.sid")],
        assertions=[{"type": "status", "equals": 200}],
    )
    c.add_request("Auth", R("GET", "https://{{host}}/me/{{sid}}"), name="Me")
    c.add_request("", R("GET", f"https://{USERINFO}@files.example.com/list"), name="Files")
    c.environments.add("A", {"token": ENV_TOKEN, "aws_key_id": AWS_ID, "user": "alice"})
    c.environments.add("B", {"user": "bob"})
    return c


def scope_for(*hosts: str) -> Scope:
    return Scope(list(hosts), [], [443])


def minimal_document(**collection_fields) -> dict:
    body = {"name": "Doc", "root": {"type": "folder", "name": "", "items": []}}
    body.update(collection_fields)
    return {"schema": C.SCHEMA, "version": C.FORMAT_VERSION, "collection": body}


def request_item(name: str = "r", **fields) -> dict:
    item = {"type": "request", "name": name,
            "request": {"method": "GET", "url": "https://h.example/"}}
    item.update(fields)
    return item


def load(document: dict) -> C.Collection:
    return C.from_json(json.dumps(document))


def best_of_two(action) -> float:
    """Wall time of ``action``; a slow first run is measured again and the faster one counts."""
    timings = []
    for _ in range(2):
        started = time.perf_counter()
        action()
        timings.append(time.perf_counter() - started)
        if timings[-1] < 1.0:
            break
    return min(timings)


# --------------------------------------------------------------------------- #
# Paths
# --------------------------------------------------------------------------- #

def test_split_path_plain_root_and_sequence():
    assert C.split_path("Auth/Login") == ("Auth", "Login")
    assert C.split_path("/Auth/Login/") == ("Auth", "Login")
    assert C.split_path("") == () and C.split_path("/") == () and C.split_path(None) == ()
    assert C.split_path(["Auth", " Login "]) == ("Auth", "Login")


def test_split_path_escapes_round_trip_through_join_path():
    parts = ("GET /api/users", "back\\slash", "plain")
    assert C.join_path(parts) == "GET \\/api\\/users/back\\\\slash/plain"
    assert C.split_path(C.join_path(parts)) == parts


def test_split_path_rejects_empty_segments_and_oversized_paths():
    with pytest.raises(C.PathError):
        C.split_path("a//b")
    with pytest.raises(C.PathError):
        C.split_path("/".join("x" for _ in range(C.MAX_FOLDER_DEPTH + 2)))
    with pytest.raises(C.PathError):
        C.split_path("a" * 20_000)


@pytest.mark.parametrize("bad", [5, 1.5, {"a": 1}, b"Auth", ("Auth", 3), ("Auth", "")])
def test_split_path_rejects_values_that_are_not_paths(bad):
    with pytest.raises(C.PathError):
        C.split_path(bad)


# --------------------------------------------------------------------------- #
# Model: folders, requests, ordering
# --------------------------------------------------------------------------- #

def test_items_keep_display_order_across_folders():
    c = demo()
    assert [(entry.path, entry.kind) for entry in c.walk()] == [
        ("Auth", "folder"), ("Auth/Login", "request"), ("Auth/Me", "request"), ("Files", "request"),
    ]
    assert [entry.name for entry in c.requests("Auth")] == ["Login", "Me"]


def test_add_folder_with_parents_creates_the_chain():
    c = C.Collection(name="X")
    created = c.add_folder("A/B/C", parents=True)
    assert created.name == "C"
    assert [entry.path for entry in c.walk()] == ["A", "A/B", "A/B/C"]
    with pytest.raises(C.PathError):
        c.add_folder("Missing/Child")


def test_sibling_names_are_unique_within_a_folder():
    c = demo()
    with pytest.raises(C.CollectionError):
        c.add_request("Auth", R("GET", "https://h.example/"), name="Login")
    with pytest.raises(C.CollectionError):
        c.add_folder("Auth")
    # The same name in another folder is fine.
    c.add_request("", R("GET", "https://h.example/"), name="Login")


def test_request_ids_are_derived_from_content_and_stable():
    first, second = demo(), demo()
    assert first.request("Auth/Login").id == second.request("Auth/Login").id
    assert first.request("Auth/Login").id.startswith("req-")
    assert first.id == second.id and first.id.startswith("col-")
    assert first.by_id(first.request("Auth/Me").id) is first.request("Auth/Me")


def test_identical_requests_in_two_folders_get_distinct_ids():
    c = C.Collection(name="X")
    c.add_folder("A")
    c.add_folder("B")
    one = c.add_request("A", R("GET", "https://h.example/"), name="Same")
    two = c.add_request("B", R("GET", "https://h.example/"), name="Same")
    assert one.fingerprint() == two.fingerprint() and one.id != two.id


def test_explicit_id_is_kept_and_a_collision_is_refused():
    c = C.Collection(name="X")
    c.add_request("", R("GET", "https://h.example/a"), name="a", id="fixed-1")
    assert c.by_id("fixed-1").name == "a"
    with pytest.raises(C.CollectionError):
        c.add_request("", R("GET", "https://h.example/b"), name="b", id="fixed-1")
    with pytest.raises(C.CollectionError):
        c.by_id("absent")


def test_rename_keeps_the_id_and_refuses_a_taken_name():
    c = demo()
    before = c.request("Auth/Login").id
    c.rename("Auth/Login", "Sign in")
    assert c.request("Auth/Sign in").id == before
    with pytest.raises(C.CollectionError):
        c.rename("Auth/Sign in", "Me")
    with pytest.raises(C.PathError):
        c.rename("", "Root")


def test_move_changes_folder_and_position():
    c = demo()
    c.add_folder("Archive")
    c.move("Auth/Me", "Archive")
    assert [entry.path for entry in c.requests()] == ["Auth/Login", "Files", "Archive/Me"]
    c.move("Files", "", index=0)
    assert [entry.path for entry in c.walk()][0] == "Files"
    with pytest.raises(C.CollectionError):
        c.move("Files", "", index=99)
    assert [entry.path for entry in c.walk()][0] == "Files"      # a refused move changes nothing


def test_a_folder_cannot_be_moved_into_itself():
    c = C.Collection(name="X")
    c.add_folder("A/B", parents=True)
    with pytest.raises(C.CollectionError):
        c.move("A", "A/B")
    with pytest.raises(C.CollectionError):
        c.move("A", "A")


def test_reorder_puts_named_children_first():
    c = demo()
    c.reorder("", ["Files"])
    assert [item.name for item in c.root.items] == ["Files", "Auth"]
    c.reorder("Auth", ["Me", "Login"])
    assert [item.name for item in c.folder("Auth").items] == ["Me", "Login"]
    with pytest.raises(C.CollectionError):
        c.reorder("Auth", ["Me", "Me"])
    with pytest.raises(C.CollectionError):
        c.reorder("Auth", ["Nope"])


def test_remove_folder_forgets_the_requests_below_it():
    c = demo()
    login_id = c.request("Auth/Login").id
    removed = c.remove("Auth")
    assert removed.name == "Auth"
    with pytest.raises(C.CollectionError):
        c.by_id(login_id)
    assert [entry.path for entry in c.walk()] == ["Files"]
    with pytest.raises(C.PathError):
        c.remove("")


def test_duplicate_copies_next_to_the_original_with_a_new_id():
    c = demo()
    copy_ = c.duplicate("Auth/Login")
    assert copy_.name == "Login copy" and copy_.id != c.request("Auth/Login").id
    assert [item.name for item in c.folder("Auth").items] == ["Login", "Login copy", "Me"]
    folder_copy = c.duplicate("Auth", name="Auth 2")
    ids = [entry.item.id for entry in c.requests()]
    assert len(ids) == len(set(ids)) and len(folder_copy.items) == 3


def test_find_combines_free_text_keywords_and_arguments():
    c = demo()
    c.bulk_tag("Auth", add=["auth"])
    assert [entry.name for entry in c.find("method:POST")] == ["Login"]
    assert [entry.name for entry in c.find("tag:auth")] == ["Login", "Me"]
    assert [entry.name for entry in c.find("me", folder="Auth")] == ["Me"]
    assert [entry.name for entry in c.find(url="files.example.com")] == ["Files"]
    assert c.find("method:GET method:POST") == []
    with pytest.raises(C.CollectionError):
        c.find("x" * (C.MAX_QUERY_CHARS + 1))
    with pytest.raises(C.CollectionError):
        c.find(status="done")


def test_coverage_counts_statuses_and_missing_assertions():
    c = demo()
    c.set_status("Auth/Me", "tested", last_result={"status": 200})
    c.set_status("Files", "finding")
    report = c.coverage()
    assert report.total == 3 and report.done == 2 and report.ratio == round(2 / 3, 4)
    assert report.untested == ["Auth/Login"]
    assert report.to_dict()["without_assertions"] == ["Auth/Me", "Files"]
    with pytest.raises(C.CollectionError):
        c.set_status("Files", "pwned")


def test_bulk_tag_reports_only_the_requests_that_changed():
    c = demo()
    changed = c.bulk_tag(["Auth/Login", "Files"], add=["idor"])
    assert changed == [c.request("Auth/Login").id, c.request("Files").id]
    assert c.bulk_tag("Files", add=["idor"]) == []
    assert c.bulk_tag("", remove=["idor"]) == changed
    assert c.request("Files").tags == ()


@pytest.mark.parametrize("request_", [
    R("GET POST", "https://h.example/"),
    R("", "https://h.example/"),
    R("GET", ""),
    R("GET", "https://h.example/\nHost: evil"),
    R("GET", "https://h.example/", {"X-A": "a\r\nX-Injected: 1"}),
    R("GET", "https://h.example/", {"Bad Name": "v"}),
    R("GET", "https://h.example/", {"X-A": 5}),
    R("GET", "https://h.example/", response_status=42),
    R("GET", "https://h.example/" + "a" * C.MAX_URL_CHARS),
])
def test_a_request_that_is_not_a_clean_template_is_refused(request_):
    c = C.Collection(name="X")
    with pytest.raises(C.CollectionError):
        c.add_request("", request_, name="bad")
    assert c.walk() == []


def test_method_is_upper_cased_and_response_bodies_are_not_stored():
    c = C.Collection(name="X")
    saved = c.add_request("", R("post", "https://h.example/", response_status=200,
                                 response_body="private response", response_headers={"A": "b"}))
    assert saved.method == "POST" and saved.request.response_status == 200
    assert saved.request.response_body is None and saved.request.response_headers == {}
    assert "private response" not in C.to_json(c, redact=False)


def test_folder_depth_is_capped_through_the_api():
    c = C.Collection(name="X")
    deep = "/".join(f"f{i}" for i in range(C.MAX_FOLDER_DEPTH + 1))
    with pytest.raises(C.CollectionError):
        c.add_folder(deep, parents=True)


def test_a_cycle_made_by_direct_mutation_is_detected():
    c = C.Collection(name="X")
    folder = c.add_folder("A")
    folder.items.append(folder)
    with pytest.raises(C.CollectionError):
        c.validate()
    with pytest.raises(C.CollectionError):
        C.to_json(c)


def test_garbage_appended_to_a_folder_is_reported_not_crashed_on():
    c = demo()
    c.root.items.append("not an item")
    with pytest.raises(C.CollectionError):
        c.validate()


# --------------------------------------------------------------------------- #
# Variables and environments
# --------------------------------------------------------------------------- #

def test_variables_combine_explicit_flags_with_the_name_heuristic():
    values = C.Variables({"token": "a", "host": "b", "acct": "c"}, secrets=["acct"])
    assert values.is_secret("token") and values.is_secret("acct") and not values.is_secret("host")
    values.mark_secret("token", False)
    assert not values.is_secret("token") and values.flag("token") is False
    assert values.flag("host") is None and values.secret_names() == ["acct"]


@pytest.mark.parametrize("name, value", [
    ("", "v"), ("9lives", "v"), ("has space", "v"), ("a/b", "v"), ("..", "v"),
    ("n" * 65, "v"), ("ok", ["list"]), ("ok", {"a": 1}), ("ok", "v" * 70_000),
])
def test_variables_refuse_bad_names_and_values(name, value):
    with pytest.raises(C.CollectionError):
        C.Variables({name: value})


def test_variables_store_numbers_and_booleans_as_text():
    values = C.Variables({"n": 5, "f": 1.5, "b": True, "none": None})
    assert dict(values) == {"n": "5", "f": "1.5", "b": "true", "none": ""}


def test_environment_set_add_duplicate_rename_remove():
    envs = C.EnvironmentSet()
    envs.add("A", {"user": "alice", "token": TOKEN})
    envs.duplicate("A", "B")
    envs.get("B").set("user", "bob")
    assert envs.names() == ["A", "B"] and envs.get("A")["user"] == "alice"
    envs.rename("B", "Second")
    assert envs.names() == ["A", "Second"] and "B" not in envs
    with pytest.raises(C.CollectionError):
        envs.add("A")
    with pytest.raises(C.CollectionError):
        envs.rename("A", "Second")
    envs.remove("A")
    assert len(envs) == 1
    with pytest.raises(C.CollectionError):
        envs.get("A")


def test_environment_and_variable_summaries_mask_by_default():
    envs = C.EnvironmentSet()
    envs.add("A", {"token": TOKEN, "user": "alice", "acct": AWS_ID}, secrets=["acct"])
    shown = envs.to_dict()
    assert TOKEN not in json.dumps(shown) and AWS_ID not in json.dumps(shown)
    assert shown["A"]["variables"] == {"acct": C.REDACTED, "token": C.REDACTED, "user": "alice"}
    kept = envs.to_dict(redact=False)
    assert kept["A"]["variables"]["token"] == TOKEN and kept["A"]["variables"]["acct"] == AWS_ID
    assert TOKEN not in repr(envs) and TOKEN not in repr(envs.get("A"))


# --------------------------------------------------------------------------- #
# Resolving
# --------------------------------------------------------------------------- #

def inheritance() -> C.Collection:
    c = C.Collection(name="X")
    c.root.variables.set("host", "root.example.com")
    c.root.variables.set("user", "root-user")
    c.root.headers["X-Level"] = "root"
    c.root.headers["Accept"] = "application/json"
    c.add_folder("Inner", variables={"host": "inner.example.com"}, headers={"x-level": "inner"})
    c.add_request("Inner", R("GET", "https://{{host}}/u/{{user}}", {"ACCEPT": "text/plain"}), name="r")
    c.add_request("", R("GET", "https://{{host}}/top"), name="top")
    c.environments.add("E", {"user": "env-user"})
    return c


def test_inner_folder_variables_and_headers_win_over_outer_ones():
    c = inheritance()
    resolved = c.resolve("Inner/r")
    assert resolved.request.url == "https://inner.example.com/u/root-user"
    assert resolved.request.headers == {"x-level": "inner", "ACCEPT": "text/plain"}
    assert resolved.inherited_headers == ("x-level",)
    assert c.resolve("top").request.url == "https://root.example.com/top"


def test_environment_beats_folders_and_overrides_beat_the_environment():
    c = inheritance()
    assert c.resolve("Inner/r", "E").request.url == "https://inner.example.com/u/env-user"
    overridden = c.resolve("Inner/r", "E", overrides={"user": "me", "host": "o.example.com"})
    assert overridden.request.url == "https://o.example.com/u/me"
    assert overridden.environment == "E" and overridden.ok


def test_unresolved_names_are_listed_and_strict_raises():
    c = C.Collection(name="X")
    c.add_request("", R("GET", "https://h.example/{{id}}?page={{page|1}}"), name="r")
    resolved = c.resolve("r")
    assert resolved.unresolved == ("id",) and not resolved.ok and resolved.rendered
    assert resolved.request.url == "https://h.example/{{id}}?page=1"
    with pytest.raises(TemplateError):
        c.resolve("r", strict=True)


def test_dynamic_variables_wait_for_the_sender_unless_pinned():
    c = C.Collection(name="X")
    c.add_request("", R("GET", "https://h.example/?t={{$timestamp}}&u={{$uuid}}"), name="r")
    loose = c.resolve("r")
    assert loose.request.url == "https://h.example/?t={{$timestamp}}&u={{$uuid}}"
    assert loose.dynamic == ("$timestamp", "$uuid") and loose.ok
    pinned = c.resolve("r", now=1_700_000_000, seed=7)
    again = c.resolve("r", now=1_700_000_000, seed=7)
    assert pinned.request.url == again.request.url
    assert "t=1700000000&u=" in pinned.request.url and "{{" not in pinned.request.url


def test_resolve_reports_unknown_paths_and_environments():
    c = demo()
    with pytest.raises(C.PathError):
        c.resolve("Auth/Nope")
    with pytest.raises(C.PathError):
        c.resolve("Auth")
    with pytest.raises(C.CollectionError):
        c.resolve("Auth/Login", "Nope")
    with pytest.raises(C.CollectionError):
        c.resolve("Auth/Login", overrides=["not", "a", "mapping"])


def test_resolved_summary_masks_by_default_and_keeps_on_request():
    c = demo()
    resolved = c.resolve("Auth/Login", "A")
    assert resolved.request.headers["Authorization"] == "Bearer " + ENV_TOKEN   # the real request
    shown = json.dumps(resolved.to_dict())
    for secret in ALL_SECRETS:
        assert secret not in shown
    assert resolved.to_dict()["headers"]["Authorization"] == C.REDACTED
    kept = resolved.to_dict(redact=False)
    assert kept["headers"]["Authorization"] == "Bearer " + ENV_TOKEN
    assert PASSWORD in kept["body"] and QUERY_KEY in kept["url"]
    assert ENV_TOKEN not in repr(resolved)


def test_a_secret_value_rendered_into_a_url_path_is_masked_by_value():
    c = C.Collection(name="X")
    c.environments.add("A", {"session": SESSION, "wrapped": "v1.{{session}}"}, secrets=["wrapped"])
    c.add_request("", R("GET", "https://h.example/s/{{session}}/w/{{wrapped}}"), name="r")
    resolved = c.resolve("r", "A")
    assert SESSION in resolved.request.url
    shown = resolved.to_dict()
    assert SESSION not in json.dumps(shown)
    assert shown["url"] == f"https://h.example/s/{C.REDACTED}/w/{C.REDACTED}"


def test_a_public_flag_on_a_folder_does_not_unmask_an_environment_secret():
    c = C.Collection(name="X")
    c.root.variables.set("token", "placeholder-value", secret=False)
    c.environments.add("A", {"token": TOKEN})
    c.add_request("", R("GET", "https://h.example/t/{{token}}"), name="r")
    assert "placeholder-value" in json.dumps(c.resolve("r").to_dict())
    assert TOKEN not in json.dumps(c.resolve("r", "A").to_dict())


def test_a_flagged_name_stays_secret_after_a_redacted_round_trip():
    c = C.Collection(name="X")
    c.root.variables.set("acct", AWS_ID, secret=True)
    c.add_request("", R("GET", "https://h.example/a/{{acct}}"), name="r")
    loaded = C.from_json(C.to_json(c))
    assert loaded.root.variables.missing() == ["acct"]
    assert loaded.resolve("r").unresolved == ("acct",)
    supplied = loaded.resolve("r", overrides={"acct": AWS_ID})
    assert AWS_ID in supplied.request.url and AWS_ID not in json.dumps(supplied.to_dict())


def test_a_template_error_names_the_variable_but_not_its_value():
    c = C.Collection(name="X")
    c.environments.add("A", {"token": TOKEN + "\r\nX-Injected: 1"})
    c.add_request("", R("GET", "https://h.example/", {"Authorization": "Bearer {{token}}"}), name="r")
    resolved = c.resolve("r", "A")
    assert not resolved.rendered and resolved.errors and not resolved.ok
    assert resolved.request.headers["Authorization"] == "Bearer {{token}}"
    assert TOKEN not in json.dumps(resolved.to_dict()) and TOKEN not in " ".join(resolved.errors)
    with pytest.raises(TemplateError):
        c.resolve("r", "A", strict=True)


def test_leftover_redaction_placeholders_are_called_out():
    loaded = C.from_json(C.to_json(demo()))
    resolved = loaded.resolve("Auth/Login")
    assert any("redaction placeholders" in warning for warning in resolved.warnings)
    assert resolved.unresolved == ("token",)


# --------------------------------------------------------------------------- #
# Variable expansion is capped
# --------------------------------------------------------------------------- #

def test_a_nested_expansion_bomb_is_stopped_with_an_error():
    c = C.Collection(name="X")
    for level in range(12):
        c.root.variables.set(f"v{level}", f"{{{{v{level + 1}}}}}" * 40)
    c.root.variables.set("v12", "A" * 1000)
    c.add_request("", R("GET", "https://h.example/{{v0}}"), name="bomb")
    elapsed = best_of_two(lambda: c.resolve("bomb"))
    resolved = c.resolve("bomb")
    assert elapsed < 2.0
    assert resolved.errors and not resolved.ok
    assert len(resolved.request.url) < 100_000


def test_a_variable_that_refers_to_itself_terminates():
    c = C.Collection(name="X")
    c.root.variables.set("loop", "x{{loop}}")
    c.root.variables.set("ping", "{{pong}}")
    c.root.variables.set("pong", "{{ping}}")
    c.add_request("", R("GET", "https://h.example/{{loop}}/{{ping}}"), name="r")
    resolved = c.resolve("r")
    assert not resolved.ok and resolved.errors
    assert len(resolved.request.url) < 10_000


def test_too_many_placeholders_are_refused_before_rendering():
    c = C.Collection(name="X")
    body = "".join(f"{{{{v{i}}}}}" for i in range(C.MAX_PLACEHOLDERS + 1))
    c.add_request("", R("POST", "https://h.example/", {}, body), name="wide")
    resolved = c.resolve("wide")
    assert not resolved.rendered and not resolved.ok
    assert "placeholders" in resolved.errors[0] and resolved.request.body == body
    with pytest.raises(C.CollectionError):
        c.resolve("wide", strict=True)


def test_the_placeholder_cap_counts_the_variable_values_a_template_reaches():
    c = C.Collection(name="X")
    c.root.variables.set("wide", "{{a}}" * 600)
    c.root.variables.set("wider", "{{b}}" * 600)
    c.add_request("", R("GET", "https://h.example/{{wide}}"), name="under")
    c.add_request("", R("GET", "https://h.example/{{wide}}/{{ wider }}"), name="over")
    assert c.resolve("under").rendered
    assert not c.resolve("over").rendered


def test_fifty_thousand_distinct_placeholders_cost_almost_nothing():
    c = C.Collection(name="X")
    body = "".join(f"{{{{name{i}}}}}" for i in range(50_000))
    c.add_request("", R("POST", "https://h.example/", {}, body), name="wide")
    assert best_of_two(lambda: c.plan_run().to_dict()) < 2.0


def test_thousands_of_expanding_secrets_do_not_multiply_memory_or_time():
    c = C.Collection(name="X")
    values = {"big": "A" * 60_000, "mid": "{{big}}" * 100}
    values.update({f"token_{i}": "{{mid}}" for i in range(3000)})
    c.root.variables = C.Variables(values)
    c.validate()
    c.add_request("", R("GET", "https://h.example/{{token_1|x}}"), name="r")
    holder = {}

    def run():
        holder["resolved"] = c.resolve("r")

    assert best_of_two(run) < 2.0
    assert any("masked by value" in warning for warning in holder["resolved"].warnings)


def test_a_plan_stops_rendering_at_its_budget(monkeypatch):
    c = C.Collection(name="X")
    c.root.variables.set("pad", "p" * 400)
    for index in range(6):
        c.add_request("", R("GET", f"https://h.example/{index}/{{{{pad}}}}"), name=f"r{index}")
    monkeypatch.setattr(C, "MAX_PLAN_CHARS", 1000)
    plan = c.plan_run(scope=scope_for("h.example"))
    rendered = [step.resolved.rendered for step in plan.steps]
    assert rendered == [True, True, True, False, False, False]
    assert plan.truncated and plan.to_dict()["truncated"] is True
    assert "limit" in plan.steps[-1].resolved.errors[0] and plan.steps[-1].blocked
    assert plan.counts() == {"total": 6, "ready": 3, "waiting": 0, "needs_variables": 0, "blocked": 3}


def test_an_ordinary_plan_is_not_truncated():
    plan = demo().plan_run("", "A")
    assert plan.truncated is False and all(step.resolved.rendered for step in plan.steps)


# --------------------------------------------------------------------------- #
# Scope labels
# --------------------------------------------------------------------------- #

def test_each_planned_request_is_labelled_in_or_out_of_scope():
    plan = demo().plan_run("", "A", scope=scope_for("api.example.com"))
    assert [(step.resolved.name, step.verdict) for step in plan.steps] == [
        ("Login", C.VERDICT_IN_SCOPE), ("Me", C.VERDICT_IN_SCOPE), ("Files", C.VERDICT_BLOCKED),
    ]
    assert plan.scope_checked and plan.steps[2].blocked and not plan.steps[0].blocked
    assert [step.resolved.name for step in plan.sendable()] == ["Login", "Me"]


def test_without_a_scope_nothing_is_called_in_scope():
    plan = demo().plan_run("", "A")
    assert not plan.scope_checked
    assert {step.verdict for step in plan.steps} == {C.VERDICT_UNCHECKED}


def test_the_rendered_url_is_what_gets_checked():
    c = C.Collection(name="X")
    c.add_request("", R("GET", "https://api.example.com{{suffix}}/x"), name="r")
    c.environments.add("plain", {"suffix": ""})
    c.environments.add("moved", {"suffix": ".attacker.example"})
    scope = scope_for("api.example.com")
    assert c.plan_run("", "plain", scope=scope).steps[0].verdict == C.VERDICT_IN_SCOPE
    assert c.plan_run("", "moved", scope=scope).steps[0].verdict == C.VERDICT_BLOCKED


@pytest.mark.parametrize("url", [
    "https://{{host}}/x",
    "https://api.example.com{{later}}/x",
    "https://api.example.com:{{port}}/x",
    "https://{{$uuid}}.api.example.com/x",
])
def test_an_origin_that_is_not_resolved_cannot_be_in_scope(url):
    c = C.Collection(name="X")
    c.add_request("", R("GET", url), name="r")
    step = c.plan_run(scope=scope_for("api.example.com", "*.api.example.com")).steps[0]
    assert step.verdict == C.VERDICT_UNRESOLVED and step.blocked
    assert step.state == C.VERDICT_UNRESOLVED


def test_scope_labels_come_from_the_shared_in_scope_helper(monkeypatch):
    seen = []

    def recording(url, scope):
        seen.append((url, scope))
        return url.startswith("https://api.example.com/")

    monkeypatch.setattr(C, "in_scope", recording)
    marker = object()
    plan = demo().plan_run("", "A", scope=marker)
    assert [url for url, _ in seen] == [step.resolved.request.url for step in plan.steps]
    assert all(scope is marker for _, scope in seen)
    assert [step.verdict for step in plan.steps] == [
        C.VERDICT_IN_SCOPE, C.VERDICT_IN_SCOPE, C.VERDICT_BLOCKED]


def test_the_scope_is_read_and_never_changed():
    scope = Scope(["api.example.com"], ["admin.api.example.com"], [443])
    before = copy.deepcopy(scope)
    c = demo()
    c.add_request("", R("GET", "https://evil.example/"), name="Evil")
    c.plan_run("", "A", scope=scope).to_dict()
    assert scope == before
    assert scope.include == ["api.example.com"] and scope.ports == [443]


def test_a_scope_that_fails_blocks_instead_of_allowing():
    class Broken:
        def allows_url(self, url):
            raise RuntimeError("scope backend down")

    plan = demo().plan_run("", "A", scope=Broken())
    assert all(step.blocked for step in plan.steps)


def test_the_module_cannot_build_or_widen_a_scope():
    tree = ast.parse(inspect.getsource(C))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            imported.update((node.module, alias.name) for alias in node.names)
    assert not any(module == "raven.scope" for module, _ in imported)
    assert ("raven.importers.base", "in_scope") in imported
    assert not hasattr(C, "Scope")
    source = inspect.getsource(C)
    for attribute in (".include", ".exclude", ".ports"):
        assert attribute not in source


def test_names_defined_by_earlier_extractors_are_pending_not_missing():
    plan = demo().plan_run("Auth", "A", scope=scope_for("api.example.com"))
    login, me = plan.steps
    assert login.defines == ("sid",) and login.state == "ready" and login.assertions == 1
    assert me.pending == ("sid",) and me.missing == () and me.state == "waits on earlier steps"
    assert plan.counts() == {"total": 2, "ready": 1, "waiting": 1, "needs_variables": 0, "blocked": 0}


def test_a_blocked_step_provides_nothing_to_later_steps():
    c = C.Collection(name="X")
    c.add_request("", R("GET", "https://out.example/login"), name="a",
                  extractors=[Extractor("sid", "body-json", "$.sid")])
    c.add_request("", R("GET", "https://api.example.com/{{sid}}"), name="b")
    plan = c.plan_run(scope=scope_for("api.example.com"))
    assert plan.steps[0].blocked
    assert plan.steps[1].missing == ("sid",) and plan.steps[1].state == "needs variables"


def test_the_plan_says_plainly_that_nothing_was_sent():
    shown = demo().plan_run("", "A", scope=scope_for("api.example.com")).to_dict()
    assert shown["dry_run"] is True and shown["sent"] is False
    assert "nothing was sent" in shown["note"]
    text = json.dumps(shown)
    for secret in ALL_SECRETS:
        assert secret not in text
    assert shown["steps"][0]["expected"] == f"200 and a body without {C.REDACTED}"
    assert "nothing" in C.RunPlan.__doc__.lower() and "sent" in C.RunPlan.__doc__.lower()


def test_a_plan_keeps_values_only_when_asked():
    plan = demo().plan_run("", "A")
    kept = plan.to_dict(redact=False)
    assert kept["steps"][0]["headers"]["Authorization"] == "Bearer " + ENV_TOKEN
    assert TOKEN in kept["steps"][0]["expected"]


# --------------------------------------------------------------------------- #
# The module does no I/O
# --------------------------------------------------------------------------- #

ALLOWED_IMPORTS = {
    "__future__", "hashlib", "json", "math", "re", "dataclasses", "typing", "urllib.parse",
    "raven.analyzers.base", "raven.importers.base", "raven.importers.postman",
    "raven.reqlab.variables",
}


def test_the_module_imports_nothing_that_can_reach_a_host_a_file_or_a_process():
    tree = ast.parse(inspect.getsource(C))
    modules = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            modules.add(node.module)
    assert modules <= ALLOWED_IMPORTS, sorted(modules - ALLOWED_IMPORTS)


def test_the_module_calls_no_file_code_or_process_primitive():
    tree = ast.parse(inspect.getsource(C))
    builtin_calls, method_calls = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                builtin_calls.add(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                method_calls.add(node.func.attr)
    assert not builtin_calls & {"open", "eval", "exec", "compile", "__import__", "input",
                                "breakpoint", "getattr_static", "globals", "vars"}
    assert not method_calls & {"system", "popen", "Popen", "urlopen", "connect", "getenv", "read",
                               "write", "read_text", "write_text", "read_bytes", "write_bytes",
                               "unlink", "mkdir", "remove", "rename_file", "sendall", "request_url"}
    source = inspect.getsource(C)
    for word in ("pickle", "marshal", "subprocess", "socket.", "os.environ", "@@APPEND@@"):
        assert word not in source


def test_there_is_no_run_send_or_execute_entry_point():
    public = set(C.__all__)
    for owner in (C.Collection, C.RunPlan, C.PlanStep, C.SavedRequest, C.Folder, C.ResolvedRequest):
        public.update(name for name in dir(owner) if not name.startswith("_"))
    exact = {"run", "send", "execute", "dispatch", "fire", "replay", "request_now", "fetch"}
    assert not public & exact
    assert not [name for name in public if name.startswith(("send_", "execute", "run_", "fetch"))]
    assert all(hasattr(C, name) for name in C.__all__)
    assert len(set(C.__all__)) == len(C.__all__)


def test_every_operation_runs_with_sockets_files_and_processes_disabled(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("the collection module attempted I/O")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    monkeypatch.setattr(os, "system", refuse)
    monkeypatch.setattr(builtins, "open", refuse)
    c = demo()
    text = C.to_json(c, redact=False)
    loaded = C.from_json(text)
    loaded.resolve("Auth/Login", "A").to_dict()
    loaded.plan_run("", "A", scope=scope_for("api.example.com")).to_dict()
    loaded.merge(c).to_dict()
    loaded.diff(c).to_dict()
    C.to_postman(loaded)
    C.from_import_result([R("GET", "https://h.example/", name="/etc/passwd")], name="I")
    with pytest.raises(C.SchemaError):
        C.from_json("/etc/passwd")
    with pytest.raises(C.SchemaError):
        C.from_json("file:///etc/passwd")


def test_serialising_stays_in_memory_as_str_and_dict():
    c = demo()
    assert type(C.to_json(c)) is str
    assert type(c.to_dict()) is dict
    assert type(C.to_postman(c)) is dict
    assert json.loads(C.to_json(c)) == c.to_dict()
    signature = inspect.signature(C.to_json)
    assert set(signature.parameters) == {"collection", "redact", "indent"}
    assert list(inspect.signature(C.from_json).parameters) == ["text"]


# --------------------------------------------------------------------------- #
# JSON round trips
# --------------------------------------------------------------------------- #

def test_an_unredacted_round_trip_is_byte_identical():
    c = demo()
    c.set_status("Auth/Me", "tested", last_result={"status": 200, "nested": {"k": [1, 2.5, None, True]}})
    text = C.to_json(c, redact=False)
    loaded = C.from_json(text)
    assert C.to_json(loaded, redact=False) == text
    assert loaded.request("Auth/Login").request.headers["Cookie"] == f"sid={SESSION}; theme=dark"
    assert loaded.environments.get("A")["token"] == ENV_TOKEN
    assert [entry.path for entry in loaded.walk()] == [entry.path for entry in c.walk()]


def test_output_is_deterministic_sorted_and_ascii():
    text = C.to_json(demo())
    assert text == C.to_json(demo())
    assert text.isascii()
    c = C.Collection(name="Ünïcode ✓", created="2026-01-01")
    c.add_request("", R("GET", "https://h.example/é"), name="naïve")
    encoded = C.to_json(c)
    assert encoded.isascii() and C.from_json(encoded).name == "Ünïcode ✓"
    document = json.loads(C.to_json(demo(), indent=2))
    assert list(document) == sorted(document)
    assert document["schema"] == C.SCHEMA and document["version"] == C.FORMAT_VERSION


def test_a_redacted_document_loads_with_its_secrets_unset():
    loaded = C.from_json(C.to_json(demo()))
    auth = loaded.folder("Auth").variables
    assert "token" not in auth and auth.missing() == ["token"] and auth.is_secret("token")
    assert auth["host"] == "api.example.com"
    assert loaded.folder("Auth").headers["X-Api-Key"] == C.REDACTED
    assert loaded.environments.get("A").missing() == ["aws_key_id", "token"]
    again = C.to_json(loaded)
    assert again == C.to_json(C.from_json(again))


def test_unknown_fields_are_kept_at_every_level_that_allows_them():
    document = minimal_document(future_collection={"a": 1})
    document["future_document"] = [1, 2]
    document["collection"]["environments"] = [{"name": "E", "variables": [], "future_env": "x"}]
    document["collection"]["root"]["future_folder"] = True
    item = request_item(future_request=None)
    item["request"]["future_template"] = {"deep": ["x"]}
    document["collection"]["root"]["items"].append(item)
    written = json.loads(C.to_json(load(document)))
    assert written["future_document"] == [1, 2]
    assert written["collection"]["future_collection"] == {"a": 1}
    assert written["collection"]["environments"][0]["future_env"] == "x"
    assert written["collection"]["root"]["future_folder"] is True
    kept = written["collection"]["root"]["items"][0]
    assert kept["future_request"] is None and kept["request"]["future_template"] == {"deep": ["x"]}


def test_unknown_fields_are_masked_like_any_other_free_form_data():
    document = minimal_document(future={"api_key": API_KEY, "note": f"uses {TOKEN}"})
    document["collection"]["environments"] = [
        {"name": "E", "variables": [{"name": "token", "value": TOKEN}]}]
    text = C.to_json(load(document))
    assert API_KEY not in text and TOKEN not in text
    assert API_KEY in C.to_json(load(document), redact=False)


@pytest.mark.parametrize("entry", [
    {"name": "X-A", "value": "v", "extra": 1},
    {"name": "X-A"},
    ["X-A", "v"],
    {"name": "X-A", "value": 5},
])
def test_a_header_entry_must_be_exactly_name_and_value(entry):
    item = request_item()
    item["request"]["headers"] = [entry]
    document = minimal_document()
    document["collection"]["root"]["items"].append(item)
    with pytest.raises(C.SchemaError):
        load(document)


def test_version_rules_newer_minor_is_read_newer_major_is_refused():
    document = minimal_document()
    document["version"] = "1.7"
    loaded = load(document)
    assert json.loads(C.to_json(loaded))["version"] == "1.7"
    document["version"] = 1
    assert load(document).name == "Doc"
    for bad in ("2.0", "0.9", "one", None, True, 1.5, "1.0.0", "1." + "9" * 10):
        document["version"] = bad
        with pytest.raises(C.SchemaError):
            load(document)


def test_bytes_and_a_byte_order_mark_are_accepted_and_bad_utf8_is_not():
    text = json.dumps(minimal_document())
    assert C.from_json(text.encode("utf-8")).name == "Doc"
    assert C.from_json(b"\xef\xbb\xbf" + text.encode("utf-8")).name == "Doc"
    assert C.from_json("\ufeff" + text).name == "Doc"
    assert C.from_json(bytearray(text, "utf-8")).name == "Doc"
    with pytest.raises(C.SchemaError):
        C.from_json(b"\xff\xfe\x00{")


def test_to_json_checks_its_arguments():
    c = demo()
    with pytest.raises(C.CollectionError):
        C.to_json({"not": "a collection"})
    for bad in (-1, 9, True, "2", 1.5):
        with pytest.raises(C.CollectionError):
            C.to_json(c, indent=bad)
    assert "\n" in C.to_json(c, indent=1) and "\n" not in C.to_json(c)


def test_keeping_secrets_in_json_must_be_asked_for_by_keyword_and_exactly():
    c = demo()
    with pytest.raises(TypeError):
        C.to_json(c, False)                      # positional: refused
    for vague in (None, 0, "", "false", "no", 1):
        with pytest.raises(C.CollectionError):
            C.to_json(c, redact=vague)


@pytest.mark.parametrize("vague", [None, 0, "", "no", [], 1, "false"])
def test_only_exactly_false_switches_masking_off_in_summaries(vague):
    c = demo()
    for shown in (
        c.to_dict(vague),
        c.resolve("Auth/Login", "A").to_dict(redact=vague),
        c.plan_run("", "A").to_dict(redact=vague),
        c.environments.to_dict(vague),
        c.folder("Auth").to_dict(vague),
        C.to_postman(c, redact=vague),
    ):
        text = json.dumps(shown)
        for secret in ALL_SECRETS:
            assert secret not in text
    # A request or a walk row on its own masks by field name (it knows no variable values).
    alone = json.dumps([c.request("Auth/Login").to_dict(vague), c.requests()[0].to_dict(vague)])
    for secret in (QUERY_KEY, SESSION, PASSWORD):
        assert secret not in alone


def test_a_folder_summary_masks_its_own_secret_values_where_they_are_repeated():
    folder = demo().folder("Auth")
    shown = folder.to_dict()
    assert TOKEN not in json.dumps(shown) and API_KEY not in json.dumps(shown)
    assert shown["items"][0]["notes"] == f"seen once with {C.REDACTED} in a log"
    kept = folder.to_dict(redact=False)
    assert kept["items"][0]["notes"] == f"seen once with {TOKEN} in a log"
    assert kept["headers"][1] == {"name": "X-Api-Key", "value": API_KEY}


# --------------------------------------------------------------------------- #
# Loading hostile text
# --------------------------------------------------------------------------- #

def bad_documents():
    def with_item(item):
        document = minimal_document()
        document["collection"]["root"]["items"].append(item)
        return document

    def with_template(**fields):
        item = request_item()
        item["request"].update(fields)
        return with_item(item)

    def with_variables(entries):
        document = minimal_document()
        document["collection"]["root"]["variables"] = entries
        return document

    wrong_schema = minimal_document()
    wrong_schema["schema"] = "something.else"
    no_collection = {"schema": C.SCHEMA, "version": C.FORMAT_VERSION}
    named_root = minimal_document()
    named_root["collection"]["root"]["name"] = "root"
    root_request = minimal_document()
    root_request["collection"]["root"]["type"] = "request"
    twice = minimal_document()
    twice["collection"]["root"]["items"] = [request_item("same"), request_item("same")]
    same_ids = minimal_document()
    same_ids["collection"]["root"]["items"] = [request_item("a", id="x1"), request_item("b", id="x1")]
    two_envs = minimal_document(environments=[{"name": "E"}, {"name": " E "}])
    return {
        "top-level list": [],
        "top-level text": "collection",
        "wrong schema": wrong_schema,
        "no collection": no_collection,
        "collection not an object": {"schema": C.SCHEMA, "version": "1.0", "collection": []},
        "no name": {"schema": C.SCHEMA, "version": "1.0",
                    "collection": {"root": {"type": "folder", "name": "", "items": []}}},
        "name not text": minimal_document(name=["Doc"]),
        "root has a name": named_root,
        "root is a request": root_request,
        "items not a list": minimal_document(root={"type": "folder", "name": "", "items": {}}),
        "item not an object": with_item("request"),
        "item without type": with_item({"name": "x"}),
        "item of unknown type": with_item({"type": "script", "name": "x"}),
        "folder without items": with_item({"type": "folder", "name": "f"}),
        "unnamed folder": with_item({"type": "folder", "name": "  ", "items": []}),
        "request without template": with_item({"type": "request", "name": "r"}),
        "method with a space": with_template(method="GET /x HTTP/1.1"),
        "method not text": with_template(method=7),
        "empty url": with_template(url=" "),
        "url with a line break": with_template(url="https://h.example/\r\nHost: x"),
        "body not text": with_template(body={"a": 1}),
        "response status out of range": with_template(response_status=99),
        "response status not an integer": with_template(response_status="200"),
        "header line break": with_template(headers=[{"name": "X-A", "value": "a\nb"}]),
        "header name not a token": with_template(headers=[{"name": "X A", "value": "v"}]),
        "repeated header": with_template(headers=[{"name": "X-A", "value": "1"},
                                                  {"name": "x-a", "value": "2"}]),
        "unknown status": with_item(request_item(status="owned")),
        "tags not a list": with_item(request_item(tags="a,b")),
        "tag not text": with_item(request_item(tags=[1])),
        "id with a slash": with_item(request_item(id="../x")),
        "id only dots": with_item(request_item(id="..")),
        "assertions not objects": with_item(request_item(assertions=["status == 200"])),
        "extractor with unknown source": with_item(request_item(
            extractors=[{"name": "a", "source": "shell", "expression": "id"}])),
        "extractor with unknown field": with_item(request_item(
            extractors=[{"name": "a", "source": "header", "expression": "x", "run": "y"}])),
        "last result not an object": with_item(request_item(last_result=[1])),
        "two siblings with one name": twice,
        "two requests with one id": same_ids,
        "variable name with a slash": with_variables([{"name": "a/b", "value": "v"}]),
        "variable value not text": with_variables([{"name": "a", "value": 5}]),
        "variable with unknown field": with_variables([{"name": "a", "value": "v", "x": 1}]),
        "variable repeated": with_variables([{"name": "a", "value": "1"}, {"name": "a", "value": "2"}]),
        "redacted variable with a value": with_variables(
            [{"name": "a", "value": "v", "redacted": True}]),
        "redacted variable marked public": with_variables(
            [{"name": "a", "secret": False, "redacted": True}]),
        "environments not a list": minimal_document(environments={"E": {}}),
        "environment repeated": two_envs,
        "created not a date": minimal_document(created="yesterday"),
        "redacted flag not a boolean": dict(minimal_document(), redacted="yes"),
        "collection id with a space": minimal_document(id="my id"),
    }


@pytest.mark.parametrize("label", sorted(bad_documents()))
def test_a_malformed_document_is_refused_with_a_schema_error(label):
    with pytest.raises(C.SchemaError):
        load(bad_documents()[label])


@pytest.mark.parametrize("text", [
    "", "   ", "{", "nope", "{'single': 1}", '{"schema": "raven.reqlab.collection"',
    '{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}', '{"a": 1, "a": 2}',
    '{"schema": "raven.reqlab.collection", "version": "1.0", "version": "1.0"}',
    "\x00\x01\x02", '{"a": ' + "9" * 5000 + "}",
])
def test_text_that_is_not_a_json_document_is_refused(text):
    with pytest.raises(C.SchemaError):
        C.from_json(text)


@pytest.mark.parametrize("value", [None, 5, 1.5, ["{}"], {"schema": C.SCHEMA}, object()])
def test_from_json_takes_text_only(value):
    with pytest.raises(C.SchemaError):
        C.from_json(value)


def test_the_document_size_is_capped_before_parsing():
    with pytest.raises(C.SchemaError) as caught:
        C.from_json(" " * (C.MAX_DOCUMENT_CHARS + 1))
    assert "limit" in str(caught.value)
    with pytest.raises(C.SchemaError):
        C.from_json(b" " * (C.MAX_DOCUMENT_CHARS + 1))


def test_deep_json_nesting_is_refused_cleanly():
    for opener, closer in (("[", "]"), ('{"a":', "}")):
        with pytest.raises(C.SchemaError):
            C.from_json(opener * 100_000 + "1" + closer * 100_000)
    unknown = minimal_document()
    nested: list = []
    for _ in range(40):
        nested = [nested]
    unknown["collection"]["future"] = nested
    with pytest.raises(C.SchemaError):
        load(unknown)


def test_folder_nesting_is_capped_when_loading():
    def chain(levels: int) -> dict:
        document = minimal_document()
        items = document["collection"]["root"]["items"]
        for level in range(levels):
            folder = {"type": "folder", "name": f"f{level}", "items": []}
            items.append(folder)
            items = folder["items"]
        return document

    assert len(load(chain(C.MAX_FOLDER_DEPTH)).walk()) == C.MAX_FOLDER_DEPTH
    with pytest.raises(C.SchemaError):
        load(chain(C.MAX_FOLDER_DEPTH + 1))


def test_request_and_folder_counts_are_capped_when_loading(monkeypatch):
    document = minimal_document()
    document["collection"]["root"]["items"] = [request_item(f"r{i}") for i in range(4)]
    monkeypatch.setattr(C, "MAX_REQUESTS", 3)
    with pytest.raises(C.SchemaError):
        load(document)
    monkeypatch.setattr(C, "MAX_REQUESTS", 4)
    assert len(load(document).requests()) == 4
    folders = minimal_document()
    folders["collection"]["root"]["items"] = [
        {"type": "folder", "name": f"f{i}", "items": []} for i in range(4)]
    monkeypatch.setattr(C, "MAX_FOLDERS", 3)
    with pytest.raises(C.SchemaError):
        load(folders)


def test_header_variable_and_environment_counts_are_capped_when_loading():
    item = request_item()
    item["request"]["headers"] = [{"name": f"X-{i}", "value": "v"} for i in range(C.MAX_HEADERS + 1)]
    document = minimal_document()
    document["collection"]["root"]["items"].append(item)
    with pytest.raises(C.SchemaError):
        load(document)
    document = minimal_document()
    document["collection"]["root"]["variables"] = [
        {"name": f"v{i}", "value": "x"} for i in range(C.MAX_VARIABLES + 1)]
    with pytest.raises(C.SchemaError):
        load(document)
    document = minimal_document(
        environments=[{"name": f"e{i}"} for i in range(C.MAX_ENVIRONMENTS + 1)])
    with pytest.raises(C.SchemaError):
        load(document)


def test_free_form_data_is_capped_in_depth_size_and_total(monkeypatch):
    deep: dict = {}
    for _ in range(C.MAX_TREE_DEPTH + 2):
        deep = {"d": deep}
    document = minimal_document()
    document["collection"]["root"]["items"].append(request_item(last_result=deep))
    with pytest.raises(C.SchemaError):
        load(document)
    wide = minimal_document()
    wide["collection"]["root"]["items"] = [
        request_item(f"r{i}", last_result={"values": list(range(50))}) for i in range(10)]
    assert len(load(wide).requests()) == 10
    monkeypatch.setattr(C, "MAX_DOCUMENT_NODES", 300)
    with pytest.raises(C.SchemaError):
        load(wide)
    monkeypatch.undo()
    for huge in (10 ** 30, 1e999):
        numbers = minimal_document()
        numbers["collection"]["root"]["items"].append(request_item(last_result={"n": huge}))
        with pytest.raises(C.SchemaError):
            C.from_json(json.dumps(numbers).replace("Infinity", "1e999"))


def test_a_large_ordinary_collection_still_exports_and_loads():
    c = C.Collection(name="Big")
    for folder in range(40):
        c.add_folder(f"F{folder}")
        for index in range(150):
            c.add_request(
                f"F{folder}", R("GET", f"https://h.example/{folder}/{index}"),
                assertions=[{"type": "status", "equals": 200}, {"type": "time", "below": 500}],
                last_result={"status": 200, "ms": 12, "sizes": [1, 2, 3]},
            )
    text = C.to_json(c)
    assert len(C.from_json(text).requests()) == 6000


PATH_LIKE = [
    "../../etc/passwd", "..", ".", "./notes", "a/../b", "/etc/passwd", "\\\\server\\share",
    "\\Windows\\system32", "C:\\Windows\\win.ini", "c:/temp/x", "D:", "~", "~/.ssh/id_rsa",
    "~root/.bashrc", "file:///etc/passwd", "FILE:c:/x", "%2e%2e%2fetc%2fpasswd",
    "..%2f..%2fetc", "%2Fetc%2Fpasswd", "a/ .. /b", "x/.../y", "..\\..\\boot.ini",
]


@pytest.mark.parametrize("name", PATH_LIKE)
def test_a_path_like_name_is_refused_wherever_a_document_can_put_one(name):
    as_collection = minimal_document(name=name)
    as_folder = minimal_document()
    as_folder["collection"]["root"]["items"].append({"type": "folder", "name": name, "items": []})
    as_request = minimal_document()
    as_request["collection"]["root"]["items"].append(request_item(name))
    as_environment = minimal_document(environments=[{"name": name}])
    for document in (as_collection, as_folder, as_request, as_environment):
        with pytest.raises(C.SchemaError):
            load(document)


@pytest.mark.parametrize("name", PATH_LIKE)
def test_a_path_like_name_is_refused_by_the_api_too(name):
    c = demo()
    with pytest.raises(C.CollectionError):
        C.Collection(name=name)
    with pytest.raises(C.CollectionError):
        c.add_folder([name])
    with pytest.raises(C.CollectionError):
        c.add_request("", R("GET", "https://h.example/"), name=name)
    with pytest.raises(C.CollectionError):
        c.rename("Files", name)
    with pytest.raises(C.CollectionError):
        c.environments.add(name)
    with pytest.raises(C.CollectionError):
        c.duplicate("Files", name=name)


@pytest.mark.parametrize("name", [
    "GET /api/users", "Login / step 2", "v1.2 release", "Q: who am I", "a.b", "...and more",
    "50% off", "back\\slash", "~ approx", "C: drive notes", "users/{id}", "what is ..?",
])
def test_ordinary_labels_with_slashes_and_dots_are_still_names(name):
    c = C.Collection(name="X")
    c.add_request("", R("GET", "https://h.example/"), name=name)
    loaded = C.from_json(C.to_json(c))
    assert loaded.request([name]).name == name
    assert loaded.request(C.join_path([name])).name == name


@pytest.mark.parametrize("identifier", [".", "..", "....", "a b", "a/b", "a\\b", "x" * 129])
def test_ids_that_could_pass_for_a_location_are_refused(identifier):
    with pytest.raises(C.SchemaError):
        load(minimal_document(id=identifier))
    document = minimal_document()
    document["collection"]["root"]["items"].append(request_item(id=identifier))
    with pytest.raises(C.SchemaError):
        load(document)
    with pytest.raises(C.CollectionError):
        C.Collection(name="X", id=identifier)


def test_an_empty_id_means_derive_one():
    document = minimal_document(id="")
    document["collection"]["root"]["items"].append(request_item(id=""))
    loaded = load(document)
    assert loaded.id.startswith("col-") and loaded.requests()[0].item.id.startswith("req-")
    assert loaded.id == load(document).id


@pytest.mark.parametrize("name", ["", "   ", "n" * (C.MAX_NAME_CHARS + 1), "a\x00b", "a\nb", "tab\there"])
def test_empty_oversized_and_control_character_names_are_refused(name):
    with pytest.raises(C.SchemaError):
        load(minimal_document(name=name))


def test_lone_surrogates_and_odd_unicode_do_not_crash_any_operation():
    odd = "caf\u00e9 \ud83d \u202e"
    document = minimal_document(description=odd)
    item = request_item("odd " + "\ud800", notes=odd)
    item["request"]["url"] = "https://h.example/" + "\udfff" + "?q={{v}}"
    item["request"]["body"] = odd
    document["collection"]["root"]["items"].append(item)
    document["collection"]["root"]["variables"] = [{"name": "v", "value": "\ud800x"},
                                                    {"name": "token", "value": "\udc00" * 8}]
    c = C.from_json(json.dumps(document))
    text = C.to_json(c)
    assert text.isascii() and C.to_json(C.from_json(text)) == text
    c.resolve(c.requests()[0].parts).to_dict()
    c.plan_run(scope=scope_for("h.example")).to_dict()
    c.diff(demo()).to_dict()
    try:
        C.to_postman(c)
    except C.CollectionError:
        pass


# --------------------------------------------------------------------------- #
# Redaction in exports and summaries
# --------------------------------------------------------------------------- #

def test_the_default_export_holds_no_credential_anywhere():
    text = C.to_json(demo())
    for secret in ALL_SECRETS:
        assert secret not in text
    document = json.loads(text)
    assert document["redacted"] is True and document["contains_secrets"] is False
    assert document["redaction_partial"] is False
    login = document["collection"]["root"]["items"][0]["items"][0]
    assert login["request"]["url"] == f"https://{{{{host}}}}/login?api_key={C.REDACTED}&page=1"
    assert json.loads(login["request"]["body"]) == {"password": C.REDACTED, "user": "bob"}
    assert login["notes"] == f"seen once with {C.REDACTED} in a log"
    cookie = [h for h in login["request"]["headers"] if h["name"] == "Cookie"][0]["value"]
    assert SESSION not in cookie and cookie.startswith("sid=" + C.REDACTED)
    files = document["collection"]["root"]["items"][1]
    assert files["request"]["url"] == f"https://{C.REDACTED}@files.example.com/list"


def test_the_export_keeps_values_only_on_an_explicit_request():
    text = C.to_json(demo(), redact=False)
    for secret in (TOKEN, ENV_TOKEN, API_KEY, AWS_ID, PASSWORD, SESSION, QUERY_KEY):
        assert secret in text
    document = json.loads(text)
    assert document["redacted"] is False and document["contains_secrets"] is True


def test_variables_are_masked_by_flag_and_by_name():
    document = json.loads(C.to_json(demo()))
    variables = {entry["name"]: entry
                 for entry in document["collection"]["environments"][0]["variables"]}
    assert variables["token"] == {"name": "token", "secret": True, "redacted": True}
    assert variables["aws_key_id"]["redacted"] is True and "value" not in variables["aws_key_id"]
    assert variables["user"] == {"name": "user", "secret": False, "value": "alice"}


def test_a_header_that_only_refers_to_a_variable_is_kept_readable():
    document = json.loads(C.to_json(demo()))
    headers = {h["name"]: h["value"] for h in document["collection"]["root"]["items"][0]["headers"]}
    assert headers == {"Authorization": "Bearer {{token}}", "X-Api-Key": C.REDACTED}


def test_extra_secret_headers_and_parameters_are_masked():
    c = C.Collection(name="X")
    c.add_request(
        "", R("POST", f"https://h.example/?ref={QUERY_KEY}&page=2",
              {"X-Tenant": AWS_ID, "Content-Type": "application/x-www-form-urlencoded"},
              f"ref={SESSION}&page=3"),
        name="r", secret_headers=["X-Tenant"], secret_params=["ref"],
    )
    text = C.to_json(c)
    assert QUERY_KEY not in text and AWS_ID not in text and SESSION not in text
    shown = c.request("r").to_dict()["request"]
    assert shown["url"] == f"https://h.example/?ref={C.REDACTED}&page=2"
    assert shown["body"] == f"ref={C.REDACTED}&page=3"
    assert c.requests()[0].to_dict()["url"] == f"https://h.example/?ref={C.REDACTED}&page=2"
    assert QUERY_KEY in c.requests()[0].to_dict(redact=False)["url"]


def test_form_and_json_fields_are_masked_by_name_and_cursors_are_not():
    c = C.Collection(name="X")
    c.add_request("", R("POST", "https://h.example/a", {}, f"user=bob&password={PASSWORD}&nextPageToken=abc123"),
                  name="form")
    c.add_request("", R("POST", "https://h.example/b", {},
                        json.dumps({"client_secret": API_KEY, "pin": 123456, "pageToken": "cursor-1",
                                    "nested": {"refresh_token": TOKEN}})),
                  name="json")
    form = c.request("form").to_dict()["request"]["body"]
    assert form == f"user=bob&password={C.REDACTED}&nextPageToken=abc123"
    body = json.loads(c.request("json").to_dict()["request"]["body"])
    assert body == {"client_secret": C.REDACTED, "pin": C.REDACTED, "pageToken": "cursor-1",
                    "nested": {"refresh_token": C.REDACTED}}


def test_a_known_secret_value_is_masked_wherever_it_was_pasted():
    c = C.Collection(name="X", description=f"uses {TOKEN}")
    c.environments.add("A", {"token": TOKEN})
    c.add_request("", R("GET", f"https://h.example/{TOKEN}/x", {"X-Note": f"was {TOKEN}"}, f"<a>{TOKEN}</a>"),
                  name="r", description=TOKEN, last_result={"echo": [f"t={TOKEN}"]},
                  assertions=[{"contains": TOKEN}])
    c.origin = {"note": TOKEN}
    assert TOKEN not in C.to_json(c)
    assert C.to_json(c, redact=False).count(TOKEN) == 9


def test_url_and_json_encoded_forms_of_a_secret_are_masked_too():
    secret = 'p@ss "w/ord" ' + "k" * 8
    c = C.Collection(name="X")
    c.environments.add("A", {"password": secret})
    c.add_request("", R("POST", "https://h.example/?q=p%40ss%20%22w%2Ford%22%20" + "k" * 8, {},
                        json.dumps({"note": secret})), name="r")
    text = C.to_json(c)
    assert "p%40ss" not in text and "w/ord" not in text and "k" * 8 not in text


def test_more_secret_values_than_the_cap_is_reported_not_hidden():
    c = C.Collection(name="X")
    c.add_folder("Imported", variables={f"token_{i}": f"folder-secret-{i:04d}-{'f' * 20}"
                                        for i in range(C.MAX_MASKED_SECRETS + 20)})
    c.environments.add("A", {"token": ENV_TOKEN})
    c.add_request("Imported", R("GET", "https://h.example/"), name="r",
                  notes=f"mine {ENV_TOKEN} theirs folder-secret-0000-{'f' * 20}")
    c.add_request("", R("GET", "https://h.example/"), name="outside")
    document = json.loads(C.to_json(c))
    assert document["redaction_partial"] is True and document["contains_secrets"] is True
    # The operator's environment comes first, so its value is among those masked.
    assert ENV_TOKEN not in json.dumps(document)
    assert all(entry.get("redacted") for entry in document["collection"]["root"]["items"][0]["variables"])
    reloaded = C.from_json(json.dumps(document))
    assert json.loads(C.to_json(reloaded))["redaction_partial"] is False
    warned = c.resolve("Imported/r", "A")
    assert any("masked by value" in warning for warning in warned.warnings)
    # A request that does not inherit those variables has nothing left unmasked.
    assert not c.resolve("outside", "A").warnings
    assert not demo().resolve("Auth/Login", "A").warnings


def test_long_secret_values_are_masked_without_a_slow_pattern_build():
    c = C.Collection(name="X")
    long_values = {f"jwt_{i}": f"{i:02d}" + "J" * 6000 for i in range(20)}
    c.environments.add("A", long_values, secrets=list(long_values))
    c.add_request("", R("POST", "https://h.example/", {}, "x=" + long_values["jwt_7"] + "&y=1"), name="r")
    holder = {}

    def export():
        holder["text"] = C.to_json(c)

    assert best_of_two(export) < 2.0
    assert "J" * 100 not in holder["text"]
    assert json.loads(holder["text"])["redaction_partial"] is False


def test_a_secret_that_is_part_of_the_placeholder_does_not_garble_the_output():
    c = C.Collection(name="X")
    c.environments.add("A", {"token": "redacted", "password": "dact"})
    c.add_request("", R("GET", "https://h.example/", {"Authorization": "Bearer " + TOKEN}), name="r")
    document = json.loads(C.to_json(c))
    header = document["collection"]["root"]["items"][0]["request"]["headers"][0]
    assert header == {"name": "Authorization", "value": C.REDACTED}
    assert document["collection"]["environments"][0]["variables"][0]["redacted"] is True


def test_short_values_are_not_masked_by_substring():
    c = C.Collection(name="X")
    c.environments.add("A", {"pin": "12"})
    c.add_request("", R("GET", "https://h.example/page/12"), name="r")
    document = json.loads(C.to_json(c))
    assert document["collection"]["root"]["items"][0]["request"]["url"] == "https://h.example/page/12"
    assert document["collection"]["environments"][0]["variables"][0] == {
        "name": "pin", "secret": True, "redacted": True}


def test_repr_shows_no_header_credential_and_no_secret_variable():
    c = demo()
    c.set_status("Auth/Login", "tested", last_result={"echo": SESSION})
    c.description = f"shared account, key {API_KEY}"
    c.folder("Auth").description = f"token was {TOKEN}"
    c.request("Auth/Login").description = PASSWORD
    c.origin = {"note": AWS_ID}
    c.validate()
    assert "Login" in repr(c) and "Auth" in repr(c)
    for shown in (repr(c), repr(c.folder("Auth")), repr(c.request("Auth/Login")),
                  repr(c.environments), repr(c.plan_run("", "A")), str(c.folder("Auth").variables)):
        for secret in (TOKEN, ENV_TOKEN, API_KEY, AWS_ID, PASSWORD, SESSION, QUERY_KEY):
            assert secret not in shown


def test_a_diff_masks_values_by_default_and_a_merge_report_carries_none():
    old, new = demo(), demo()
    new.request("Auth/Login").request.headers["Authorization"] = "Bearer " + API_KEY
    new.request("Auth/Login").request.url = f"https://h.example/login?api_key={AWS_ID}"
    new.request("Auth/Login").notes = f"rotated to {ENV_TOKEN}"
    new.folder("Auth").variables.set("token", SESSION)
    new.validate()
    diff = old.diff(new)
    shown = json.dumps(diff.to_dict())
    for secret in ALL_SECRETS:
        assert secret not in shown
    fields = [change["field"] for change in diff.to_dict()["changed"][0]["changes"]]
    assert fields == ["url", "notes", "header:Authorization"]
    assert API_KEY in json.dumps(diff.to_dict(redact=False))
    for strategy in C.MERGE_STRATEGIES:
        report = json.dumps(old.merge(new, strategy=strategy).to_dict())
        for secret in ALL_SECRETS:
            assert secret not in report
        assert "variable:token" in report


def test_the_postman_export_masks_by_default_and_keeps_on_request():
    c = demo()
    c.root.variables.set("api_token", TOKEN)
    c.root.variables.set("base", "https://api.example.com")
    exported = C.to_postman(c)
    text = json.dumps(exported)
    for secret in ALL_SECRETS:
        assert secret not in text
    assert exported["variable"] == [
        {"key": "api_token", "value": "", "type": "secret"},
        {"key": "base", "value": "https://api.example.com"},
    ]
    assert exported["item"][0]["name"] == "Auth"
    kept = json.dumps(C.to_postman(c, redact=False))
    assert API_KEY in kept and SESSION in kept and TOKEN in kept
    with pytest.raises(C.CollectionError):
        C.to_postman({"name": "x"})


def test_the_postman_export_carries_inherited_headers():
    exported = C.to_postman(inheritance(), redact=False)
    inner = exported["item"][0]["item"][0]["request"]["header"]
    assert {h["key"]: h["value"] for h in inner} == {"x-level": "inner", "ACCEPT": "text/plain"}


# --------------------------------------------------------------------------- #
# Merge and diff
# --------------------------------------------------------------------------- #

def changed_copy() -> C.Collection:
    other = demo()
    other.set_status("Auth/Me", "tested")
    other.add_request("Auth", R("GET", "https://{{host}}/new"), name="New")
    other.environments.add("C", {"user": "carol"})
    other.environments.get("B").set("user", "robert")
    return other


def test_merge_keep_both_adds_theirs_beside_ours():
    ours, theirs = demo(), changed_copy()
    before = C.to_json(ours, redact=False), C.to_json(theirs, redact=False)
    report = ours.merge(theirs)
    assert (C.to_json(ours, redact=False), C.to_json(theirs, redact=False)) == before
    merged = report.collection
    assert [item.name for item in merged.folder("Auth").items] == ["Login", "Me", "Me (imported)", "New"]
    assert report.added == ["Auth/Me (imported)", "Auth/New"] and report.identical == 2
    assert merged.request("Auth/Me").status == "untested"
    assert merged.request("Auth/Me (imported)").status == "tested"
    assert merged.request("Auth/Me").id != merged.request("Auth/Me (imported)").id
    assert report.reassigned_ids[0]["path"] == "Auth/Me (imported)"
    assert report.environments_added == ["C"] and not report.ok
    kinds = {(conflict["kind"], conflict["path"]) for conflict in report.conflicts}
    assert kinds == {("request", "Auth/Me"), ("environment", "B")}
    assert merged.environments.get("B")["user"] == "bob"


def test_merge_prefer_ours_and_prefer_theirs_resolve_in_place():
    ours, theirs = demo(), changed_copy()
    kept = ours.merge(theirs, strategy="prefer-ours").collection
    assert kept.request("Auth/Me").status == "untested"
    assert [item.name for item in kept.folder("Auth").items] == ["Login", "Me", "New"]
    taken = ours.merge(theirs, strategy="prefer-theirs")
    assert taken.collection.request("Auth/Me").status == "tested"
    assert [item.name for item in taken.collection.folder("Auth").items] == ["Login", "Me", "New"]
    assert taken.added == ["Auth/New"]
    assert taken.collection.environments.get("B")["user"] == "robert"
    assert ours.merge(demo()).ok


def test_merge_refuses_unknown_strategies_and_non_collections():
    with pytest.raises(C.CollectionError):
        demo().merge(demo(), strategy="overwrite-everything")
    with pytest.raises(C.CollectionError):
        demo().merge({"name": "x"})
    with pytest.raises(C.CollectionError):
        demo().diff("other")


def test_diff_pairs_by_id_and_reports_moves_additions_and_removals():
    old, new = demo(), demo()
    new.add_folder("Archive")
    new.move("Auth/Me", "Archive")
    new.rename("Archive/Me", "Profile")
    new.remove("Files")
    new.add_request("", R("GET", "https://h.example/fresh"), name="Fresh")
    diff = old.diff(new)
    assert not diff.same and diff.unchanged == 1
    assert [item["name"] for item in diff.added] == ["Fresh"]
    assert [item["name"] for item in diff.removed] == ["Files"]
    moved = diff.changed[0]
    assert moved["matched_by"] == "id" and moved["old_path"] == "Auth/Me"
    assert moved["changes"][0] == {"field": "path", "old": "Auth/Me", "new": "Archive/Profile"}
    assert old.diff(demo()).same and old.diff(demo()).to_dict()["unchanged"] == 3


# --------------------------------------------------------------------------- #
# Building from an importer result
# --------------------------------------------------------------------------- #

def test_import_result_becomes_folders_from_tags_and_names():
    result = ImportResult("postman", [
        R("GET", "https://a.example/users", name="Users / List", tags=("Users",)),
        R("GET", "https://a.example/users/1", name="Get one", tags=("Users", "extra")),
        R("GET", "https://a.example/q", name="Top / Mid / Leaf"),
        R("DELETE", "https://a.example/plain/path?x=1"),
    ])
    c = C.from_import_result(result, name="Imported", created="2026-02-02")
    assert [(entry.path, entry.kind) for entry in c.walk()] == [
        ("Users", "folder"), ("Users/List", "request"), ("Users/Get one", "request"),
        ("Top", "folder"), ("Top/Mid", "folder"), ("Top/Mid/Leaf", "request"),
        ("DELETE \\/plain\\/path", "request"),
    ]
    assert c.request("Users/Get one").tags == ("Users", "extra")
    assert c.origin == {"source": "postman", "imported": 4, "skipped": 0, "dropped_headers": 0}
    assert C.to_json(c) == C.to_json(C.from_import_result(result, name="Imported", created="2026-02-02"))


@pytest.mark.parametrize("label", PATH_LIKE)
def test_importer_names_that_read_as_paths_are_rewritten_not_followed(label):
    result = ImportResult("har", [
        R("GET", "https://a.example/x", name=label),
        R("GET", "https://a.example/y", name="inside", tags=(label,)),
    ])
    c = C.from_import_result(result, name="Imported")
    assert c.origin["imported"] == 2 and c.origin["skipped"] == 0
    for entry in c.walk():
        assert not entry.name.startswith(("/", "\\", "~", "file:"))
        assert ".." not in entry.name.replace(" .. ", " ").split("/")
        assert C.from_json(C.to_json(c)).get(entry.parts).name == entry.name


def test_a_url_with_dot_segments_gets_a_neutral_default_name():
    c = C.Collection(name="X")
    saved = c.add_request("", R("GET", "https://a.example/a/../../etc/passwd"))
    assert "../" not in saved.name and saved.name.startswith("GET")
    labelled = c.add_request("", R("GET", "https://a.example/b", name="../../secret"))
    assert labelled.name == "secret"
    assert C.from_json(C.to_json(c)).request([saved.name]).url.endswith("/etc/passwd")


def test_unusable_headers_are_dropped_and_broken_requests_skipped():
    result = ImportResult("har", [
        R("GET", "https://a.example/a", {"Ok": "1", "Bad Name": "v", "X-Split": "a\r\nb", "ok": "dup", "N": 5}),
        "not a request",
        R("BAD METHOD", "https://a.example/b"),
        R("GET", "https://a.example/c", headers=["not", "a", "mapping"], tags=7),
        R("GET", "https://a.example/d", response_status=7),
    ])
    c = C.from_import_result(result, name="Imported")
    assert c.origin == {"source": "har", "imported": 3, "skipped": 2, "dropped_headers": 3}
    assert c.requests()[0].item.request.headers == {"Ok": "1", "N": "5"}
    assert c.requests()[2].item.request.response_status is None


def test_from_import_result_takes_a_list_and_refuses_other_shapes():
    c = C.from_import_result([R("GET", "https://a.example/")], name="L")
    assert len(c.requests()) == 1 and c.origin["source"] == ""
    for bad in ("requests", {"requests": []}, 5, None, b"x"):
        with pytest.raises(C.CollectionError):
            C.from_import_result(bad, name="L")


def test_duplicate_labels_from_an_importer_are_numbered():
    result = [R("GET", "https://a.example/1", name="Same"), R("GET", "https://a.example/2", name="Same"),
              R("GET", "https://a.example/3", name="Same")]
    c = C.from_import_result(result, name="L")
    assert [entry.name for entry in c.requests()] == ["Same", "Same (2)", "Same (3)"]


# --------------------------------------------------------------------------- #
# Performance guards
# --------------------------------------------------------------------------- #

def hostile_megabyte() -> str:
    """About 1 MB of valid but adversarial document text."""
    body = ('"password":"' + '\\"' * 40 + '{{' * 30 + "}}" + "=&" * 20) * 140
    url = "https://h.example/?" + "&".join(f"token{i}={'%41' * 4}" for i in range(400))
    c = C.Collection(name="Hostile")
    c.environments.add("A", {f"secret_{i}": f"{i:03d}-" + "s" * 12 for i in range(300)})
    c.root.variables.set("loop", "{{loop}}" * 500)
    for folder in range(8):
        c.add_folder(f"F{folder}", variables={f"token_{i}": "{{loop}}" for i in range(200)})
        for index in range(4):
            c.add_request(f"F{folder}", R("POST", url, {"Cookie": "a=b; " * 200}, body + str(index)),
                          name=f"r{index}", notes="{{" * 500,
                          last_result={"rows": [[index] * 20 for _ in range(50)]})
    return C.to_json(c, redact=False)


def test_performance_guard_one_megabyte_of_hostile_document():
    text = hostile_megabyte()
    assert 900_000 < len(text) < 3_000_000

    def work():
        loaded = C.from_json(text)
        C.to_json(loaded)
        loaded.plan_run("", "A", scope=scope_for("h.example")).to_dict()
        loaded.diff(loaded).to_dict()

    assert best_of_two(work) < 2.0


@pytest.mark.parametrize("make", [
    lambda: "[" * 1_000_000,
    lambda: '{"a":' * 200_000,
    lambda: '{"schema": "' + "\\" * 999_999 + '"}',
    lambda: '{"k": "' + "{{" * 500_000 + '"}',
    lambda: json.dumps(minimal_document(name="n" * 1_000_000)),
    lambda: json.dumps(minimal_document(future=[[0] * 100] * 3000)),
    lambda: '{"schema":"raven.reqlab.collection","version":"1.0","collection":{"name":"x","root":'
            + '{"type":"folder","name":"","items":[' * 50_000,
])
def test_performance_guard_one_megabyte_of_text_that_must_be_refused(make):
    text = make()

    def work():
        with pytest.raises(C.SchemaError):
            C.from_json(text)

    assert best_of_two(work) < 2.0
