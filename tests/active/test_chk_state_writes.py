"""state_writes: an in-memory object API with switchable binding rules, and JSON merge servers."""
import json
import secrets
import shutil
import subprocess

import pytest

from raven.active.checks.state_writes import JsonPrototypePollution, MassAssignment, matching_object
from raven.active.http import Req

from .lab import Lab, run_check

JSON = {"Content-Type": "application/json"}
ALLOW = ("safe", "state_changing")


def reply(doc, status=200):
    return status, JSON, json.dumps(doc)


class Store:
    """``/me`` with GET and a write whose binding is ``mode``: all | allow | drop | echo | strict | strict_ro."""

    def __init__(self, mode, extra=None):
        self.mode, self.writes = mode, []
        self.obj = {"id": 7, "name": "alice", "role": "user", "is_staff": False, "balance": 5, **(extra or {})}
        self.start = dict(self.obj)

    def __call__(self, r):
        if r.method == "GET":
            return reply({"data": self.obj, "ts": secrets.token_hex(8)})
        body = r.json
        self.writes.append(body)
        known = {"name"} | ({"role", "is_staff"} if self.mode == "strict_role" else set())
        unknown = set(body) - known
        if self.mode.startswith("strict") and unknown:
            return reply({"error": f"unknown property {sorted(unknown)[0]}"}, 422)
        if self.mode == "all":
            self.obj = {**(self.obj if r.method != "PUT" else {**self.start}), **body}
            self.obj = {k: v for k, v in self.obj.items() if v is not None}
        else:
            self.obj["name"] = body["name"]
        return reply({**self.obj, **(body if self.mode == "echo" else {})})


def run(check, route, *, method="PUT", body=None, path="/me", allow=ALLOW):
    lab = Lab({"/me": route})
    with lab.session(allow=allow) as s:
        found = run_check(s, check(), Req(lab.url(path), method, JSON, json.dumps(body or {"name": "alice"})))
    return found, lab


@pytest.mark.parametrize("method", ["PUT", "PATCH", "POST"])
def test_unfiltered_binding_is_found_and_cleaned_up(method):
    store = Store("all")
    (f,), lab = run(MassAssignment, store, method=method)
    assert (f.check_id, f.confidence, f.severity) == ("massassign.reflected", "firm", "medium")
    assert set(f.detail["privileged_fields"]) == {"role", "is_staff", "balance"}
    assert f.detail["left_on_object"] == [] and f.detail["changed_fields"] == []
    assert store.obj == store.start and len(lab.hits) <= 2 + 7
    assert not any({"role", "is_staff", "balance"} & set(w) for w in store.writes)


def test_created_objects_are_followed_by_location():
    objects = {}

    def users(r):
        oid = str(len(objects) + 1)
        objects[oid] = {"id": oid, "role": "user", **r.json}
        return 201, {**JSON, "Location": f"/users/{oid}"}, "{}"
    lab = Lab({"/users": users, "/users/*": lambda r: reply(objects[r.path.rsplit("/", 1)[1]])})
    with lab.session(allow=ALLOW) as s:
        f, = run_check(s, MassAssignment(), Req(lab.url("/users"), "POST", JSON, '{"name":"x"}'))
    assert len(f.detail["left_on_object"]) == 2 and len(objects) == 4


def test_strict_schema_that_lists_role_is_tentative_and_keeps_the_value():
    store = Store("strict_role")
    (f,), lab = run(MassAssignment, store)
    assert (f.confidence, f.detail["accepted_field"]) == ("tentative", "role")
    assert all(w.get("role", "user") == "user" for w in store.writes)
    assert store.obj == store.start and len(lab.hits) <= 2 + 7


@pytest.mark.parametrize("mode", ["drop", "echo", "strict"])
def test_safe_binding_is_quiet(mode):
    store = Store(mode)
    found, lab = run(MassAssignment, store)
    assert found == [] and store.obj == store.start and len(lab.hits) <= 2 + 7
    assert not any("balance" in w for w in store.writes)


def test_wrapped_body_gets_the_property_inside_the_wrapper():
    obj = {"name": "a", "owner_id": 3}

    def route(r):
        if r.method != "GET":
            assert set(r.json) == {"user"}
            obj.update(r.json["user"])
        return reply({"user": {k: v for k, v in obj.items() if v is not None}})
    (f,), _ = run(MassAssignment, route, method="PATCH", body={"user": {"name": "a"}})
    assert f.detail["privileged_fields"] == {"owner_id": "ownership"}


@pytest.mark.parametrize("route", [
    lambda r: reply({"name": "alice", "bio": "x"}),                           # nothing privileged
    lambda r: reply([{"name": "alice", "role": "user"}]) if r.method == "GET" else reply({}),   # a list
    lambda r: (200, {"Content-Type": "text/html"}, f"<p>{r.body}</p>"),
    lambda r: reply({"e": 1}, 500),
])
def test_nothing_to_test_sends_no_extra_write(route):
    found, lab = run(MassAssignment, route)
    assert found == [] and sum(h.method != "GET" for h in lab.hits) == 2


@pytest.mark.parametrize("check", [MassAssignment, JsonPrototypePollution])
def test_needs_opt_in_and_a_json_write(check):
    assert check.info.risk == "state_changing"
    _, lab = run(check, Store("all"), allow=("safe",))
    assert len(lab.hits) == 2
    for method, body in (("DELETE", {"name": "x"}), ("GET", {"name": "x"}), ("POST", [1])):
        found, lab = run(check, Store("drop") if body != [1] else lambda r: reply({}), method=method, body=body)
        assert found == [] and len(lab.hits) == 2


def test_matching_object_picks_the_closest():
    doc = {"meta": {"name": 1}, "data": {"user": {"name": 1, "mail": 2, "role": 3}}}
    assert matching_object(doc, {"name", "mail"}) == doc["data"]["user"]
    assert matching_object([1], {"name"}) == matching_object(None, {"a"}) == {}


# ── prototype pollution ──────────────────────────────────────────────────────

V8 = "TypeError: Cannot assign to read only property 'prototype' of function 'function Object() { [native code] }'"


def walks_into_object(body):
    c = body.get("constructor")
    return isinstance(c, dict) and "prototype" in c and not isinstance(c["prototype"], dict)


def merge_server(text, where=lambda b: b):
    return lambda r: (500, {"Content-Type": "text/html"}, text) if walks_into_object(where(r.json)) else reply({"ok": 1})


@pytest.mark.parametrize("text,confidence", [(V8, "confirmed"), ("Internal Server Error", "firm")])
def test_merge_into_object_is_found(text, confidence):
    (f,), lab = run(JsonPrototypePollution, merge_server(text), method="POST")
    assert (f.check_id, f.confidence, f.param) == ("sspp.json", confidence, "constructor.prototype")
    assert len(lab.hits) == 2 + 4 and not any("__proto__" in h.body for h in lab.hits)


def test_merge_inside_a_wrapper():
    route = merge_server(V8, lambda b: b["user"])
    (f,), lab = run(JsonPrototypePollution, route, method="PATCH", body={"user": {"name": "a"}})
    assert f.param == "user.constructor.prototype" and len(lab.hits) <= 2 + 7


@pytest.mark.parametrize("route", [
    lambda r: reply({"ok": 1}),
    lambda r: reply(r.json),                                                                   # echoes the body
    lambda r: reply({"ok": 1}, 400 if "constructor" in r.body else 200),                       # refuses the name
    lambda r: reply({"ok": 1}, 500 if '"prototype"' in r.body else 200),                       # crashes on the name
    lambda r: reply({"ok": 1}, 500 if "prototype" in r.json.get("constructor", {}) else 200),  # filter on the path
    lambda r: reply({"ok": 1}, 500 if set(r.json) - {"name"} else 200),                        # unknown key crashes
    lambda r: reply({"ok": 1}, 500 if any(isinstance(v, dict) and any(isinstance(x, str) for x in v.values())
                                          for v in r.json.values()) else 200),                 # type problem
    lambda r: reply({"ok": 1}, 502 if walks_into_object(r.json) else 200),                     # gateway: stop
])
def test_servers_without_the_merge_are_quiet(route):
    found, lab = run(JsonPrototypePollution, route, method="POST")
    assert found == [] and len(lab.hits) <= 2 + 4


NODE = shutil.which("node")
SERVER = """'use strict';
const before = JSON.stringify([Object, Object.prototype].map(o => Reflect.ownKeys(o).map(String)));
const isObject = x => x !== null && typeof x === 'object';
function deep(t, s) { for (const k in s) { if (isObject(s[k])) { if (!t[k]) t[k] = {}; deep(t[k], s[k]); } else t[k] = s[k]; } return t; }
function guarded(t, s) { for (const k of Object.keys(s)) { if (['__proto__', 'constructor', 'prototype'].includes(k)) continue;
  if (isObject(s[k])) t[k] = guarded(t[k] || {}, s[k]); else t[k] = s[k]; } return t; }
const how = { deep, guarded, assign: Object.assign, spread: (t, s) => ({ ...t, ...s }) }[process.argv[1]];
let status = 200, text;
try { text = JSON.stringify(how({ name: '' }, JSON.parse(process.argv[2]))); } catch (e) { status = 500; text = String(e); }
const clean = before === JSON.stringify([Object, Object.prototype].map(o => Reflect.ownKeys(o).map(String)));
console.log(JSON.stringify([status, text, clean]));
"""


@pytest.mark.skipif(not NODE, reason="node is not installed")
@pytest.mark.parametrize("merge,hit", [("deep", True), ("guarded", False), ("assign", False), ("spread", False)])
def test_real_javascript_merges_are_told_apart_and_left_clean(merge, hit):
    def route(r):
        out = subprocess.run([NODE, "-e", SERVER, merge, r.body], capture_output=True, text=True, timeout=10, check=True)
        status, text, clean = json.loads(out.stdout)
        assert clean, "the probe changed a shared prototype"
        return status, JSON, text
    found, _ = run(JsonPrototypePollution, route, method="POST")
    assert [f.confidence for f in found] == (["confirmed"] if hit else [])


def test_created_objects_are_followed_by_id():
    """The usual API: 201 with the new id in the body and no Location header."""
    objects = {}

    def users(r):
        oid = len(objects) + 1
        objects[oid] = {"id": oid, "role": "user", **r.json}
        return reply({"data": {"id": oid}}, 201)
    lab = Lab({"/users": users, "/users/*": lambda r: reply(objects[int(r.path.rsplit("/", 1)[1])])})
    with lab.session(allow=ALLOW) as s:
        f, = run_check(s, MassAssignment(), Req(lab.url("/users"), "POST", JSON, '{"name":"x"}'))
    assert f.confidence == "firm" and len(objects) == 4 and len(f.detail["left_on_object"]) == 2


def test_object_is_not_read_back_without_tls():
    """A Location that drops https would send the session in clear."""
    asked = []

    def send(d):
        asked.append((d["method"], d["url"]))
        return {"ok": True, "status": 200, "headers": {"Location": "http://app.test/users/1"}, "body": '{"name":"x","role":"user"}'}
    from raven.active.http import Client
    from raven.active.session import Session
    s = Session(Client(send, allows_url=lambda u: True, rate=1e6, headers={"Cookie": "session=abc"}), None, allow_risk=ALLOW)
    run_check(s, MassAssignment(), Req("https://app.test/users", "POST", JSON, '{"name":"x"}'))
    assert len(asked) > 2 and all(u.startswith("https:") for _, u in asked)
