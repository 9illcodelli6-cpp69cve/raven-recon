"""state_writes: an in-memory object API with switchable binding rules, and JSON merge servers."""
import json
import re
import secrets
import shutil
import subprocess

import pytest

from raven.active.checks.state_writes import JsonPrototypePollution, MassAssignment, matching_object, shown_fields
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


def test_strict_schema_that_lists_role_but_ignores_it_is_tentative():
    store = Store("strict_role")
    (f,), lab = run(MassAssignment, store)
    assert (f.confidence, f.detail["accepted_field"]) == ("tentative", "role")
    assert all(re.fullmatch(r"user(?:-rv[0-9a-f]{6})?", w.get("role", "user")) for w in store.writes)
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


# ── fields that are known to the server but not offered ──────────────────────

class Known(Store):
    """Drops unknown names and binds the columns it knows, as typed models do. ``how``: see the tests."""

    def __init__(self, how="bind", extra=None):
        super().__init__("known", extra)
        self.how, self.reads = how, 0

    def __call__(self, r):
        if r.method == "GET":
            self.reads += 1
            if self.how == "locks out" and self.obj["role"] != "user":
                return reply({"error": "no access"}, 403)
            return reply({**self.obj, **({"group": secrets.token_hex(3)} if self.how == "volatile" else {})})
        self.writes.append(r.json)
        for k, v in r.json.items():
            if k == "name" or k in self.obj and k != "id" and self.how != "fixed" and not (self.how == "once" and len(self.writes) > 4):
                self.obj[k] = ("guest" if k == "role" and v != "user" else v) if self.how == "maps" else v
        return reply({"ok": True})


def test_known_field_is_proven_and_put_back():
    store = Known()
    (f,), lab = run(MassAssignment, store)
    assert (f.confidence, f.param, f.detail["restored"]) == ("confirmed", "role", True)
    assert store.obj == store.start and len(lab.hits) <= 2 + 12 and sum(h.method != "GET" for h in lab.hits) <= 2 + 6
    assert '"user" before and was written back' in f.evidence and f.detail["changed"]["from"] == "user"
    sent = [w["role"] for w in store.writes if "role" in w]
    assert len(sent) == 3 and sent[-1] == "user" and all(re.fullmatch(r"user-rv[0-9a-f]{6}", v) for v in sent[:-1])
    assert not any({"balance", "is_staff"} & set(w) for w in store.writes) and "balance" in f.detail["not_tested"][1]


def test_flag_is_only_written_differently():
    """An administrator's own role is left alone; a flag gets the value it has, as a number."""
    store = Known(extra={"role": "admin"})
    (f,), _ = run(MassAssignment, store)
    assert (f.param, f.confidence, f.detail["restored"]) == ("is_staff", "confirmed", True) and store.obj == store.start
    assert [w["is_staff"] for w in store.writes if "is_staff" in w] == [0, False, False] and not any("role" in w for w in store.writes)


@pytest.mark.parametrize("how,confidence", [("maps", "firm"), ("locks out", "firm")])
def test_field_that_takes_effect_without_showing_our_value(how, confidence):
    store = Known(how)
    (f,), _ = run(MassAssignment, store)
    assert (f.confidence, f.detail["restored"]) == (confidence, True) and store.obj == store.start


@pytest.mark.parametrize("how", ["fixed", "volatile"])
def test_fixed_and_changing_fields_are_quiet(how):
    store = Known(how, {} if how == "fixed" else {"role": "admin", "is_staff": None})
    found, lab = run(MassAssignment, store)
    assert found == [] and store.obj == store.start and len(lab.hits) <= 2 + 7


def test_what_could_not_be_restored_is_said():
    store = Known("once")                                        # takes one change, then ignores the field
    (f,), _ = run(MassAssignment, store)
    assert f.detail["restored"] is False and "NOT RESTORED" in f.description and "-rv" in f.detail["changed"]["now"]


def test_strict_schema_that_binds_the_field():
    store = Store("strict_role")

    def route(r):
        out = store(r)
        if r.method != "GET" and out[0] == 200:
            store.obj.update(r.json)
        return out
    (f,), _ = run(MassAssignment, route)
    assert (f.confidence, f.param, f.detail["restored"]) == ("confirmed", "role", True) and store.obj == store.start


def test_stop_in_the_middle_tells_what_was_changed():
    from raven.active.engine import ScanOptions, Scanner
    store = Known()
    lab = Lab({"/me": store})
    req = Req(lab.url("/me"), "PUT", JSON, '{"name":"alice"}')
    with lab.session(allow=ALLOW, budget=13) as s:
        report = Scanner(s, ScanOptions(checks=("massassign.reflected",), passive=False)).run([req])
    assert report.findings == [] and store.obj == store.start and any("too few requests" in n for n in report.skipped)
    lab = Lab({"/me": store})
    req = Req(lab.url("/me"), "PUT", JSON, '{"name":"alice"}')
    with lab.session(allow=ALLOW) as s:
        normal, seen = store.__call__, []

        def stopping(r):
            if r.method != "GET" and "role" in r.json:
                s.client.stop.set()
            return normal(r)
        lab.routes["/me"] = stopping
        report = Scanner(s, ScanOptions(checks=("massassign.reflected",), passive=False)).run([req])
    f, = report.findings
    assert report.stopped and f.confidence == "tentative" and f.detail["restored"] is False and "by hand" in f.description


def test_two_requests_on_one_object_do_not_take_over_each_others_value():
    from raven.active.engine import ScanOptions, Scanner
    store = Known()
    lab = Lab({"/me": store, "/me2": store})
    reqs = [Req(lab.url(p), m, JSON, '{"name":"alice"}') for p in ("/me", "/me2") for m in ("PUT", "PATCH", "POST")]
    with lab.session(allow=ALLOW) as s:
        report = Scanner(s, ScanOptions(checks=("massassign.reflected",), passive=False, workers=6)).run(reqs)
    assert len(report.findings) >= 2 and all(f.detail["restored"] for f in report.findings) and store.obj == store.start


# ── forms ────────────────────────────────────────────────────────────────────

FORM = {"Content-Type": "application/x-www-form-urlencoded"}
SHOWS = {
    "text": lambda role: f"<p>ann@x.test, role: {role}</p>",
    "table": lambda role: f"<table><tr><th>Role</th><td>{role}</td></tr></table>",
    "capitals": lambda role: f"<dt>Account type</dt><dd>{role.title()}</dd>",
    "disabled control": lambda role: f'<input name=role value="{role}" disabled><script>var role: x</script>',
    "select": lambda role: f'<select name=role><option value=x>x<option value="{role}" selected>y</select>',
}


def profile(shows, binds, flash=False):
    user, said = {"name": "ann", "role": "customer", "account_type": "customer"}, []

    def route(r):
        if r.method == "POST":
            for k, v in r.form.items():
                if k in user and (binds or k == "name"):
                    user[k] = v.lower()
            if flash:
                said.append(" ".join(f"{k}: {v}" for k, v in r.form.items()))
            return 302, {"Location": "/account"}, ""
        return 200, {"Content-Type": "text/html"}, "<h1>Account</h1>" + SHOWS[shows](
            user["account_type" if shows == "capitals" else "role"]) + "".join(f"<p>{said.pop()}</p>" for _ in said[:1])
    return user, route


def form_scan(route, body="name=ann&csrf=abc"):
    lab = Lab({"/account": route})
    with lab.session(allow=ALLOW) as s:
        return run_check(s, MassAssignment(), Req(lab.url("/account"), "POST", FORM, body)), lab


@pytest.mark.parametrize("shows", SHOWS)
def test_form_binds_a_field_the_page_shows(shows):
    user, route = profile(shows, True)
    before = dict(user)
    (f,), lab = form_scan(route)
    assert (f.confidence, f.detail["restored"], f.point) == ("confirmed", True, "form") and user == before
    assert f.param == ("account_type" if shows == "capitals" else "role") and len(lab.hits) <= 2 + 12
    user, route = profile(shows, False)
    assert form_scan(route)[0] == [] and user == before


def test_form_with_a_page_that_repeats_what_was_sent():
    assert form_scan(profile("text", False, flash=True)[1])[0] == []


def test_forms_that_offer_the_field_or_pay_are_left_alone():
    _, route = profile("text", True)
    assert form_scan(route, "name=ann&role=customer")[0] == []
    lab = Lab({"/checkout": route, "/account": route})
    with lab.session(allow=ALLOW) as s:
        assert run_check(s, MassAssignment(), Req(lab.url("/checkout"), "POST", FORM, "name=ann")) == [] and len(lab.hits) == 2
    found, lab = None, Lab({"/account": route})
    with lab.session(allow=("safe",)) as s:
        assert run_check(s, MassAssignment(), Req(lab.url("/account"), "POST", FORM, "name=ann")) == [] and len(lab.hits) == 2


def test_shown_fields():
    page = '<p>Role: admin</p><p>Role: user</p><i>Plan: free, tier: gold</i><textarea name=role>x</textarea><style>group: a</style>'
    assert shown_fields(page) == {"plan": "free", "tier": "gold"}                 # two roles: a list of other people
    assert shown_fields("<p>The role: of a lifetime. My group:</p><b>see below for more</b>") == {"role": "of"}
