import itertools
import json
import sqlite3

import pytest

from raven.active.http import Req
from raven.active.session import coerce_params
from raven.active.tools import apitest
from raven.active.tools.apitest import Api, flatten, negative_cases, run_api_tests, sample, undocumented, validate

from .lab import Lab

JSON = {"Content-Type": "application/json"}
AUTH = {"Authorization": "Bearer good-token-1234"}
USER = {"type": "object", "required": ["id", "name"], "properties": {
    "id": {"type": "integer"}, "name": {"type": "string", "minLength": 2, "maxLength": 20},
    "role": {"type": "string", "enum": ["user", "editor"]}}}


def js(status, doc, **headers):
    return status, {**JSON, **headers}, json.dumps(doc)


def spec(paths, security=True, **extra):
    return json.dumps({
        "openapi": "3.0.3", "info": {"title": "Lab", "version": "1"}, "paths": paths,
        "components": {"schemas": {"User": USER}, "securitySchemes": {"b": {"type": "http", "scheme": "bearer"}}},
        **({"security": [{"b": []}]} if security else {}), **extra})


def ok(schema=None, *codes):
    out = {"200": {"description": "ok", **({"content": {"application/json": {"schema": schema}}} if schema else {})}}
    return {**out, **{c: {"description": c} for c in codes}}


REF = {"$ref": "#/components/schemas/User"}
ID = {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}
ONE = {"/users/{id}": {"get": {"parameters": [ID], "responses": ok(REF, "400", "401", "404")}}}
LIST = {"/users": {"get": {"parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": 50}}],
                           "responses": ok({"type": "array", "items": REF}, "400", "401")}}}
ALICE = {"id": 41, "name": "alice", "role": "user"}


def signed_in(r):
    return r.headers.get("authorization") == AUTH["Authorization"]


def test(lab, document, headers=AUTH, allow=("safe",), **kw):
    with lab.session(headers=headers, allow=allow) as s:
        rep = run_api_tests(s, document, base_url=lab.base, **kw)
    assert rep.data["coverage"]["requests"] == len(lab.hits)
    json.dumps(rep.data)
    return rep


test.__test__ = False


def ids(rep):
    return sorted(f.check_id for f in rep.findings)


def row(rep, label):
    return next(r for r in rep.data["operations"] if r["operation"] == label)


# ── authorization ────────────────────────────────────────────────────────────

def users_lab(check, body=lambda: ALICE):
    def one(r):
        if check and not signed_in(r):
            return js(401, {"error": "login"})
        return js(200, body()) if r.path.endswith("/41") else js(404, {"error": "none"})

    def many(r):
        if check and not signed_in(r):
            return js(401, {"error": "login"})
        limit = r.query.get("limit", "1")
        return js(200, [body()]) if limit.isdigit() and 1 <= int(limit) <= 50 else js(400, {"error": "limit"})
    return Lab({"/users": many, "/users/*": one})


def test_auth_not_enforced_confirmed_and_real_ids_used():
    rep = test(users_lab(False), spec({**LIST, **ONE}))
    assert ids(rep) == ["api.auth_not_enforced"]                     # nothing personal: one question for the whole API
    f = rep.findings[0]
    assert f.confidence == "firm" and f.severity == "low" and f.param == "GET /users" and f.detail["same_for"] == ["GET /users/{id}"]
    assert "The same holds for 1 more: GET /users/{id}." in f.evidence and f.detail["credential_ignored"] and "good-token" not in json.dumps(f.to_dict())
    assert {r.url.rsplit("/", 1)[1] for r in rep.seeds} == {"41", "users?limit=1"}
    assert all(not r.header("authorization") for r in rep.seeds)


def test_personal_data_raises_severity():
    who = {"id": 41, "name": "alice", "email": "alice@corp-mail.net"}
    schema = {"type": "object", "properties": {"id": {"type": "integer"}, "name": {"type": "string"}, "email": {"type": "string"}}}
    doc = spec({"/me": {"get": {"responses": ok(schema)}}})
    rep = test(Lab({"/me": lambda r: js(200, who)}), doc)
    assert [(f.check_id, f.severity) for f in rep.findings] == [("api.auth_not_enforced", "medium")]      # contact data; bank or identity data is high
    assert "alice@" not in rep.findings[0].evidence


def test_each_read_of_personal_data_is_its_own_finding():
    who = {"id": 41, "name": "alice", "email": "alice@corp-mail.net"}
    paths = {f"/{p}": {"get": {"responses": ok()}} for p in ("me", "owner", "news", "pages", "opening")}
    lab = Lab({p: (lambda r: js(200, who)) if p in ("/me", "/owner") else (lambda r: js(200, {"title": f"about {r.path}"})) for p in paths})
    rep = test(lab, spec(paths))
    assert sorted((f.param, f.severity, f.confidence) for f in rep.findings)[:2] == [("GET /me", "medium", "confirmed"), ("GET /news", "low", "firm")]
    assert len(rep.findings) == 3 and next(f for f in rep.findings if f.param == "GET /news").detail["same_for"] == ["GET /pages", "GET /opening"]


@pytest.mark.parametrize("checked,says", [(True, ""), (False, "a wrong one of the same shape"), ("unless missing", "without it, the request")])
def test_a_signed_address_needs_no_session(checked, says):
    sig = {"name": "sig", "in": "query", "required": True, "schema": {"type": "string"}, "example": "a81f09c2d47e"}
    paths = {"/invoices/pdf": {"get": {"parameters": [sig], "responses": ok()}}, "/about": {"get": {"responses": ok()}}}
    lab = Lab({"/invoices/pdf": lambda r: js(403, {"error": "signature"}) if checked and r.query.get("sig", "" if checked is True else "a81f09c2d47e") != "a81f09c2d47e" else js(200, {"total": 7200, "no": "INV-77"}),
               "/about": lambda r: js(200, {"title": "about us"})})
    rep = test(lab, spec(paths))
    assert sorted((f.param, f.severity, f.confidence) for f in rep.findings if f.severity != "info") == [("GET /about", "low", "firm")] + (
        [("GET /invoices/pdf", "medium", "confirmed")] if says else [])
    assert all(says in f.evidence for f in rep.findings if f.param == "GET /invoices/pdf")
    assert row(rep, "GET /invoices/pdf")["auth"] == ("enforced by the secret in the address" if not says else "not enforced")


def test_auth_enforced_is_silent_and_cheap():
    lab = users_lab(True)
    rep = test(lab, spec({**LIST, **ONE}))
    assert rep.findings == [] and row(rep, "GET /users/{id}")["auth"] == "enforced"
    assert len(lab.hits) <= 20


@pytest.mark.parametrize("answer", [
    lambda r: js(200, {"status": "ok", "version": "1.2"}),                         # nothing but a status
    lambda r: js(200, {"items": [], "total": 0, "page": 1}),                       # empty list
    lambda r: js(200, {"error": "unauthorized"}),                                  # error in a 200
    lambda r: js(200, {"hello": r.headers.get("authorization", "anonymous")}),     # different content
    lambda r: (200, {"Content-Type": "text/html"}, "<html><h1>Sign in</h1></html>"),
])
def test_auth_safe_twins(answer):
    rep = test(Lab({"/x": answer}), spec({"/x": {"get": {"responses": ok()}}}))
    assert ids(rep) == []


def test_auth_catch_all_and_random_pages_are_not_findings():
    doc = spec({"/x": {"get": {"responses": ok()}}})
    same = lambda r: js(200, {"app": "portal", "theme": "dark"})
    assert ids(test(Lab({}, fallback=same), doc)) == []
    n = itertools.count()
    noisy = lambda r: js(200, {"quote": f"word{next(n)}"})
    assert ids(test(Lab({"/x": noisy}), doc)) == []


def test_public_operation_and_missing_credentials():
    open_op = spec({"/x": {"get": {"security": [], "responses": ok()}}})
    assert ids(test(Lab({"/x": lambda r: js(200, ALICE)}), open_op)) == []
    rep = test(users_lab(False), spec({**LIST, **ONE}), headers=None)
    assert {f.confidence for f in rep.findings} == {"tentative"} and any("no credentials" in x for x in rep.lines)


def test_cached_answer_is_only_tentative_and_identity_is_used():
    doc = spec({"/x": {"get": {"responses": ok()}}})
    rep = test(Lab({"/x": lambda r: js(200, ALICE, **{"X-Cache": "HIT from edge"})}), doc)
    assert [f.confidence for f in rep.findings] == ["tentative"]
    lab = users_lab(True)
    with lab.session(identities={"a": AUTH}, headers={"X-Program": "me"}) as s:
        rep = run_api_tests(s, spec({**LIST, **ONE}), base_url=lab.base)
    assert row(rep, "GET /users/{id}")["valid_status"] == 200
    assert all(h.headers.get("x-program") == "me" for h in lab.hits), "program header also on anonymous requests"


# ── server errors ────────────────────────────────────────────────────────────

SEARCH = spec({"/search": {"get": {"parameters": [
    {"name": "page", "in": "query", "schema": {"type": "integer"}},
    {"name": "q", "in": "query", "schema": {"type": "string", "example": "shoes"}}],
    "responses": ok()}}}, security=False)


def search(r, leak=True, fixed=False):
    page = r.query.get("page", "1")
    if fixed and not (page.isdigit() and len(page) < 9):
        return js(400, {"error": "page"})
    db = sqlite3.connect(":memory:")
    db.execute("create table t(a)")
    try:
        db.execute(f"select a from t limit {page}").fetchall()
    except (sqlite3.Error, OverflowError) as exc:
        import traceback
        return 500, {"Content-Type": "text/plain"}, traceback.format_exc() if leak else "Internal Server Error"
    return js(200, {"rows": []})


def test_server_error_with_leak_is_minimised_and_confirmed():
    lab = Lab({"/search": search})
    rep = test(lab, SEARCH)
    (f,) = rep.findings
    assert (f.check_id, f.severity, f.confidence) == ("api.server_error", "medium", "confirmed")
    assert f.request.url.endswith("/search?page=rv"), "q is not needed to reproduce"
    assert f.detail["leaks"] and f.steps[0].url.endswith("?page=1") and len(lab.hits) <= 20


def test_server_error_without_leak_is_low_and_fixed_is_silent():
    rep = test(Lab({"/search": lambda r: search(r, leak=False)}), SEARCH)
    assert [(f.check_id, f.severity) for f in rep.findings] == [("api.server_error", "low")]
    assert test(Lab({"/search": lambda r: search(r, fixed=True)}), SEARCH).findings == []


def test_always_failing_flaky_and_overloaded_servers_are_silent():
    lab = Lab({"/search": lambda r: (500, {}, "Traceback (most recent call last)")})
    rep = test(lab, SEARCH)
    assert rep.findings == [] and "HTTP 500" in row(rep, "GET /search")["reason"] and len(lab.hits) <= 3
    n = itertools.count()
    flaky = lambda r: (500, {}, "oops") if next(n) % 2 else js(200, {"rows": []})
    assert test(Lab({"/search": flaky}), SEARCH).findings == []
    once = itertools.count()
    rep = test(Lab({"/search": lambda r: (500, {}, "x") if next(once) == 2 else js(200, {})}), SEARCH)
    assert row(rep, "GET /search")["server_errors"] and "api.server_error" not in ids(rep)


# ── responses and validation ─────────────────────────────────────────────────

def test_sensitive_undocumented_property():
    full = {**ALICE, "passwordHash": "$2b$12$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ01234", "theme": "dark"}
    rep = test(users_lab(True, lambda: full), spec(ONE | LIST))
    assert ids(rep) == ["api.schema_mismatch"] * 2
    f = rep.findings[0]
    assert f.severity == "high" and f.confidence == "firm" and "passwordHash" in f.evidence
    assert "$2b$" not in json.dumps([x.to_dict() for x in rep.findings]) + json.dumps(rep.data) and "theme" not in f.evidence
    assert "$.theme" in row(rep, "GET /users/{id}")["undocumented_properties"]


@pytest.mark.parametrize("extra", [
    {"theme": "dark", "count": 3}, {"password": None}, {"password": "********"}, {"hasPassword": True},
    {"csrfToken": "abcdefabcdefabcdef"}, {"nextPageToken": "abcdefabcdefabcdef"}])
def test_harmless_extras_are_data_only(extra):
    rep = test(users_lab(True, lambda: {**ALICE, **extra}), spec(ONE | LIST))
    assert rep.findings == [] and row(rep, "GET /users/{id}")["undocumented_properties"]


def test_validation_bypass_is_one_info_finding_and_undeclared_status_is_data():
    doc = spec({"/p": {"get": {"parameters": [{"name": "size", "in": "query", "required": True,
                                               "schema": {"type": "string", "enum": ["s", "m"]}}], "responses": ok()}}}, security=False)
    rep = test(Lab({"/p": lambda r: js(200, {"price": 7})}), doc)
    assert [(f.check_id, f.severity) for f in rep.findings] == [("api.validation_bypass", "info")]
    assert set(rep.data["validation_bypass"]["GET /p"]) == {"missing required: query size", "invalid enum: query size"}
    strict = lambda r: js(200, {"price": 7}) if r.query.get("size") in ("s", "m") else js(422, {"error": "size"})
    rep = test(Lab({"/p": strict}), doc)
    assert rep.findings == [] and row(rep, "GET /p")["undeclared_response"] == [422]


# ── undocumented methods ─────────────────────────────────────────────────────

REPORTS = spec({"/reports": {"post": {"responses": ok()}}}, security=False)


def test_undocumented_get():
    def reports(r):
        if r.method == "OPTIONS":
            return 204, {"Allow": "GET, POST, DELETE, OPTIONS"}, ""
        return js(200, [{"id": 5, "title": "Q3"}])
    lab = Lab({"/reports": reports})
    rep = test(lab, REPORTS)
    assert [(f.check_id, f.confidence) for f in rep.findings] == [("api.undocumented_method", "confirmed")]
    assert row(rep, "POST /reports")["allow_undocumented"] == ["DELETE", "GET"]
    assert {h.method for h in lab.hits} <= {"GET", "OPTIONS"}


@pytest.mark.parametrize("handler,fallback", [
    (lambda r: js(405, {"error": "method"}), None),
    (lambda r: js(200, {"error": "use POST"}), None),
    (lambda r: js(200, {"app": "portal"}), lambda r: js(200, {"app": "portal"}))])
def test_undocumented_get_safe_twins(handler, fallback):
    assert test(Lab({"/reports": handler}, fallback), REPORTS).findings == []


def test_path_covered_by_another_get_template_is_not_probed():
    doc = spec({"/users/search": {"post": {"responses": ok()}}, **ONE}, security=False)
    lab = users_lab(False)
    assert "api.undocumented_method" not in ids(test(lab, doc))
    assert not any(h.method == "GET" and h.path == "/users/search" for h in lab.hits)


# ── writes ───────────────────────────────────────────────────────────────────

BODY = {"required": True, "content": {"application/json": {"schema": {
    "type": "object", "required": ["name"], "additionalProperties": False,
    "properties": {"id": {"type": "integer", "readOnly": True}, "name": USER["properties"]["name"],
                   "role": USER["properties"]["role"]}}}}}
CRUD = spec({
    "/users": {**LIST["/users"], "post": {"requestBody": BODY, "responses": {"201": {"description": "made"}, "400": {"description": "bad"}}}},
    "/users/{id}": {**ONE["/users/{id}"],
                    "put": {"parameters": [ID], "requestBody": BODY, "responses": ok(None, "400")},
                    "delete": {"parameters": [ID], "responses": {"204": {"description": "gone"}}}},
    "/teams/{id}": {"delete": {"parameters": [ID], "responses": {"204": {"description": "gone"}}}},
    "/users/{id}/disable": {"post": {"operationId": "disableUser", "parameters": [ID], "responses": ok()}}})


class Crud:
    def __init__(self, create_id=None):
        self.users, self.touched, self.create_id = {41: dict(ALICE)}, [], create_id

    def lab(self):
        return Lab({"/users": self.all, "/users/*": self.one, "/teams/*": lambda r: js(204, {})})

    def body(self, r):
        doc = r.json
        good = (isinstance(doc, dict) and "json" in r.headers.get("content-type", "") and isinstance(doc.get("name"), str)
                and 2 <= len(doc["name"]) <= 20 and doc.get("role", "user") in ("user", "editor") and not set(doc) - {"name", "role"})
        return doc if good else None

    def all(self, r):
        if not signed_in(r):
            return js(401, {"error": "login"})
        if r.method == "GET":
            limit = r.query.get("limit", "1")
            good = limit.isdigit() and 1 <= int(limit) <= 50
            return js(200, list(self.users.values())[:1]) if good else js(400, {"error": "limit"})
        if r.method != "POST" or self.body(r) is None:
            return js(400, {"error": "body"})
        new = self.create_id or max(self.users) + 1
        self.users[new] = {"id": new, **self.body(r)}
        return js(201, self.users[new])

    def one(self, r):
        if not signed_in(r):
            return js(401, {"error": "login"})
        uid = r.path.rsplit("/", 1)[1]
        if not uid.isdigit() or int(uid) not in self.users:
            return js(404, {"error": "none"})
        if r.method in ("PUT", "DELETE"):
            self.touched.append((r.method, int(uid)))
            if r.method == "DELETE":
                del self.users[int(uid)]
                return 204, {}, ""
            return js(200, {"id": int(uid)}) if self.body(r) else js(400, {"error": "body"})
        return js(200, self.users[int(uid)])


def test_writes_are_off_by_default_and_need_permission():
    for kw in ({}, {"include_writes": True}):
        lab = Crud().lab()
        rep = test(lab, CRUD, **kw)
        assert {h.method for h in lab.hits} <= {"GET", "OPTIONS"}
        assert row(rep, "POST /users")["status"] == "skipped"
    assert any("include_writes was ignored" in x for x in rep.lines)


def test_writes_touch_only_created_objects():
    crud = Crud()
    lab = crud.lab()
    rep = test(lab, CRUD, include_writes=True, allow=("safe", "state_changing"))
    assert rep.findings == []
    assert crud.touched and {uid for _, uid in crud.touched} == {42} and crud.touched[-1] == ("DELETE", 42)
    assert 41 in crud.users and rep.data["created"] == [{"collection": "/users", "ids": ["42"]}]
    assert "created by this run" in row(rep, "DELETE /teams/{id}")["reason"]
    assert "disable" in row(rep, "POST /users/{id}/disable")["reason"]
    assert not any("disable" in h.path and h.method not in ("OPTIONS",) for h in lab.hits)


def test_create_that_returns_an_existing_object_is_not_ours():
    crud = Crud(create_id=41)
    test(crud.lab(), CRUD, include_writes=True, allow=("safe", "state_changing"))
    assert crud.touched == []


def test_anonymous_create_is_reported():
    n = itertools.count(100)
    def create(r):
        return js(201, {"id": next(n), "name": "made"}) if isinstance(r.json, dict) and r.json.get("name") else js(400, {"error": "x"})
    rep = test(Lab({"/users": create}), CRUD, include_writes=True, allow=("safe", "state_changing"), operations=["POST /users"])
    assert ("api.auth_not_enforced", "high", "confirmed") in {(f.check_id, f.severity, f.confidence) for f in rep.findings}


# ── limits, formats, pieces ──────────────────────────────────────────────────

def test_request_limit_filter_scope_and_dead_target():
    lab = users_lab(False)
    rep = test(lab, spec({**LIST, **ONE}), max_requests=3)
    assert len(lab.hits) == 3 and "request limit" in rep.data["stopped"]
    rep = test(users_lab(True), spec({**LIST, **ONE}), operations=["{id}"])
    assert [r["operation"] for r in rep.data["operations"]] == ["GET /users/{id}"]
    lab = users_lab(False)
    with lab.session() as s:
        rep = run_api_tests(s, spec(LIST, servers=[{"url": "http://elsewhere.test"}]))
    assert not lab.hits and "scope" in row(rep, "GET /users")["reason"]


def test_worst_case_requests_per_operation():
    params = [{"name": f"p{i}", "in": "query", "required": True, "schema": {"type": "integer", "minimum": 1, "maximum": 5}} for i in range(9)]
    lab = Lab({"/x": lambda r: js(200, ALICE) if all(v == "1" for v in r.query.values()) and len(r.query) == 9 else (500, {}, "x")})
    rep = test(lab, spec({"/x": {"get": {"parameters": params, "responses": ok()}}}))
    assert set(ids(rep)) == {"api.auth_not_enforced", "api.server_error"} and len(lab.hits) <= 26


def test_run_swagger2_yaml_with_form_and_base_path():
    pytest.importorskip("yaml")
    text = """
swagger: "2.0"
info: {title: Old, version: "1"}
basePath: /v1
consumes: [application/x-www-form-urlencoded]
paths:
  /notes:
    post:
      parameters:
        - {name: text, in: formData, required: true, type: string, maxLength: 5}
        - {name: tags, in: query, type: array, items: {type: string, enum: [a]}}
      responses: {200: {description: ok, schema: {type: object, properties: {id: {type: integer}}}}}
"""
    def notes(r):
        return js(200, {"id": 9}) if len(r.form.get("text", "")) in range(1, 6) else js(400, {"error": "text"})
    lab = Lab({"/v1/notes": notes})
    with lab.session(allow=("safe", "state_changing")) as s:
        res = apitest.run(s, coerce_params(apitest, {"spec": text, "base_url": lab.base, "include_writes": True}))
    first = next(h for h in lab.hits if h.method == "POST")
    assert first.raw_path == "/v1/notes?tags=a" and first.form == {"text": "strin"}
    assert res.findings == [] and res.data["seeds"][0]["body"] == "text=strin" and "1 of 1" in res.lines[0]
    with pytest.raises(ValueError):
        apitest.run(s, {"spec": "{}"})


def api(schema, **components):
    return Api({"openapi": "3.1.0", "components": {"schemas": components}, "paths": {"/a": {"post": {
        "requestBody": {"content": {"application/json": {"schema": schema}}}, "responses": {}}}}}, "http://a.test")


@pytest.mark.parametrize("schema", [
    {"type": "integer", "minimum": 10, "exclusiveMinimum": 12, "multipleOf": 5}, {"type": "number", "minimum": 0, "maximum": 0.2},
    {"type": "string", "minLength": 12}, {"type": "string", "maxLength": 3}, {"type": "string", "format": "uuid"},
    {"type": "integer", "example": "wrong"}, {"type": ["string", "null"], "enum": ["x"]},
    {"allOf": [{"$ref": "#/components/schemas/A"}, {"type": "object", "required": ["b"], "properties": {"b": {"type": "boolean"}}}]},
    {"oneOf": [{"type": "null"}, {"$ref": "#/components/schemas/A"}]}, {"type": "array", "minItems": 2, "items": {"format": "date", "type": "string"}},
    {"$ref": "#/components/schemas/Loop"}])
def test_samples_satisfy_their_schema(schema):
    a = api(schema, A={"type": "object", "required": ["a"], "properties": {"a": {"type": "string", "default": "d"}}},
            Loop={"type": "object", "properties": {"next": {"$ref": "#/components/schemas/Loop"}}})
    value = sample(a.ctx, schema)
    assert validate(a.ctx, schema, value) == [], value


@pytest.mark.parametrize("schema,bad", [
    ({"type": "integer"}, True), ({"type": "integer"}, "1"), ({"type": "string"}, None), ({"enum": [1, 2]}, 3),
    ({"type": "object", "required": ["a"]}, {}), ({"type": "array", "items": {"type": "string"}}, ["a", 1]),
    ({"type": "object", "properties": {}, "additionalProperties": False}, {"x": 1}), ({"type": "string", "format": "email"}, "x"),
    ({"anyOf": [{"type": "string"}, {"type": "integer"}]}, []), ({"type": "integer", "maximum": 5}, 6), ({"type": "string", "maxLength": 1}, "ab")])
def test_validate_rejects(schema, bad):
    assert validate(api(schema).ctx, schema, bad)


def test_undocumented_respects_open_and_composed_schemas():
    a = api({})
    look = lambda schema, value: [p for p, _, _ in undocumented(a.ctx, [schema], value)]
    x = {"properties": {"x": {}}}
    assert look(x, {"x": 1, "y": 2}) == ["$.y"]
    assert look({"items": x}, [{"y": 1}, {"y": 2}]) == ["$[].y"]
    assert look({"allOf": [x, {"properties": {"y": {}}}]}, {"y": 1, "z": 1}) == ["$.z"]
    for silent in ({**x, "additionalProperties": True}, {"type": "object"}, {}, {**x, "discriminator": {}}):
        assert look(silent, {"y": 1}) == []
    assert look({"properties": {"pw": {"type": "string", "writeOnly": True}}}, {"pw": "s"}) == ["$.pw"]


def test_hostile_description_is_bounded():
    bomb = {"allOf": [{"$ref": "#/components/schemas/B"}] * 20}
    a = api({"$ref": "#/components/schemas/B"}, B=bomb)
    sample(a.ctx, bomb), flatten(a.ctx, bomb), validate(a.ctx, bomb, {"a": 1}), undocumented(a.ctx, [bomb], {"a": 1})


def test_cases_are_bounded_and_sizes_moderate():
    schema = {"type": "object", "required": ["p0"], "properties": {
        f"p{i}": {"type": "string", "maxLength": 10 ** 9} if i % 2 else {"type": "integer"} for i in range(30)}}
    a = api(schema)
    op = a.operations[0]
    good = a.inputs(op, lambda *_: apitest._MISSING)
    cases = negative_cases(a, op, good)
    assert len(cases) == apitest.MAX_CASES and len({c.kind for c in cases}) >= 5
    assert all(isinstance(r := a.build(op, c.inputs), Req) and len(r.body) < 6000 for c in cases)
