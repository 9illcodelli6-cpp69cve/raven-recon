"""GraphQL tool against a small fake executor that validates like graphql-js and words its errors the same way."""
import difflib
import json
import re

import pytest

from raven.active.http import StopScan
from raven.active.session import coerce_params
from raven.active.tools import graphql as tool

from .lab import Lab

# type -> field -> (type, {arg: type}); inputs -> field -> type
TYPES = {
    "Query": {"me": ("User", {}), "user": ("User", {"id": "ID!"}), "users": ("[User!]!", {"first": "Int"}),
              "search": ("[User]", {"filter": "UserFilter"}), "health": ("String!", {}), "shop": ("Shop", {}),
              "zorbletron": ("String", {})},
    "Mutation": {"createUser": ("User", {"input": "CreateUserInput!"}), "login": ("String", {"email": "String!", "password": "String!"}),
                 "deleteEverything": ("Boolean", {})},
    "User": {"id": ("ID!", {}), "email": ("String", {}), "role": ("Role", {}), "orders": ("[Order!]", {})},
    "Order": {"id": ("ID!", {}), "total": ("Float", {})},
    "Shop": {"id": ("ID!", {}), "title": ("String", {})},
}
INPUTS = {"UserFilter": {"email": "String", "role": "Role"}, "CreateUserInput": {"email": "String!", "name": "String"}}
ENUMS = {"Role": ["ADMIN", "USER"]}
USERS = [{"id": "7", "email": "ana@lab.test", "role": "ADMIN", "orders": []}]
TOKEN = re.compile(r'\.\.\.|"[^"]*"|[_A-Za-z]\w*|\d+|[{}()\[\]:!@$]')


class Syntax(Exception):
    pass


class Parser:
    def __init__(self, text):
        self.t, self.i = TOKEN.findall(re.sub(r"\([^()]*\$[^()]*\)", "", text)), 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else "<EOF>"

    def take(self, want=None):
        tok = self.peek()
        if tok == "<EOF>" or (want and tok != want):
            raise Syntax(f'Syntax Error: Expected {chr(34) + want + chr(34) if want else "Name"}, found {tok if tok == "<EOF>" else repr(tok)}.')
        self.i += 1
        return tok

    def document(self):
        op = "query"
        if self.peek() in ("query", "mutation"):
            op = self.take()
            if self.peek() != "{":
                self.take()
        sel = self.selection()
        if self.peek() != "<EOF>":
            raise Syntax(f"Syntax Error: Unexpected {self.peek()}.")
        return op, sel

    def value(self):
        tok = self.take()
        if tok == "{":
            out = {}
            while self.peek() != "}":
                key = self.take()
                self.take(":")
                out[key] = self.value()
            self.take("}")
            return out
        return json.loads(tok) if tok[0] == '"' or tok.isdigit() else tok

    def selection(self):
        self.take("{")
        out = []
        while self.peek() != "}":
            name = self.take()
            if name == "...":
                self.take("on")
                out.append(("on", self.take(), {}, self.selection()))
                continue
            alias = name
            if self.peek() == ":":
                self.take()
                name = self.take()
            args = {}
            if self.peek() == "(":
                self.take()
                while self.peek() != ")":
                    key = self.take()
                    self.take(":")
                    args[key] = self.value()
                self.take()
            out.append((alias, name, args, self.selection() if self.peek() == "{" else None))
        self.take("}")
        if not out:
            raise Syntax('Syntax Error: Expected Name, found "}".')
        return out


def base(t):
    return t.strip("[]!")


def show(value):
    return "{" + ", ".join(f"{k}: {show(v)}" for k, v in value.items()) + "}" if isinstance(value, dict) else json.dumps(value)


def hint(name, known, on):
    near = difflib.get_close_matches(name, list(known), 3, 0.6) if on else []
    return f' Did you mean {" or ".join(chr(34) + n + chr(34) for n in near)}?' if near else ""


def check_value(value, type_text, suggest):
    b = base(type_text)
    if b in INPUTS:
        if not isinstance(value, dict):
            return [f'Expected value of type "{b}", found {show(value)}.']
        out = []
        for k, t in INPUTS[b].items():
            if t.endswith("!") and k not in value:
                out.append(f'Field "{b}.{k}" of required type "{t}" was not provided.')
        for k, v in value.items():
            out += check_value(v, INPUTS[b][k], suggest) if k in INPUTS[b] else [
                f'Field "{k}" is not defined by type "{b}".' + hint(k, INPUTS[b], suggest)]
        return out
    if isinstance(value, dict):
        if b in ENUMS:
            return [f'Enum "{b}" cannot represent non-enum value: {show(value)}.']
        what = {"ID": "a non-string and non-integer", "Int": "non-integer"}.get(b, "a non string")
        return [f"{b} cannot represent {what} value: {show(value)}"]
    return []


def validate(sel, on, suggest):
    out = []
    for alias, name, args, sub in sel:
        if alias == "on":
            if name not in TYPES:
                out.append(f'Unknown type "{name}".')
                continue
            if on != name:
                out.append(f'Fragment cannot be spread here as objects of type "{on}" can never be of type "{name}".')
            out += validate(sub, name, suggest)
            continue
        if name == "__typename" or (on == "Query" and name in ("__schema", "__type")):
            continue
        if name not in TYPES[on]:
            out.append(f'Cannot query field "{name}" on type "{on}".' + hint(name, TYPES[on], suggest))
            continue
        t, params = TYPES[on][name]
        for a, v in args.items():
            out += check_value(v, params[a], suggest) if a in params else [
                f'Unknown argument "{a}" on field "{on}.{name}".' + hint(a, params, suggest)]
        out += [f'Field "{name}" argument "{a}" of type "{at}" is required, but it was not provided.'
                for a, at in params.items() if at.endswith("!") and a not in args]
        if base(t) in TYPES:
            if sub is None:
                out.append(f'Field "{name}" of type "{t}" must have a selection of subfields.'
                           + (f' Did you mean "{name} {{ ... }}"?' if suggest else ""))
            else:
                out += validate(sub, base(t), suggest)
        elif sub is not None:
            out.append(f'Field "{name}" must not have a selection since type "{t}" has no subfields.')
    return out


def ref(t):
    if t.endswith("!"):
        return {"kind": "NON_NULL", "name": None, "ofType": ref(t[:-1])}
    if t.startswith("["):
        return {"kind": "LIST", "name": None, "ofType": ref(t[1:-1])}
    return {"kind": "OBJECT" if t in TYPES else "INPUT_OBJECT" if t in INPUTS else "ENUM" if t in ENUMS else "SCALAR", "name": t, "ofType": None}


def meta_type(n):
    if n in TYPES:
        return {"kind": "OBJECT", "name": n, "fields": [{"name": f, "type": ref(t), "args": [
            {"name": a, "type": ref(x), "defaultValue": None} for a, x in args.items()]} for f, (t, args) in TYPES[n].items()]}
    if n in INPUTS:
        return {"kind": "INPUT_OBJECT", "name": n, "inputFields": [{"name": f, "type": ref(t)} for f, t in INPUTS[n].items()]}
    if n in ENUMS:
        return {"kind": "ENUM", "name": n, "enumValues": [{"name": v} for v in ENUMS[n]]}
    return {"kind": "SCALAR", "name": n} if n in ("ID", "Int", "Float", "String", "Boolean") else None


def introspection(keys):
    full = {"queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"}, "subscriptionType": None, "directives": [],
            "types": [meta_type(n) for n in (*TYPES, *INPUTS, *ENUMS, "ID", "Int", "Float", "String", "Boolean")]}
    return {k: full[k] for k in keys}


class Server:
    """``mode``: open | suggest (introspection off) | quiet (no hints) | filter (text match on __schema{) | type_only | hardened"""

    def __init__(self, mode="open", *, leaky=False, batching=False, loose=False, debug=False, page="", path="/graphql", cap=100,
                 ide="", fake=None):
        self.mode, self.leaky, self.batching, self.loose, self.debug, self.cap, self.ide = mode, leaky, batching, loose, debug, cap, ide
        self.mutations, self.fake = [], fake
        self.lab = Lab({path: self.handle, "/": lambda r: (200, {"Content-Type": "text/html"}, page or "<h1>shop</h1>"),
                        "/app.js": lambda r: (200, {"Content-Type": "text/javascript"}, "const q=gql`query Z { zorbletron }`")})

    def handle(self, r):
        js = {"Content-Type": "application/json"}
        if self.fake:
            return 200, js, self.fake(r)
        if r.method == "GET" and "query" not in r.query:
            return (200, {"Content-Type": "text/html"}, self.ide) if self.ide else (405, js, '{"errors":[{"message":"GET query missing."}]}')
        ct = r.headers.get("content-type", "").split(";")[0]
        if r.method == "GET":
            if not self.loose:
                return 405, js, "{}"
            doc = {"query": r.query["query"]}
        elif ct == "application/json":
            doc = r.json
        elif self.loose:
            doc = r.form if "form" in ct else r.json
        else:
            return 415, js, "{}"
        auth = r.headers.get("authorization") == "Bearer good" or "sid=good" in r.headers.get("cookie", "")
        if isinstance(doc, list):
            out = [self.run(d, auth) for d in doc] if self.batching else {"errors": [{"message": "batching is off"}]}
        else:
            out = self.run(doc, auth)
        return 400 if "data" not in out and not isinstance(out, list) else 200, js, json.dumps(out)

    def error(self, messages, code):
        if self.mode == "hardened":
            return {"errors": [{"message": "Bad request"}]}
        ext = {"code": code, **({"exception": {"stacktrace": ["Error: x", "at parse (/srv/app/node_modules/graphql/x.js:1:2)"]}} if self.debug else {})}
        messages = messages[:self.cap] + (["Too many validation errors, error limit reached. Validation aborted."] if len(messages) > self.cap else [])
        return {"errors": [{"message": m, "extensions": ext} for m in messages]}

    def run(self, doc, auth):
        text = (doc or {}).get("query") or ""
        if not text:
            return self.error(["GraphQL operations must contain a non-empty `query` or a `persistedQuery` extension."], "BAD_REQUEST")
        try:
            op, sel = Parser(text).document()
        except Syntax as exc:
            return self.error([str(exc)], "GRAPHQL_PARSE_FAILED")
        blocked = {"open": r"(?!)", "filter": r"__schema\s?\{(?<!\n\{)|__type\(", "type_only": r"__schema"}.get(self.mode, r"__schema|__type\(")
        if re.search(blocked, text):
            return self.error(["GraphQL introspection is not allowed"], "GRAPHQL_VALIDATION_FAILED")
        errors = validate(sel, "Query" if op == "query" else "Mutation", self.mode != "quiet")
        if errors:
            return self.error(errors, "GRAPHQL_VALIDATION_FAILED")
        if op == "mutation":
            self.mutations += [n for _, n, _, _ in sel if n != "__typename"]
        return {"data": self.pick(sel, "Query" if op == "query" else "Mutation", None, auth)}

    def pick(self, sel, on, obj, auth):
        out = {}
        for alias, name, args, sub in sel:
            if alias == "on":
                out.update(self.pick(sub, name, obj, auth) if on == name else {})
                continue
            if name == "__typename":
                out[alias] = on
            elif name == "__schema":
                out[alias] = introspection([n for _, n, _, _ in sub])
            elif name == "__type":
                out[alias] = meta_type(args["name"])
            else:
                value = self.root(name, args, auth) if on == "Query" else (obj or {}).get(name)
                t = base(TYPES[on][name][0])
                out[alias] = ([self.pick(sub, t, v, auth) for v in value] if isinstance(value, list) else
                              self.pick(sub, t, value, auth) if value is not None and sub else value)
        return out

    def root(self, name, args, auth):
        if name == "me":
            return USERS[0] if auth else None
        if name == "users":
            return USERS if auth or self.leaky else []
        if name == "user":
            return next((u for u in USERS if u["id"] == args["id"] and (auth or self.leaky)), None)
        return {"health": "ok", "shop": {"id": "1", "title": "t"}, "search": []}.get(name)


AUTH = {"Authorization": "Bearer good"}


def go(server, *, path="/graphql", headers=AUTH, session_kw=None, **params):
    lab = server.lab
    with lab.session(headers=headers, **(session_kw or {})) as s:
        res = tool.run(s, coerce_params(tool, {"url": lab.url(path), **params}))
        s_sent = s.client.sent
    assert res.data["requests"] == s_sent == len(lab.hits)
    json.dumps(res.to_dict())
    assert not server.mutations                                    # no real mutation, whatever the mode
    sent = [h.body + json.dumps(h.query) for h in lab.hits]
    assert not any(re.search(r"mutation\s*\{(?!rvn\w+:__typename)", b) for b in sent)
    return res


def ids(res):
    return {f.check_id.split(".", 1)[1]: f for f in res.findings}


def test_root_url_finds_endpoint_and_reads_schema():
    srv = Server("open", path="/api/graphql")
    res = go(srv, path="/", schema_out=True, queries=True)
    assert res.data["endpoint"].endswith("/api/graphql") and res.data["certainty"] == "confirmed"
    assert res.data["engine"]["engine"] == "Apollo Server" and res.data["engine"]["confidence"] == "high"
    assert res.data["schema"]["source"] == "introspection" and "createUser" in res.data["schema"]["mutation_names"]
    assert "type User" in res.data["sdl"] and {o["name"] for o in res.data["operations"]} >= {"query me", "mutation createUser"}
    found = ids(res)
    assert found["introspection"].severity == "info" and found["introspection"].confidence == "confirmed"
    assert found["field_suggestions"].severity == "info"
    assert set(found) == {"introspection", "field_suggestions"}    # no batching, GET, IDE, leak or anonymous data
    assert len(srv.lab.hits) < 50


def test_hardened_server_gives_no_findings():
    srv = Server("hardened")
    res = go(srv)
    assert not res.findings and res.data["introspection"]["via"] == "" and "schema" not in res.data
    assert len(srv.lab.hits) < 40


def test_recovery_from_suggestions():
    srv = Server("suggest", page='<script src="/app.js"></script>')
    res = go(srv, schema_out=True)
    types = res.data["recovery"]["state"]["types"]
    assert res.data["recovery"]["complete"], res.data["recovery"]["note"]
    assert set(types["Query"]) == set(TYPES["Query"])              # zorbletron was learned from the script
    assert types["Query"]["user"] == {"type": "User", "args": {"id": "ID!"}}
    assert types["Query"]["users"] == {"type": "[User!]!", "args": {"first": "Int"}}
    assert types["Query"]["search"]["args"] == {"filter": "UserFilter"}
    assert set(types["Mutation"]) >= {"createUser", "login"}
    assert types["Mutation"]["createUser"]["args"] == {"input": "CreateUserInput!"}
    assert {f: v["type"] for f, v in types["User"].items()} == {f: t for f, (t, _) in TYPES["User"].items()}
    assert res.data["recovery"]["state"]["inputs"]["CreateUserInput"]["fields"] == {"email": "String!", "name": "String"}
    assert res.data["schema"]["source"].startswith("recovered") and "input CreateUserInput" in res.data["sdl"]
    hint = ids(res)["field_suggestions"]
    assert hint.severity == "low" and hint.confidence == "confirmed"
    assert "introspection" not in ids(res) and len(srv.lab.hits) < 150


def test_recovery_without_suggestions_and_with_a_low_error_cap():
    res = go(Server("quiet", cap=40))
    types = res.data["recovery"]["state"]["types"]
    assert {"me", "user", "users", "search", "health", "shop"} <= set(types["Query"]) and "zorbletron" not in types["Query"]
    assert "field_suggestions" not in ids(res)


def test_recovery_is_bounded_and_resumes():
    first = Server("suggest")
    res = go(first, max_requests=40)
    assert len(first.lab.hits) <= 40 and not res.data["recovery"]["complete"]
    saved = json.dumps(res.to_dict())
    second = Server("suggest")
    done = go(second, resume=saved)
    assert done.data["recovery"]["complete"] and done.data["recovery"]["fields"] > res.data["recovery"]["fields"]
    fresh = Server("suggest")
    go(fresh)
    assert len(second.lab.hits) < len(fresh.lab.hits)
    with pytest.raises(ValueError, match="resume"):
        go(Server("suggest"), resume='{"data": 1}')


def test_first_error_only_server_is_not_guessed_at():
    res = go(Server("suggest", cap=1))
    assert not res.data["recovery"]["fields"] and "first error" in res.data["recovery"]["note"]


def test_no_recovery_when_switched_off():
    srv = Server("suggest")
    assert "recovery" not in go(srv, recover_schema=False).data and len(srv.lab.hits) < 40


@pytest.mark.parametrize("mode, how", [("filter", "newline after __schema"), ("type_only", "__type only")])
def test_introspection_filter_bypass(mode, how):
    res = go(Server(mode))
    f = ids(res)["introspection_bypass"]
    assert f.confidence == "confirmed" and f.detail["bypass"] == how and "introspection" not in ids(res)
    assert set(res.data["schema"]["query_names"]) == set(TYPES["Query"])
    assert res.data["schema"]["counts"]["input_objects"] == 2


def test_oversized_introspection_answer_is_read_type_by_type():
    srv = Server("open")
    inner = srv.run
    srv.run = lambda d, a: {"errors": [{"message": "too large"}]} if "types{" in (d.get("query") or "") else inner(d, a)
    res = go(srv)
    assert ids(res)["introspection"].confidence == "confirmed" and res.data["schema"]["counts"]["queries"] == len(TYPES["Query"])


@pytest.mark.parametrize("headers, severity", [({"Cookie": "sid=good", "X-CSRF-Token": "t"}, "medium"), (AUTH, "info")])
def test_cross_site_mutations(headers, severity):
    srv = Server("open", loose=True, batching=True)
    res = go(srv, headers=headers)
    rows = [f for f in res.findings if f.check_id == "graphql.csrf"]
    assert {f.param for f in rows} == {"form", "text"} and {f.severity for f in rows} == {severity}
    assert ids(res)["get_mutation"].severity == ("medium" if severity == "medium" else "low")
    cross = [h for h in srv.lab.hits if "sec-fetch-site" in h.headers]
    assert cross and not any("x-csrf-token" in h.headers or "authorization" in h.headers for h in cross)
    assert ids(res)["batching"].confidence == "confirmed" and res.data["batching"] == {"array": True, "aliases": True}
    assert max(len(h.json) for h in srv.lab.hits if isinstance(h.json, list)) == 3


def test_anonymous_data_found_and_values_not_stored():
    res = go(Server("open", leaky=True))
    rows = {f.param: f for f in res.findings if f.check_id == "graphql.unauth_data"}
    assert set(rows) == {"users", "user"} and all(f.confidence == "confirmed" and f.severity == "medium" for f in rows.values())
    assert "ana@lab.test" not in json.dumps(res.to_dict())


def test_anonymous_data_safe_twin_and_no_identity():
    srv = Server("open")
    res = go(srv)
    assert "unauth_data" not in ids(res) and {r["field"] for r in res.data["authorization"]} >= {"me", "users", "user"}


def test_anonymous_run_reports_personal_data_as_a_lead():
    """Without a session nobody can say whose data it is; without a refusal anywhere the whole API may be public."""
    res = go(Server("open", leaky=True), headers=None)
    rows = [f for f in res.findings if f.check_id == "graphql.unauth_data"]
    assert {f.param for f in rows} == {"users", "user"} and {f.confidence for f in rows} == {"tentative"}
    assert "ana@lab.test" not in json.dumps(res.to_dict()) and any("comparison: skipped" in line for line in res.lines)
    assert "unauth_data" not in ids(go(Server("open"), headers=None))


def test_second_identity_is_used_when_the_session_has_none():
    res = go(Server("open", leaky=True), headers={"X-Bug-Bounty": "me"}, session_kw={"identities": {"a": AUTH}})
    assert "unauth_data" in ids(res)


def test_ide_and_error_details():
    srv = Server("open", debug=True, ide="<title>GraphiQL</title><script src=/graphiql.min.js></script>")
    found = ids(go(srv))
    assert found["ide"].confidence == "confirmed"
    assert found["error_details"].confidence == "confirmed" and "stacktrace" in found["error_details"].evidence


def test_catch_all_page_is_not_an_ide():
    page = lambda r: (200, {"Content-Type": "text/html"}, "<title>GraphiQL docs</title>")
    srv = Server("open")
    srv.lab.fallback = page
    assert "ide" not in ids(go(srv))


def test_tracing_extension():
    srv = Server("open")
    inner = srv.run
    srv.run = lambda d, a: {**inner(d, a), "extensions": {"tracing": {"version": 1}}}
    assert ids(go(srv))["debug_extensions"].confidence == "firm"


@pytest.mark.parametrize("fake", [
    lambda r: '{"data":{"__typename":"Query"}}',                           # static answer
    lambda r: json.dumps({"data": {"echo": r.body, "q": r.query}}),        # reflection
    lambda r: json.dumps({"message": "ok"}),
])
def test_lookalikes_are_not_graphql(fake):
    srv = Server(fake=fake)
    res = go(srv)
    assert not res.data["endpoint"] and not res.findings and len(srv.lab.hits) == 1


def test_endpoint_that_refuses_everything_is_likely_only():
    srv = Server(fake=lambda r: json.dumps({"errors": [{"message": "GraphQL: not signed in"}]}))
    res = go(srv)
    assert res.data["certainty"] == "likely" and not res.findings and len(srv.lab.hits) < 30


def test_not_found_site_costs_one_request_per_path():
    srv = Server("open", path="/elsewhere")
    res = go(srv, path="/")
    assert not res.data["endpoint"] and len(srv.lab.hits) == len(tool.ENDPOINT_PATHS)


def test_stop_scan_is_not_swallowed():
    srv = Server("open")
    with srv.lab.session() as s:
        s.client.stop.set()
        with pytest.raises(StopScan):
            tool.run(s, coerce_params(tool, {"url": srv.lab.url("/graphql")}))


@pytest.mark.parametrize("message, fact, row", [
    ("Cannot query field 'x' on type 'Query'. Did you mean 'y'?", "unknown", {"f": "x", "t": "Query"}),
    ("Field 'x' doesn't exist on type 'Query' (Did you mean `y`?)", "unknown", {"f": "x", "t": "Query"}),
    ("Validation error (FieldUndefined@[x]) : Field 'x' in type 'Query' is undefined", "unknown", {"f": "x", "t": "Query"}),
    ("The field `x` does not exist on the type `Query`.", "unknown", {"f": "x", "t": "Query"}),
    ('Unknown field "x" on type "Query".', "unknown", {"f": "x", "t": "Query"}),
    ("field 'x' not found in type: 'query_root'", "unknown", {"f": "x", "t": "query_root"}),
    ("Field must have selections (field 'user' returns User but has no selections. Did you mean 'user { ... }'?)", "composite", {"f": "user", "t": "User"}),
    ("Selections can't be made on scalars (field 'name' returns String but has selections [\"x\"])", "leaf", {"f": "name", "t": "String"}),
    ('Unknown argument "x" on field "user" of type "Query". Did you mean "id"?', "unknown_arg", {"a": "x", "f": "user"}),
    ("Field 'user' doesn't accept argument 'x'", "unknown_arg", {"f": "user", "a": "x"}),
    ("Enum 'Role' cannot represent non-enum value: {rvn1: 1}.", "value", {"enum": "Enum ", "t": "Role", "m": "rvn1"}),
    ('Expected type Int, found {rvn1: 1}.', "value", {"t": "Int", "m": "rvn1"}),
])
def test_error_dialects(message, fact, row):
    got = tool.read_errors([message])
    assert got[fact] == [row]
    assert [h["names"] for h in got["hints"]] == ([["id"]] if '"id"?' in message else [["y"]] if "mean" in message and fact == "unknown" else [])


@pytest.mark.parametrize("answers, engine", [
    (("Syntax Error: Expected Name, found <EOF>.", "Cannot query field '%s' on type 'Query'.", "The query must be a string."), "Ariadne"),
    (("Unexpected end of document", "Field '%s' doesn't exist on type 'Query'", "No query string was present"), "graphql-ruby"),
    (("Invalid syntax with offending token '<EOF>'", "Validation error (FieldUndefined@[%s]) : Field '%s' in type 'Query' is undefined", ""), "graphql-java (Spring, DGS ...)"),
    (("not a valid graphql query", "field '%s' not found in type: 'query_root'", "missing"), "Hasura"),
    (("nope", "nope", "nope"), ""),
])
def test_fingerprint(answers, engine):
    def fake(r):
        q = (r.json or {}).get("query")
        text = answers[2] if not q else answers[0] if "}" not in q else answers[1].replace("%s", re.findall(r"rvn\w+", q)[0])
        return json.dumps({"errors": [{"message": text}]})
    srv = Server(fake=fake)
    with srv.lab.session() as s:
        got = tool.fingerprint(tool.Api(s, srv.lab.url("/graphql"), 10))
    assert got["engine"] == engine and len(srv.lab.hits) == 3


# ── two accounts ─────────────────────────────────────────────────────────────

EXTRA = {
    "Query": {"myOrders": ("[Order]", {}), "order": ("Order", {"id": "ID!"}), "invoice": ("Invoice", {"id": "ID!"}), "myInvoices": ("[Invoice]", {}),
              "product": ("Product", {"id": "ID!"}), "products": ("[Product]", {"first": "Int"}), "ticket": ("Ticket", {"id": "ID!"}),
              "myTickets": ("[Ticket]", {}), "customers": ("[User]", {"first": "Int"}), "team": ("Team", {"id": "ID"}), "parcel": ("Parcel", {"id": "ID!"})},
    "User": {"id": ("ID!", {}), "email": ("String", {}), "orders": ("[Order!]", {})},
    "Order": {"id": ("ID!", {}), "total": ("Float", {}), "customerEmail": ("String", {}), "street": ("String", {})},
    "Invoice": {"id": ("ID!", {}), "amount": ("Float", {}), "customerEmail": ("String", {})},
    "Ticket": {"id": ("ID!", {}), "title": ("String", {}), "contactEmail": ("String", {}), "uploadToken": ("String", {})},
    "Product": {"id": ("ID!", {}), "title": ("String", {}), "price": ("Float", {})},
    "Parcel": {"id": ("ID!", {}), "street": ("String", {})}, "Team": {"id": ("ID!", {}), "name": ("String", {})},
    "Mutation": {"deleteEverything": ("Boolean", {})},
}
MAIL = {"ana": "ana@widgets-lab.io", "ben": "ben@parts-lab.io"}


class TwoAccounts(Server):
    """Ana ("good") and Ben ("other"). ``holes``: order (no owner check), ticket (one field without a check), customers (anonymous list)."""

    def __init__(self, *holes, mode="open"):
        super().__init__(mode)
        self.holes, self.who, self.errors = set(holes), None, []
        shared = {"ana": 0, "ben": 1}
        self.mine = {t: {u: {"id": str(n + k), "customerEmail": MAIL[u], "contactEmail": MAIL[u], "total": 129.55 + k, "amount": 88.25 + k,
                             "street": f"Lindenweg {40 + k}", "title": f"Broken lamp number {k}",
                             "uploadToken": f"tk{k}-91xb77qz"} for u, k in shared.items()}
                     for t, n in (("Order", 51000), ("Invoice", 61000), ("Ticket", 71000), ("Parcel", 81000))}

    def handle(self, r):
        self.who = {"Bearer good": "ana", "Bearer other": "ben"}.get(r.headers.get("authorization"))
        return super().handle(r)

    def run(self, doc, auth):
        self.errors = []
        out = super().run(doc, auth)
        return {**out, "errors": self.errors} if self.errors and "data" in out else out

    def refuse(self):
        self.errors.append({"message": "Not authorized", "extensions": {"code": "FORBIDDEN"}})

    def root(self, name, args, auth):
        def own(kind, checked=True):
            obj = next(((u, o) for u, o in self.mine[kind].items() if o["id"] == args["id"]), None)
            if obj and self.who and (not checked or obj[0] == self.who):
                return obj[1]
            return self.refuse()
        users = [{"id": f"u-{u}", "email": m, "orders": []} for u, m in MAIL.items()]
        if name in ("myOrders", "myInvoices", "myTickets"):
            return [self.mine[name[2:-1]][self.who]] if self.who else self.refuse()
        if name == "ticket":
            out = own("Ticket", "ticket" not in self.holes)
            if out and out is not self.mine["Ticket"][self.who]:
                self.refuse()
                return {"id": out["id"], "contactEmail": out["contactEmail"], **({"uploadToken": out["uploadToken"]} if "token" in self.holes else {})}
            return out
        if name == "products":
            return [{"id": str(900 + i), "title": f"Lamp number {i}", "price": 10.5 + i} for i in range(args.get("first", 5))]
        if name == "customers":
            return users if "customers" in self.holes else self.refuse()
        return {"me": lambda: next((u for u in users if u["id"] == f"u-{self.who}"), None) or self.refuse(),
                "order": lambda: own("Order", "order" not in self.holes), "invoice": lambda: own("Invoice"),
                "parcel": lambda: own("Parcel", "parcel" not in self.holes), "team": lambda: None,
                "product": lambda: {"id": args["id"], "title": "Lamp number 0", "price": 10.5} if args["id"].startswith("90") else None}[name]()


@pytest.fixture
def two(monkeypatch):
    monkeypatch.setitem(globals(), "TYPES", EXTRA)
    return lambda *holes, mode="open", b="Bearer other", **kw: go(TwoAccounts(*holes, mode=mode), session_kw={
        "identities": {"ben": {"Authorization": b}}}, **kw)


def own_lab_words(res):
    return json.dumps(res.to_dict())


@pytest.mark.parametrize("mode", ["open", "suggest"])
def test_object_by_id_of_the_other_account(two, mode):
    res = two("order", mode=mode)
    (f,) = [f for f in res.findings if f.check_id == "authz.bola"]
    assert (f.param, f.confidence, f.severity, f.point) == ("order(id)", "confirmed", "high", "graphql")
    assert {r["query"]: r["cells"]["ben"] for r in res.data["accounts"]} == {
        "order(id)": "exposed", "invoice(id)": "soft-denied", "ticket(id)": "soft-denied", "product(id)": "public"}
    assert "unauth_data" not in ids(res) and "field_read" not in ids(res)
    assert not any(w in own_lab_words(res) for w in ("widgets-lab", "parts-lab", "Lindenweg", "Bearer good", "Bearer other"))


def test_correct_twin_with_two_accounts(two):
    res = two()
    assert set(ids(res)) <= {"introspection", "field_suggestions"} and not res.data["field_access"]
    assert [r["id_only_in_your_lists"] for r in res.data["accounts"] if r["query"] == "product(id)"] == [False]
    assert any("parcel(id): your account was given no id of type Parcel" in line for line in res.lines)
    assert any("1 mutations (deleteEverything)" in line and "never sends" in line for line in res.lines)


def test_ids_named_by_the_operator(two):
    assert "bola" in ids(two("parcel", ids=["Parcel=81000"])) and "bola" not in ids(two(ids=["Parcel=81000"]))
    with pytest.raises(ValueError, match="Order=1001"):
        two(ids=["81000"])


def test_single_field_of_a_refused_object(two):
    res = two("ticket")
    f = ids(res)["field_read"]
    assert (f.param, f.confidence, f.severity) == ("ticket(id)", "confirmed", "medium") and "bola" not in ids(res)
    assert f.detail["paths"] == ["ticket.contactEmail"] and f.detail["withheld"] == ["ticket.title", "ticket.uploadToken"]
    assert any("field-level read gap: ticket(id) as ben gives ticket.contactEmail but not ticket.title" in line for line in res.lines)
    assert "widgets-lab" not in own_lab_words(res) and "Bearer" not in json.dumps(f.to_dict())
    worse = two("ticket", "token")
    assert ids(worse)["field_read"].severity == "high" and "91xb77qz" not in own_lab_words(worse)


def test_anonymous_list_of_people_is_high(two):
    """The signed-in answer holds more than the anonymous one, which does not make the anonymous part less public."""
    srv = TwoAccounts("customers")
    inner = srv.root
    srv.root = lambda name, args, auth: [{**u, "orders": [srv.mine["Order"]["ana"]] if srv.who == "ana" and "ana" in u["id"] else []}
                                         for u in inner(name, args, auth)] if name == "customers" else inner(name, args, auth)
    res = go(srv)
    f = ids(res)["unauth_data"]
    assert (f.param, f.severity, f.confidence) == ("customers", "high", "confirmed") and "2 people" in f.evidence
    row = next(r for r in res.data["authorization"] if r["field"] == "customers")
    assert row["sensitive_values_as_identity"] > row["sensitive_values_anonymous"] == 2 and not row["same"]


def test_same_account_twice_and_dead_second_account(two):
    res = two("order", b="Bearer good")
    assert "bola" not in ids(res) and any("make sure they are two accounts" in line for line in res.lines)
    res = two("order", b="Bearer expired")
    assert "bola" not in ids(res) and any("session may be expired" in line for line in res.lines)


def test_account_comparison_stays_in_the_budget(two):
    res = two("order", max_requests=45)
    assert res.data["requests"] <= 45 and any("request limit reached" in line for line in res.lines)
