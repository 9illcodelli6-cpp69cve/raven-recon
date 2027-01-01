"""GraphQL queries by POST in Auto: off by default, and with ``graphql-read`` only what no server can take for more."""
import json
import re

import pytest

from raven.active import cli as active
from raven.active.gqlread import acts, graphql_path, not_a_read, writes_by_get
from raven.active.http import Client, Req
from raven.active.raw import RawSender
from raven.active.tools import graphql
from raven.autopilot.cli import rules_from
from raven.autopilot.guard import Audit, Guard
from raven.autopilot.report import to_markdown
from raven.autopilot.rules import GRAPHQL, Rules, both, load_profile, looser, restored
from tests.active.lab import Lab

from .helpers import guarded, hunt, page, rules
from .test_handover import BOB, as_alice, doc, two_accounts, who
from .test_hunt import SMALL, only, skill, state  # noqa: F401  (``only`` is a fixture)

URL, JSON = "https://app.example.com/graphql", {"Content-Type": "application/json"}


def post(query, url=URL, headers=None, **more):
    return Req(url, "POST", headers or JSON, json.dumps({"query": query, **more}))


def raw(body, **kw):
    return Req(kw.pop("url", URL), "POST", kw.pop("headers", JSON), body)


# ── what one plain query is ──────────────────────────────────────────────────

GOOD = [
    post("{me{id email}}"),
    post("query Me($id: ID!){order(id: $id){id total ...F}} fragment F on Order{status lines(first: 5){id}}", variables={"id": "7"}, operationName="Me"),
    post("query($a:Boolean!){me @include(if:$a){id}}", variables={"a": True}, operationName=None),
    post('{search(q: "mutation{login}"){id}}'),                                                 # a word in a string is a word
    post('{search(q: "a # b"){id}}'),
    post("query{__schema{queryType{name} mutationType{name} types{name kind}}}"),
    post("query{a:__typename b:__typename}"),
    post("{node(id: \"1\"){... on Order{id total} ... on User{name}}}", url="https://app.example.com/api/v2/graphql/"),
    post("{me{id}}", headers={"Content-Type": "application/json; charset=UTF-8", "Authorization": "Bearer x"}),
    post("{me{createdAt updatedAt deletedAt}}"),
    post("{me{id}}", url="https://app.example.com/index.php?graphql"),
]
EVASIVE = {
    "mutation": post("mutation{login(a:1){token}}"),
    "subscription": post("subscription{orders{id}}"),
    "two operations, the name picks the write": post("query A{me{id}} mutation B{logout}", operationName="B"),
    "two operations, the name picks the read": post("query A{me{id}} mutation B{logout}", operationName="A"),
    "two queries": post("query A{me{id}} query B{you{id}}", operationName="A"),
    "a name that is not in it": post("query A{me{id}}", operationName="B"),
    "shorthand and a write": post("{me{id}} mutation{logout}"),
    "comment ended by a carriage return": post("{me{id}} #\rmutation{logout}"),
    "comment": post("#x\nquery{me{id}}"),
    "comment in the middle": post("query{me#}\n{id}}"),
    "string that looks closed": post('{a(x:"\\"){id}} mutation{logout} {b(y:"")}'),
    "block string": post('{a(x:"""\\"""){id}} mutation{logout}{a(x:""")}'),
    "byte order mark": post("\ufeffmutation{logout}"),
    "no-break space": post("query\u00a0{me{id}}"),
    "zero-width space": post("mut\u200bation{logout}"),
    "full-width letters": post("\uff4dutation{logout}"),
    "line separator": post("{me{id}}\u2028mutation{logout}"),
    "NUL": post("{me{id}}\x00mutation{logout}"),
    "escaped letters": raw('{"query": "\\u006dutation{logout}"}'),
    "the key twice": raw('{"query": "{me{id}}", "query": "mutation{logout}"}'),
    "the key twice, once escaped": raw('{"query": "{me{id}}", "quer\\u0079": "mutation{logout}"}'),
    "a variable twice": raw('{"query": "{me{id}}", "variables": {"a": 1, "a": 2}}'),
    "the key in another case": raw('{"query": "{me{id}}", "Query": "mutation{logout}"}'),
    "array": raw('[{"query": "{me{id}}"}]'),
    "array of two": raw('[{"query": "{me{id}}"}, {"query": "mutation{logout}"}]'),
    "two documents": raw('{"query": "{me{id}}"}{"query": "mutation{logout}"}'),
    "persisted query": post("{me{id}}", extensions={"persistedQuery": {"version": 1, "sha256Hash": "0" * 64}}),
    "stored document": raw('{"id": "abc", "query": "{me{id}}"}'),
    "no query": raw('{"variables": {}}'),
    "query is a list": raw('{"query": ["{me{id}}"]}'),
    "not JSON": raw("query={me{id}}"),
    "NaN": raw('{"query": "{me{id}}", "variables": {"a": NaN}}'),
    "empty": post(""),
    "broken": post("query{me{id}"),
    "fragment on the mutation type": post("query{...F} fragment F on Mutation{logout}"),
    "inline fragment on the mutation type": post("query{... on RootMutation{logout}}"),
    "fragment that acts": post("query{...F} fragment F on Query{deleteUser(id:1){id}}"),
    "fragment nobody uses": post("query{me{id}} fragment F on Query{me{id}}"),
    "fragment twice": post("query{...F} fragment F on Query{me{id}} fragment F on Query{you{id}}"),
    "fragment in itself": post("query{...F} fragment F on Query{me{id} ...F}"),
    "fragment that is missing": post("query{...G}"),
    "an action by name": post("{deleteUser(id:1){id}}"),
    "an action behind an alias": post("{me:orderCancel(id:1){id}}"),
    "an action below": post("{me{sendMessage(to:1){id}}}"),
    "sign out": post("{signOut}"),
    "aliases": post("{a:user(id:1){id} b:user(id:2){id}}"),
    "aliases in fragments": post("{user(id:1){id} ...F} fragment F on Query{b:user(id:2){id}}"),
    "many lookups": post("{" + " ".join(f"a{i}:__typename" for i in range(11)) + "}"),
    "unknown directive": post("query @live{me{id}}"),
    "unknown directive on a field": post("{me{id @defer}}"),
    "deep": post("{a" * 17 + "}" * 17),
    "very deep": post("{a" * 3000 + "}" * 3000),
    "wide": post("{" + " ".join(f"f{i}" for i in range(401)) + "}"),
    "wide through fragments": post("{" + " ".join(f"x{i}{{...F}}" for i in range(30)) + "} fragment F on T{" + " ".join(f"g{i}" for i in range(30)) + "}"),
    "chain of fragments": post("{...F0} " + " ".join(f"fragment F{i} on T{{...F{i + 1}}}" for i in range(450)) + " fragment F450 on T{a}"),
    "long": post("{a(x:\"" + "y" * 20_000 + "\")}"),
    "long variables": post("{a}", variables={"x": "y" * 50_000}),
    "a page of thousands": post("{orders(first:5000){id}}"),
    "a page of thousands in a variable": post("query($n:Int){orders(first:$n){id}}", variables={"n": 5000}),
    "a page of thousands by default": post("query($n:Int=5000){orders(first:$n){id}}"),
    "a page of thousands in an input": post("query($p:P){orders(page:$p){id}}", variables={"p": {"limit": 1e9}}),
    "form": raw("query=%7Bme%7Bid%7D%7D", headers={"Content-Type": "application/x-www-form-urlencoded"}),
    "text": post("{me{id}}", headers={"Content-Type": "text/plain"}),
    "no type": Req(URL, "POST", {}, '{"query": "{me{id}}"}'),
    "two types": post("{me{id}}", headers=(("Content-Type", "application/json"), ("content-type", "text/plain"))),
    "another character set": post("{me{id}}", headers={"Content-Type": "application/json; charset=utf-16"}),
    "packed": post("{me{id}}", headers={**JSON, "Content-Encoding": "gzip"}),
    "method override": post("{me{id}}", headers={**JSON, "X-HTTP-Method-Override": "DELETE"}),
    "another method": Req(URL, "PUT", JSON, '{"query": "{me{id}}"}'),
    "another address": post("{me{id}}", url="https://app.example.com/api/orders"),
    "an address below": post("{me{id}}", url="https://app.example.com/graphql/admin/run"),
    "an operation in the address": post("{me{id}}", url=URL + "?query=mutation%7Blogout%7D"),
    "a name in the address": post("{me{id}}", url=URL + "?operationName=B"),
}


@pytest.mark.parametrize("req", GOOD, ids=lambda r: r.body[:40])
def test_a_plain_query_is_a_read(req):
    assert not_a_read(req) == ""


@pytest.mark.parametrize("name", EVASIVE)
def test_evasive_documents_are_refused(name):
    assert not_a_read(EVASIVE[name])


def test_refusing_costs_no_time():
    import time
    began = time.monotonic()
    for body in ("{" * 20_000, "{a(x:" + "[" * 19_000, "...F " * 4000, '"' * 20_000, "{" + "a:b " * 4900 + "}",
                 " ".join(f"fragment F{i} on T{{...F{i + 1} ...F{i + 1}}}" for i in range(400)) + "{...F0} fragment F400 on T{a}"):
        assert not_a_read(post(body))
    assert time.monotonic() - began < 2


def test_names_and_addresses():
    assert all(map(acts, ("deleteUser", "delete_user", "orderCancel", "logOut", "signUp", "login", "runReport", "setRole")))
    assert not any(map(acts, ("me", "address", "settings", "createdAt", "orders", "subscription", "status", "statistics", "requests", "")))
    assert graphql_path(URL) and graphql_path("https://h/api/gql/v2") and not graphql_path("https://h/graphql-docs") and not graphql_path(URL + "?a=1")
    assert writes_by_get(Req(URL + "?query=mutation%7Ba%7D")) and not writes_by_get(Req(URL + "?query=%7Ba%7D")) and not writes_by_get(Req("https://h/search?query=mutation"))


# ── the switch ───────────────────────────────────────────────────────────────

def parsed(*argv):
    return rules_from(active.parser().parse_args(["auto", "--scope", "app.example.com", *argv]))


def test_off_unless_asked_for():
    assert Rules(include=("a.example.com",)).allow == ("safe",) == parsed().allow
    assert GRAPHQL in parsed("--allow", "graphql-read").allow
    assert GRAPHQL in load_profile('{"include": ["a.example.com"], "allow": ["graphql-read"]}').allow
    with pytest.raises(ValueError):
        load_profile('{"include": ["a.example.com"], "allow": ["graphql"]}')
    with pytest.raises(SystemExit):                                                             # not an option of the other commands
        active.parser().parse_args(["scan", "--scope", "a.example.com", "--allow", "graphql-read", "https://a.example.com/"])


def test_it_is_a_limit_like_the_others():
    """Kept over a resume, never added by one, and dropped where one of two sides does not have it."""
    off, on = Rules(include=("a.example.com",)), Rules(include=("a.example.com",), allow=(GRAPHQL,))
    assert looser(off, on) == ["GraphQL queries by POST are new"] and looser(on, off) == [] and off.fingerprint() != on.fingerprint()
    assert restored(on.to_dict()) == on and GRAPHQL not in both(on, off).allow


# ── the last line: every sender asks with the whole request ──────────────────

def alone(allow=(), **kw):
    guard = Guard(Rules(include=("127.0.0.1",), ports=(kw.pop("port", 80),), reviewed=True, automation="allowed", allow=allow), audit=Audit())
    guard.auto()
    guard.started(True)
    return guard


@pytest.mark.parametrize("name", EVASIVE)
def test_nothing_evasive_passes_the_guard(name):
    assert alone((GRAPHQL,)).vet([EVASIVE[name]]).startswith("held by Auto")


def test_what_passes_by_default():
    guard = alone()
    for method in ("GET", "HEAD", "OPTIONS"):
        assert guard.vet([Req(URL, method)]) == ""
    for req in (*(Req(URL, m) for m in ("POST", "PUT", "PATCH", "DELETE", "TRACE", "PROPFIND", "MKCOL", "get")[:-1]), GOOD[0],
                Req(URL, headers={"X-HTTP-Method-Override": "DELETE"}), Req(URL + "?query=mutation%7Blogout%7D")):
        assert guard.vet([Req(URL), req]).startswith("held by Auto"), req
    assert guard.queries == 0 and len(guard.held) >= 6
    guard.started(False)                             # the operator said yes to this step
    assert guard.vet([Req(URL, "POST")]) == ""


def test_an_allowed_query_is_in_the_log():
    guard = alone((GRAPHQL,))
    assert guard.vet([post("query($id:ID!){order(id:$id){id} me{id}}", variables={"id": "s3cret"})]) == ""
    row = [r for r in guard.audit.recent if r["event"] == "graphql query"]
    assert guard.queries == 1 and row[0]["fields"] == "order, me" and "s3cret" not in json.dumps(row)


def test_no_sender_gets_round_it():
    """A tool that posts in a step it called a read: neither the client nor the raw and the HTTP/2 sender lets it out."""
    from raven.active.h2 import H2Sender
    lab = Lab({"/graphql": lambda r: doc({"data": {}})})
    with guarded(lab, rules(lab, allow=(GRAPHQL,))) as (guard, session):
        guard.auto()
        guard.started(True)
        session.client.vet = guard.vet
        raw_send = RawSender(guard.scope, True, 5, session.client)
        bad, good = post("mutation{logout}", url=lab.url("/graphql")), post("{me{id}}", url=lab.url("/graphql"))
        assert session.client.send(bad).blocked and not lab.hits
        assert all(r.blocked for r in raw_send.race([bad, bad], warmup=False))
        assert raw_send.exchange(bad.url, raw_send.build(bad)).blocked and H2Sender(raw_send).request(bad).blocked
        assert not lab.hits and session.client.send(good).status == 200 and raw_send.exchange(good.url, raw_send.build(good)).status == 200
    assert [h.method for h in lab.hits] == ["POST", "POST"]


# ── a hunt ───────────────────────────────────────────────────────────────────

ORDERS = {"41": ("alice", "Lindenweg 4, Bonn"), "52": ("bob", "12 Mill Lane, Leeds")}


def shop(bad):
    """Small GraphQL endpoint: me, orders and order(id); introspection is on. The twin checks the owner."""
    leaf = lambda name, kind="String": {"name": name, "args": [], "type": {"kind": "SCALAR", "name": kind, "ofType": None}}            # noqa: E731
    order = {"kind": "OBJECT", "name": "Order", "ofType": None}
    schema = {"queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"}, "subscriptionType": None, "directives": [], "types": [
        {"kind": "OBJECT", "name": "Query", "fields": [
            {"name": "orders", "args": [], "type": {"kind": "LIST", "name": None, "ofType": order}},
            {"name": "order", "args": [{"name": "id", "type": {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "ID", "ofType": None}}}], "type": order},
            {"name": "cancelOrder", "args": [{"name": "id", "type": {"kind": "SCALAR", "name": "ID", "ofType": None}}], "type": order}]},
        {"kind": "OBJECT", "name": "Mutation", "fields": [{"name": "logout", "args": [], "type": {"kind": "SCALAR", "name": "Boolean", "ofType": None}}]},
        {"kind": "OBJECT", "name": "Order", "fields": [leaf("id", "ID"), leaf("email"), leaf("address"), leaf("total", "Float")]}]}

    def show(key):
        owner, address = ORDERS[key]
        return {"__typename": "Order", "id": key, "email": f"{owner}@widgets-{owner}.io", "address": address, "total": 129.5 + int(key)}

    def serve(r):
        sent = json.loads(r.body)
        query = sent["query"] if isinstance(sent, dict) else ""
        alias, one = re.search(r"(\w+):__typename", query), re.search(r'order\(id:\s*"(\w+)"', query)
        if alias:
            return doc({"data": {alias[1]: "Mutation" if query.startswith("mutation") else "Query"}})
        if "__schema" in query:
            return doc({"data": {"__schema": schema}})
        if one:
            mine = one[1] in ORDERS and who(r) and (bad or ORDERS[one[1]][0] == who(r))
            return doc({"data": {"order": show(one[1]) if mine else None}, **({} if mine else {"errors": [{"message": "Not authorized"}]})})
        if "orders" in query:
            return doc({"data": {"orders": [show(k) for k, (owner, _) in ORDERS.items() if owner == who(r)]}} if who(r) else {"errors": [{"message": "Not authenticated"}]})
        return doc({"errors": [{"message": 'Cannot query field "x" on type "Query".'}]}, 400)
    return Lab({"/": lambda r: page("<div id=app></div><script>fetch('/graphql', {method: 'POST', headers: {'Content-Type': 'application/json'}, "
                                    "body: JSON.stringify({query: '{orders{id}}'})})</script><a href=/api/me>me</a>"),
                "/api/me": lambda r: doc({"id": 9000 + len(who(r)), "email": f"{who(r)}@widgets-{who(r)}.io"}) if who(r) else doc({}, 401), "/graphql": serve})


def reviewed(lab, allow):
    return hunt(lab, rules(lab, allow=allow), before=as_alice, identities=BOB, options=SMALL)


def test_held_by_default(only):  # noqa: F811
    only(skill("g", "has:graphql", tools="graphql"))
    lab = shop(True)
    out, guard, _ = reviewed(lab, ())
    assert state(out, "Review the graphql endpoint") == ["held"] * len(state(out, "Review the graphql endpoint")) != []
    assert {h.method for h in lab.hits} <= {"GET", "HEAD", "OPTIONS"} and guard.queries == 0 and out["findings"] == []
    assert any(" graphql " in c for s in out["next_steps"] for c in s["commands"])


@pytest.mark.parametrize("bad", [True, False])
def test_allowed_it_sends_queries_only(only, bad):  # noqa: F811
    only(skill("g", "has:graphql", tools="graphql"))
    lab = shop(bad)
    out, guard, _ = reviewed(lab, (GRAPHQL,))
    posts = [h for h in lab.hits if h.method == "POST"]
    assert posts and {h.method for h in lab.hits} <= {"GET", "HEAD", "OPTIONS", "POST"} and {h.path for h in posts} == {"/graphql"}
    for h in posts:
        sent = Req(lab.url(h.raw_path), "POST", {"Content-Type": h.headers["content-type"]}, h.body if isinstance(h.body, str) else h.body.decode())
        assert not_a_read(sent) == "" and "cancelOrder" not in sent.body, sent.body
    assert guard.queries == len(posts) == len([1 for h in lab.hits if h.method != "GET" and h.method != "HEAD" and h.method != "OPTIONS"])
    access = [f for f in out["findings"] if f["check_id"] == "authz.bola"]
    assert [f["proof"]["verdict"] for f in access] == (["reproduced"] if bad else []), out["steps"]
    text = to_markdown(out, guard.snapshot())
    assert f"GraphQL queries by POST, one at a time, never a mutation ({len(posts)} sent)" in text


def test_the_tool_itself_can_keep_to_queries():
    from raven.active.session import Session, coerce_params
    lab = shop(True)
    try:
        session = Session(Client(__import__("raven.sec_ai.cli", fromlist=["x"]).make_sender(__import__("raven.scope", fromlist=["x"]).Scope(
            ["127.0.0.1"], [], [lab.port]), True, 5), allows_url=lambda u: True, rate=10_000), None)
        session.scope = type("S", (), {"allows_host": lambda s, h: True, "allows_url": lambda s, u: True})()
        out = graphql.run(session, coerce_params(graphql, {"url": lab.url("/graphql"), "queries_only": True}))
    finally:
        lab.close()
    sent = [h.body if isinstance(h.body, str) else h.body.decode() for h in lab.hits if h.method == "POST"]
    assert sent and not any(b.startswith("[") or '"mutation' in b for b in sent) and out.data["left_out"] and any("queries only" in line for line in out.lines)


def test_captured_queries_are_replayed_when_allowed(only):  # noqa: F811
    only(skill("idor", "has:two-accounts", tools="authz"))
    for allow in ((), (GRAPHQL,)):
        lab = shop(True)
        seeds = [post('{order(id:"41"){id email address}}', url=lab.url("/graphql")), post("mutation{logout}", url=lab.url("/graphql")),
                 post('#\n{order(id:"41"){id}}', url=lab.url("/graphql"))]
        out, _, _ = two_accounts(lab, seeds=seeds) if not allow else hunt(
            lab, rules(lab, allow=allow), before=as_alice, identities=BOB, options=SMALL, seeds=seeds)
        bodies = {json.loads(h.body)["query"][:12] for h in lab.hits if h.method == "POST"}
        assert all(b.startswith("{order") for b in bodies) and bool(bodies) is bool(allow)
        assert [f["check_id"] for f in out["findings"]] == (["authz.bola"] if allow else [])
