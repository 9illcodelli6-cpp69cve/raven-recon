"""NoSQL injection checks against a small MongoDB matcher and its safe twins."""
import itertools
import json
import random
import re

import pytest

from raven.active.checks import nosqli
from raven.active.http import Req
from raven.active.loginguard import LoginGuard
from raven.active.model import insertion_points

from .lab import Lab, run_check

H = {"Content-Type": "text/html"}
J = {"Content-Type": "application/json"}
USERS = [{"name": "alice", "pw": "s3cret", "age": 30}, {"name": "bob", "pw": "hunter2", "age": 41}]


class MongoError(Exception):
    pass


def js(expr, doc, mongo=True):
    """Evaluates the JavaScript subset the payloads use."""
    known = {"ISODate", "sleep"} if mongo else set()
    out, rest = [], expr
    rules = ((r"\s+", lambda m: ""), (r"this\.(\w+)", lambda m: repr(doc.get(m[1]))),
             (r"typeof (\w+)", lambda m: repr("function" if m[1] in known else "undefined")),
             (r"'((?:[^'\\\n]|\\.)*)'|\"((?:[^\"\\\n]|\\.)*)\"", lambda m: repr(re.sub(r"\\(.)", r"\1", m[1] or m[2] or ""))),
             (r"\d+", lambda m: m[0]), (r"==|-", lambda m: m[0]), (r"&&", lambda m: " and "), (r"\|\|", lambda m: " or "))
    while rest:
        for rx, emit in rules:
            m = re.match(rx, rest)
            if m:
                out.append(emit(m))
                rest = rest[m.end():]
                break
        else:
            raise MongoError("MongoServerError: SyntaxError: unterminated string literal")
    try:
        return bool(eval("".join(out), {"__builtins__": {}}))
    except (SyntaxError, TypeError):
        raise MongoError("MongoServerError: SyntaxError: unexpected token")


def match(doc, query):
    ops = {"$eq": lambda a, b: a == b, "$ne": lambda a, b: a != b,
           "$in": lambda a, b: a in b, "$nin": lambda a, b: a not in b}
    for field, want in query.items():
        if field == "$where":
            if not js(want, doc):
                return False
        elif isinstance(want, dict) and any(k.startswith("$") for k in want):
            for op, arg in want.items():
                if op not in ops:
                    raise MongoError(f"MongoServerError: unknown operator: {op}")
                if op in ("$in", "$nin") and not isinstance(arg, list):
                    raise MongoError(f"MongoServerError: {op} needs an array")
                if not ops[op](doc.get(field), arg):
                    return False
        elif doc.get(field) != want:
            return False
    return True


def qs(pairs):
    """``a[$in][]=x`` to nested objects, like Express with the qs parser."""
    out = {}
    for name, values in pairs.items():
        m = re.fullmatch(r"(\w+)(?:\[([^\]]+)\](\[\])?)?", name)
        if not m:
            continue
        if m[2]:
            out.setdefault(m[1], {})[m[2]] = list(values) if m[3] else values[0]
        else:
            out[m[1]] = values[0]
    return out


def listing(query, loud=False, extra=""):
    try:
        found = [u["name"] for u in USERS if match(u, query)]
    except MongoError as e:
        return 500, H, str(e) if loud else "error"
    return 200, H, f"<h1>Users</h1>\n{extra}\n<p>{len(found)} found</p>\n" + "\n".join(f"<li>{n}</li>" for n in found)


def scan(check, route, path, *, method="GET", headers=(), body="", kind=None, name=None, guess=0):
    lab = Lab({"/p*": route, "/login": route, "/search": route, "/password/reset": route, "/users/delete": route})
    with lab.session(allow=("safe", "state_changing")) as s:
        if guess:                       # the operator's --fuzz-login --login-attempts N
            s.client.logins = LoginGuard(guess, fuzz=True)
        found = run_check(s, check(), Req(lab.url(path), method, headers, body), kind=kind, name=name)
    return found, lab.hits


def sent_operators(hits):
    return set(re.findall(r"\$(?:ne|nin|eq|in)\b", " ".join(h.raw_path.replace("%24", "$") + " " + h.body.replace(
        "%24", "$") for h in hits)))


# ── operators ────────────────────────────────────────────────────────────────

def test_operator_in_query_uses_only_narrowing_forms():
    found, hits = scan(nosqli.NoSqlOperator, lambda r: listing({"name": qs(r.query_all)["name"]}), "/p?name=alice")
    assert len(found) == 1 and found[0].confidence == "confirmed" and found[0].detail["operator"] == "$in"
    assert sent_operators(hits) == {"$eq", "$in"} and len(hits) <= 2 + 3 + 13


def test_operator_survives_echo():
    def route(r):
        name = qs(r.query_all)["name"]
        return listing({"name": name}, extra=f"Results for {name if isinstance(name, str) else '[object Object]'}")
    assert scan(nosqli.NoSqlOperator, route, "/p?name=alice")[0]


def login(r):
    q = json.loads(r.body) if "json" in r.headers["content-type"] else qs({k: [v] if not k.endswith("[]") else [v]
                                                                          for k, v in r.form.items()})
    try:
        ok = any(match(u, {"name": q["name"], "pw": q["pw"]}) for u in USERS)
    except MongoError:
        return 500, J, "{}"
    return (200, J, '{"ok":true}') if ok else (401, J, '{"error":"bad login"}')


@pytest.mark.parametrize("ctype,body", [
    ("application/json", '{"name": "alice", "pw": "wrong"}'),
    ("application/x-www-form-urlencoded", "name=alice&pw=wrong")])
def test_operator_on_a_failed_login_uses_ne(ctype, body):
    found, hits = scan(nosqli.NoSqlOperator, login, "/login", method="POST", headers={"Content-Type": ctype}, body=body, guess=20)
    assert [(f.param, f.detail["operator"]) for f in found] == [("pw", "$ne")]
    assert len(hits) <= 2 + 2 + 13
    found, hits = scan(nosqli.NoSqlOperator, login, "/login", method="POST", headers={"Content-Type": ctype}, body=body)
    assert found == [] and len(hits) == 2               # without that word: the recorded login, and no guess


def test_operator_keeps_json_types():
    route = lambda r: listing({"age": r.json["f"]["age"]})
    found, hits = scan(nosqli.NoSqlOperator, route, "/search", method="POST", headers=J, body='{"f": {"age": 30}}')
    assert [f.param for f in found] == ["f.age"] and '{"$in": [30]}' in found[0].request.body


@pytest.mark.parametrize("path", ["/password/reset", "/users/delete", "/p"])
def test_widening_operators_are_never_sent_to_a_write(path):
    found, hits = scan(nosqli.NoSqlOperator, login, path, method="POST", headers=J, body='{"name":"alice","pw":"no"}')
    assert found == [] and not {"$ne", "$nin"} & sent_operators(hits)


def flat(r):
    """Takes the inner value whatever the key is."""
    v = qs(r.query_all)["name"]
    while isinstance(v, (dict, list)):
        v = list(v.values())[0] if isinstance(v, dict) else v[0]
    return listing({"name": v})


def coin_route(seed):
    rng = random.Random(seed)
    n = itertools.count()
    return lambda r: (200, H, "<p>one</p>\n<p>two</p>" if next(n) < 2 or rng.random() < .5 else "<p>none</p>")


def reject(r):
    return listing({"name": r.query["name"]}) if "name" in r.query else (400, H, "name must be a string")


SAFE = {
    "cast to string": lambda r: listing({"name": str(qs(r.query_all)["name"])}),
    "inner value": flat,
    "validated": reject,
    "ignored": lambda r: (200, H, "static"),
    "echo": lambda r: (200, H, f"<p>{r.raw_path}</p>"),
    "always 500": lambda r: (500, H, "MongoServerError: unknown operator: $x SyntaxError"),
    "always 200 loud": lambda r: (200, H, "MongoServerError: SyntaxError: unterminated string literal"),
    "coin": coin_route(1),
}


@pytest.mark.parametrize("name", SAFE)
@pytest.mark.parametrize("value", ["alice", "nobody"])
@pytest.mark.parametrize("check", [nosqli.NoSqlOperator, nosqli.NoSqlError, nosqli.NoSqlWhere])
def test_safe_pages(check, value, name):
    found, hits = scan(check, SAFE[name], f"/p?name={value}", kind="query")
    assert found == [] and len(hits) <= 2 + 8


def test_array_type_confusion_is_not_an_operator():
    # PHP's strcmp() accepts any array: a real bug, but not evaluation of an operator.
    def route(r):
        pw = r.json["pw"]
        return (200, J, '{"ok":true}') if pw == "s3cret" or not isinstance(pw, str) else (401, J, '{"error":"no"}')
    assert scan(nosqli.NoSqlOperator, route, "/login", method="POST", headers=J, body='{"pw":"wrong"}')[0] == []


def test_coin_flips_never_match():
    for seed in range(25):
        assert scan(nosqli.NoSqlOperator, coin_route(seed), "/p?name=alice")[0] == []
        assert scan(nosqli.NoSqlWhere, coin_route(seed), "/p?name=alice")[0] == []


def test_random_server_errors_are_no_answer():
    # Whether a URL fails is random but then stays so (a cache in front), which looks like a selection.
    for seed in range(300):
        def route(r, seed=seed):
            if r.query.get("name") == "alice":
                return 200, H, "<p>static</p>"
            return (500, H, "error") if random.Random(f"{seed}{r.raw_path}").random() < .6 else (200, H, "<p>static</p>")
        assert scan(nosqli.NoSqlOperator, route, "/p?name=alice")[0] == [], seed


def test_operator_is_found_where_an_invented_operator_gives_500():
    found, _ = scan(nosqli.NoSqlOperator, lambda r: listing(qs(r.query_all)), "/p?name=alice")
    assert len(found) == 1


# ── errors ───────────────────────────────────────────────────────────────────

def test_error_from_unknown_operator():
    found, hits = scan(nosqli.NoSqlError, lambda r: listing({"name": qs(r.query_all)["name"]}, loud=True), "/p?name=alice")
    assert len(found) == 1 and found[0].detail["via"] == "operator" and found[0].confidence == "confirmed"
    assert len(hits) <= 2 + 3


def where(template, loud=False):
    return lambda r: listing({"$where": template.replace("{}", r.query.get("v", ""))}, loud)


@pytest.mark.parametrize("template,value", [("this.name == '{}'", "alice"), ('this.name == "{}"', "alice"),
                                            ("this.age == {}", "30")])
def test_error_from_where_script(template, value):
    found, hits = scan(nosqli.NoSqlError, where(template, loud=True), f"/p?v={value}")
    assert len(found) == 1 and {k: v for k, v in found[0].detail.items() if k != "exchange"} == {"dbms": "MongoDB", "via": "javascript"}
    assert len(hits) <= 2 + 6


def test_error_ignores_json_parse_and_cast_errors():
    for text in ("SyntaxError: Unexpected token ' in JSON at position 9",
                 "CastError: Cast to ObjectId failed for value"):
        route = lambda r, text=text: (200, H, "ok") if r.query.get("v", "").isalnum() else (500, H, text)
        assert scan(nosqli.NoSqlError, route, "/p?v=alice")[0] == []


# ── server-side JavaScript ───────────────────────────────────────────────────

@pytest.mark.parametrize("template,value,context", [
    ("this.name == '{}'", "alice", "single-quoted string"), ('this.name == "{}"', "alice", "double-quoted string"),
    ("this.age == {}", "30", "number")])
def test_where_finds(template, value, context):
    found, hits = scan(nosqli.NoSqlWhere, where(template), f"/p?v={value}")
    assert len(found) == 1 and found[0].detail["context"] == context and found[0].detail["dbms"] == "MongoDB"
    assert found[0].confidence == "confirmed" and "||" not in found[0].detail["true"] and len(hits) <= 2 + 22


def test_where_needs_javascript():
    """A language with && and == but without JavaScript's typeof is left to other checks."""
    def route(r):
        v = r.query["v"]
        return (500, H, "error") if "typeof" in v else where("this.name == '{}'")(r)
    assert scan(nosqli.NoSqlWhere, route, "/p?v=alice")[0] == []


def test_operand_replaces_only_its_own_pair():
    p = [p for p in insertion_points(Req("http://h.test/a?x=1&f[name]=b&x=2")) if p.name == "f[name]"][0]
    op = nosqli.Operand.at(p)
    assert op.request({"$in": ["b", "c"]}).url == "http://h.test/a?x=1&f[name][%24in][]=b&f[name][%24in][]=c&x=2"
