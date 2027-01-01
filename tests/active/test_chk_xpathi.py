"""XPath injection checks against a small predicate evaluator (and lxml where it is installed) and safe twins."""
import random
import re
import secrets
import sqlite3
from urllib.parse import quote

import pytest

from raven.active.checks import sqli, xpathi
from raven.active.http import Req

from .lab import Lab, run_check
from .test_noise_injection import NAMES, ROUTES

H = {"Content-Type": "text/html"}
CHECKS = (xpathi.XpathError, xpathi.XpathBoolean)
USERS = [{"name": "alice", "id": "7"}, {"name": "bob", "id": "8"}]
TOKEN = re.compile(r"\s*(?:'([^']*)'|\"([^\"]*)\"|(\d+)|@(\w+)|(and|or)\b|(starts-with|contains)|(=|\(|\)|,))")


class XPathError(Exception):
    pass


def holds(predicate, user):
    """Evaluates the predicate subset the payloads use; XPath rules for ``and`` in lower case and starts-with()."""
    out, i = [], 0
    while predicate[i:].strip():
        m = TOKEN.match(predicate, i)
        if not m:
            raise XPathError
        i = m.end()
        text = m[1] if m[1] is not None else m[2]
        out.append(repr(text) if text is not None else repr(m[3]) if m[3] else repr(user.get(m[4], "")) if m[4] else
                   f" {m[5]} " if m[5] else {"starts-with": "starts", "contains": "contains"}[m[6]] if m[6] else
                   "==" if m[7] == "=" else m[7])
    try:
        return eval("".join(out), {"__builtins__": {}, "starts": lambda a, b: a.startswith(b), "contains": lambda a, b: b in a})
    except Exception:
        raise XPathError from None


def page(names, extra=""):
    return 200, H, f"<h1>Users</h1>{extra}<p>{len(names)} found</p>" + "".join(f"<li>{n}</li>" for n in names)


def document(template, loud=False, clean=lambda v: v, extra=lambda v: ""):
    def route(r):
        v = r.query.get("u", "")
        try:
            return page([u["name"] for u in USERS if holds(template.replace("{}", clean(v)), u)], extra(v))
        except XPathError:
            return 500, H, "Warning: SimpleXMLElement::xpath(): Invalid expression" if loud else "oops"
    return route


def scan(check, route, path="/p?u=alice"):
    lab = Lab({"/*": route})
    with lab.session() as s:
        s.client.back_off = lambda *a: None
        return run_check(s, check(), Req(lab.url(path))), lab.hits


CASES = [("@name='{}'", "alice", "single-quoted string"), ('@name="{}"', "alice", "double-quoted string"),
         ("contains(@name,'{}')", "alice", "single-quoted function argument"), ("@id={}", "7", "number"),
         ('contains(@name,"{}")', "alice", "double-quoted function argument")]


@pytest.mark.parametrize("template,value,context", CASES)
def test_finds(template, value, context):
    found, hits = scan(xpathi.XpathBoolean, document(template, extra=lambda v: f"<p>Results for {v}</p>"), f"/p?u={value}")
    assert [f.detail["context"] for f in found] == [context] and found[0].confidence == "confirmed"
    assert len(hits) <= 2 + 22 and not any(" or " in h.query["u"] for h in hits)
    found, hits = scan(xpathi.XpathError, document(template, loud=True), f"/p?u={value}")
    assert len(found) == 1 and "Invalid expression" in found[0].evidence and len(hits) <= 2 + 9


@pytest.mark.parametrize("template,value,context", CASES)
def test_finds_in_a_real_engine(template, value, context):
    etree = pytest.importorskip("lxml.etree")
    doc = etree.fromstring('<users><user name="alice" id="7"/><user name="bob" id="8"/></users>')

    def route(r):
        try:
            return page([u.get("name") for u in doc.xpath(f"//user[{template.replace('{}', r.query['u'])}]")])
        except etree.XPathError as exc:
            return 500, H, f"lxml.etree.{type(exc).__name__}: {exc}"
    assert [f.detail["context"] for f in scan(xpathi.XpathBoolean, route, f"/p?u={value}")[0]] == [context]
    assert len(scan(xpathi.XpathError, route, f"/p?u={value}")[0]) == 1
    assert scan(sqli.SqlBoolean, route, f"/p?u={value}")[0] == scan(sqli.SqlError, route, f"/p?u={value}")[0] == []


def sql(loud):
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.executescript("create table u(id integer, name text); insert into u values (7,'alice'),(8,'bob');")

    def route(r):
        try:
            return page([n for n, in db.execute(f"select name from u where name='{r.query['u']}'")])
        except sqlite3.Error as exc:
            return 500, H, f"sqlite3.OperationalError: {exc}" if loud else "oops"
    return route


def test_sql_injection_is_left_to_sqli():
    assert scan(sqli.SqlBoolean, sql(False))[0] and scan(sqli.SqlError, sql(True))[0]
    assert [f for c in CHECKS for loud in (False, True) for f in scan(c, sql(loud))[0]] == []
    mysql = lambda r: (500, H, "XPATH syntax error: '~8.0~'") if "'" in r.query["u"] else (200, H, "ok")
    assert scan(xpathi.XpathError, mysql)[0] == []


def coin(seed):
    rng = random.Random(seed)
    return lambda r: (200, H, rng.choice(("<p>one</p>\n<p>two</p>", "<p>none</p>")))


SAFE = {
    "bound": lambda r: page([u["name"] for u in USERS if u["name"] == r.query["u"]]),
    "echo": lambda r: (200, H, f"<p>{r.raw_path} {r.query['u']}</p>"),
    "constant error": lambda r: (500, H, "XPathExpressionException"),
    "constant error 200": lambda r: (200, H, "DOMXPath::query(): Invalid expression"),
    "random": lambda r: (200, H, f"<p>{secrets.token_hex(3)}</p>"),
    "coin": coin(3),
    "waf": lambda r: (403, H, "<h1>Blocked</h1>") if re.search(r"['\"()]", r.query["u"]) else page(["alice"]),
    "waf names xpath": lambda r: (403, H, "invalid xpath") if re.search(r"['\"]", r.query["u"]) else page(["alice"]),
    "soft 404": lambda r: (200, H, "<h1>Nobody</h1>") if r.query["u"] != "alice" else (200, H, "<h1>Alice</h1>"),
    "strips quotes": document("@name='{}'", clean=lambda v: re.sub(r"['\"]", "", v)),
}


@pytest.mark.parametrize("name", SAFE)
@pytest.mark.parametrize("check", CHECKS)
def test_safe_twins(check, name):
    found, hits = scan(check, SAFE[name])
    assert found == [] and len(hits) <= 2 + 22


def test_coin_flips_never_match():
    for seed in range(30):
        assert scan(xpathi.XpathBoolean, coin(seed))[0] == []


def test_noisy_site_is_silent():
    for check in CHECKS:
        for path, route in ROUTES.items():
            assert scan(check, route, f"{path}?{NAMES.get(path, 'q')}={quote('lamp')}")[0] == [], path
