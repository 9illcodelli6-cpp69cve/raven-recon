"""LDAP injection checks against a small RFC 4515 filter evaluator and its safe twins."""
import random
import re
import secrets
from urllib.parse import quote

import pytest

from raven.active.checks import ldapi, nosqli, sqli
from raven.active.http import Req

from .lab import Lab, run_check
from .test_noise_injection import NAMES, ROUTES

H = {"Content-Type": "text/html"}
CHECKS = (ldapi.LdapError, ldapi.LdapBoolean)
PEOPLE = [{"objectclass": "person", "uid": "alice", "cn": "Alice A", "mail": "alice@x.test"},
          {"objectclass": "person", "uid": "bob", "cn": "Bob B", "mail": "bob@x.test"}]


class FilterError(Exception):
    pass


def parse(text):
    """Filter text to a function entry -> True, False or None (undefined)."""
    def node(i):
        if text[i:i + 1] != "(":
            raise FilterError
        op = text[i + 1:i + 2]
        if op in ("&", "|", "!"):
            i, parts = i + 2, []
            while text[i:i + 1] == "(":
                part, i = node(i)
                parts.append(part)
            if text[i:i + 1] != ")" or not parts or op == "!" and len(parts) != 1:
                raise FilterError
            def test(e):
                got = [p(e) for p in parts]
                if op == "!":
                    return None if got[0] is None else not got[0]
                stop = op == "|"
                return stop if stop in got else None if None in got else not stop
            return test, i + 1
        m = re.compile(r"([a-zA-Z]+)=([^()]*)\)").match(text, i + 1)
        if not m or re.search(r"\\(?![0-9a-fA-F]{2})", m[2]):
            raise FilterError
        name, want = m[1].lower(), [re.sub(r"\\(..)", lambda h: chr(int(h[1], 16)), p).lower() for p in m[2].split("*")]
        rx = re.compile(".*".join(map(re.escape, want)), re.S)
        return (lambda e: None if name not in PEOPLE[0] else name in e and bool(rx.fullmatch(e[name].lower()))), m.end()
    test, end = node(0)
    if end != len(text):
        raise FilterError
    return test


def escape(v):
    return re.sub(r"[\\*()\0]", lambda m: f"\\{ord(m[0]):02x}", v)


def directory(template, loud=False, clean=lambda v: v, extra=lambda v: ""):
    def route(r):
        v = r.query.get("u", "")
        try:
            found = [e["cn"] for e in PEOPLE if parse(template.replace("{}", clean(v)))(e) is True]
        except FilterError:
            return 500, H, "<p>javax.naming.directory.InvalidSearchFilterException: Unbalanced parenthesis</p>" if loud else "oops"
        return 200, H, f"<h1>People</h1>{extra(v)}<p>{len(found)} found</p>" + "".join(f"<li>{c}</li>" for c in found)
    return route


def scan(check, route, path="/p?u=alice", method="GET"):
    lab = Lab({"/*": route})
    with lab.session(allow=("safe", "state_changing")) as s:
        s.client.back_off = lambda *a: None
        return run_check(s, check(), Req(lab.url(path), method)), lab.hits


AND, BARE, OR = "(&(objectClass=person)(uid={}))", "(uid={})", "(|(uid={})(mail={}))"


@pytest.mark.parametrize("template,conditions", [(AND, True), (BARE, False), (OR, False)])
def test_boolean_finds(template, conditions):
    found, hits = scan(ldapi.LdapBoolean, directory(template, extra=lambda v: f"<p>Results for {v}</p>"))
    assert len(found) == 1 and found[0].confidence == "confirmed" and found[0].severity == "high"
    assert found[0].detail["via"] == "escape" and found[0].detail["conditions"] is conditions
    assert len(hits) <= 2 + 3 + 18 and not any("*" in h.query["u"].replace("(objectClass=*", "") for h in hits)


def test_conditions_alone_are_enough():
    """A front end that removes backslashes."""
    found, hits = scan(ldapi.LdapBoolean, directory(AND, clean=lambda v: v.replace("\\", "")))
    assert [f.detail["via"] for f in found] == ["condition"] and len(hits) <= 2 + 18


def test_conditions_are_sent_only_to_reads():
    found, hits = scan(ldapi.LdapBoolean, directory(AND), "/users/delete?u=alice")
    assert len(found) == 1 and not any("(" in h.query["u"] for h in hits)


@pytest.mark.parametrize("template", [AND, BARE, OR])
def test_error_finds(template):
    found, hits = scan(ldapi.LdapError, directory(template, loud=True))
    assert len(found) == 1 and "InvalidSearchFilter" in found[0].evidence and len(hits) <= 2 + 5


@pytest.mark.parametrize("text", ["ldap_search(): Search: Bad search filter", "ldap.FILTER_ERROR: {'desc': 'Bad search filter'}",
                                  "The (uid=x)() search filter is invalid.", "Net::LDAP::FilterSyntaxInvalidError",
                                  'LDAP Result Code 201 "Filter Compile Error": ldap: unexpected end of filter'])
def test_error_texts(text):
    assert ldapi.ldap_error(type("R", (), {"body": f"<b>{text}</b>"})())


def coin(seed):
    rng = random.Random(seed)
    return lambda r: (200, H, rng.choice(("<p>one</p>\n<p>two</p>", "<p>none</p>")))


SAFE = {
    "escaped": directory(AND, loud=True, clean=escape),
    "allow-list": lambda r: directory(AND)(r) if r.query["u"].isalnum() else (400, H, "letters only"),
    "echo": lambda r: (200, H, f"<p>{r.raw_path} {r.query['u']}</p>"),
    "constant error": lambda r: (500, H, "Bad search filter"),
    "constant error 200": lambda r: (200, H, "InvalidSearchFilterException"),
    "random": lambda r: (200, H, f"<p>{secrets.token_hex(3)}</p>"),
    "coin": coin(3),
    "waf": lambda r: (403, H, "<h1>Blocked</h1>") if re.search(r"[()\\*]", r.query["u"]) else directory(AND, clean=escape)(r),
    "waf names filters": lambda r: (403, H, "Bad search filter") if re.search(r"[()\\*]", r.query["u"]) else (200, H, "ok"),
    "soft 404": lambda r: (200, H, "<h1>Nobody</h1>") if r.query["u"] != "alice" else (200, H, "<h1>Alice</h1>"),
    "strips punctuation": directory(AND, clean=lambda v: re.sub(r"[^\w]", "", v)),
}


@pytest.mark.parametrize("name", SAFE)
@pytest.mark.parametrize("check", CHECKS)
def test_safe_twins(check, name):
    found, hits = scan(check, SAFE[name])
    assert found == [] and len(hits) <= 2 + 18


def test_coin_flips_never_match():
    for seed in range(30):
        assert scan(ldapi.LdapBoolean, coin(seed))[0] == []


def test_noisy_site_is_silent():
    for check in CHECKS:
        for path, route in ROUTES.items():
            assert scan(check, route, f"{path}?{NAMES.get(path, 'q')}={quote('lamp')}")[0] == [], path


def test_other_injections_are_not_reported_twice():
    for check in (sqli.SqlBoolean, sqli.SqlError, nosqli.NoSqlWhere):
        assert scan(check, directory(AND, loud=True))[0] == []


def test_escape_keeps_or_changes_one_character():
    assert ldapi.escape_at("alice", 4) == "alic\\65" and ldapi.escape_at("é", 0) == "\\c3\\a9"
    assert all(ldapi.escape_at("bob", 0, True)[1:3] not in ("62", "42") for _ in range(50))
