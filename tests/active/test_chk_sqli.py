"""SQL injection checks against real SQLite queries and their safe twins."""
import html
import itertools
import json
import random
import re
import shlex
import sqlite3
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, quote, urlsplit

import pytest

from raven.active.checks import sqli
from raven.active.http import Client, Req, Resp
from raven.active.session import Session

from .lab import Lab, run_check

H = {"Content-Type": "text/html"}
ROWS = [(7, "alice", "red", 30), (8, "bob", "green", 20), (9, "carol", "red", 10)]


def db():
    con = sqlite3.connect(":memory:")
    con.execute("create table t(id integer, name text, color text, score integer)")
    con.executemany("insert into t values(?,?,?,?)", ROWS)
    return con


def page(rows, extra=""):
    items = "".join(f"<li>{html.escape(str(r))}</li>\n" for r in rows)
    return f"<html><h1>Shop</h1>\n{extra}\n<ul>\n{items}</ul>\n<p>{'found' if rows else 'nothing here'}</p></html>"


def run(sql, args=()):
    return db().execute(sql, args).fetchall()


def quiet(sql):
    """Route that concatenates ``v`` into ``sql`` and hides database errors."""
    def route(r):
        try:
            return 200, H, page(run(sql.replace("{}", r.query["v"])))
        except sqlite3.Error:
            return 500, H, "<h1>Something went wrong</h1>"
    return route


def loud(sql, wrap=lambda e: f"<pre>sqlite3.OperationalError: {html.escape(str(e))}</pre>"):
    def route(r):
        try:
            return 200, H, page(run(sql.replace("{}", r.query["v"])))
        except sqlite3.Error as e:
            return 500, H, wrap(e)
    return route


def bound(sql, echo=lambda v: ""):
    return lambda r: (200, H, page(run(sql, (r.query["v"],)), echo(r.query["v"])))


def scan(check, route, value, **kw):
    lab = Lab({"/p": route})
    with lab.session(**kw) as s:
        found = run_check(s, check(), Req(lab.url("/p?v=" + value)), kind="query")
    return found, len(lab.hits)


INJECTABLE = [
    ("select * from t where id={}", "7", "numeric"),
    ("select * from t where id in ({})", "7", "numeric expression"),
    ("select * from t where name='{}'", "alice", "single-quoted string"),
    ("select * from t where id='{}'", "7", "single-quoted string"),
    ("select * from t where name like '%{}%'", "li", "LIKE pattern"),
    ("select * from t where name in ('{}')", "alice", "single-quoted string in parentheses"),
    ("select id, name from t order by {}", "score", "ORDER BY expression"),
]


@pytest.mark.parametrize("sql,value,context", INJECTABLE)
def test_boolean_finds(sql, value, context):
    found, hits = scan(sqli.SqlBoolean, quiet(sql), value)
    assert len(found) == 1, sql
    f = found[0]
    assert f.confidence == "confirmed" and f.detail["context"] == context and f.detail["dbms"] == "SQLite"
    assert f.param == "v" and hits <= 2 + 28
    assert not re.search(r"\bOR\b|--|#|;", f.detail["true"] + f.detail["false"])


NAV = "\n".join(f"<li>menu entry {i}</li>" for i in range(400))


def reply(sql, show, value=lambda r: r.query["v"], coerce=lambda text: text):
    def route(r):
        try:
            return show(run(coerce(sql.replace("{}", value(r)))), value(r))
        except sqlite3.Error:
            return 500, H, "<h1>Something went wrong</h1>"
    return route


def count(rows, v):
    return 200, H, f"<ul>{NAV}</ul>\n<p>{len(rows)} results</p>"


@pytest.mark.parametrize("sql,value,context", [
    ("select * from t where name='{}'", "alice", "single-quoted string"),
    ("select * from t where (name like '%{}%' or color like '%{}%') and score>5", "re", "LIKE pattern"),
    ("select * from t where name like '%{}%'", "", "LIKE pattern"),
    ("select * from t where lower(name) like lower('%{}%')", "li", "LIKE pattern in parentheses"),
    ("select * from t where id in (1,{},3)", "7", "numeric expression"),
    ("select * from t where id in ({})", "7,8", "numeric list"),
    ("select * from t where score>={}", "20.0", "numeric")])
def test_boolean_finds_a_changed_count_on_a_long_page(sql, value, context):
    found, hits = scan(sqli.SqlBoolean, reply(sql, count), value)
    assert [f.detail["context"] for f in found] == [context] and hits <= 2 + 16 + 18


def test_boolean_other_answers():
    by_name = "select * from t where name='{}'"
    for show in (lambda rows, v: (200, {"Content-Type": "application/json"}, '{"ok":true,"count":%d}' % len(rows)),
                 lambda rows, v: (302, {"Location": "/home" if rows else "/login"}, ""),
                 lambda rows, v: (200, H, f"<p>{html.escape(v).upper()}</p>\n<p>{html.escape(v.upper())}</p>\n{len(rows)}")):
        assert scan(sqli.SqlBoolean, reply(by_name, show), "alice")[0]


def test_boolean_integer_in_quotes():
    """MySQL compares a number with a string by its leading digits, so '7-0' equals 7."""
    mysql = lambda text: re.sub(r"id='(-?\d+)[^']*'", r"id=\1", text)
    found, _ = scan(sqli.SqlBoolean, reply("select * from t where id='{}'", count, coerce=mysql), "7")
    assert [f.detail["context"] for f in found] == ["single-quoted string"]


def test_boolean_integer_in_json():
    lab = Lab({"/p": reply("select * from t where id={}", count, value=lambda r: str(r.json["item"]["id"]))})
    with lab.session(allow=("safe", "state_changing")) as s:
        found = run_check(s, sqli.SqlBoolean(), Req(lab.url("/p"), "POST", {"Content-Type": "application/json"},
                                                    '{"item": {"id": 7}}'))
    assert [f.param for f in found] == ["item.id"]


def test_boolean_stops_when_the_page_changes_by_itself():
    worst = 0
    for seed in range(60):
        rng = random.Random(seed)
        found, hits = scan(sqli.SqlBoolean, after_two(lambda r: (200, H, page(ROWS[:1] if rng.random() < .5 else []))), "7")
        worst = max(worst, hits - 2)
        assert found == []
    assert worst <= 27


def test_boolean_finds_double_quoted():
    # SQLite reads "x" as a string only when no such column exists, as MySQL does by default.
    found, _ = scan(sqli.SqlBoolean, quiet('select * from t where name="{}"'), "alice")
    assert [f.detail["context"] for f in found] == ["double-quoted string"]


def test_boolean_survives_an_echo_and_dynamic_content():
    tick = itertools.count()

    def route(r):
        v = r.query["v"]
        try:
            rows = run(f"select * from t where name='{v}'")
        except sqlite3.Error:
            rows = []
        return 200, H, page(rows, f"<p>Results for {html.escape(v)}</p>\n<i>visit {next(tick)}</i>")
    assert scan(sqli.SqlBoolean, route, "alice")[0]


def flip_flop():
    n = itertools.count()
    return lambda r: (200, H, page(ROWS[:1] if next(n) % 2 else []))


def coin():
    rng = random.Random(5)
    return lambda r: (200, H, page(ROWS[:1] if rng.random() < .5 else []))


def after_two(then):
    """Looks stable while the baseline is learned, then starts to change."""
    n = itertools.count()
    return lambda r: (200, H, page(ROWS[:1])) if next(n) < 2 else then(r)


def block_quotes(r):
    return (403, H, "blocked") if re.search(r"['\"=]", r.query["v"]) else (200, H, page(ROWS))


BY_NAME = "select * from t where name=?"
SAFE = {
    "bound": (bound(BY_NAME), "alice"),
    "bound number": (bound("select * from t where id=cast(? as integer)"), "7"),
    "bound like": (bound("select * from t where name like '%'||?||'%'"), "li"),
    "echo raw": (bound(BY_NAME, lambda v: f"<p>{v}</p>"), "alice"),
    "echo escaped": (bound(BY_NAME, html.escape), "alice"),
    "echo only": (lambda r: (200, H, page(ROWS, f"<p>You searched for {html.escape(r.query['v'])}</p>")), "alice"),
    "echo upper": (lambda r: (200, H, page(ROWS, f"<p>{r.query['v'].upper()}</p>")), "alice"),
    "echo cut": (lambda r: (200, H, page(ROWS, f"<p>{r.query['v'][:12]}</p>")), "alice"),
    "allow-list sort": (lambda r: (200, H, page(run("select * from t order by " + (
        r.query["v"] if r.query["v"] in ("id", "score") else "id")))), "score"),
    "ignored": (lambda r: (200, H, page(ROWS)), "7"),
    "arithmetic only": (lambda r: (200, H, page([x for x in ROWS if str(x[0]) == str(
        eval(r.query["v"]) if re.fullmatch(r"\d+-\d+", r.query["v"]) else r.query["v"])])), "7"),
    "always 500": (lambda r: (500, H, "You have an error in your SQL syntax near x"), "7"),
    "flip flop": (after_two(flip_flop()), "7"),
    "coin": (after_two(coin()), "alice"),
    "waf": (block_quotes, "alice"),
}


@pytest.mark.parametrize("name", SAFE)
@pytest.mark.parametrize("check", [sqli.SqlError, sqli.SqlBoolean])
def test_safe_pages(check, name):
    found, hits = scan(check, *SAFE[name])
    assert found == [], name
    assert hits <= 2 + 3 + 16


def test_random_pages_never_match():
    for seed in range(25):
        rng = random.Random(seed)
        found, _ = scan(sqli.SqlBoolean, after_two(
            lambda r: (200, H, page(ROWS[:1] if rng.random() < .5 else []))), "alice")
        assert found == []


def test_inert_point_costs_one_request():
    assert scan(sqli.SqlBoolean, SAFE["ignored"][0], "7")[1] == 2 + 1


# ── break and mend: the page never follows a condition ───────────────────────

OOPS = (500, H, "<h1>Something went wrong</h1>")
SORRY = (200, H, "<h1>Sorry</h1>\n<p>Please try again later.</p>")       # a generic page with a normal status


def dialect(text, name):
    """SQLite that joins strings only as another database does."""
    if name == "MySQL/MariaDB":
        bad, text = "||" in text, re.sub(r"'(?:\s|/\*'\d+\*/)+'", "", text)
    elif name == "Microsoft SQL Server":
        bad, text = "||" in text, text.replace("+", "||")
    elif name == "PostgreSQL":
        bad, text = False, re.sub(r"'[ \t]*\n\s*'", "", text)
    else:
        bad = False
    if bad:
        raise sqlite3.OperationalError("not in this dialect")
    return text


def statement(sql, show=lambda rows: page(rows), error=OOPS, dbms=""):
    def route(r):
        con = db()
        con.execute("create table log(v)")
        try:
            return 200, H, show(con.execute(dialect(sql.replace("{}", r.query["v"]), dbms)).fetchall())
        except sqlite3.Error:
            return error
    return route


STATIC = lambda rows: "<p>Thank you.</p>"
MENDS = [
    ("insert into log values('{}')", "alice", "single-quoted string, any place", STATIC, ""),
    ("insert into log values('{}')", "a b", "single-quoted string, any place", STATIC, "MySQL/MariaDB"),
    ("insert into log values('{}')", "alice", "single-quoted string, any place", STATIC, "Microsoft SQL Server"),
    ("insert into log values({})", "7", "number, any place", STATIC, ""),
    ("insert into log values('{}')", "", "single-quoted string, any place", STATIC, ""),
    ("select id, '{}' from t", "alice", "single-quoted string, any place", page, ""),
    ("select * from t order by score {}", "asc", "sort direction", page, ""),
    ("select * from t order by score {} limit 2", "DESC", "sort direction", page, "")]


@pytest.mark.parametrize("error", [OOPS, SORRY])
@pytest.mark.parametrize("sql,value,context,show,dbms", MENDS)
def test_statement_breaks_and_mends(sql, value, context, show, dbms, error):
    found, hits = scan(sqli.SqlBoolean, statement(sql, show, error, dbms), quote(value))
    assert [f.detail["context"] for f in found] == [context] and hits <= 2 + 3 + 24
    f = found[0]
    assert f.confidence == "confirmed" and f.detail["not_tested"]
    assert context != "single-quoted string, any place" or f.detail["dbms"] == (dbms or "SQLite, PostgreSQL or Oracle")
    assert not re.search(r"\bOR\b|--|#|;", f.detail["true"] + f.detail["false"])


def strings_only(r):
    """A language other than SQL that joins quoted strings (JavaScript, a template)."""
    return (200, H, "<p>ok</p>") if re.fullmatch(r"(?:[^']|'\s*(?:/\*.*?\*/)?\s*(?:\+|\|\|)\s*')*", r.query["v"]) else OOPS


def shell(r):
    """Input in single quotes on a command line whose output is not shown."""
    try:
        shlex.split("echo '" + r.query["v"] + "'")
        return 200, H, "<p>ok</p>"
    except ValueError:
        return OOPS


def strips(r, odd=OOPS):
    """Refuses an odd number of quotes, ignores punctuation otherwise."""
    v = r.query["v"]
    return odd if v.count("'") % 2 else (200, H, page([x for x in ROWS if x[1] == re.sub(r"\W", "", v)]))


def words(r):
    """Full-text search: punctuation is ignored, every word must occur, no word means everything."""
    return 200, H, page([x for x in ROWS if all(w in f"{x}" for w in re.findall(r"\w+", r.query["v"]))])


def waf_500(r):
    return OOPS if re.search(r"'|\|\||/\*|\+", r.query["v"]) else (200, H, "<p>ok</p>")


def by_length(r):
    """What is shown depends on how long the words are, not on what they say."""
    return 200, H, page(ROWS[:len(r.query["v"]) % 4])


NO_MEND = {
    "length decides": (by_length, "alice"), "length decides, short": (by_length, "ab"), "length decides, longer": (by_length, "harbour tower"),
    "bound insert": (lambda r: (200, H, STATIC(run("select ?", (r.query["v"],)))), "alice"),
    "bound select": (bound("select id, ? from t"), "alice"),
    "allow-list direction": (lambda r: (200, H, page(run("select * from t order by score " + (
        r.query["v"] if r.query["v"] in ("asc", "desc") else "asc")))), "desc"),
    "strict direction": (lambda r: (200, H, page(ROWS)) if r.query["v"] in ("asc", "desc") else OOPS, "asc"),
    "first of a list": (lambda r: (200, H, page(ROWS)) if r.query["v"].split(",")[0] in ("asc", "desc") else OOPS, "asc"),
    "strict number": (lambda r: (200, H, "<p>ok</p>") if r.query["v"].isdigit() else OOPS, "7"),
    "other language": (strings_only, "alice"), "shell": (shell, "alice"), "counts quotes": (strips, "alice"),
    "filter answers 500": (waf_500, "alice"), "filter answers 403": (block_quotes, "alice"),
    "word search": (words, "alice 30"), "word search for nothing": (words, ""),
    "no quotes allowed": (lambda r: OOPS if "'" in r.query["v"] else (200, H, "<p>ok</p>"), "alice"),
}


@pytest.mark.parametrize("name", NO_MEND)
def test_nothing_to_mend(name):
    route, value = NO_MEND[name]
    found, hits = scan(sqli.SqlBoolean, route, quote(value))
    assert found == [] and hits <= 2 + 3 + 16 + 8


def written(route, path="/guestbook", method="POST", value="alice"):
    lab = Lab({path: route})
    with lab.session(allow=("safe", "state_changing")) as s:
        return run_check(s, sqli.SqlBoolean(), Req(lab.url(f"{path}?v={quote(value)}"), method)), lab.hits


@pytest.mark.parametrize("error", [OOPS, SORRY])
@pytest.mark.parametrize("path,method", [("/log/update", "GET"), ("/guestbook", "POST"), ("/log", "PUT")])
def test_statement_of_a_writing_request_mends_with_doubled_quotes_alone(path, method, error):
    """No operator of SQL is sent there: on MySQL || is OR, and a value cut in two could name another record."""
    found, hits = written(statement("insert into log values('{}')", STATIC, error), path, method)
    assert [(f.confidence, f.detail["dbms"]) for f in found] == [("firm", "unknown")]
    sent = [h.query["v"] for h in hits]
    assert len(sent) <= 2 + 3 + 21 and all(re.match(r"(?:\(CASE WHEN .* THEN )?alice(?!\d)", v) for v in sent)
    assert not any(re.search(r"\|\||'\+|%|--|#", v) for v in sent)
    mysql, _ = written(statement("insert into log values('{}')", STATIC, error, "MySQL/MariaDB"), path, method)
    assert [(f.confidence, f.detail["dbms"]) for f in mysql] == [("confirmed", "MySQL/MariaDB")]
    postgres, _ = written(statement("insert into log values('{}')", STATIC, error, "PostgreSQL"), path, method)
    assert [(f.confidence, f.detail["dbms"]) for f in postgres] == [("confirmed", "PostgreSQL")]
    assert any("YAML" in t for t in found[0].detail["not_tested"]) and not any("YAML" in t for t in postgres[0].detail["not_tested"])


def test_a_writing_request_that_shows_what_it_stored():
    def route(r):
        con = db()
        try:
            text = con.execute("select '" + r.query["v"] + "'").fetchone()[0]
        except sqlite3.Error:
            return OOPS
        return 200, H, f"<p>You wrote:</p>\n<q>{html.escape(text)}</q>"
    assert len(written(route)[0]) == 1


@pytest.mark.parametrize("name", NO_MEND)
def test_nothing_to_mend_in_a_writing_request(name):
    route, value = NO_MEND[name]
    found, hits = written(route, value=value)
    assert found == [] and len(hits) <= 2 + 3 + 20


def test_doubled_quotes_never_widen_a_write():
    """Pasted into UPDATE and DELETE of a database that reads the leading number, as MySQL does."""
    for value in ("7", "alice"):
        for plan in sqli._WRITTEN:
            for form in (*plan.good, *plan.bad):
                p = form.replace("{v}", value).replace("{n}", "4711").replace("{t}", "q1a2")
                text = re.sub(r"'(?:\s|/\*'\d+\*/)+'", "", f"'{p}'")[1:-1].replace("''", "'")        # two strings side by side are one
                assert re.match(rf"{value}(?!\d)", text)
                for sql in ("delete from t where name='{}'", "update t set color='x' where id='{}'"):
                    con = db()
                    try:
                        con.execute(sql.replace("{}", p))
                    except sqlite3.Error:
                        pass
                    assert con.execute("select * from t").fetchall() == ROWS


# ── sign-in forms ────────────────────────────────────────────────────────────

def signin(sql, columns="id, name", error=False, lock=0):
    tries = []

    def route(r):
        tries.append(1)
        if lock and len(tries) > lock:
            return 200, H, "<h1>Too many attempts</h1>"
        try:
            rows = db().execute(f"select {columns} from t where " + sql.replace("{}", r.form["user"]), () if "{}" in sql else (r.form["user"],)).fetchall()
        except sqlite3.Error:
            rows = []
        return (302, {"Location": "/home"}, "") if rows else (401, H, "<h1>Sign in</h1><p>Wrong name or password.</p>")
    return route


def login(route, body="user=nobody&pass=wrong", fuzz=True):
    lab = Lab({"/login": route})
    with lab.session(allow=("safe", "intrusive", "state_changing")) as s:
        s.client.logins.fuzz, s.client.logins.attempts = fuzz, 60
        return run_check(s, sqli.SqlLogin(), Req(lab.url("/login"), "POST", {"Content-Type": "application/x-www-form-urlencoded"}, body)), lab.hits


@pytest.mark.parametrize("columns,n", [("id", 1), ("id, name", 2), ("id, name, color, score", 4)])
def test_login_finds_a_row_of_its_own(columns, n):
    found, hits = login(signin("name='{}' and color='x'", columns))
    assert [(f.param, f.confidence, f.detail["columns"]) for f in found] == [("user", "confirmed", n)]
    assert len(hits) <= 2 + 1 + n + 4
    sent = [h.form["user"] for h in hits]
    # Nobody's name and no condition that is true for somebody: the only row is the empty one.
    assert all(v.startswith("nobody") for v in sent) and not any(re.search(r"(?i)\bor\b|admin|1=1|\bfrom\b", v) for v in sent)


def test_login_leaves_others_alone():
    assert login(signin("name=? and color='x'"))[0] == []
    found, hits = login(signin("name='{}' and color='x'", "id, name, color, score, 1, 1", lock=5))         # a lock is no row
    assert found == [] and len(hits) < 15
    assert login(signin("name='{}'"), "user=nobody&page=2")[0] == []                                        # no password: no sign-in form
    found, hits = login(signin("name='{}' and color='x'"), fuzz=False)                                       # the operator has not given the account up
    assert found == [] and len(hits) <= 3


def test_an_added_row_never_touches_a_write():
    p = "alice' UNION SELECT NULL,NULL-- 4711"
    for sql in ("delete from t where name='{}' and id=1", "update t set color='{}' where id=7", "insert into t values(1,'{}',3,4)"):
        con = db()
        with pytest.raises(sqlite3.Error):
            con.execute(sql.replace("{}", p))


# ── errors ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("sql,value,context", [
    ("select * from t where name='{}'", "alice", "quoted string"),
    ("select * from t where (name like '%{}%')", "li", "quoted string"),
    ("select * from t where id={}", "7", "number"),
    ("select * from t order by {}", "score", "identifier")])
def test_error_finds(sql, value, context):
    found, hits = scan(sqli.SqlError, loud(sql), value)
    assert len(found) == 1 and found[0].confidence == "confirmed"
    assert found[0].detail["dbms"] == "SQLite" and found[0].detail["context"] == context
    assert hits <= 2 + 6


def test_error_found_through_an_orm_message():
    wrap = lambda e: "<h1>org.hibernate.exception.SQLGrammarException: could not extract ResultSet</h1>"
    found, _ = scan(sqli.SqlError, loud("select * from t where name='{}'", wrap), "alice")
    assert found and found[0].detail["dbms"].startswith("unknown")


def test_error_signatures_name_the_dbms():
    for text, dbms in (
        ("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server", "MySQL"),
        ("You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version",
         "MariaDB"),
        ("ERROR:  unterminated quoted string at or near &quot;&#039;&quot;", "PostgreSQL"),
        ("Unclosed quotation mark after the character string ''.", "Microsoft SQL Server"),
        ("ORA-01756: quoted string not properly terminated", "Oracle"),
        ("near &quot;&#39;&quot;: syntax error", "SQLite")):
        e = sqli.db_error(Resp(True, 500, {}, text))
        assert e and e.dbms == dbms and e.syntax, text
    for text in ("syntax error in tsquery: x SQLSTATE[42601]", "fts5: syntax error near", "MongoServerError: x",
                 "Learn SQL syntax", "1064 syntax error, unexpected $end, expecting FTSQL_TERM"):
        assert sqli.db_error(Resp(True, 500, {}, text)) is None, text


@pytest.mark.parametrize("encode", [lambda s: s, lambda s: s.replace('\\"', "\\u0022").replace("'", "\\u0027")])
def test_error_inside_json(encode):
    route = loud("select * from t where name='{}'", lambda e: encode(json.dumps({"error": str(e)})))
    found, _ = scan(sqli.SqlError, route, "alice")
    assert [f.detail["dbms"] for f in found] == ["SQLite"]


def test_error_needs_a_database_not_a_search_result_or_query_parser():
    article = """near "'": syntax error, near "'"": syntax error"""
    assert scan(sqli.SqlError, lambda r: article if r.query["v"] and r.query["v"] in article else "nothing", "")[0] == []
    odd = lambda r: "Incomplete input in your search" if r.query["v"].count("'") % 2 else "fine"
    assert scan(sqli.SqlError, odd, "alice")[0] == []
    assert sqli.db_error(Resp(True, 500, {}, "sqlite3.OperationalError: incomplete input")).dbms == "SQLite"


def test_error_ignores_type_errors_of_bound_parameters():
    def route(r):
        v = r.query["v"]
        if not v.isdigit():
            return 500, H, f'psycopg2.errors.InvalidTextRepresentation: invalid input syntax for type integer: "{v}"'
        return 200, H, page(run("select * from t where id=?", (int(v),)))
    assert scan(sqli.SqlError, route, "7")[0] == []


def test_error_ignores_full_text_syntax():
    def route(r):
        con = sqlite3.connect(":memory:")
        try:
            con.execute("create virtual table d using fts5(x)")
        except sqlite3.OperationalError:
            pytest.skip("no fts5")
        try:
            return 200, H, page(con.execute("select * from d where d match ?", (r.query["v"],)).fetchall())
        except sqlite3.Error as e:
            return 500, H, f"sqlite3.OperationalError: {e}"
    assert scan(sqli.SqlError, route, "alice")[0] == []


@pytest.mark.parametrize("always", [True, False])
def test_error_ignores_pages_that_show_the_text_anyway(always):
    def route(r):
        bad = always or "'" in r.query["v"] or '"' in r.query["v"]
        return 200, H, "You have an error in your SQL syntax" if bad else "fine"
    assert scan(sqli.SqlError, route, "alice")[0] == []


# ── time ─────────────────────────────────────────────────────────────────────

class Clock:
    """Virtual time: routes nap on it and the sender reports it as the response time."""
    now = 0.0

    def nap(self, seconds):
        self.now += float(seconds)
        return 1


CLOCK = Clock()


def timed(route, value):
    sent = []

    def send(d):
        sent.append(d["url"])
        started, v = CLOCK.now, parse_qs(urlsplit(d["url"]).query)["v"][0]
        status, headers, body = route(SimpleNamespace(query={"v": v}))
        return {"ok": True, "status": status, "headers": headers, "body": body,
                "elapsed_ms": int((CLOCK.now - started) * 1000) + 60 + 20 * (len(sent) % 3)}
    ses = Session(Client(send, allows_url=lambda u: True, rate=1e9), None, allow_risk=("safe", "intrusive"))
    return run_check(ses, sqli.SqlTime(), Req("http://lab.test/p?v=" + value), kind="query"), len(sent)


def sleepy(sql, dbms, runs=1, nap=CLOCK.nap):
    """SQLite with the sleep function of another database."""

    def route(r):
        text = sql.replace("{}", r.query["v"])
        # SQLite drops a sub-query whose value is unused; the real databases run it. Use the value.
        text = re.sub(r"\(SELECT 5 FROM (?:\(SELECT (SLEEP\([\d.]+\))\)q|(PG_SLEEP\([\d.]+\)))\)", r"(SELECT 4+\1\2)", text)
        con = db()
        if dbms == "MySQL/MariaDB":
            con.create_function("SLEEP", 1, nap)
        elif dbms == "PostgreSQL":
            con.create_function("PG_SLEEP", 1, nap)
        elif dbms == "Oracle":
            con.create_function("RECEIVE", 2, lambda q, s: nap(s))
            con.execute("create table DUAL(x)"), con.execute("insert into DUAL values(1)")
            text = text.replace("DBMS_PIPE.RECEIVE_MESSAGE", "RECEIVE")
        else:
            m = re.fullmatch(r"(.*) OPTION\(KEEP PLAN\);WAITFOR DELAY '0:0:([\d.]+)'", text)
            if m:
                text = m[1]
                nap(m[2])
        try:
            for _ in range(runs):
                con.execute(text).fetchall()
        except sqlite3.Error:
            pass
        return 200, H, "always the same page"
    return route


@pytest.mark.parametrize("sql,value,dbms", [
    ("select * from t where id={}", "7", "MySQL/MariaDB"),
    ("select * from t where name='{}'", "alice", "PostgreSQL"),
    ("select * from t where name in ('{}')", "alice", "Oracle"),
    ("select * from t where name='{}'", "alice", "Microsoft SQL Server"),
    ("select * from t where id={}", "7", "Microsoft SQL Server")])
def test_time_finds(sql, value, dbms):
    found, hits = timed(sleepy(sql, dbms), value)
    assert len(found) == 1 and found[0].detail["dbms"] == dbms and found[0].confidence == "confirmed"
    assert hits <= 2 + 3 + 11 + 6


def test_time_accepts_a_page_that_queries_twice():
    assert timed(sleepy("select * from t where id={}", "MySQL/MariaDB", runs=2), "7")[0]


def test_time_over_a_real_connection(monkeypatch):
    monkeypatch.setattr(sqli, "SHORT", 0.3)
    monkeypatch.setattr(sqli, "LONG", 0.6)
    route = sleepy("select * from t where id={}", "MySQL/MariaDB", nap=lambda s: time.sleep(s) or 1)
    assert scan(sqli.SqlTime, route, "7", allow=("safe", "intrusive"))[0]


def slow_when(rx, seconds):
    def route(r):
        if re.search(rx, r.query["v"]):
            CLOCK.nap(seconds)
        return 200, H, "ok"
    return route


def jittery():
    naps = itertools.cycle([0, 1.2, 0, 2, .2])

    def route(r):
        CLOCK.nap(next(naps))
        return 200, H, "ok"
    return route


def busy(rng=random.Random(3)):
    """A server that stalls for two or three seconds now and then."""
    def route(r):
        CLOCK.nap(rng.choice([0, 0, 0, 2, 3]))
        return 200, H, "ok"
    return route


def test_time_random_stalls():
    assert not any(timed(busy(), "alice")[0] for _ in range(300))


@pytest.mark.parametrize("name,route", [
    ("bound", bound(BY_NAME)),
    ("steady slow page", slow_when("", 1.5)),
    ("filter that tarpits", slow_when("SLEEP", 2)),
    ("constant delay per payload", slow_when(r"SLEEP\([23]", 2)),
    ("irregular", jittery())])
def test_time_safe(name, route):
    found, hits = timed(route, "alice")
    assert found == [] and hits <= 2 + 3 + 11 + 6


def test_time_is_opt_in_and_bounded():
    assert sqli.SqlTime.info.risk == "intrusive"
    assert 0 < sqli.SHORT < sqli.LONG <= 5
    for value in ("7", "alice", "a b"):
        for _, _, render in sqli.delay_payloads(value):
            p = render(sqli.SHORT)
            assert p.startswith((value, "(CASE")) and "--" not in p and not re.search(r"\bOR\b", p)


def test_payloads_never_widen_a_write():
    """Every payload, pasted into UPDATE and DELETE, touches at most the intended row."""
    values = {"7": "id={}", "alice": "name='{}'"}
    for value, where in values.items():
        contexts = [sqli.NUMERIC, sqli.NUMERIC_CASE, sqli.NUMERIC_LIST, *sqli.sql_contexts(value)]
        payloads = [c.render(value, cond) for c in contexts for cond in ("41=41", "41=42")]
        payloads += [render(0) for _, _, render in sqli.delay_payloads(value)] + [value + s for s in ("'\"", "''\"\"")]
        for p, sql in itertools.product(payloads, (
                f"delete from t where {where}", f"update t set color='hit' where {where}",
                "update t set color='{}' where id=7", "update t set score={} where id=7")):
            con = db()
            con.create_function("SLEEP", 1, lambda s: 1)
            # Statement by statement, as a driver with multi-statements enabled would run it.
            for part in re.split(r";(?=WAITFOR)", sql.replace("{}", p)):
                try:
                    con.execute(part)
                except sqlite3.Error:
                    break
            left = con.execute("select * from t").fetchall()
            assert set(ROWS[1:]) <= set(left), (p, sql)


@pytest.mark.parametrize("path,method", [("/item/delete", "GET"), ("/item", "POST"), ("/item", "DELETE"), ("/search", "PUT")])
def test_probes_of_a_writing_request_stay_with_its_record(path, method):
    """No wildcard, and the value in front: LIKE and MySQL's leading-number rule must not reach another record."""
    for value in ("alice", "7"):
        lab = Lab({path: lambda r: (200, H, str(random.random()) if r.query["v"] != value else "deleted")})
        with lab.session(allow=("safe", "intrusive", "state_changing")) as s:
            for check in (sqli.SqlBoolean, sqli.SqlError):
                run_check(s, check(), Req(lab.url(f"{path}?v={value}"), method))
        sent = [r.query["v"] for r in lab.hits]
        assert len(sent) > 5 and not any("%" in v for v in sent)
        assert all(re.match(rf"(?:\(CASE WHEN .* THEN )?{value}(?!\d)", v) for v in sent), sent


# ── a GraphQL query is sent with POST and still only reads ───────────────────

def gql(sql, args=lambda s: ()):
    def route(r):
        doc = r.json
        term = str((doc.get("variables") or {}).get("s", ""))
        try:
            rows = run(sql.replace("{}", term), args(term))
        except sqlite3.Error:
            return 200, {"Content-Type": "application/json"}, '{"errors":[{"message":"internal error"}]}'
        return 200, {"Content-Type": "application/json"}, json.dumps({"data": {"people": [{"id": r[0], "name": r[1]} for r in rows]}})
    return route


def graphql_scan(route, operation="query"):
    lab = Lab({"/graphql": route})
    body = json.dumps({"query": operation + "($s:String){people(search:$s){id name}}", "variables": {"s": "li"}})
    with lab.session(allow=("safe", "state_changing")) as s:
        return run_check(s, sqli.SqlBoolean(), Req(lab.url("/graphql"), "POST", {"Content-Type": "application/json"}, body)), lab


def test_boolean_finds_an_argument_of_a_graphql_query():
    found, _ = graphql_scan(gql("select * from t where score > 5 and name like '%{}%'"))
    assert [(f.confidence, f.param, f.detail["context"]) for f in found] == [("confirmed", found[0].param, "LIKE pattern")]
    assert graphql_scan(gql("select * from t where score > 5 and name like '%'||?||'%'", lambda s: (s,)))[0] == []


def test_a_graphql_mutation_gets_no_wildcard():
    found, lab = graphql_scan(gql("select * from t where score > 5 and name like '%{}%'"), "mutation")
    assert found == [] and not any("%" in str(h.json["variables"]) for h in lab.hits)


def test_a_page_that_looks_at_the_last_letters_is_no_statement():
    """Its message quotes the end of the value: whether that changes depends on where the value was cut, not on quotes."""
    def route(r):
        v = r.query["v"]
        return 400, H, f"<h1>Bad request</h1><pre>cannot parse '{html.escape(v)}' near \"{html.escape(v[-3:])}\"</pre>"
    for seed in range(8):
        cuts = itertools.cycle([seed & 1, seed >> 1 & 1, seed >> 2 & 1, 1])
        with pytest.MonkeyPatch.context() as m:
            m.setattr(sqli.secrets, "randbelow", lambda n, real=sqli.secrets.randbelow: next(cuts) * (n - 1) if n == 4 else real(n))
            assert scan(sqli.SqlBoolean, route, "alice")[0] == []
