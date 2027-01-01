"""SQL injection checks against real SQLite queries and their safe twins."""
import html
import itertools
import random
import re
import sqlite3
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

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
    ("select * from t where id in ({})", "7", "numeric in parentheses"),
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
    assert hits <= 2 + 11


def test_random_pages_never_match():
    for seed in range(25):
        rng = random.Random(seed)
        found, _ = scan(sqli.SqlBoolean, after_two(
            lambda r: (200, H, page(ROWS[:1] if rng.random() < .5 else []))), "alice")
        assert found == []


def test_inert_point_costs_one_request():
    assert scan(sqli.SqlBoolean, SAFE["ignored"][0], "7")[1] == 2 + 1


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
        contexts = [sqli.NUMERIC, sqli.NUMERIC_PAREN, *sqli.sql_contexts(value)]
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
