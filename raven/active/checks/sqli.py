"""SQL injection: database errors, true/false pairs and measured delays.

Techniques follow sqlmap, ghauri and Burp Scanner. The payloads here are written so that they
stay harmless if the value lands in an INSERT, UPDATE or DELETE:

* **No OR.** ``OR 1=1`` in the WHERE of an UPDATE or DELETE selects every row. Only ``AND`` is
  used: it can narrow what the original request touches, never widen it. ``||`` is avoided
  too, because MySQL reads it as OR.
* **No comment.** ``-- `` or ``#`` can cut off the rest of a WHERE clause (``UPDATE t SET a='x'-- WHERE
  id=3`` hits the whole table). Payloads close with the application's own quote instead.
* **No wildcard in front of a write.** ``alice%`` in ``DELETE ... WHERE name LIKE 'alice'`` matches more rows, so
  the LIKE contexts are used only on requests that read (``may_widen``).
* **The value stays in front** (``7-0``, never ``18-11``): MySQL, PHP and parseInt read the leading number, and
  another number there would address another record.
* **Sleeps sit in an uncorrelated sub-query**, so they run once and not once per row.
* The only stacked statement (SQL Server has no sleep *expression*) is preceded by a hint that
  only T-SQL parses, and T-SQL rejects a whole batch when the remainder does not parse.

Uppercase ``AND`` is deliberate: XPath, which shares the quoting, accepts only lowercase.

Requests per insertion point without a finding (baselines are shared by all points of a request):
error 1, boolean usually 1-9 and at most 16, time at most 11. A hit adds at most 6, 18 and 6. A page that answers
at random can cost the boolean check up to 27.
SQLite has no sleep, so only the error and boolean checks cover it. Not covered: second-order
injection, and blind injection where the page looks the same for every condition.
"""
from __future__ import annotations

import html
import itertools
import json
import re
import secrets
import statistics
from dataclasses import replace
from typing import NamedTuple, Optional
from urllib.parse import quote, quote_plus, urlsplit

from ...analyzers.error_leak import scan_errors
from ..compare import MAX_COMPARE, Baseline, lines as _lines, normalise
from ..http import Req, Resp
from ..model import Check, CheckInfo
from ..registry import register

REFERENCES = (
    "https://portswigger.net/web-security/sql-injection",
    "https://owasp.org/www-community/attacks/SQL_Injection",
    "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
)
REMEDIATION = ("Pass the value as a bound parameter of a prepared statement. Identifiers and sort directions "
               "cannot be bound: map them through an allow-list.")
_NUMBER = re.compile(r"-?\d{1,15}(?:\.\d{1,6})?")
_NUMBERS = re.compile(r"\d{1,15}(?:,\d{1,15}){1,50}")
_READS = re.compile(r"log-?in|sign-?in|auth|session|search|query|find|filter|lookup", re.I)
_WRITES = re.compile(r"delete|remove|destroy|reset|forgot|update|\bedit|regist|sign-?up|unsubscribe", re.I)
_IDENT = re.compile(r"[A-Za-z_]\w{0,63}(?:\.\w{1,64})?")


def rnd() -> int:
    """Four random digits: short, and unlikely to occur in the page or its data."""
    return secrets.randbelow(9000) + 1000


def may_widen(req: Req) -> bool:
    """Whether a payload may match more records than the original value: only where the request just reads."""
    path = urlsplit(req.url).path
    return not _WRITES.search(path) and (
        not req.state_changing or (req.method == "POST" and bool(_READS.search(path))))


# ── comparing pages (also used by nosqli) ────────────────────────────────────

_ENCODINGS = (
    str, lambda s: html.escape(s), lambda s: html.escape(s).replace("&#x27;", "&#39;"),
    lambda s: html.escape(s).replace("&#x27;", "&#039;"), lambda s: html.escape(s, quote=False),
    lambda s: quote(s, safe=""), quote_plus, lambda s: json.dumps(s)[1:-1],
)


def unreflect(text: str, payload: str, value: str) -> str:
    """Undo plain and encoded echoes of ``payload``, so an echoing page reads as with ``value``."""
    pairs: dict = {}
    for enc in _ENCODINGS:
        pairs.setdefault(enc(payload), enc(value))
    for case, enc in itertools.product((str.lower, str.upper), _ENCODINGS):
        pairs.setdefault(case(enc(payload)), case(enc(value)))
        pairs.setdefault(enc(case(payload)), enc(case(value)))
    for sent in sorted(pairs, key=len, reverse=True):
        text = text.replace(sent, pairs[sent])
    return text


class Differ:
    """Answers "is this the same page as the untouched request?" for one insertion point."""

    def __init__(self, ctx, point, base: Baseline):
        self.ctx, self.point, self.base = ctx, point, base

    @classmethod
    def learn(cls, ctx, point) -> Optional["Differ"]:
        base = ctx.baseline(point.request)
        if base is None or not base.stable_status or base.status >= 500 or base.status == 429:
            return None
        return cls(ctx, point, base)

    def clean(self, resp: Resp, payload: str) -> Resp:
        where = resp.header("location")
        return replace(resp, body=unreflect(resp.body, payload, self.point.value),
                       headers={**resp.headers, "location": unreflect(where, payload, self.point.value)}
                       if where else resp.headers)

    def get(self, payload: str) -> Resp:
        return self.clean(self.ctx.send(self.point.build(payload)), payload)

    def same(self, resp: Resp, ordered: bool = False) -> bool:
        # Stricter than the Baseline ratio: on a long page a single line (a row, a counter) must count.
        if not self.base.same(resp, threshold=0.9):
            return False
        got, stable = _lines(normalise(resp.body)), self.base.stable
        changed = stable.difference(got) | (set() if self.base.noisy else set(got) - stable)
        if changed and len(resp.body) > MAX_COMPARE:
            changed -= {*got[-1:], *self.base.order[-1:]}             # cut in the middle of a line
        return not changed and (not ordered or self.base.order == [ln for ln in got if ln in stable])


class Proof(NamedTuple):
    true: str                    # payload that keeps the page
    false: str                   # payload that changes it
    response: Resp               # answer to ``false``
    why: str


class Unstable(Exception):
    """The page followed the condition for a while and then did not: it changes by itself."""


def prove(differ: Differ, render, *, ordered: bool = False, cond: str = "{}={}") -> Optional[Proof]:
    """Six true/false pairs with fresh numbers; None when the first ones disagree, ``Unstable`` later on.

    True must give the original page and false must not. The order is not periodic, so a load
    balancer alternating between two slightly different servers cannot imitate it.
    """
    shown = {}
    for want in (True, False, False, True, True, False, False, False, True, True, False, True):
        a, b = rnd(), rnd()
        b = a if want else (b if b != a else a + 1)
        payload = render(cond.format(a, b))
        resp = differ.get(payload)
        if not resp.ok or resp.status == 429 or differ.same(resp, ordered) is not want:
            if len(shown) == 2:
                raise Unstable
            return None
        shown.setdefault(want, (payload, resp))
    if not differ.same(differ.ctx.send(differ.point.request), ordered):
        raise Unstable
    diff = differ.base.differs(shown[False][1], threshold=1)
    return Proof(shown[True][0], shown[False][0], shown[False][1],
                 f"{diff.reason} {diff.detail}" if diff else "order of the rows")


# ── contexts ─────────────────────────────────────────────────────────────────

class Context(NamedTuple):
    """Where the value sits in the statement: ``{v}`` is the value, ``{c}`` a condition."""

    name: str
    template: str
    ordered: bool = False

    def render(self, value: str, cond: str) -> str:
        return self.template.replace("{c}", cond).replace("{v}", value)


NUMERIC = Context("numeric", "{v} AND {c}")
NUMERIC_CASE = Context("numeric expression", "(CASE WHEN {c} THEN {v} END)")     # in a list, a function, brackets
NUMERIC_LIST = Context("numeric list", "{v}) AND ({c}")
SINGLE = Context("single-quoted string", "{v}' AND {c} AND '5'='5")
LIKE = Context("LIKE pattern", "{v}%' AND {c} AND '5' LIKE '5")
LIKE_PAREN = Context("LIKE pattern in parentheses", "{v}%') AND {c} AND ('5' LIKE '5")
SINGLE_PAREN = Context("single-quoted string in parentheses", "{v}') AND {c} AND ('5'='5")
DOUBLE = Context("double-quoted string", '{v}" AND {c} AND "5"="5')
ORDER_BY = Context("ORDER BY expression", "(CASE WHEN {c} THEN {v} END)", ordered=True)


def numeric_contexts(value: str) -> list:
    return [NUMERIC, NUMERIC_CASE] if _NUMBER.fullmatch(value) else [NUMERIC_LIST] if _NUMBERS.fullmatch(value) else []


def sql_contexts(value: str, widen: bool = True) -> list:
    """Contexts to try; ``widen=False`` leaves out those that add a wildcard."""
    return [c for c in (SINGLE, LIKE, SINGLE_PAREN, LIKE_PAREN, DOUBLE) if widen or "%" not in c.template] + (
        [ORDER_BY] if _IDENT.fullmatch(value) else [])


# ── sqli.error ───────────────────────────────────────────────────────────────

# Messages that mean "the statement no longer parses". Type errors are left out on purpose:
# a correctly bound parameter also causes those.
_SYNTAX = tuple((name, re.compile(rx, re.I)) for name, rx in (
    ("MariaDB", r"corresponds to your MariaDB server version"),
    ("MySQL", r"You have an error in your SQL syntax"),
    ("PostgreSQL", r"syntax error at (?:or near|end of input)|unterminated quoted (?:string|identifier) at or near|SQLSTATE\[42601\]"),
    ("Microsoft SQL Server", r"Unclosed quotation mark (?:after|before) the character string|Incorrect syntax near"),
    ("Oracle", r"ORA-(?:00907|00911|00921|00923|00933|00936|01740|01756)\b|quoted string not properly terminated"
               r"|SQL command not properly ended"),
    ("SQLite", r'near "[^"\n]{1,80}": syntax error|unrecognized token: "'
               r'|(?:sqlite\w*|OperationalError|SQL logic error|General error: 1)\W[^\n]{0,40}?incomplete input\b'),
))
_SQL_TECH = {"MySQL", "PostgreSQL", "Microsoft SQL Server", "Oracle", "SQLite", "SQL"}
# Query languages inside a bound value (full-text search, JSON path), and data errors.
_OTHER = re.compile(r"tsquery|fts[345]\b|FTSQL|syntax error, unexpected|full-?text|jsonpath|unterminated string\b"
                    r"|duplicate|constraint|integrity|invalid input syntax|conversion failed|truncat", re.I)


class DbError(NamedTuple):
    dbms: str
    text: str
    syntax: bool


def db_error(resp: Resp) -> Optional[DbError]:
    """SQL error text in a response; a parse error is preferred over a general driver/ORM error."""
    body = html.unescape(resp.body[:200_000]).replace("\\u0022", '"').replace("\\u0027", "'").replace('\\"', '"')
    for dbms, rx in _SYNTAX:
        m = rx.search(body)
        if m:
            text = body[max(0, m.start() - 120): m.end() + 160]
            if not _OTHER.search(text):
                return DbError(dbms, " ".join(text.split())[:240], True)
    hits = [s for s in scan_errors(body) if s.detail.get("technology") in _SQL_TECH
            and s.detail.get("category") == "database-error" and not _OTHER.search(s.evidence)]
    if not hits:
        return None
    best = min(hits, key=lambda s: s.detail["technology"] == "SQL")
    tech = best.detail["technology"]
    return DbError("unknown (driver or ORM error)" if tech == "SQL" else tech, best.evidence[:240], False)


@register
class SqlError(Check):
    """An unbalanced quote causes a database error and a balanced value does not."""

    info = CheckInfo(
        id="sqli.error", title="SQL injection (database error)", severity="high", cwe="CWE-89",
        tags=("injection", "sqli"), model="sqlmap, Burp Scanner", remediation=REMEDIATION, references=REFERENCES)

    def run_point(self, ctx, point, baseline):
        value = point.value
        broken = point.append("'\"")
        resp = ctx.send(broken)
        err = db_error(resp)
        if err is None or db_error(baseline):
            return

        def fails(ending) -> bool:
            # The random digits matter: a search page that lists articles about SQL errors matches a bare
            # quote too, but finds nothing for a number nobody wrote.
            e = db_error(ctx.send(point.append(f"{rnd()}{ending}")))
            return e is not None and (e.syntax or not err.syntax)

        def clean(req) -> bool:
            r = ctx.send(req)
            e = db_error(r)
            return r.ok and (e is None or (err.syntax and not e.syntax))

        # (context, balanced ending, broken endings to repeat with). Outside a string the repeat uses
        # no quote, so a page that merely dislikes quotes does not count.
        plans = [("quoted string", "''\"\"", ("'", '"'))]
        if numeric_contexts(value):
            plans.append(("number", "-0", ("-0)",)))
        elif _IDENT.fullmatch(value):
            plans.append(("identifier", ",1", (",1)",)))
        plan = next((p for p in plans if clean(point.append(p[1]))), None)
        if plan is None:
            return
        context, suffix, endings = plan
        mark = next((e for e in endings if fails(e)), "")
        if not mark:
            return
        if context == "quoted string":
            suffix = mark * 2
        control = point.append(suffix)
        if not clean(control):
            return
        yield self.finding(
            url=broken.url, point=point, request=broken, response=resp,
            # A general driver error can also come from a query language inside a bound value.
            confidence="confirmed" if err.syntax else "firm",
            title=f"SQL injection in {point.name} (database error)", steps=[control],
            evidence=f"{err.dbms}: appending '\" and appending {mark} each cause a database error, appending the balanced "
                     f"{suffix} does not. Error: {err.text}",
            description="The value is part of the SQL text: an unbalanced quote breaks the statement.",
            detail={"dbms": err.dbms, "context": context, "broken_by": mark, "syntax_error": err.syntax})


# ── sqli.boolean ─────────────────────────────────────────────────────────────

# Conditions that are true on one DBMS and an error on the others.
_FINGERPRINTS = (
    ("MySQL/MariaDB", "CONNECTION_ID()=CONNECTION_ID()"), ("PostgreSQL", "PG_BACKEND_PID()=PG_BACKEND_PID()"),
    ("Microsoft SQL Server", "@@SPID=@@SPID"), ("SQLite", "SQLITE_VERSION()=SQLITE_VERSION()"),
    ("Oracle", "LNNVL(1=2)"),
)


@register
class SqlBoolean(Check):
    """The page follows the truth value of a condition placed in the parameter."""

    info = CheckInfo(
        id="sqli.boolean", title="SQL injection (boolean-based)", severity="high", cwe="CWE-89",
        tags=("injection", "sqli"), model="sqlmap, ghauri", remediation=REMEDIATION, references=REFERENCES)

    def run_point(self, ctx, point, baseline):
        value = point.value
        differ = Differ.learn(ctx, point)
        if differ is None:
            return
        # A value the page ignores (or casts to a number first) cannot show a difference.
        junk = differ.get(f"{value}'\"{rnd()}")
        if not junk.ok or differ.same(junk, ordered=True):
            return
        contexts = sql_contexts(value, may_widen(point.request))
        # 7-0 gives the page of 7 when something subtracts. MySQL also reads the *string* '7-0' as 7, so
        # the quoted contexts stay.
        numeric = numeric_contexts(value)
        if numeric and differ.same(differ.get(f"{value}-0")):
            contexts = numeric + contexts
        for context in contexts:
            try:
                proof = prove(differ, lambda c, x=context: x.render(value, c), ordered=context.ordered)
            except Unstable:
                return
            if proof is None:
                continue
            dbms = next((name for name, cond in _FINGERPRINTS if differ.same(
                differ.get(context.render(value, cond)), context.ordered)), "unknown")
            request = point.build(proof.false)
            yield self.finding(
                url=request.url, point=point, request=request, response=proof.response, confidence="confirmed",
                title=f"SQL injection in {point.name} (boolean-based)",
                steps=[point.build(proof.true), point.request],
                evidence=f"6 of 6 random pairs agree: {proof.true!r} returns the original page, {proof.false!r} does "
                         f"not ({proof.why}). Context: {context.name}. DBMS: {dbms}.",
                description="A condition added to the value is evaluated by the database, so data can be "
                            "inferred one yes/no question at a time.",
                detail={"dbms": dbms, "context": context.name, "true": proof.true, "false": proof.false})
            return


# ── sqli.time ────────────────────────────────────────────────────────────────

SHORT, LONG = 2.0, 3.0           # seconds

_SLEEPS = {
    "MySQL/MariaDB": "(SELECT 5 FROM (SELECT SLEEP({d}))q)=5",
    "PostgreSQL": "(SELECT 5 FROM PG_SLEEP({d}))=5",
    "Oracle": "(SELECT DBMS_PIPE.RECEIVE_MESSAGE('q',{d}) FROM DUAL)=1",
}
# OPTION(KEEP PLAN) is a syntax error everywhere but in T-SQL, so no other database ever runs a
# statement that was cut short by the semicolon.
_STACKED = {NUMERIC: "{v} OPTION(KEEP PLAN);WAITFOR DELAY '0:0:{d}'",
            SINGLE: "{v}' OPTION(KEEP PLAN);WAITFOR DELAY '0:0:{d}"}


def delay_payloads(value: str) -> list:
    """(DBMS, context name, render(seconds)) in the order to try them."""
    out = []

    def add(context, *names):
        for name in names:
            out.append((name, context.name, lambda d, c=context, n=name: c.render(
                value, _SLEEPS[n].replace("{d}", f"{d:g}"))))
        if context in _STACKED:
            out.append(("Microsoft SQL Server", context.name, lambda d, c=context: _STACKED[c].replace(
                "{d}", f"{d:g}").replace("{v}", value)))

    if _NUMBER.fullmatch(value):
        add(NUMERIC, *_SLEEPS)
        add(SINGLE, *_SLEEPS)
        add(NUMERIC_CASE, *_SLEEPS)
    else:
        add(SINGLE, *_SLEEPS)
        add(SINGLE_PAREN, *_SLEEPS)
        if _IDENT.fullmatch(value):
            add(ORDER_BY, *_SLEEPS)
        add(DOUBLE, "MySQL/MariaDB")
    return out


@register
class SqlTime(Check):
    """The response is late by the time the payload asks the database to sleep."""

    info = CheckInfo(
        id="sqli.time", title="SQL injection (time-based)", severity="high", risk="intrusive", cwe="CWE-89",
        tags=("injection", "sqli"), model="sqlmap, ghauri", remediation=REMEDIATION, references=REFERENCES)

    def run_point(self, ctx, point, baseline):
        base = ctx.baseline(point.request, samples=3)
        if base is None or len(base.samples) < 3:
            return
        times = [s.elapsed_ms for s in base.samples]
        normal = statistics.median(times)
        if max(times) - min(times) > SHORT * 400:
            return                                    # too irregular to measure a delay against

        def extra(payload):
            resp = ctx.send(point.build(payload))
            return resp, resp.elapsed_ms - normal

        def fits(late, seconds, runs):
            # A page may run the statement several times (rows plus count): whole multiples only.
            return 1 <= runs <= 4 and abs(late - runs * seconds * 1000) <= 450 * (LONG - SHORT) * runs

        for dbms, context, render in delay_payloads(point.value):
            first, late = extra(render(SHORT))
            if not first.ok:
                return                                # timed out or dropped: do not pile on
            runs = round(late / (SHORT * 1000))
            if not fits(late, SHORT, runs):
                continue
            seen = [(SHORT, late)]
            for seconds in (0, LONG, 0, SHORT, 0, LONG):
                resp, late = extra(render(seconds))
                seen.append((seconds, late))
                if not resp.ok or not (fits(late, seconds, runs) if seconds else late < SHORT * 400):
                    return                            # slow for another reason (tarpit, load)
            request = point.build(render(SHORT))
            yield self.finding(
                url=request.url, point=point, request=request, response=first, confidence="confirmed",
                title=f"SQL injection in {point.name} (time-based)",
                steps=[point.build(render(0)), point.build(render(LONG))],
                evidence=f"{dbms}: the delay follows the payload. Normal {normal:.0f} ms; asked -> extra: "
                         + ", ".join(f"{s:g} s -> {ms:.0f} ms" for s, ms in seen) + f". Context: {context}.",
                description="The database executes a sleep placed in the value, so data can be inferred "
                            "from response times.",
                detail={"dbms": dbms, "context": context, "normal_ms": normal,
                        "measurements": [{"seconds": s, "extra_ms": ms} for s, ms in seen]})
            return
