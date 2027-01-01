"""Find, fingerprint and review one GraphQL endpoint: schema (read or recovered), transport, batching, anonymous data.

Everything sent is a *query* operation or the no-op ``mutation{__typename}``. GraphQL reads travel
by POST, so this tool does not ask for ``state_changing``: a read-only query over POST is a read. No
real mutation is ever sent. Even the mutation *schema* is recovered from inside a query
operation: candidates go in ``query{... on Mutation{candidate}}``, which a server refuses at validation
and could not run as a mutation if it did not.

What it does, in order (requests in brackets):

* endpoint detection (1, or up to 16 from a site root), proved by a random alias on ``__typename``;
* GraphiQL / Playground / Sandbox pages (up to 8) and engine fingerprint by error wording (3);
* queries and ``mutation{__typename}`` over GET, form and text/plain with a foreign Origin (up to 12);
* array batching with 3 operations and 4 aliases in one query (3);
* introspection, then harmless spellings of it a filter may miss (up to 10), or a type-by-type
  walk when the full answer is cut;
* introspection off: schema recovery from validation errors and "Did you mean" hints, many candidates per
  request, until the words or the budget run out. The state is in ``data.recovery.state``; give the saved JSON
  back as ``resume`` to go on;
* authorization sampling (about 50): query fields with sensitive-looking output, asked with the session's
  identity and then anonymously (without a session: anonymously only). Id arguments are filled only with ids
  the operator's own session received. Values are compared in memory and never put in the result;
* with a second account (``--identity``) the same for that account (about 60): which ids belong to A is learned
  from lists that differ between the two, then every query that returns one object by id is replayed with A's id
  and judged like in the ``authz`` tool (anonymous comparison, random-id control, repeat). Objects that the
  other account gets only in part are listed field by field.

``queries_only`` leaves out everything that ``active.gqlread`` does not take for one plain query: the no-op mutation, broken
documents, arrays, other encodings than JSON, names that read like an action. Auto uses it where the operator allowed
``graphql-read``; the result says what was left out.

The whole run stays under ``max_requests`` (default 400) and sends one request at a time. Depth and
complexity limits are *not* load-tested; that stays a manual note.
Technique models: graphw00f, graphql-cop, clairvoyance, InQL, GraphQLmap, BatchQL.
"""
from __future__ import annotations

import heapq
import itertools
import json
import re
import secrets
from dataclasses import replace
from urllib.parse import quote, urljoin, urlsplit

from ...analyzers.graphql_intel import (GraphqlError, analyze_schema, extract_operations, parse_introspection,
                                        schema_to_sdl)
from ...analyzers.wordlist_builder import WordSource, collect_words, param_wordlist
from ...importers.graphql_introspection import import_graphql_introspection
from .. import wordlists
from ..gqlread import acts, graphql_path, not_a_read
from ..http import CREDENTIAL_HEADERS, Req, Resp
from ..model import Finding
from ..session import Param, ToolResult
from . import authz

NAME = "graphql"
HELP = "GraphQL endpoint review: fingerprint, schema or schema recovery, CSRF, batching, anonymous data, two-account comparison"
PARAMS = (
    Param("url", "GraphQL endpoint, or the site root to look for one", required=True),
    Param("schema_out", "include the schema as SDL and introspection JSON in the result", kind="bool", default=False),
    Param("recover_schema", "rebuild the schema from error messages when introspection is off", kind="bool", default=True),
    Param("queries", "include one example operation per root field (never sent)", kind="bool", default=False),
    Param("max_requests", "most requests this tool may send", kind="int", default=400),
    Param("ids", "ids of your own objects for the comparison with the second account, as Type=id; repeat for more", kind="list"),
    Param("queries_only", "send nothing but single, plain query operations: no mutation{__typename}, no batches, no form posts", kind="bool", default=False),
    Param("resume", "JSON result of an earlier run, to continue its schema recovery", kind="text", file=True),
)

ENDPOINT_PATHS = (
    "/graphql", "/api/graphql", "/graphql/", "/v1/graphql", "/graphql/v1", "/api/v1/graphql", "/api/v2/graphql", "/gql",
    "/api/gql", "/query", "/api/query", "/graphql/query", "/graph", "/index.php?graphql", "/api",
)
IDE_PATHS = ("/graphiql", "/playground", "/altair", "/voyager", "/console")
FOREIGN = (("Origin", "https://raven-cross-site.invalid"), ("Sec-Fetch-Site", "cross-site"))
_OWASP = "https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html"
_PORTSWIGGER = "https://portswigger.net/web-security/graphql"
_KINDS = {     # id -> (title, severity, cwe, remediation)
    "introspection": ("GraphQL introspection is enabled", "info", "CWE-200",
                      "Turn introspection off in production if the schema is not meant to be public."),
    "introspection_bypass": ("GraphQL introspection filter can be bypassed", "low", "CWE-200",
                             "Disable introspection in the GraphQL engine (validation rule) instead of matching request text."),
    "field_suggestions": ("GraphQL errors suggest valid field names", "low", "CWE-209",
                          "Disable 'Did you mean' suggestions in production error messages."),
    "batching": ("GraphQL accepts arrays of operations", "low", "CWE-799",
                 "Disable array batching or cap it, and rate-limit per operation (login, OTP, coupon), not per HTTP request."),
    "get_queries": ("GraphQL answers queries over GET", "info", "CWE-650",
                    "Accept POST with application/json only, or require a custom header."),
    "get_mutation": ("GraphQL runs mutations over GET", "low", "CWE-352",
                     "Refuse mutations over GET, as the GraphQL over HTTP specification requires."),
    "csrf": ("GraphQL runs mutations from cross-site form posts", "info", "CWE-352",
             "Require application/json or a custom header that forces a CORS preflight, and use SameSite cookies."),
    "ide": ("GraphQL IDE is exposed", "low", "CWE-489", "Do not serve the GraphQL IDE in production."),
    "debug_extensions": ("GraphQL responses carry tracing or debug extensions", "low", "CWE-215",
                         "Turn tracing and debug extensions off in production."),
    "error_details": ("GraphQL errors expose stack traces or file paths", "low", "CWE-209",
                      "Mask internal errors and turn debug mode off in production."),
    "unauth_data": ("GraphQL returns sensitive-looking data without authentication", "medium", "CWE-862",
                    "Enforce authorization in the resolver or business layer for every field."),
    "field_read": ("GraphQL gives single fields of another account's object", "medium", "CWE-863",
                   "Check the owner once, where the object is loaded, instead of in single field resolvers."),
}
_NAME = re.compile(r"[_A-Za-z]\w{0,199}", re.A)
_BUILTIN = ("ID", "String", "Int", "Float", "Boolean")


class OutOfBudget(Exception):
    """This tool's own ``max_requests`` is used up (the session budget raises StopScan instead)."""


def _marker() -> str:
    return "rvn" + secrets.token_hex(4)


def _load(text: str):
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def _as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _data(doc) -> dict:
    return _as_dict(_as_dict(doc).get("data"))


def _errors(doc) -> list:
    errors = _as_dict(doc).get("errors")
    return [e for e in errors[:300] if isinstance(e, dict)] if isinstance(errors, list) else []


def _messages(doc) -> list:
    return [str(e.get("message") or "")[:2000] for e in _errors(doc)]


def finding(kind: str, url: str, evidence: str, confidence: str, *, severity: str = "", **kw) -> Finding:
    title, default, cwe, fix = _KINDS[kind]
    request = kw.get("request")
    return Finding(check_id=f"graphql.{kind}", title=title, severity=severity or default, confidence=confidence, url=url,
                   evidence=evidence, cwe=cwe, remediation=fix, references=(_OWASP, _PORTSWIGGER),
                   method=request.method if request else "GET", **kw)


class Api:
    """One endpoint: sends operations in different encodings, as the operator or anonymously, within a budget."""

    def __init__(self, session, url: str, limit: int, queries_only: bool = False):
        self.session, self.url, self.queries_only = session, url, queries_only
        self.left_out: dict = {}              # why a document was not sent -> how many
        self.limit, self.used, self.reserve = min(limit, session.client.remaining), 0, 0
        self.leaks: dict = {}                 # kind -> (query, via, short evidence)
        self.last: Req = None
        self.persisted_only = False
        self.refused: dict = {}               # status -> first path that answered with it instead of data
        default = {k.lower(): v for k, v in session.client.headers}
        self.extra: tuple = ()
        self.people = dict(session.identities)          # the other accounts
        if not CREDENTIAL_HEADERS & set(default):
            for label, headers in session.identities.items():
                if CREDENTIAL_HEADERS & {k.lower() for k in headers}:
                    self.extra = tuple(headers.items())
                    del self.people[label]
                    break
        creds = CREDENTIAL_HEADERS & (set(default) | {k.lower() for k, _ in self.extra})
        self.has_identity = bool(creds)
        self.cookies = tuple((k, v) for k, v in (*session.client.headers, *self.extra) if k.lower() == "cookie")
        self.cookie_auth = bool(self.cookies) and "authorization" not in creds
        # A header the program asks researchers to send stays on the anonymous requests too.
        self.program = tuple((k, v) for k, v in session.client.headers if re.search(
            r"bounty|hackerone|bugcrowd|intigriti|yeswehack|research|^user-agent$", k, re.I))

    @property
    def left(self) -> int:
        return self.limit - self.used - self.reserve

    def send(self, req: Req, who: str = "me"):
        """``who``: "me" (the session's identity), "anon" (no credentials), "cross": what a browser would attach to a request
        forged by another site, so the cookie but no custom header, or ``("as", label)`` for another account."""
        if self.left <= 0:
            raise OutOfBudget
        why = not_a_read(req) if self.queries_only and req.method == "POST" else ""
        if why or self.queries_only and req.method == "GET" and "mutation" in req.url:
            self.left_out[why or "a mutation by GET"] = self.left_out.get(why or "a mutation by GET", 0) + 1
            self.last = req
            return Resp(blocked=True, error=why or "a mutation by GET")
        self.used += 1
        shown = req                          # what a finding shows: no credential, whatever its header is called
        other = tuple(self.people[who[1]].items()) if isinstance(who, tuple) else ()
        for k, v in (*self.program, *other) if other else {
                "me": self.extra, "anon": self.program, "cross": (*self.program, *self.cookies, *FOREIGN)}[who]:
            req = req.with_header(k, v)
            shown = shown.with_header(k, f"<your {k.lower()}>" if (k, v) in (*self.extra, *self.cookies, *other) else v)
        self.last = shown
        return self.session.send(req, identity=who == "me")

    def avoids(self, name: str) -> bool:
        """A name that is not asked for: with ``queries_only`` one that reads like an action."""
        return self.queries_only and acts(name)

    def request(self, query, via: str = "json", operation: str = "") -> Req:
        if via == "get":
            sep = "&" if "?" in self.url else "?"
            return Req(f"{self.url}{sep}query={quote(query, safe='')}", headers={"Accept": "application/json"})
        if via == "form":
            kind, body = "application/x-www-form-urlencoded", "query=" + quote(query, safe="")
        else:
            doc = query if isinstance(query, list) else {"query": query, **({"operationName": operation} if operation else {})}
            kind, body = "text/plain" if via == "text" else "application/json", json.dumps(doc)
        return Req(self.url, "POST", {"Content-Type": kind, "Accept": "application/json"}, body)

    def ask(self, query, via: str = "json", *, operation: str = "", who: str = "me"):
        """Decoded JSON answer, or None."""
        self.response = self.send(self.request(query, via, operation), who)
        doc = _load(self.response.body) if self.response.ok else None
        for kind, sample in leaks(doc).items():
            self.leaks.setdefault(kind, (query, via, sample))
        return doc

    def typename(self, via: str = "json", operation: str = "query", who: str = "me") -> str:
        """Root type name when the server evaluated a random alias (a reflected query is no proof)."""
        alias = _marker()
        name = _data(self.ask(f"{operation}{{{alias}:__typename}}", via, who=who)).get(alias)
        return name if isinstance(name, str) and _NAME.fullmatch(name) else ""


# ── endpoint, IDE, engine ────────────────────────────────────────────────────

_PERSISTED = re.compile(r"persisted ?quer(?:y|ies)|allow-?list|whitelist|safelist|(?:query|operation) (?:is )?not registered|trusted documents?", re.I)
_GRAPHQL_ERROR = re.compile(r"graphql|syntax error|query string|persisted ?quer|selection set|operation", re.I)


def locate(api: Api) -> tuple:
    """Sets ``api.url``. Returns (root query type, "confirmed" | "likely" | "")."""
    u = urlsplit(api.url)
    root = u.path in ("", "/") and not u.query
    likely = ""
    for path in [p for p in ENDPOINT_PATHS if not api.queries_only or graphql_path(p)] if root else ("",):
        api.url = f"{u.scheme}://{u.netloc}{path}" if root else u._replace(fragment="").geturl()
        name = api.typename()
        where = api.response.header("location")
        if not name and api.response.status in (301, 302, 307, 308) and where:
            target = urljoin(api.url, where)
            if urlsplit(target).path.rstrip("/") == urlsplit(api.url).path.rstrip("/") and api.session.client.allows(target):
                api.url = target                    # only a slash or https redirect, not a login page
                name = api.typename()
        if name:
            return name, "confirmed"
        said = _messages(_load(api.response.body))
        if not likely and any(_GRAPHQL_ERROR.search(m) or _PERSISTED.search(m) for m in said):
            likely = api.url
            api.persisted_only = any(_PERSISTED.search(m) for m in said)
        elif api.response.status in (401, 403, 429) or said:
            api.refused.setdefault(api.response.status, path or u.path)
    api.url = likely or api.url
    return "", "likely" if likely else ""


_IDES = (
    ("GraphQL Yoga GraphiQL", r"Yoga GraphiQL"),
    ("GraphiQL", r"GraphiQL\.createFetcher|graphiql(?:\.min)?\.(?:js|css)|<title>[^<]{0,40}GraphiQL"),
    ("GraphQL Playground", r"GraphQLPlayground\.init|graphql-playground"),
    ("Altair", r"AltairGraphQL|<title>[^<]{0,20}Altair"),
    ("Apollo Sandbox", r"embeddable-sandbox|EmbeddedSandbox|apollo-server-landing-page"),
    ("GraphQL Voyager", r"GraphQLVoyager"),
    ("Hasura console", r"consoleMode[\s\S]{0,400}graphql|hasura[\w/.-]{0,60}console"),
)


def _ide(body: str) -> str:
    return next((name for name, rx in _IDES if re.search(rx, body[:300_000], re.I)), "")


def find_ide(api: Api) -> tuple:
    """(IDE name, [finding])."""
    u = urlsplit(api.url)
    origin, html = f"{u.scheme}://{u.netloc}", {"Accept": "text/html"}
    for url in dict.fromkeys([api.url, *(origin + p for p in IDE_PATHS)]):
        resp = api.send(Req(url, headers=html))
        name = _ide(resp.body) if resp.status == 200 else ""
        if not name:
            continue
        request = api.last
        control = api.send(Req(f"{origin}/{_marker()}", headers=html))
        if _ide(control.body) == name:            # a catch-all page: says nothing about this path
            return "", []
        again = api.send(Req(url, headers=html))
        return name, [finding("ide", url, f"{name} page served at {u.path if url == api.url else urlsplit(url).path}; a random path does not serve it",
                              "confirmed" if _ide(again.body) == name else "firm", request=request, response=resp,
                              severity="info" if name.startswith("Apollo") else "")]
    return "", []


def _has(where: str, pattern: str):
    rx = re.compile(pattern)
    return lambda c: bool(rx.search(c[where]))


# (engine, points, test, why). Wording taken from the engines' public error messages.
_ENGINES = (
    ("Apollo Server", 4, _has("empty", r"GraphQL operations must contain a non-empty|POST body missing, invalid Content-Type"), "empty-query wording"),
    ("Apollo Server", 2, lambda c: "GRAPHQL_VALIDATION_FAILED" in c["ext"] and c["parse"].startswith("Syntax Error"), "GRAPHQL_* error codes"),
    ("GraphQL Yoga", 4, _has("ide", r"Yoga"), "Yoga GraphiQL page"),
    ("Mercurius", 4, _has("ext", r"MER_ERR_"), "MER_ERR_ error code"),
    ("graphql-js server (express-graphql, Yoga, graphql-http ...)", 2,
     lambda c: 'Cannot query field "' in c["field"] and c["parse"].startswith("Syntax Error: "), "graphql-js wording"),
    ("graphql-core server (Graphene 3, Strawberry, Ariadne)", 3,
     lambda c: "Cannot query field '" in c["field"] and "Syntax Error: " in c["parse"], "graphql-core wording (single quotes)"),
    ("Ariadne", 5, _has("empty", r"(?i)query must be a string"), "empty-query wording"),
    ("Strawberry", 5, _has("empty", r"No GraphQL query found in the request"), "empty-query wording"),
    ("Graphene 2", 5, _has("parse", r"Syntax Error GraphQL"), "graphql-core 2 wording"),
    ("Hasura", 5, _has("field", r"not found in type: 'query_root'"), "Hasura wording"),
    ("Hasura", 3, _has("type", r"^query_root$"), "root type query_root"),
    ("graphql-java (Spring, DGS ...)", 4, _has("field", r"FieldUndefined"), "FieldUndefined error"),
    ("graphql-java (Spring, DGS ...)", 2, _has("parse", r"(?i)invalid syntax"), "InvalidSyntax wording"),
    ("AWS AppSync", 6, _has("raw", r'"errorType"'), "errorType key"),
    ("graphql-ruby", 4, _has("field", r"doesn't exist on type"), "graphql-ruby wording"),
    ("graphql-ruby", 2, _has("ext", r"undefinedField"), "undefinedField code"),
    ("gqlgen", 4, lambda c: "GRAPHQL_PARSE_FAILED" in c["ext"] and c["parse"].startswith("Expected "), "gqlparser wording"),
    ("Hot Chocolate", 5, _has("field", r"The field `\w+` does not exist on the type"), "Hot Chocolate wording"),
    ("Hot Chocolate", 2, _has("ext", r'"HC\d{4}"'), "HCnnnn code"),
    ("async-graphql", 4, _has("parse", r"-->\s*\d+:\d+"), "pest parser wording"),
    ("Juniper", 3, lambda c: 'Unknown field "' in c["field"] and "-->" not in c["parse"], "Juniper wording"),
    ("WPGraphQL", 5, _has("type", r"^RootQuery$"), "root type RootQuery"),
    ("WPGraphQL", 2, _has("ext", r"DEBUG_LOGS_INACTIVE"), "WPGraphQL debug message"),
    ("graphql-php (Lighthouse ...)", 4, _has("ext", r'"category"'), "error category key"),
    ("Absinthe", 4, _has("parse", r"syntax error before"), "Absinthe wording"),
    ("Sangria", 4, _has("parse", r"Syntax error while parsing GraphQL query"), "Sangria wording"),
)


def fingerprint(api: Api, root: str = "", ide: str = "") -> dict:
    """Engine guess from how the server words three harmless mistakes."""
    corpus, exts = {"type": root, "ide": ide, "raw": ""}, []
    for key, query in (("parse", "query{__typename"), ("field", f"query{{{_marker()}}}"), ("empty", "")):
        doc = api.ask(query)
        corpus[key] = "\n".join(_messages(doc)) or ("" if _data(doc) else api.response.body[:500])
        corpus["raw"] += api.response.body[:5000]
        exts += [_as_dict(doc).get("extensions"), *(e.get("extensions") for e in _errors(doc)[:10])]
    corpus["ext"] = json.dumps([e for e in exts if e])[:20_000]
    points, why = {}, {}
    for engine, n, test, reason in _ENGINES:
        if test(corpus):
            points[engine] = points.get(engine, 0) + n
            why.setdefault(engine, []).append(reason)
    ranked = sorted(points, key=lambda e: -points[e])
    if not ranked:
        return {"engine": "", "confidence": "none", "evidence": [], "also_possible": []}
    best = ranked[0]
    lead = points[best] - (points[ranked[1]] if len(ranked) > 1 else 0)
    return {"engine": best, "confidence": "high" if points[best] >= 4 and lead >= 2 else "medium" if points[best] >= 3 else "low",
            "evidence": why[best], "also_possible": ranked[1:3]}


# ── transport, batching, leaks ───────────────────────────────────────────────

def check_transport(api: Api, mutation_root: str) -> tuple:
    """Which encodings a cross-site page could use. Returns ({via: {...}}, findings)."""
    seen, out = {}, []
    for via in ("get", "form", "text"):
        row = seen[via] = {"query": bool(api.typename(via, who="cross")), "mutation": False}
        request, resp = api.last, api.response
        if row["query"] and mutation_root and api.typename(via, "mutation", "cross"):
            request, resp = api.last, api.response
            broken = api.ask(f"mutation{{{_marker()}:__typename", via, who="cross")
            row["mutation"] = not _data(broken) and bool(api.typename(via, "mutation", "cross"))
        if row["mutation"]:
            cookie = api.cookie_auth
            label = {"get": "GET", "form": "a form-encoded POST", "text": "a text/plain POST"}[via]
            out.append(finding(
                "get_mutation" if via == "get" else "csrf", api.url,
                f"mutation{{__typename}} sent as {label} with a foreign Origin was executed twice; a broken document was not",
                "firm" if cookie else "confirmed", severity="medium" if cookie else "", request=request, response=resp, param=via,
                detail={"cookie_authentication": cookie},
                description="Only mutation{__typename} was sent, which changes nothing. " + (
                    "The session given to RAVEN is a cookie, so a cross-site page may be able to run mutations: confirm the cookie's "
                    "SameSite attribute and that no anti-CSRF token is needed." if cookie else
                    "This matters only where the browser authenticates by cookie (or Basic / client certificate); no cookie session was "
                    "given to RAVEN, so treat it as a lead.")))
        elif via == "get" and row["query"]:
            out.append(finding("get_queries", api.url, "query{__typename} over GET was executed; mutation{__typename} over GET was not",
                               "firm", request=request, response=resp))
    return seen, out


def check_batching(api: Api) -> tuple:
    def array():
        names = [_marker() for _ in range(3)]
        doc = api.ask([{"query": f"query{{{n}:__typename}}"} for n in names])
        return isinstance(doc, list) and len(doc) == 3 and all(_data(d).get(n) for d, n in zip(doc, names))
    out, accepted = [], array()
    if accepted:
        request, resp = api.last, api.response
        out.append(finding("batching", api.url, "an array of 3 operations returned 3 separate results in one response (single operations return one object)",
                           "confirmed" if array() else "firm", request=request, response=resp, description=(
                               "One HTTP request can carry many login, OTP or coupon attempts, so a limit counted per request does not "
                               "protect them. Only 3 no-op operations were sent; the upper limit was not tested.")))
    names = [_marker() for _ in range(4)]
    aliases = all(_data(api.ask("query{" + " ".join(f"{n}:__typename" for n in names) + "}")).get(n) for n in names)
    return {"array": accepted, "aliases": aliases}, out


_STACK = re.compile(r"Traceback \(most recent|\bat [\w.$<>\[\] ]{1,120}\([^()\n]{1,200}:\d{1,6}(?::\d{1,6})?\)|"
                    r"(?:/[\w.@-]{1,60}){2,12}\.(?:php|py|rb|js|ts|java|go|cs|ex)\b")
_STACK_KEYS = ("stacktrace", "stackTrace", "stack", "trace", "debugMessage", "backtrace")
_DEBUG_KEYS = ("tracing", "debug", "queryPlan", "__queryPlan", "sql", "queries", "profiler", "explain")


def leaks(doc) -> dict:
    """Debug material in one decoded answer: {"error_details" | "debug_extensions": short evidence}."""
    out = {}
    for e in _errors(doc)[:20]:
        ext = _as_dict(e.get("extensions"))
        for holder in (ext, _as_dict(ext.get("exception")), e):
            key = next((k for k in _STACK_KEYS if holder.get(k)), "")
            if key:
                out["error_details"] = f"errors[].{key}: {json.dumps(holder[key])[:200]}"
                break
        m = _STACK.search(str(e.get("message") or "")[:2000])
        if m and "error_details" not in out:
            out["error_details"] = f"errors[].message: {m.group()[:200]}"
    ext = _as_dict(_as_dict(doc).get("extensions"))
    keys = [k for k in _DEBUG_KEYS if ext.get(k) and "DEBUG_LOGS_INACTIVE" not in json.dumps(ext[k])[:2000]]
    if keys:
        out["debug_extensions"] = f"extensions.{keys[0]}: {json.dumps(ext[keys[0]])[:200]}"
    return out


def report_leaks(api: Api) -> list:
    out = []
    for kind, (query, via, sample) in list(api.leaks.items()):
        again = leaks(api.ask(query, via))
        request, resp = api.last, api.response
        clean = kind == "error_details" and kind not in leaks(api.ask("query{__typename}"))
        if kind in again:
            out.append(finding(kind, api.url, sample, "confirmed" if clean else "firm", request=request, response=resp))
    return out


# ── introspection ────────────────────────────────────────────────────────────

_REF = "kind name" + " ofType{kind name" * 6 + "}" * 6
_TYPE = ("kind name fields(includeDeprecated:true){name args{name type{%s} defaultValue} type{%s} isDeprecated deprecationReason} "
         "inputFields{name type{%s} defaultValue} interfaces{name kind} enumValues(includeDeprecated:true){name isDeprecated "
         "deprecationReason} possibleTypes{name kind}" % (_REF, _REF, _REF))
_SPELLINGS = (     # label, encoding, operation name, text between __schema and {
    ("another operation name", "json", "", ""), ("newline after __schema", "json", "", "\n"),
    ("comma after __schema", "json", "", " ,"), ("GET request", "get", "", ""), ("form-encoded body", "form", "", ""),
)


def _schema_query(small: bool, operation: str = "", gap: str = "") -> str:
    want = "queryType{name}" if small else (
        "queryType{name} mutationType{name} subscriptionType{name} types{%s} directives{name}" % _TYPE)
    return f"query {operation}{{__schema{gap}{{{want}}}}}"


def introspect(api: Api, root: str, mutation_root: str) -> tuple:
    """(introspection dict or None, how: "" | "standard" | label, tried labels, findings)."""
    def small(via, operation, gap):
        doc = api.ask(_schema_query(True, operation, gap), via, operation=operation)
        return bool(_as_dict(_as_dict(_data(doc).get("__schema")).get("queryType")).get("name"))

    def full(via, operation, gap):
        doc = api.ask(_schema_query(False, operation, gap), via, operation=operation)
        return {"data": {"__schema": _data(doc)["__schema"]}} if _as_dict(_data(doc).get("__schema")).get("types") else None

    standard = ("json", "IntrospectionQuery", "")
    schema = full(*standard)
    request, resp = api.last, api.response
    if small(*standard):
        # Enabled. A missing full answer then means it was cut or refused for its size.
        schema = schema or walk_types(api, [root, mutation_root])
        return schema, "standard", [], [finding(
            "introspection", api.url, "the standard introspection query returned the schema, and again on repeat",
            "confirmed" if schema else "firm", request=request, response=resp)]
    if schema:
        return schema, "standard", [], [finding("introspection", api.url, "the introspection query returned the schema once", "firm",
                                                request=request, response=resp)]
    tried, hit = [], None
    for label, *spelling in _SPELLINGS:
        tried.append(label)
        if small(*spelling):
            hit, request, resp = (label, spelling), api.last, api.response
            break
    probe = 'query{__type(name:%s){name}}' % json.dumps(root or "Query")
    if not hit:
        tried.append("__type only")
        if _as_dict(_data(api.ask(probe)).get("__type")).get("name"):
            hit, request, resp = ("__type only", None), api.last, api.response
    if not hit:
        return None, "", tried, []
    label, spelling = hit
    repeat = small(*spelling) if spelling else bool(_as_dict(_data(api.ask(probe)).get("__type")).get("name"))
    if not repeat or small(*standard):          # not a stable difference between the two spellings
        return None, "", tried, []
    schema = (full(*spelling) if spelling else None) or walk_types(api, [root, mutation_root])
    return schema, label, tried, [finding(
        "introspection_bypass", api.url, f"the standard introspection query is refused (twice), but it is answered with: {label} (twice)",
        "confirmed", request=request, response=resp, detail={"bypass": label})]


def _references(node, depth: int = 0):
    """Names of the types mentioned in one ``__Type`` answer."""
    if depth > 20:
        return
    if isinstance(node, dict):
        if "kind" in node and isinstance(node.get("name"), str):
            yield node["name"]
        node = list(node.values())
    for v in node if isinstance(node, list) else ():
        if isinstance(v, (dict, list)):
            yield from _references(v, depth + 1)


def walk_types(api: Api, roots: list, max_requests: int = 60) -> dict | None:
    """Read the schema through ``__type(name:)``, following references, 10 types a request."""
    todo, types, size = [r for r in roots if r], {}, 10
    seen = {*todo, *_BUILTIN}
    for _ in range(max_requests):
        if not todo or api.left <= 0:
            break
        batch = todo[:size]
        doc = api.ask("query{%s}" % " ".join(f"t{i}:__type(name:{json.dumps(n)}){{{_TYPE}}}" for i, n in enumerate(batch)))
        if not _data(doc):
            if size == 1:
                todo.pop(0)
            size = max(1, size // 3)
            continue
        del todo[:len(batch)]
        for value in _data(doc).values():
            if not isinstance(value, dict) or not isinstance(value.get("name"), str):
                continue
            types[value["name"]] = value
            for name in _references(value):
                if name not in seen and not name.startswith("__"):
                    seen.add(name)
                    todo.append(name)
    if not types:
        return None
    return {"data": {"__schema": {
        "queryType": {"name": roots[0]} if roots[0] in types else None,
        "mutationType": {"name": roots[1]} if roots[1] in types else None,
        "subscriptionType": None, "types": list(types.values()), "directives": []}}}


# ── schema recovery ──────────────────────────────────────────────────────────

ROOT_WORDS = """me user users viewer currentUser node nodes account accounts profile search order orders product products
customer customers organization organizations team teams project projects post posts comment comments message messages
notification notifications invoice invoices payment payments subscription plans settings config configuration version health
status session sessions role roles permission permissions group groups file files document documents image images category
categories item items cart event events report reports task tasks ticket tickets article articles page pages tag tags audit
auditLogs logs company companies employee employees member members workspace workspaces tenant tenants store stores shop
address addresses device devices card cards wallet transaction transactions balance apiKeys tokens webhooks integrations
invitations features featureFlags statistics analytics dashboard admin adminUsers allUsers getUser getUsers listUsers userById
userByEmail systemInfo debug test hello ping country countries currency currencies review reviews coupon coupons job jobs
conversation conversations channel channels feed follower followers friends book books author authors movie movies""".split()
FIELD_WORDS = """id name email username title description createdAt updatedAt type status role roles firstName lastName fullName
phone phoneNumber address password passwordHash token accessToken refreshToken apiKey secret url slug uuid nodes edges node
cursor pageInfo totalCount hasNextPage endCursor items data results count total user users owner author createdBy isAdmin
isActive active enabled verified price amount currency quantity balance content body text message comments posts orders items
products image avatar avatarUrl country city street state zip zipCode postalCode birthDate dateOfBirth gender age bio website
company organization organizations team teams members member groups permissions settings preferences metadata tags category
categories parent children date startDate endDate expiresAt deletedAt lastLogin lastLoginAt ip ipAddress key value label code
number notes internalNotes version size mimeType filename path files attachments customer customerId userId accountId orderId
payment payments invoice invoices subscription plan stripeCustomerId ssn taxId iban locale language timezone rating score
reviews errors success ok""".split()
ARG_WORDS = """id ids input filter where first last after before limit offset skip take page pageSize perPage orderBy sort sortBy
search query name slug email uuid type status key token code userId accountId data locale from to username password""".split()
VERBS = "create update delete add remove set edit save send cancel approve invite upload import export reset verify".split()
MUTATION_WORDS = """login logout register signup signUp signIn signOut refreshToken createToken forgotPassword resetPassword
changePassword requestPasswordReset verifyEmail confirmEmail enableTwoFactor verifyOtp impersonate checkout addToCart placeOrder
applyCoupon transfer withdraw deposit follow unfollow like unlike subscribe unsubscribe authenticate tokenCreate""".split()
NOUNS = """User Account Profile Order Product Payment Post Comment Message File Project Team Member Organization Role Customer
Invoice Subscription Settings Webhook ApiKey Password Email Address Item""".split()

_q, _T, _N = "[\"'`]?", r"[\[\]!\w]{1,220}", r"[_A-Za-z]\w{0,199}"


def _rx(*patterns) -> tuple:
    return tuple(re.compile(p.replace("~", _q).replace("<f>", f"(?P<f>{_N})").replace("<t>", f"(?P<t>{_T})")
                            .replace("<a>", f"(?P<a>{_N})").replace("<m>", r"(?P<m>rvn\w{1,30})"), re.A | re.I) for p in patterns)


# One row per fact, one pattern per engine dialect (graphql-js/core/php/gqlparser, ruby, java, Hot Chocolate, Juniper).
_FACTS = {
    "unknown": _rx(r"field ~<f>~ (?:on type|in type|(?:doesn't|does not) exist on (?:the )?type|not found in type:) ~<t>"),
    "composite": _rx(r"Field ~<f>~ of type ~<t>~ must have a (?:selection|sub)", r"field ~<f>~ returns <t> but has no selections",
                     r"Sub-?selection required for type ~<t>~ of field ~<f>"),
    "leaf": _rx(r"Field ~<f>~ must not have a selection since type ~<t>", r"Field ~<f>~ of type ~<t>~ must not have a sub",
                r"field ~<f>~ returns <t> but has selections", r"Sub-?selection not allowed on leaf type ~<t>~ of field ~<f>"),
    "required": _rx(r"Field ~<f>~ argument ~<a>~ of type ~<t>~ is required", r"Field ~<f>~ is missing required arguments: <a>"),
    "unknown_arg": _rx(r"Unknown argument ~<a>~ on field ~(?:\w{1,200}\.)?<f>", r"Field ~<f>~ doesn't accept argument ~<a>"),
    "value": _rx(r"(?P<enum>Enum )?~<t>~ cannot represent [^{]{0,120}\{ ?<m>",
                 r"Expected (?:value of )?type ~<t>~,? found \{ ?<m>"),
    "input_unknown": _rx(r"Field ~<a>~ is not defined by type ~<t>"),
    "input_required": _rx(r"Field ~<f>\.<a>~ of required type ~<t>~ was not provided"),
}
_HINT = re.compile(r"Did you mean (.{1,600})\?", re.I | re.S)


def read_errors(messages) -> dict:
    """Validation messages -> {fact: [groups]}, plus ``hints``: names offered by "Did you mean"."""
    out = {k: [] for k in (*_FACTS, "hints", "members")}
    for text in messages:
        text = text.replace("“", '"').replace("”", '"').replace("’", "'")
        for fact, patterns in _FACTS.items():
            m = next(filter(None, (p.search(text) for p in patterns)), None)
            if not m:
                continue
            row = {k: v for k, v in m.groupdict().items() if v}
            out[fact].append(row)
            hint = _HINT.search(text, m.end())
            if hint and fact in ("unknown", "unknown_arg", "input_unknown"):
                names = re.findall(rf"[\"'`]({_N})[\"'`]", hint.group(1), re.A)
                out["members" if "fragment" in hint.group(1) else "hints"].append(
                    {"fact": fact, "sent": row.get("a") or row["f"], "on": row.get("t") or row["f"], "names": names[:20]})
            break
    return out


def _base(type_text: str) -> str:
    return type_text.strip("[]!")


def _camel(text: str) -> str:
    parts = [p for p in re.split(r"[^0-9A-Za-z_]+", text) if p]
    return (parts[0] + "".join(p[:1].upper() + p[1:] for p in parts[1:])) if parts else ""


def _names(words) -> list:
    return [w for w in dict.fromkeys(words) if _NAME.fullmatch(w) and not w.startswith("__")]


def learn_words(api: Api) -> tuple:
    """Words from the site's own page and scripts: (operation root fields, type names, other words). Up to 5 requests."""
    u = urlsplit(api.url)
    origin = f"{u.scheme}://{u.netloc}/"
    page = api.send(Req(origin, headers={"Accept": "text/html"})).body[:500_000]
    sources, roots, types = [WordSource("html", page, origin)], [], []
    scripts = [urljoin(origin, s) for s in re.findall(r"<script[^>]{0,300}?\ssrc=[\"']?([^\"'\s>]{1,400})", page, re.I)]
    for url in [s for s in dict.fromkeys(scripts) if api.session.client.allows(s)][:4]:
        sources.append(WordSource("js", api.send(Req(url)).body, url))
    for src in sources:
        for op in extract_operations(src.text):
            (roots if op.type != "fragment" else []).extend(f.name for f in op.fields)
            types += [op.type_condition] if op.type_condition else []
    bank = collect_words(sources)
    spoken = [w for w, s in bank.entries.items() if "graphql" in s.kinds]
    return _names(roots), _names(types), _names([*spoken, *param_wordlist(bank, max_words=300)])[:800]


class Recovery:
    """Rebuild a schema from validation errors. ``state`` is plain JSON and can be continued."""

    OBJECT_WORDS = 300         # candidates per ordinary type; root types get every word

    def __init__(self, api: Api, state: dict | None = None):
        self.api, self.batch, self.note = api, 60, ""
        self.hint = None                     # first {"sent", "names", "on"} seen, for the finding
        self.hint_request = None
        s = state or {}
        self.state = {"query": s.get("query") or "", "mutation": s.get("mutation") or "", "types": s.get("types") or {},
                      "inputs": s.get("inputs") or {}, "enums": s.get("enums") or [], "tried": s.get("tried") or {},
                      "args_done": s.get("args_done") or [], "words": s.get("words") or {}}

    # -- one probe --
    def probe(self, body: str) -> dict:
        """Send candidates inside a query that cannot pass validation, and read the errors."""
        doc = self.api.ask("query{%s}" % body)
        if any(v is not None for v in _data(doc).values()):
            raise GraphqlError("the server executes documents that fail validation")
        got = read_errors(_messages(doc))
        for h in got["hints"]:
            if not self.hint and h["fact"] == "unknown" and any(n not in re.findall(_N, body) for n in h["names"]):
                self.hint, self.hint_request, self.hint_response = h, self.api.last, self.api.response
        return got

    def calibrate(self, root: str) -> bool:
        """True when unknown names are all listed, so silence about a name means it exists."""
        marks = [_marker() for _ in range(3)]
        self.state["query"] = root = self.state["query"] or root or "Query"
        got = self.probe("... on %s{%s}" % (root, " ".join(marks)))
        unknown = {r["f"] for r in got["unknown"]}
        if unknown >= set(marks) and not got["hints"]:
            return True
        self.note = ("only the first error is returned, so names cannot be tested in batches" if unknown
                     else "error messages do not name unknown fields")
        return False

    def type_(self, name: str) -> dict:
        return self.state["types"].setdefault(name, {})

    # -- fields --
    def try_fields(self, owner: str, names: list) -> None:
        names = [n for n in names if n not in self.type_(owner) and not self.api.avoids(n)]
        while names:
            chunk, first, last = names[:self.batch], _marker(), _marker()
            got = self.probe("... on %s{%s}" % (owner, " ".join([first, *chunk, last])))
            unknown = {r["f"] for r in got["unknown"]}
            if not unknown and owner not in (self.state["query"], self.state["mutation"]):
                self.state["tried"][owner] = self.OBJECT_WORDS      # no such type (any more)
                if not self.type_(owner) and owner in self.seed_types:
                    del self.state["types"][owner]
                return
            if not {first, last} <= unknown:        # an error cap cut the list: smaller batches
                if self.batch <= 8 or not unknown:
                    raise GraphqlError("the server stopped listing unknown fields")
                self.batch //= 2
                continue
            names = names[len(chunk):]
            fields = self.type_(owner)
            for n in chunk:
                if n not in unknown:
                    fields[n] = {"type": "", "args": {}}
            for r in got["composite"]:
                if r["f"] in fields:
                    fields[r["f"]]["type"] = r["t"]
                    self.type_(_base(r["t"]))
            self._required(fields, got)
            for m in got["members"]:
                for n in m["names"]:
                    self.type_(n)
            names += dict.fromkeys(n for h in got["hints"] for n in h["names"]
                                   if n not in fields and n not in names and n not in unknown and not self.api.avoids(n))
            self._learn(fields)
        self._field_types(owner)

    def _required(self, fields: dict, got: dict) -> None:
        for r in got["required"]:
            if r["f"] in fields:
                fields[r["f"]]["args"][r["a"]] = r.get("t", "Unknown!")

    def _field_types(self, owner: str) -> None:
        """Ask for a bogus sub-field: leaves name their own type, objects are named in the "unknown field" error."""
        fields = self.type_(owner)
        todo = [f for f, v in fields.items() if not v["type"]]
        for i in range(0, len(todo), 20):
            marks = {_marker(): f for f in todo[i:i + 20]}
            got = self.probe("... on %s{%s}" % (owner, " ".join(f"{f}{{{m}}}" for m, f in marks.items())))
            for r in got["leaf"]:
                if r["f"] in fields:
                    fields[r["f"]]["type"] = r["t"]
            for r in got["unknown"]:
                if r["f"] in marks:
                    fields[marks[r["f"]]]["type"] = r["t"]
                    self.type_(r["t"])
            self._required(fields, got)
            for f in marks.values():
                fields[f]["type"] = fields[f]["type"] or "Unknown"

    # -- arguments and input objects --
    def _values(self, rows, marks: dict, put) -> None:
        for r in rows:
            if r.get("m") in marks:
                put(marks[r["m"]], r["t"])
                if r.get("enum") and r["t"] not in self.state["enums"]:
                    self.state["enums"].append(r["t"])

    def try_args(self, owner: str, names: list) -> None:
        fields, marks, parts, bogus = self.type_(owner), {}, [], _marker()
        for f in names:
            args = []
            for a in _names([*fields[f]["args"], *ARG_WORDS]):
                m = _marker()
                marks[m] = (f, a)
                args.append(f"{a}:{{{m}:1}}")
            leaf = _base(fields[f]["type"]) not in self.state["types"]
            parts.append(f"{f}({' '.join(args)} {bogus}:1)" + ("" if leaf else "{__typename}"))
        got = self.probe("... on %s{%s}" % (owner, " ".join(parts)))
        refused = {(r["f"], r["a"]) for r in got["unknown_arg"]}
        readable = {f for f in names if (f, bogus) in refused}
        for f, a in marks.values():
            if f in readable and (f, a) not in refused:
                fields[f]["args"].setdefault(a, "Unknown")
        for h in got["hints"]:
            if h["fact"] == "unknown_arg" and h["on"] in readable:
                for a in h["names"]:
                    fields[h["on"]]["args"].setdefault(a, "Unknown")

        def put(key, t):
            f, a = key
            if f in readable and _base(fields[f]["args"].get(a, "")) in ("", "Unknown"):
                fields[f]["args"][a] = t + ("!" if fields[f]["args"].get(a, "").endswith("!") else "")
        self._values(got["value"], marks, put)
        for r in got["input_unknown"]:
            if r["a"] in marks and marks[r["a"]][0] in readable:
                put(marks[r["a"]], _base(r["t"]))
                f, a = marks[r["a"]]
                self.state["inputs"].setdefault(_base(r["t"]), {"at": [owner, f, a], "fields": {}})
        self.state["args_done"] += [f"{owner}.{f}" for f in names]

    def try_input(self, name: str) -> None:
        row = self.state["inputs"][name]
        owner, field, arg = row["at"]
        words, last = _names([*FIELD_WORDS, *ARG_WORDS])[:110], _marker()
        leaf = _base(self.type_(owner)[field]["type"]) not in self.state["types"]
        pending = words
        while pending:
            chunk, rest = pending[:self.batch], pending[self.batch:]
            marks = {_marker(): w for w in chunk}
            body = " ".join([*(f"{w}:{{{m}:1}}" for m, w in marks.items()), f"{last}:1"])
            got = self.probe("... on %s{%s(%s:{%s})%s}" % (owner, field, arg, body, "" if leaf else "{__typename}"))
            unknown = {r["a"] for r in got["input_unknown"] if _base(r["t"]) == name}
            if last not in unknown:
                break
            row["fields"].update({w: row["fields"].get(w, "Unknown") for w in chunk if w not in unknown})
            self._values(got["value"], marks, lambda w, t: row["fields"].update({w: t}) if w in row["fields"] else None)
            for r in got["input_unknown"]:
                if r["a"] in marks and marks[r["a"]] in row["fields"]:       # a nested input object
                    row["fields"][marks[r["a"]]] = _base(r["t"])
                    self.state["inputs"].setdefault(_base(r["t"]), {"at": None, "fields": {}})
            for r in got["input_required"]:
                if r["f"] == name:
                    row["fields"][r["a"]] = r["t"]
            hinted = [n for h in got["hints"] if h["fact"] == "input_unknown" and _base(h["on"]) == name for n in h["names"]]
            pending = rest + [n for n in dict.fromkeys(hinted) if n not in row["fields"] and n not in rest]
        row["done"] = True

    # -- words --
    def _learn(self, fields: dict) -> None:
        words = self.state["words"]
        for f, v in fields.items():
            if f not in words["object"]:
                words["object"].append(f)
            base = _base(v["type"])
            if base and base not in _BUILTIN:
                low = base[:1].lower() + base[1:]
                words["query"] += [w for w in (low, low + "s") if w not in words["query"]]
                words["mutation"] += [w for w in (verb + base for verb in VERBS) if w not in words["mutation"]]

    def load_words(self) -> None:
        if self.state["words"]:
            return
        roots, types, other = learn_words(self.api)
        general = [_camel(w) for w in wordlists.api_routes()] + wordlists.params()
        self.state["words"] = {
            "query": _names([*roots, *ROOT_WORDS, *other, *general, *FIELD_WORDS]),
            "mutation": _names([*roots, *MUTATION_WORDS, *(v + n for n in NOUNS for v in VERBS), *other]),
            "object": _names([*FIELD_WORDS, *other, *general]),
        }
        self.seed_types = types

    def run(self, root: str, mutation_root: str) -> None:
        """Most promising probes first. Raises OutOfBudget with ``state`` intact."""
        if not self.calibrate(root):
            return
        st = self.state
        st["mutation"] = st["mutation"] or mutation_root
        self.seed_types = []
        self.load_words()
        for name in filter(None, (st["query"], st["mutation"], *self.seed_types)):
            self.type_(name)
        queue, order, queued = [], itertools.count(), set()

        def push(prio, kind, name):
            heapq.heappush(queue, (prio, next(order), kind, name))

        while True:
            for name in st["types"]:
                if name not in queued:
                    queued.add(name)
                    push(0 if name in (st["query"], st["mutation"]) else 4, "fields", name)
            if not queue:
                return
            prio, _, kind, name = heapq.heappop(queue)
            if kind == "inputs":
                todo = [i for i, r in st["inputs"].items() if r["at"] and not r.get("done")]
                for i in todo:
                    self.try_input(i)
                continue
            if kind == "args":
                todo = [f for f in st["types"][name] if f"{name}.{f}" not in st["args_done"]][:2 if self.batch >= 60 else 1]
                if todo:
                    self.try_args(name, todo)
                    push(prio, "args", name)
                else:
                    push(30, "inputs", name)
                continue
            is_root = name in (st["query"], st["mutation"])
            words = st["words"]["query" if name == st["query"] else "mutation" if is_root else "object"]
            cap, at = len(words) if is_root else min(len(words), self.OBJECT_WORDS), st["tried"].get(name, 0)
            if at < cap:
                size = self.batch
                self.try_fields(name, words[at:min(at + size, cap)])
                st["tried"][name] = max(min(at + size, cap), st["tried"].get(name, 0))   # words may still be added
                push(prio + (1 if is_root else 3), "fields", name)
            else:
                self._field_types(name)            # left over from an interrupted run
                if is_root:
                    push(20, "args", name)

    def introspection(self) -> dict:
        """The recovered part in the shape of an introspection result."""
        st = self.state
        objects, inputs = set(st["types"]), set(st["inputs"])
        others: set = set()

        def ref(text):
            text = (text or "Unknown")[:220]
            if text.endswith("!"):
                return {"kind": "NON_NULL", "name": None, "ofType": ref(text[:-1])}
            if text.startswith("["):
                return {"kind": "LIST", "name": None, "ofType": ref(text[1:-1])}
            name = _base(text) or "Unknown"
            kind = "OBJECT" if name in objects else "INPUT_OBJECT" if name in inputs else "ENUM" if name in st["enums"] else "SCALAR"
            if kind in ("SCALAR", "ENUM"):
                others.add((kind, name))
            return {"kind": kind, "name": name, "ofType": None}

        types = [{"kind": "OBJECT", "name": n, "fields": [
            {"name": f, "type": ref(v["type"]), "args": [{"name": a, "type": ref(t)} for a, t in v["args"].items()]}
            for f, v in fields.items()]} for n, fields in st["types"].items()]
        types += [{"kind": "INPUT_OBJECT", "name": n, "inputFields": [{"name": f, "type": ref(t)} for f, t in r["fields"].items()]}
                  for n, r in st["inputs"].items()]
        types += [{"kind": k, "name": n} for k, n in sorted(others)]
        return {"data": {"__schema": {"queryType": {"name": st["query"]} if st["query"] in objects else None,
                                      "mutationType": {"name": st["mutation"]} if st["mutation"] in objects else None,
                                      "subscriptionType": None, "types": types, "directives": []}}}


def _saved_state(text: str | None) -> dict | None:
    """Recovery state out of an earlier result (or the bare state); ValueError when it is something else."""
    if not text:
        return None
    doc = _as_dict(_load(text))
    for key in ("data", "recovery", "state"):
        doc = _as_dict(doc.get(key)) or doc
    try:
        types, words = doc["types"], doc.get("words") or {}
        ok = (all(_NAME.fullmatch(t) and all(_NAME.fullmatch(f) and isinstance(v["type"], str) and isinstance(v["args"], dict)
                                             for f, v in fields.items()) for t, fields in types.items())
              and all(isinstance(words[k], list) and len(words[k]) < 20_000 and all(_NAME.fullmatch(w) for w in words[k])
                      for k in (("query", "mutation", "object") if words else ()))
              and all(isinstance(n, int) and n >= 0 for n in doc.get("tried", {}).values())
              and all(isinstance(r["fields"], dict) and (r["at"] is None or len(r["at"]) == 3 and all(map(_NAME.fullmatch, r["at"]))) for r in doc.get("inputs", {}).values()))
    except (KeyError, TypeError, AttributeError):
        ok = False
    if not ok:
        raise ValueError("resume: no schema recovery state in this file")
    return doc


def check_suggestions(api: Api, root: str, sent: str, offered: list, *, introspectable: bool) -> list:
    """A misspelt name must bring back a real one that we did not send; a random name must not."""
    query = f"query{{... on {root}{{{sent}}}}}"
    def hinted(q):
        return [n for h in read_errors(_messages(api.ask(q)))["hints"] for n in h["names"] if n not in re.findall(_N, q)]
    first = [n for n in hinted(query) if not offered or n in offered]
    request, resp = api.last, api.response
    if not first or hinted(f"query{{... on {root}{{{_marker()}}}}}"):
        return []
    return [finding("field_suggestions", api.url, f"unknown field {sent!r} on {root} is answered with the real name {first[0]!r}; a random name gets no hint",
                    "confirmed" if first[0] in hinted(query) else "firm", severity="info" if introspectable else "", request=request, response=resp,
                    description="Schema names can be recovered from error messages even where introspection is off.")]


# ── authorization sampling ───────────────────────────────────────────────────

_SECRET = re.compile(r"passw(?:or)?d|secret|token|api_?key|private_?key|ssn|social_?security|iban|card_?number|cvv|otp|recovery_?code", re.I)
_PERSONAL = re.compile(r"e_?mail|phone|mobile|birth|^dob$|street|postal_?code|zip_?code|ip_?address|tax_?id|passport|salary|^balance$", re.I)
_HARMLESS = re.compile(r"csrf|xsrf|captcha|public|publish|hint|policy|count|enabled|verified|url$|^has|^is", re.I)
# A shop's own address and phone number are meant to be read.
_BUSINESS = re.compile(r"(?:^|\.)(?:\w{0,40}?(?:shop|store|branch|branche|location|office|warehouse|pickup\w{0,10}|contact|support|company|site|"
                       r"settings?|config|vendor|merchant|restaurant|venue|geo))(?:e?s|info)?\.", re.I)
_ACTION = re.compile(r"^(?:_|log_?out|sign_?out|delete|remove|send|create|update|reset|generate|revoke|cancel|run|trigger|start|stop|export|sync)", re.I)
_LIMIT_ARG = ("first", "limit", "take", "pageSize", "perPage", "per_page", "size")
_WRAPPERS = ("edges", "node", "nodes", "items", "data", "results", "records")


def _tier(name: str, value=None, *, by_name: bool = False) -> str:
    """"secret" / "personal" / "" for a field, checking that the value looks like one too."""
    if _HARMLESS.search(name):
        return ""
    tier = "secret" if _SECRET.search(name) else "personal" if _PERSONAL.search(name) else ""
    if not tier or by_name:
        return tier
    if isinstance(value, bool) or value in (None, "", 0) or not isinstance(value, (str, int, float)):
        return ""
    text = str(value)
    if re.search("mail", name, re.I):
        return tier if re.fullmatch(r"[^@\s*]{1,64}@[^@\s*]{3,255}", text) else ""
    if "***" in text or "redacted" in text.lower():
        return ""
    return tier if len(text) >= (8 if tier == "secret" else 3) else ""


def _call(field, size: int = 1) -> str:
    """Field name with a small page size where it has such an argument."""
    limit = next((a.name for n in _LIMIT_ARG for a in field.args if a.name == n and a.base_type == "Int"), "")
    return field.name + (f"({limit}:{size})" if limit else "")


def _id_arg(field, schema):
    """The argument that names one object of the field's type, when nothing else is required."""
    need = [a for a in field.args if a.required]
    if len(need) > 1:
        return None
    own = {"id", "uuid", f"{field.base_type}id".lower()}
    return next((a for a in need or field.args if a.base_type in ("ID", "String", "Int", "UUID", "Uuid") and (
        re.search(r"id$", a.name, re.I) if need else a.name.lower() in own)), None)


def _literal(arg, value) -> str:
    return str(value) if arg.base_type == "Int" and str(value).isdigit() else json.dumps(str(value))


def _select(schema, type_name: str, depth: int = 3, path: tuple = ()) -> tuple:
    """(selection text, sensitive field names, type names reached): ids, sensitive leaves and the way to them."""
    t = schema.get_type(type_name)
    if t is None or t.kind not in ("OBJECT", "INTERFACE"):
        return "__typename", set(), set()
    parts, names, reached = ["__typename"], set(), {type_name}
    free = [f for f in t.fields if not any(a.required for a in f.args)]
    nested = []
    for f in free:
        target = schema.get_type(f.base_type)
        if target is not None and target.kind in ("OBJECT", "INTERFACE", "UNION"):
            nested.append(f)
        elif f.name in ("id", "uuid"):
            parts.append(f.name)
        elif f.base_type != "Unknown" and _tier(f.name, by_name=True) and len(names) < 8:
            names.add(f.name)
            parts.append(f.name)
    for f in sorted(nested, key=lambda f: f.name not in _WRAPPERS)[:12]:
        if depth <= 0 or f.base_type in path or f.base_type == type_name:
            continue
        text, inner, more = _select(schema, f.base_type, depth - 1, path + (type_name,))
        if inner or f.name in _WRAPPERS:
            parts.append(f"{_call(f)}{{{text}}}")
            names |= inner
            reached |= more
    return " ".join(parts), names, reached


def _walk(node, path=(), depth=0):
    """(path, key, value, owner object) of every leaf; bounded."""
    if depth > 12:
        return
    if isinstance(node, dict):
        for k, v in list(node.items())[:100]:
            if isinstance(v, (dict, list)):
                yield from _walk(v, path + (k,), depth + 1)
            else:
                yield ".".join(path + (k,)), k, v, node
    elif isinstance(node, list):
        for v in node[:50]:
            yield from _walk(v, path, depth + 1)


_REFUSED = re.compile(r"unauthenticated|unauthori[sz]ed|forbidden|access.?denied|not (?:authenticated|authori[sz]ed|allowed|logged in|signed in)|"
                      r"permission|(?:log|sign) ?in|login required|authentication", re.I)


def _is_refusal(doc) -> bool:
    return any(_REFUSED.search(str(e.get("message") or "")[:300] + " " + str(_as_dict(e.get("extensions")).get("code"))) for e in _errors(doc)[:20])


def _sensitive(doc) -> dict:
    """{(path, value): "secret" | "personal"} in one answer."""
    found = ((p, str(v), _tier(k, v)) for p, k, v, _ in _walk(_data(doc)))
    return {(p, v): tier for p, v, tier in found if tier and not (tier == "personal" and _BUSINESS.search(p))}


def _object_ids(doc) -> dict:
    """{type name: [ids]} of the objects in one answer, in order."""
    out: dict = {}
    for _, _, _, owner in _walk(_data(doc)):
        kind = owner.get("__typename")
        for name in ("id", "uuid") if isinstance(kind, str) else ():
            value = owner.get(name)
            if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value) not in out.setdefault(kind, {}):
                out[kind][str(value)] = name
    return out


def sample_authorization(api: Api, schema, *, max_fields: int = 20) -> tuple:
    """Same read with and without the operator's credentials. Returns (rows, findings); rows hold no values.
    Without credentials only the anonymous answer is known: then the operator has to know what is private."""
    query = schema.get_type(schema.query_type)
    if query is None:
        return [], []
    plain, by_id = [], []
    for f in query.fields:
        if _ACTION.search(f.name) or api.avoids(f.name):
            continue
        text, names, reached = _select(schema, f.base_type)
        leaf = schema.get_type(f.base_type) is None or schema.get_type(f.base_type).kind in ("SCALAR", "ENUM")
        if leaf:
            text, names = "", {f.name} if _tier(f.name, by_name=True) else set()
        if not any(a.required for a in f.args):
            plain.append((f, text, names, reached))
        elif names and _id_arg(f, schema):
            by_id.append((f, _id_arg(f, schema), text, names))
    wanted = {f.base_type for f, *_ in by_id}
    plain = sorted((p for p in plain if p[2] or p[3] & wanted), key=lambda p: not p[2])[:max_fields]
    ids, rows, hits, enforced = {}, [], [], False

    def compare(name, call, text, wider="", control=""):
        """``wider``: the same call for two records, which also shows whether several people are in it;
        ``control``: the same call for an object that does not exist."""
        nonlocal enforced
        shape = "{" + text + "}" if text else ""
        body, row = f"query{{{call}{shape}}}", {"field": name}
        rows.append(row)
        mine = None
        if api.has_identity:
            doc = api.ask(body)
            for kind, found in _object_ids(doc).items():
                ids.setdefault(kind, list(found.items()))
            mine = _sensitive(doc)
            row["sensitive_values_as_identity"] = len(mine)
            if not mine:
                return
        doc = api.ask(body, who="anon")
        for kind, found in _object_ids(doc).items():
            ids.setdefault(kind, list(found.items()))
        anon = _sensitive(doc)
        row["sensitive_values_anonymous"] = len(anon)
        enforced = enforced or not anon and bool(mine or _is_refusal(doc))
        # What the session sees in addition (its own orders, say) does not make the rest less public.
        shared = anon if mine is None else {k: t for k, t in anon.items() if k in mine}
        if mine is not None:
            row["same"] = anon == mine
        if not shared:
            return
        request, resp = api.request(body), api.response
        again = _sensitive(api.ask(f"query{{{wider}{shape}}}" if wider else body, who="anon"))
        if wider and not shared.keys() <= again.keys():
            again = _sensitive(api.ask(body, who="anon"))
        shared = {k: t for k, t in shared.items() if k in again}
        if shared and control:
            shared = {k: t for k, t in shared.items() if k not in _sensitive(api.ask(f"query{{{control}{shape}}}", who="anon"))}
        if shared:
            people: dict = {}
            for path, value in {*anon, *again}:
                people.setdefault(path, set()).add(value)
            hits.append((name, shared, max(len(people[p]) for p, _ in shared), request, resp))

    try:
        for f, text, names, _ in plain:
            compare(f.name, _call(f), text, _call(f, 2) if _call(f) != f.name else "")
        for f, arg, text, names in by_id[:max_fields]:
            known = ids.get(f.base_type) or []
            value = next((v for v, kind in known if kind == ("uuid" if "uuid" in arg.name.lower() else "id")), known[0][0] if known else None)
            if value is not None:
                compare(f.name, f"{f.name}({arg.name}:{_literal(arg, value)})", text,
                        control=f"{f.name}({arg.name}:{_literal(arg, authz.random_id(value))})")
    except OutOfBudget:
        rows.append({"field": "", "note": "budget used up before every field was sampled"})
    out = []
    for name, shared, people, request, resp in hits:
        paths = sorted({p for p, _ in shared})
        compared = "identical in the authenticated answer and repeated" if api.has_identity else "repeated"
        out.append(finding(
            "unauth_data", api.url, f"query field {name} returns {len(shared)} non-empty value(s) at {', '.join(paths[:8])} without credentials, "
            f"{compared}" + (f"; the records of at least {people} people or accounts" if people > 1 else "")
            + ("; another field is refused anonymously" if enforced else "; no field was seen that is refused anonymously"),
            ("confirmed" if enforced else "firm") if api.has_identity else "firm" if enforced else "tentative",
            severity="high" if "secret" in shared.values() or people > 1 else "medium", request=request, response=resp,
            param=name, point="graphql", detail={"field": name, "paths": paths[:50], "authorization_seen_elsewhere": enforced,
                                                 "different_values_per_field": people,
                                                 "not_tested": ["how many records the query gives: at most 2 were asked for where the field has a page size"]},
            description="Values are not stored here. Check whether this data is meant to be public (a shop's contact e-mail is; a user's is not)."))
    return rows, out


# ── account B against account A ──────────────────────────────────────────────

def _readable(schema, type_name: str, depth: int = 2, path: tuple = ()) -> str:
    """Selection of ids, plain fields and the objects below: enough to recognise an object and its owner."""
    t = schema.get_type(type_name)
    if t is None or t.kind not in ("OBJECT", "INTERFACE"):
        return "__typename"
    parts, nested = ["__typename"], []
    for f in t.fields:
        target = schema.get_type(f.base_type)
        if any(a.required for a in f.args) or f.base_type == "Unknown":
            continue
        if target is not None and target.kind in ("OBJECT", "INTERFACE", "UNION"):
            nested.append(f)
        else:
            parts.append(f.name)
    parts = sorted(parts, key=lambda p: (p not in ("__typename", "id", "uuid"), not _tier(p, by_name=True)))[:18]
    for f in sorted(nested, key=lambda f: f.name not in _WRAPPERS)[:6] if depth > 0 else ():
        if f.base_type not in (*path, type_name):
            parts.append(f"{_call(f, 5)}{{{_readable(schema, f.base_type, depth - 1, (*path, type_name))}}}")
    return " ".join(parts)


def _by_path(doc) -> dict:
    """{path: values} of the plain fields in one answer."""
    out: dict = {}
    for path, key, value, _ in _walk(_data(doc)):
        if key not in ("__typename", "id", "uuid") and value is not None and not isinstance(value, bool) and str(value).strip():
            out.setdefault(path, set()).add(str(value))
    return out


class Accounts:
    """The ids A was given, used as A, as every other account and anonymously."""

    def __init__(self, api: Api, schema, ids=(), max_fields: int = 12):
        self.api, self.schema, self.max = api, schema, max_fields
        self.ids = [(kind.strip(), value.strip()) for kind, _, value in (i.partition("=") for i in ids)]
        self.rows, self.findings, self.notes, self.access = [], [], [], []
        self.seen: dict = {label: set() for label in api.people}        # values in an account's own lists

    def request(self, text: str) -> Req:
        req = self.api.request(f"query{{{text}}}")
        return req.with_(headers=(*req.headers, *self.api.extra))       # A's session, when it is not the client's

    def learn(self, fields: list) -> tuple:
        """(ids A has, those only A has, queries whose answer differs): from the queries that need no argument."""
        given, owned, telling = {}, {}, []
        other: dict = {label: [] for label in self.api.people}      # did an answer that is not A's hold objects?
        for f in fields[:self.max]:
            text = f"{_call(f, 10)}{{{_readable(self.schema, f.base_type)}}}"
            first, docs = self.api.ask(f"query{{{text}}}"), {}
            mine = _object_ids(first)
            if not mine:
                continue
            for label in self.api.people:
                docs[label] = self.api.ask(f"query{{{text}}}", who=("as", label))
                self.seen[label] |= {v for values in _by_path(docs[label]).values() for v in values}
                if _object_ids(docs[label]) != mine:
                    other[label].append(bool(_object_ids(docs[label])))
            steady = _object_ids(self.api.ask(f"query{{{text}}}"))       # a list in random order proves nothing
            theirs = {(kind, v) for doc in docs.values() for kind, found in _object_ids(doc).items() for v in found}
            for kind, found in mine.items():
                for value, name in found.items():
                    given.setdefault(kind, {}).setdefault(value, name)
                    if value in steady.get(kind, ()) and (kind, value) not in theirs:
                        owned.setdefault(kind, {}).setdefault(value, name)
                    elif (kind, value) in theirs:
                        owned.get(kind, {}).pop(value, None)
            if any(_by_path(doc) != _by_path(first) for doc in docs.values()):
                telling.append(text)
        for label, answers in other.items():
            if given and not any(answers):
                self.notes.append(f"{label!r} got no object in any list of its own: its session may be expired or the account is empty, so its "
                                  "'denied' proves little" if answers else
                                  f"{label!r} got the same objects as your account everywhere: make sure they are two accounts")
        return given, owned, telling

    def run(self) -> None:
        plain, single = [], []
        for f in self.schema.get_type(self.schema.query_type).fields:
            target = self.schema.get_type(f.base_type)
            if _ACTION.search(f.name) or self.api.avoids(f.name) or target is None or target.kind not in ("OBJECT", "INTERFACE", "UNION"):
                continue
            arg = _id_arg(f, self.schema)
            if target.kind != "OBJECT":
                self.notes += [f"{f.name}({arg.name}): the result can be of several types"] if arg else []
                continue
            if arg:
                single.append((f, arg))
            if not any(a.required for a in f.args):
                plain.append(f)
            elif not arg:
                self.notes.append(f"{f.name}: needs arguments other than one id")
        wanted = {f.base_type for f, _ in single}
        plain.sort(key=lambda f: (not authz._SELF_PATH.search("/" + f.name), not wanted & _select(self.schema, f.base_type)[2], f.name))
        given, owned, telling = self.learn(plain)
        for kind, value in self.ids:                # the operator's word: yours
            owned[kind] = {value: "", **owned.get(kind, {})}
        asked: dict = {}                            # body -> (field, arg, owned by A?)
        for f, arg in single:
            want = "uuid" if "uuid" in arg.name.lower() else "id"
            pool = [(v, True) for v, n in owned.get(f.base_type, {}).items() if n in ("", want)] + \
                   [(v, False) for v, n in given.get(f.base_type, {}).items() if n == want]
            req = self.request(f"{f.name}({arg.name}:{_literal(arg, pool[0][0])}){{{_readable(self.schema, f.base_type)}}}") if pool else None
            if req is None:
                self.notes.append(f"{f.name}({arg.name}): your account was given no id of type {f.base_type}; name one with ids={f.base_type}=...")
            elif len(asked) >= self.max:
                self.notes.append(f"{f.name}({arg.name}): only {self.max} queries per run")
            elif not authz.is_read(req):
                self.notes.append(f"{f.name}({arg.name}): cannot be told from a write")
            else:
                asked[req.body] = (f, arg, *pool[0])
        if asked:
            self.compare(asked, telling)

    def compare(self, asked: dict, telling: list) -> None:
        api = self.api
        requests = [*(self.request(t) for t in telling[:5]), *(Req(api.url, "POST", self.request("x").headers, body) for body in asked)]
        if api.left < 4:
            raise OutOfBudget
        matrix = authz.Matrix(replace(api.session, identities=api.people, partial=None), requests,
                              owner_ids=[v for _, _, v, mine in asked.values() if mine], max_requests=api.left)
        try:
            result = matrix.run()
        finally:
            api.used += matrix.used
        self.notes += [w for w in matrix.warnings if "no second account" not in w]
        for f in result.findings:
            field = asked.get(f.request.body)
            f.point, f.param = "graphql", f"{field[0].name}({field[1].name})" if field else (re.findall(r"query\{(\w+)", f.request.body) or [""])[0]
            f.detail["field"] = f.param
            self.findings.append(f)
        for row in matrix.rows:
            if row.req.body not in asked:
                continue
            f, arg, value, mine = asked[row.req.body]
            name = f"{f.name}({arg.name})"
            self.rows.append({"query": name, "type": f.base_type, "id_only_in_your_lists": mine, "finding": row.finding,
                              "cells": {k: c["verdict"] for k, c in row.cells.items()}})
            if row.ref:
                for label in (authz.ANON, *api.people):
                    self.fields(row, f, arg, value, mine, name, label)

    def fields(self, row, f, arg, value, mine: bool, name: str, label: str) -> None:
        """Which fields of A's object does this caller get, and which not?"""
        view = row.views.get(label)
        if view is None:
            return
        truth, got = _by_path(row.ref.doc), _by_path(view.doc)
        # A short or common value (OPEN, 3) may be equal by chance; one that stands in the caller's own lists is no news.
        same = sorted(p for p, v in truth.items() if got.get(p, set()) & v and any(
            not authz._trivial(p.rsplit(".", 1)[-1], x) for x in v & got[p]) and not v <= self.seen.get(label, set()))
        withheld = sorted(p for p in truth if not got.get(p))
        if not same or not withheld:
            return
        secret = [p for p in same if _tier(p.rsplit(".", 1)[-1], next(iter(truth[p] & got[p])))]
        self.access.append({"query": name, "as": label, "gets": same, "does_not_get": withheld, "sensitive": secret,
                            "id_only_in_your_lists": mine})
        if not secret or not mine or label == authz.ANON or row.finding or set(secret) & _by_path(
                row.views[authz.ANON].doc if authz.ANON in row.views else None).keys():
            return                              # the anonymous sample reports what everybody gets
        who, shape = ("as", label), json.loads(row.req.body)["query"]
        request, resp = self.api.request(shape), view.resp
        for k in self.api.people[label]:
            request = request.with_header(k, f"<{label}: {k}>")
        control = _by_path(self.api.ask(shape.replace(_literal(arg, value), _literal(arg, authz.random_id(str(value))), 1), who=who))
        again = _by_path(self.api.ask(shape, who=who))
        proven = [p for p in secret if again.get(p, set()) & truth[p] and not control.get(p, set()) & truth[p]]
        if not proven:
            return
        profile = bool(authz._words(f.base_type) & authz._OWNER_WORDS)
        level = "high" if any(_SECRET.search(p.rsplit(".", 1)[-1]) for p in proven) else "medium"
        self.findings.append(finding(
            "field_read", self.api.url, f"{label!r} asks {name} with an id that only your lists show and gets {', '.join(proven[:8])} with your "
            f"values, while {', '.join(withheld[:8])} is withheld. Repeated; a random id gives none of it; anonymous callers do not get it.",
            "firm" if profile else "confirmed", severity=level, request=request, response=resp, param=name, point="graphql",
            detail={"field": name, "paths": proven, "withheld": withheld, "attacker": label},
            description="Values are not stored here. " + ("Check that the site does not show contact data of a profile to every user on purpose."
                                                          if profile else "The server refuses part of the object, so the rest looks forgotten.")))

    def lines(self) -> list:
        people = ", ".join(self.api.people)
        out = [f"account comparison: {len(self.rows)} queries with ids your account was given, asked as {people} and anonymously"]
        out += [f"  {r['query']}: " + ", ".join(f"{k} {v}" for k, v in r["cells"].items() if k != authz.OWNER)
                + ("" if r["id_only_in_your_lists"] else " (the id is not only in your lists, so it does not count as yours)") for r in self.rows]
        for a in self.access:
            out.append(f"field-level read gap: {a['query']} as {a['as']} gives {', '.join(a['gets'][:8])} but not {', '.join(a['does_not_get'][:8])}"
                       + (f"; sensitive: {', '.join(a['sensitive'][:8])}" if a["sensitive"] else ""))
        return out + [f"account comparison, not tested: {n}" for n in dict.fromkeys(self.notes)]

# ── the tool ─────────────────────────────────────────────────────────────────

def run(session, params) -> ToolResult:
    if params["max_requests"] < 1:
        raise ValueError("max_requests must be positive")
    if any(not re.fullmatch(r"\s*\w+\s*=\s*\S.{0,199}", i) for i in params.get("ids") or ()):
        raise ValueError("ids must look like Order=1001")
    state = _saved_state(params.get("resume"))
    api = Api(session, params["url"], params["max_requests"], bool(params.get("queries_only")))
    res = ToolResult(data={"endpoint": "", "requests": 0})
    data, lines, unfinished = res.data, res.lines, []
    session.partial = lambda: res

    def stage(label, fn, *args, default=None, **kw):
        try:
            return fn(*args, **kw)
        except OutOfBudget:
            unfinished.append(label)
            return default

    root, certainty = stage("endpoint detection", locate, api, default=("", ""))
    if not certainty:
        data["requests"] = api.used
        data["refused"] = {str(k): v for k, v in api.refused.items()}
        lines.append("no GraphQL endpoint found" + (" (request limit reached)" if unfinished else "") +
                     ("" if urlsplit(params["url"]).path in ("", "/") else "; give the site root to try the common paths"))
        why = {401: "it wants a session: give one with -H and run again", 429: "the target is throttling: lower --rate and run again",
               403: "a firewall or a missing session may hide an endpoint; give a session with -H or open the page in a browser"}
        lines += [f"not conclusive: {path} answered HTTP {status}; {why.get(status, 'it refused the query, a session may be needed')}"
                  for status, path in api.refused.items()]
        return res
    data.update(endpoint=api.url, certainty=certainty, query_type=root)
    res.urls.append(api.url)
    lines.append(f"endpoint: {api.url} ({certainty}" + (f", root type {root})" if root else "; it refuses a plain query, a session may be needed)"))

    ide, found = stage("IDE pages", find_ide, api, default=("", []))
    res.findings += found
    data["engine"] = engine = stage("fingerprint", fingerprint, api, root, ide, default={})
    if engine.get("engine"):
        lines.append(f"engine: {engine['engine']} ({engine['confidence']} confidence: {', '.join(engine['evidence'])})")
    mutation_root = ""
    if root:
        mutation_root = stage("mutation root", api.typename, "json", "mutation", default="")
        data["mutation_type"] = mutation_root
        data["transport"], found = stage("transport", check_transport, api, mutation_root, default=({}, []))
        res.findings += found
        data["batching"], found = stage("batching", check_batching, api, default=({}, []))
        res.findings += found
        if data["batching"].get("aliases"):
            lines.append("aliases: 4 in one query accepted (normal GraphQL). If login/OTP/coupon limits count HTTP requests, check by hand that "
                         "several aliased attempts are counted one by one")

    raw, how, tried = None, "", []
    data["persisted_only"] = persisted = not root and api.persisted_only
    if persisted:
        lines.append("only persisted (pre-registered) operations are accepted: introspection, schema recovery, batching and the "
                     "authorization sample were not tested. Record the app's own requests and replay them with the authz tool (it needs "
                     "--include-writes for them, because a persisted operation does not show whether it writes)")
    else:
        raw, how, tried, found = stage("introspection", introspect, api, root, mutation_root, default=(None, "", [], []))
        res.findings += found
        lines.append("introspection: " + ("on" if how == "standard" else f"filtered, but answered with: {how}" if how else "off"))
    data["introspection"] = {"enabled": how == "standard", "via": how, "tried": tried}

    hint = None
    if raw is None and not persisted and (params["recover_schema"] or state):
        rec = Recovery(api, state)
        data["recovery"] = {"complete": False, "note": "stopped; give this result back as 'resume' to go on", "state": rec.state}
        api.reserve = min(120, api.limit // 3) if api.has_identity and api.people else min(60, api.limit // 5)  # for the authorization part
        complete = False
        try:
            rec.run(root, mutation_root)
            complete = not rec.note
        except OutOfBudget:
            rec.note = "request limit reached; give this result back as 'resume' to go on"
        except GraphqlError as exc:
            rec.note = str(exc)
        api.reserve = 0
        fields = sum(map(len, rec.state["types"].values()))
        data["recovery"] = {"complete": complete, "note": rec.note, "types": len(rec.state["types"]), "fields": fields, "state": rec.state}
        lines.append(f"schema recovery: {fields} fields on {len(rec.state['types'])} types" + (f" ({rec.note})" if rec.note else ""))
        if fields:
            raw = rec.introspection()
        hint = rec.hint

    schema = None
    if raw is not None:
        try:
            schema = parse_introspection(raw)
        except GraphqlError as exc:
            lines.append(f"schema could not be parsed: {exc}")
    if schema is not None:
        imported = import_graphql_introspection(raw, endpoint_url=api.url, scope=session.scope)
        data["schema"] = {"source": "introspection" if how else "recovered (partial)", **imported.meta}
        data["signals"] = [s.to_dict() for s in analyze_schema(schema) if how or s.kind != "graphql.introspection-enabled"][:200]
        counts = imported.meta["counts"]
        lines.append(f"schema: {counts['types']} types, {counts['queries']} queries, {counts['mutations']} mutations, "
                     f"{len(data['signals'])} review signals")
        if params["schema_out"]:
            data["sdl"], data["introspection_json"] = schema_to_sdl(schema), raw
        if params["queries"]:
            data["operations"] = [{"name": r.name, **_as_dict(_load(r.body))} for r in imported.requests]
            lines.append(f"example operations: {len(data['operations'])} (none was sent)")
        q = schema.get_type(schema.query_type)
        if how and q and q.fields:
            longest = max((f.name for f in q.fields), key=len)
            hint = {"on": q.name, "sent": longest + "z", "names": [longest]}
    if hint:
        res.findings += stage("suggestions", check_suggestions, api, _base(hint["on"]), hint["sent"], hint["names"],
                              introspectable=bool(how), default=[])
    res.findings += stage("debug output", report_leaks, api, default=[])
    if schema is not None:
        rows, found = stage("authorization sample", sample_authorization, api, schema, default=([], []))
        data["authorization"] = rows
        res.findings += found
        lines.append(f"authorization sample: {len(rows)} fields compared with and without credentials" if api.has_identity else
                     f"authorization sample: {len(rows)} fields asked anonymously. A session (-H) would show which values belong to somebody")
        if api.has_identity and api.people:
            accounts = Accounts(api, schema, params.get("ids") or ())
            stage("account comparison", accounts.run)
            data["accounts"], data["field_access"] = accounts.rows, accounts.access
            res.findings += accounts.findings
            lines += accounts.lines()
        else:
            lines.append("account comparison: skipped, it needs your session (-H) and a second account (--identity)")
        written = schema.get_type(schema.mutation_type) if schema.mutation_type else None
        if written and written.fields:
            lines.append(f"not tested: {len(written.fields)} mutations ({', '.join(f.name for f in written.fields[:8])}"
                         f"{' ...' if len(written.fields) > 8 else ''}). This tool never sends "
                         "one. Capture them in the app and use authz with include_writes and the state_changing permission")
    lines += [f"reproduce {f.check_id}: {f.request.to_curl()}" for f in res.findings[:10] if f.request]
    lines.append("not tested: query depth / complexity limits (that would be a load test). Review them by hand with the program's permission")
    if unfinished:
        lines.append("request limit reached during: " + ", ".join(unfinished))
    if api.queries_only:
        data["left_out"] = api.left_out
        lines.append("queries only: mutations over GET or a form, batches and names that read like an action were not tested"
                     + (f"; {sum(api.left_out.values())} documents not sent ({', '.join(api.left_out)})" if api.left_out else ""))
    data["requests"] = api.used
    return res
