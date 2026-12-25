"""Passive classic-SQL-injection review-surface map from captured requests.

This analyzer reads request/response pairs the operator has ALREADY captured (a
URL with a query string, a form body, a JSON body, and the response text) and
points out the inputs and responses a reviewer should look at first when
checking for *classic* SQL injection — a value flowing unescaped into a SQL
statement. It is distinct from ``nosql_surface`` (which is focused on NoSQL /
MongoDB operator shapes): this module looks for SQL metacharacter shapes, SQL
keywords and relational-database error signatures.

What it reads
-------------
* a *value* the researcher already captured that carries a SQL metacharacter or
  query shape — a single quote, a line-comment lead-in (``--``), a block-comment
  delimiter (``/* */``), a statement separator (``;``) or a self-equal
  comparison shape (the shape of a boolean tautology);
* a *value* that contains a SQL keyword in a query-like position (``UNION``,
  ``SELECT``, ``SLEEP``, ``BENCHMARK``, ``OR``/``AND`` beside a comparison, …),
  recognised as a token, not crafted;
* a captured *response body* that contains a relational-database error signature
  (``ORA-...``, ``SQLSTATE[...]``, "You have an error in your SQL syntax",
  "unclosed quotation mark", PostgreSQL / SQLite / SQL-Server / PDO / JDBC error
  strings) — an error-based review priority;
* a parameter / field *name* that reads like a query, filter, order-by or
  identifier parameter, worth reviewing even when its captured value is an
  ordinary literal.

It executes nothing, runs no SQL engine and contacts no database. JSON is only
parsed with :func:`json.loads` to RECOGNISE a shape, never to act on it.

Signals are review priorities, never verdicts: the analyzer only flags the
researcher's own captured data so a human can replay a request by hand and
compare how the application answers a metacharacter versus a plain literal. It
deliberately does NOT invent a SQL-injection payload or craft a query string to
try — a value shown in ``evidence`` is one the operator already captured,
clipped and redacted (and an error excerpt is the server's own captured
response), never an attack string this module made up.

What is reported
----------------
* ``sql_injection_surface.sql-error-in-response`` — the captured response body
  contains a relational-database error signature; the highest review priority.
* ``sql_injection_surface.sql-metacharacter-value`` — a captured value already
  contains a SQL metacharacter or a self-equal comparison shape.
* ``sql_injection_surface.sql-keyword-in-value`` — a captured value contains a
  SQL keyword in a query-like position.
* ``sql_injection_surface.query-named-field`` (info) — a parameter / field name
  reads like a query, filter, order-by or identifier input.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that the input reaches a SQL statement, nor that a
  relational database is involved at all. Absent facts are "to be confirmed".
* Recognition is a string / name heuristic over built-in lists of SQL keywords,
  metacharacters and error signatures; it is not exhaustive and an ordinary
  client that happens to send such a token or character, or a response that
  happens to quote one, will be flagged too (worth a manual look, not wrong).
* Credential-named / credential-shaped values are redacted before they reach
  ``evidence``; the user-info / token parts of a URL value are masked.
* Input is bounded (requests, body, response, field counts, JSON nodes / depth);
  anything past a cap is dropped and recorded with an
  ``sql_injection_surface.input-truncated`` signal.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import unquote_plus, urlsplit

from raven.analyzers.base import Signal, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "CapturedRequest",
    "KINDS",
    "QUERY_FIELDS",
    "SQL_KEYWORDS",
    "MAX_BODY_CHARS",
    "MAX_FIELDS",
    "MAX_REQUESTS",
    "MAX_RESPONSE_CHARS",
    "MAX_SIGNALS",
    "analyze_sql_injection_surface",
]

ANALYZER = "sql_injection_surface"

KINDS = (
    "sql_injection_surface.sql-error-in-response",
    "sql_injection_surface.sql-metacharacter-value",
    "sql_injection_surface.sql-keyword-in-value",
    "sql_injection_surface.query-named-field",
    "sql_injection_surface.input-truncated",
)

# ----------------------------------------------------------------- input caps
MAX_REQUESTS = 2_000
MAX_HEADERS = 200
MAX_HEADER_NAME_CHARS = 128
MAX_HEADER_VALUE_CHARS = 8_192
MAX_URL_CHARS = 16_384
MAX_BODY_CHARS = 1_000_000
MAX_RESPONSE_CHARS = 1_000_000
MAX_VALUE_CHARS = 4_096
MAX_FIELDS = 500
MAX_SIGNALS = 500
MAX_PAIRS = 500
MAX_JSON_NODES = 5_000
MAX_JSON_DEPTH = 32
MAX_ERRORS_PER_REQUEST = 20
EVIDENCE_CHARS = 120

_REFERENCES = (
    "https://owasp.org/www-community/attacks/SQL_Injection",
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/07-Input_Validation_Testing/"
    "05-Testing_for_SQL_Injection",
    "https://cwe.mitre.org/data/definitions/89.html",
)

# ----------------------------------------------------------- query field names
# Names that read like a query, filter, ordering or identifier parameter. Whole-
# word (camelCase / snake / kebab aware) matches, plus a short list of long,
# unambiguous keywords matched as a substring of a glued name. This is a name
# list for triage, not a payload list.
QUERY_FIELDS = frozenset({
    # identifiers
    "id", "uid", "pid", "sid", "rid", "oid", "userid", "user", "username",
    # free-text search
    "q", "query", "search", "term", "keyword", "filter", "where",
    # ordering / projection
    "order", "orderby", "sort", "sortby", "sortorder", "dir", "direction",
    "column", "col", "field", "select", "group", "groupby",
    # relational structure / paging
    "table", "limit", "offset", "category", "cat", "sku", "ref", "slug",
})
# Only long keywords are matched as substrings of a glued, separator-free name
# (so short names such as "id"/"q"/"col" never match inside an unrelated word).
_SUBSTRING_FIELDS = (
    "userid", "username", "orderby", "groupby", "sortby", "sortorder",
    "category", "keyword", "filter", "search",
)

# --------------------------------------------------------------- metacharacters
# SQL metacharacter / query-shape signatures the review surface looks for in a
# captured value. These are recognition patterns (like an IDS rule), NOT example
# inputs to send. ``_SELF_EQUAL`` matches a comparison of two identical operands
# — the shape of a boolean tautology — built from the researcher's own data.
_SQL_LINE_COMMENT = re.compile(r"--(?=\s|$|-)")
_SQL_BLOCK_COMMENT = re.compile(r"/\*|\*/")
_SELF_EQUAL = re.compile(
    r"(?i)(?<![\w'\"])"
    r"('[^']{0,40}'|\"[^\"]{0,40}\"|\d{1,10}|[A-Za-z_]\w{0,40})"
    r"\s*=\s*\1(?![\w])"
)

_META_STRONG = frozenset({"tautology", "inline-comment", "block-comment"})
_META_MILD = frozenset({"single-quote", "double-quote", "semicolon"})

# --------------------------------------------------------------- SQL keywords
# Keywords that are rarely benign inside a captured request value.
_STRONG_KEYWORDS = frozenset({
    "union", "sleep", "benchmark", "waitfor", "pg_sleep", "information_schema",
    "concat", "load_file", "outfile", "dumpfile", "extractvalue", "updatexml",
    "xp_cmdshell", "dbms_pipe", "dbms_lock",
})
# General relational-SQL keywords (includes the strong set above).
SQL_KEYWORDS = frozenset(_STRONG_KEYWORDS | {
    "select", "insert", "update", "delete", "drop", "from", "where", "having",
    "like", "into", "table", "join", "limit", "offset", "order", "group",
    "exec", "execute", "declare", "cast", "convert",
})
# Logical connectives are flagged only in a query-like position, as they are
# common in ordinary prose.
_LOGICAL_KEYWORDS = frozenset({"or", "and"})

_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_QUERY_LIKE = re.compile(r"[=()]|'|\"")

# --------------------------------------------------------------- DB error signatures
# Relational-database error signatures. Each entry is (marker-name, pattern).
# These are server error-message fragments used for recognition, not payloads.
_DB_ERRORS = (
    ("oracle-ora", re.compile(r"ORA-\d{4,5}")),
    ("oracle-pls", re.compile(r"PLS-\d{3,5}")),
    ("oracle-quoted-string",
     re.compile(r"(?i)quoted string not properly terminated")),
    ("sqlstate", re.compile(r"SQLSTATE\[")),
    ("mysql-syntax",
     re.compile(r"(?i)You have an error in your SQL syntax")),
    ("mysql-manual",
     re.compile(r"(?i)check the manual that corresponds to your (?:MySQL|MariaDB)")),
    ("mysql-driver",
     re.compile(r"(?i)\b(?:mysqli?_fetch_\w+|mysqli?_num_rows|valid MySQL result"
                r"|com\.mysql\.jdbc|MySqlException)\b")),
    ("mysql-warning", re.compile(r"(?i)Warning: mysqli?_")),
    ("mssql-unclosed-quote",
     re.compile(r"(?i)Unclosed quotation mark after the character string")),
    ("mssql-incorrect-syntax", re.compile(r"(?i)Incorrect syntax near")),
    ("mssql-oledb",
     re.compile(r"(?i)Microsoft OLE DB Provider for SQL Server")),
    ("mssql-sqlexception",
     re.compile(r"System\.Data\.SqlClient\.SqlException")),
    ("postgres-exception",
     re.compile(r"org\.postgresql\.util\.PSQLException")),
    ("postgres-syntax", re.compile(r"(?i)syntax error at or near")),
    ("postgres-unterminated",
     re.compile(r"(?i)unterminated quoted string at or near")),
    ("postgres-query-failed",
     re.compile(r"(?i)pg_query\(\)|PostgreSQL query failed")),
    ("sqlite-error",
     re.compile(r"(?i)SQLite3?::|sqlite3\.(?:OperationalError|DatabaseError)"
                r"|SQLiteException|unrecognized token")),
    ("sqlite-syntax", re.compile(r'(?i)near ".{0,40}": syntax error')),
    ("jdbc-sqlexception", re.compile(r"java\.sql\.SQLException")),
    ("pdo-exception", re.compile(r"PDOException")),
    ("odbc-driver",
     re.compile(r"(?i)\[(?:Microsoft|ODBC)[^\]]{0,60}(?:ODBC|SQL Server|Driver)\]")),
    ("generic-sql-syntax", re.compile(r"(?i)\bSQL syntax error\b")),
)

_ERROR_WORDS = {
    "oracle-ora": "an Oracle 'ORA-' error code",
    "oracle-pls": "an Oracle 'PLS-' error code",
    "oracle-quoted-string": "an Oracle 'quoted string not properly terminated' error",
    "sqlstate": "a 'SQLSTATE[...]' error code",
    "mysql-syntax": "a MySQL 'error in your SQL syntax' message",
    "mysql-manual": "a MySQL/MariaDB manual-reference error message",
    "mysql-driver": "a MySQL driver error string",
    "mysql-warning": "a MySQL driver warning",
    "mssql-unclosed-quote": "a SQL Server 'unclosed quotation mark' error",
    "mssql-incorrect-syntax": "a SQL Server 'incorrect syntax near' error",
    "mssql-oledb": "a SQL Server OLE DB provider error",
    "mssql-sqlexception": "a SQL Server SqlException",
    "postgres-exception": "a PostgreSQL PSQLException",
    "postgres-syntax": "a PostgreSQL 'syntax error at or near' message",
    "postgres-unterminated": "a PostgreSQL 'unterminated quoted string' error",
    "postgres-query-failed": "a PostgreSQL query-failed message",
    "sqlite-error": "a SQLite error string",
    "sqlite-syntax": "a SQLite 'syntax error' message",
    "jdbc-sqlexception": "a JDBC SQLException",
    "pdo-exception": "a PDOException",
    "odbc-driver": "an ODBC driver error string",
    "generic-sql-syntax": "a generic 'SQL syntax error' message",
}

# --------------------------------------------------------------- credentials
_SECRET_VALUE_PREFIXES = (
    "sk_" + "live_", "sk_" + "test_", "rk_" + "live_", "AK" + "IA", "AS" + "IA",
    "gh" + "p_", "gh" + "o_", "gh" + "s_", "gh" + "u_", "github_" + "pat_",
    "xox" + "b-", "xox" + "p-", "xox" + "a-", "xox" + "s-", "AI" + "za",
    "-----" + "BEGIN",
)
_SECRET_QUERY_KEY = re.compile(
    r"(?i)(access[_-]?token|refresh[_-]?token|id[_-]?token|token|api[_-]?key|"
    r"apikey|secret|session(?:id)?|sig|signature|password|passwd|pwd|auth|"
    r"jwt|key)=[^&#\s]+"
)


def _name_words(name: str) -> list[str]:
    words: list[str] = []
    cur = ""
    for ch in str(name)[:128]:
        if ch.isalnum():
            if cur and ch.isupper() and not cur[-1].isupper():
                words.append(cur)
                cur = ch
            else:
                cur += ch
        elif cur:
            words.append(cur)
            cur = ""
    if cur:
        words.append(cur)
    return [w.lower() for w in words]


def _query_keywords(name: str) -> list[str]:
    """Query-suggestive keywords found in a field name (order-stable)."""
    words = _name_words(name)
    hits: list[str] = []
    for word in words:
        if word in QUERY_FIELDS and word not in hits:
            hits.append(word)
    joined = "".join(words)
    for keyword in _SUBSTRING_FIELDS:
        if keyword in joined and keyword not in hits:
            hits.append(keyword)
    return hits


def _looks_credential_value(value: str) -> bool:
    text = value.strip()
    if text.startswith("eyJ") and text.count(".") >= 2 and len(text) >= 20:
        return True
    if text.startswith(_SECRET_VALUE_PREFIXES):
        return True
    return text[:8].lower().startswith(("bearer ", "basic ", "digest "))


def _mask_userinfo(text: str) -> str:
    head, sep, rest = text.partition("://")
    if not sep:
        return text
    end = len(rest)
    for mark in "/?#":
        pos = rest.find(mark)
        if pos != -1:
            end = min(end, pos)
    authority = rest[:end]
    if "@" not in authority:
        return text
    userinfo, _, hostpart = authority.rpartition("@")
    return f"{head}://{redact(userinfo, 0)}@{hostpart}{rest[end:]}"


def _redact_value(value: Any) -> str:
    v = str(value).strip()
    if _looks_credential_value(v):
        return redact(v, 0)
    v = _mask_userinfo(v)
    v = _SECRET_QUERY_KEY.sub(
        lambda m: m.group(0).split("=", 1)[0] + "=" + redact(m.group(0).split("=", 1)[1], 0),
        v,
    )
    return v


def _safe_value(value: Any) -> str:
    """Redact a captured value: known credential shapes are masked, and a long
    opaque token is masked even when it matches no known prefix. Ordinary values
    (including SQL metacharacters) are kept, only clipped."""
    redacted = _redact_value(value)
    if len(redacted) >= 16 and " " not in redacted and sum(
            c.isalnum() or c in "-_" for c in redacted) >= len(redacted) - 3:
        return redact(str(value), 0)
    return clip(redacted, 60)


def _as_text(value: Any, limit: int) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("utf-8", "replace")
    return str(value)[:limit]


# --------------------------------------------------------------- recognition

def _meta_markers(value: str) -> list[str]:
    """Names of the SQL metacharacters / query shapes present in a value.

    Returns marker *names* (never crafted characters), order-stable and
    deduplicated, so a reviewer sees which shape was captured.
    """
    v = value[:MAX_VALUE_CHARS]
    markers: list[str] = []
    if _SELF_EQUAL.search(v):
        markers.append("tautology")
    if _SQL_LINE_COMMENT.search(v):
        markers.append("inline-comment")
    if _SQL_BLOCK_COMMENT.search(v):
        markers.append("block-comment")
    if "'" in v:
        markers.append("single-quote")
    if '"' in v:
        markers.append("double-quote")
    if ";" in v:
        markers.append("semicolon")
    return markers


def _value_keywords(value: str) -> tuple[list[str], list[str], list[str]]:
    """(strong, general, logical) SQL keywords present in a value, as tokens."""
    tokens = {t.lower() for t in _WORD.findall(value[:MAX_VALUE_CHARS])}
    strong = sorted(tokens & _STRONG_KEYWORDS)
    general = sorted(tokens & SQL_KEYWORDS)
    logical = sorted(tokens & _LOGICAL_KEYWORDS)
    return strong, general, logical


def _query_like(value: str) -> bool:
    return bool(_QUERY_LIKE.search(value[:MAX_VALUE_CHARS]))


# --------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request/response pair reduced to what the SQL-surface map reads.

    ``url`` may be an absolute URL or just a path with a query string. ``body``
    may be a string, bytes or already-parsed JSON (mapping / list). ``headers``
    is read only to recover a ``Content-Type`` when ``content_type`` is not
    given. ``response_body`` is the captured response text scanned for database
    error signatures. Nothing here is sent or executed.
    """

    url: str | None = None
    method: str = "GET"
    headers: Any = None
    body: Any = None
    content_type: str | None = None
    response_body: Any = None


@dataclass(frozen=True)
class _Field:
    method: str
    target: str
    source: str        # query | form | json
    name: str
    value: str


@dataclass(frozen=True)
class _Decision:
    kind: str
    severity: str
    confidence: float
    meta: tuple
    keywords: tuple
    query_named: tuple


@dataclass(frozen=True)
class _ErrorHit:
    method: str
    target: str
    marker: str
    excerpt: str


# --------------------------------------------------------------- collection

def _header_pairs(headers: Any) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if headers is None:
        return pairs
    if isinstance(headers, (str, bytes, bytearray)):
        block = _as_text(headers, MAX_HEADERS * (MAX_HEADER_VALUE_CHARS + 300))
        for line in block.split("\n", MAX_HEADERS * 2)[:MAX_HEADERS * 2]:
            name, sep, value = line.partition(":")
            if not sep or not name.strip() or " " in name.strip():
                continue
            if len(pairs) >= MAX_HEADERS:
                break
            pairs.append((name.strip()[:MAX_HEADER_NAME_CHARS], value.strip()))
        return pairs
    if isinstance(headers, Mapping):
        for name, value in headers.items():
            if len(pairs) >= MAX_HEADERS:
                break
            key = _as_text(name, MAX_HEADER_NAME_CHARS).strip()
            if key and " " not in key:
                pairs.append((key, _as_text(value, MAX_HEADER_VALUE_CHARS).strip()))
        return pairs
    if isinstance(headers, (list, tuple)):
        for item in headers:
            if len(pairs) >= MAX_HEADERS:
                break
            if isinstance(item, Mapping) and "name" in item and "value" in item:
                name, value = item["name"], item["value"]
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                name, value = item
            else:
                continue
            key = _as_text(name, MAX_HEADER_NAME_CHARS).strip()
            if key and " " not in key:
                pairs.append((key, _as_text(value, MAX_HEADER_VALUE_CHARS).strip()))
        return pairs
    return pairs


def _content_type(req: CapturedRequest) -> str:
    ctype = req.content_type
    if ctype is None and req.headers is not None:
        for name, value in _header_pairs(req.headers):
            if name.lower() == "content-type":
                ctype = value
                break
    return _as_text(ctype or "", 256).lower()


def _target(url: Any, method: str) -> str:
    if url is None:
        return "(no url)"
    text = _as_text(url, MAX_URL_CHARS).strip()
    if not text:
        return "(no url)"
    try:
        parts = urlsplit(text)
        host = parts.hostname or ""
        port = parts.port
        scheme = parts.scheme.lower()
    except ValueError:
        parts, host, port, scheme = None, "", None, ""
    if parts is not None and scheme in ("http", "https") and host:
        authority = f"[{host}]" if ":" in host else host
        if port is not None and port not in (80, 443):
            authority += f":{port}"
        return clip(f"{scheme}://{authority}{parts.path or '/'}", 200)
    path = text.split("?", 1)[0].split("#", 1)[0]
    return clip(_mask_userinfo(path) or "/", 200) or "/"


def _split_pairs(encoded: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for part in encoded.split("&", MAX_PAIRS)[:MAX_PAIRS]:
        if not part:
            continue
        key, sep, value = part.partition("=")
        out.append((unquote_plus(key), unquote_plus(value) if sep else ""))
    return out


def _scalar_str(node: Any) -> str:
    if node is None:
        return ""
    if isinstance(node, bool):
        return "true" if node else "false"
    if isinstance(node, (int, float)):
        return str(node)
    return _as_text(node, MAX_VALUE_CHARS)


def _flatten_json(doc: Any) -> list[tuple[str, str]]:
    """Walk already-parsed JSON and collect (path, scalar-value). Executes nothing."""
    out: list[tuple[str, str]] = []
    stack: list[tuple[str, Any, int]] = [("", doc, 0)]
    visited = 0
    while stack and visited < MAX_JSON_NODES and len(out) < MAX_FIELDS:
        path, node, depth = stack.pop()
        visited += 1
        if isinstance(node, Mapping):
            if depth >= MAX_JSON_DEPTH:
                continue
            for key in reversed(list(node)[:MAX_JSON_NODES]):
                label = str(key)[:64]
                child = f"{path}.{label}" if path else label
                stack.append((child, node[key], depth + 1))
        elif isinstance(node, (list, tuple)):
            if depth >= MAX_JSON_DEPTH:
                continue
            for idx in range(min(len(node), MAX_JSON_NODES) - 1, -1, -1):
                stack.append((f"{path}[{idx}]", node[idx], depth + 1))
        else:
            out.append((path or "$", _scalar_str(node)))
    return out


def _collect_fields(req: CapturedRequest) -> list[_Field]:
    method = clip(str(req.method or "GET"), 16).upper() or "GET"
    target = _target(req.url, method)
    ctype = _content_type(req)
    raw: list[tuple[str, str, str]] = []   # (source, name, value)

    if req.url is not None:
        text = _as_text(req.url, MAX_URL_CHARS).strip()
        try:
            query = urlsplit(text).query
        except ValueError:
            query = text.partition("#")[0].partition("?")[2]
        if query:
            raw.extend(("query", k, v) for k, v in _split_pairs(query))

    body = req.body
    if body is not None:
        if isinstance(body, (Mapping, list, tuple)):
            raw.extend(("json", k, v) for k, v in _flatten_json(body))
        else:
            text = _as_text(body, MAX_BODY_CHARS).strip()
            if text:
                looks_json = text[:1] in "{["
                if "multipart/" in ctype:
                    pass
                elif "x-www-form-urlencoded" in ctype or (
                        "json" not in ctype and not looks_json and "=" in text
                        and "\n" not in text and "<" not in text[:200]):
                    raw.extend(("form", k, v) for k, v in _split_pairs(text))
                elif "json" in ctype or looks_json:
                    try:
                        doc = json.loads(text)
                    except (ValueError, RecursionError):
                        doc = None
                    if doc is not None:
                        raw.extend(("json", k, v) for k, v in _flatten_json(doc))

    fields: list[_Field] = []
    for source, name, value in raw:
        if len(fields) >= MAX_FIELDS:
            break
        name = str(name)[:256]
        value = _as_text(value, MAX_VALUE_CHARS)
        fields.append(_Field(method, target, source, name, value))
    return fields


def _collect_errors(req: CapturedRequest) -> list[_ErrorHit]:
    if req.response_body is None:
        return []
    text = _as_text(req.response_body, MAX_RESPONSE_CHARS)
    if not text:
        return []
    method = clip(str(req.method or "GET"), 16).upper() or "GET"
    target = _target(req.url, method)
    hits: list[_ErrorHit] = []
    seen: set[str] = set()
    for marker, pattern in _DB_ERRORS:
        if len(hits) >= MAX_ERRORS_PER_REQUEST:
            break
        m = pattern.search(text)
        if not m or marker in seen:
            continue
        seen.add(marker)
        start = max(0, m.start() - 20)
        end = min(len(text), m.end() + 50)
        excerpt = _safe_value(text[start:end])
        hits.append(_ErrorHit(method, target, marker, excerpt))
    return hits


# ----------------------------------------------------------------- decision

def _decide(fld: _Field) -> _Decision | None:
    query_named = tuple(_query_keywords(fld.name))
    meta = _meta_markers(fld.value)
    marks = set(meta)
    strong_meta = marks & _META_STRONG
    mild_meta = marks & _META_MILD
    strong_kw, general_kw, logical_kw = _value_keywords(fld.value)
    query_like = _query_like(fld.value)

    keywords: tuple = ()
    if strong_meta:
        kind, severity, confidence = "sql-metacharacter-value", "medium", 0.6
    elif strong_kw:
        kind, severity, confidence = "sql-keyword-in-value", "medium", 0.6
        keywords = tuple(strong_kw)
    elif mild_meta:
        kind, severity, confidence = "sql-metacharacter-value", "low", 0.5
    elif general_kw or (logical_kw and query_like):
        kind, severity, confidence = "sql-keyword-in-value", "low", 0.5
        combined = sorted(set(general_kw) | (set(logical_kw) if query_like else set()))
        keywords = tuple(combined)
    elif query_named:
        kind, severity, confidence = "query-named-field", "info", 0.4
    else:
        return None

    if query_named and kind in ("sql-metacharacter-value", "sql-keyword-in-value"):
        confidence = min(confidence + 0.1, 0.7)

    reported_meta = tuple(meta) if kind == "sql-metacharacter-value" else ()
    return _Decision(kind, severity, confidence, reported_meta, keywords, query_named)


# ------------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether the server places this input into a SQL statement and whether a "
    "relational database treats the character or token as syntax rather than "
    "literal text; this signal is a review priority only."
)
_NOT_ESTABLISHED_ERROR = (
    "Whether this error is reachable through a request parameter, and whether it "
    "reflects a SQL statement a reviewer can influence; this signal is a review "
    "priority only."
)
_NEXT_REPLAY = (
    "Replay this captured request by hand, changing only this field, and compare "
    "how the application answers a SQL metacharacter versus a plain literal value."
)
_NEXT_CONFIRM = (
    "Confirm by hand whether this input reaches a SQL statement and whether the "
    "database escapes the character; the value shown is your own captured input, "
    "not a verdict."
)
_NEXT_ERROR = (
    "Trace which captured request produced this response and which parameter "
    "controls it, then confirm by hand whether a reviewer can influence the "
    "underlying SQL statement; the excerpt shown is the server's own captured "
    "response, not a verdict."
)

_MARKER_WORDS = {
    "tautology": "a self-equal comparison shape",
    "inline-comment": "a SQL line-comment lead-in",
    "block-comment": "a SQL block-comment delimiter",
    "single-quote": "a single quote",
    "double-quote": "a double quote",
    "semicolon": "a statement separator",
}

_TITLE_PHRASE = {
    "sql-metacharacter-value": "carries a SQL metacharacter or query shape",
    "sql-keyword-in-value": "carries a SQL keyword in a query-like position",
    "query-named-field": "is named like a query, filter or identifier parameter",
}


def _describe(fld: _Field, dec: _Decision) -> tuple[list[str], list[str]]:
    kind_word = "parameter" if fld.source in ("query", "form") else "field"
    where = f"{fld.source.capitalize()} {kind_word} '{clip(fld.name, 80)}'"
    observed: list[str] = []
    if dec.query_named:
        observed.append(
            f"{where} has a name that reads like a query, filter or identifier "
            f"input (matched: {', '.join(dec.query_named)}).")
    if dec.kind == "sql-metacharacter-value":
        words = [_MARKER_WORDS.get(m, m) for m in dec.meta]
        observed.append(
            "Its captured value already contains a SQL metacharacter or query "
            "shape, namely " + (", ".join(words) if words else "a SQL character")
            + " — reported as the researcher's own captured data for a manual "
            "look, not as an input to send.")
    elif dec.kind == "sql-keyword-in-value":
        kws = ", ".join(k.upper() for k in dec.keywords) or "a SQL keyword"
        observed.append(
            f"Its captured value contains the SQL keyword(s) {kws} in a query-"
            "like position — the researcher's own captured tokens, reported for a "
            "manual look.")
    elif not dec.query_named:
        observed.append("Its captured value is flagged for a SQL-injection review.")
    inferred = [
        "If the server builds a SQL statement from this input without "
        "parameterising or escaping it, a reviewer should check whether the "
        "metacharacter or keyword changes how the query is parsed; this is a "
        "place to look, not an established finding."
    ]
    if "tautology" in dec.meta:
        inferred.append("The captured value already has a self-equal comparison "
                        "shape, so it is worth reviewing first.")
    return observed, inferred


def _make_field_signal(fld: _Field, dec: _Decision) -> Signal:
    observed, inferred = _describe(fld, dec)
    safe_name = clip(fld.name, 80)
    location = clip(f"{fld.method} {fld.target} [{fld.source}:{clip(fld.name, 120)}]", 300)
    title = clip(f"SQL review candidate: {fld.source} input '{safe_name}' "
                 f"{_TITLE_PHRASE[dec.kind]}", 200)
    evidence = clip(f"{fld.source} {safe_name} = {_safe_value(fld.value)}", EVIDENCE_CHARS)
    detail = {
        "source": fld.source,
        "field": clip(fld.name, 120),
        "method": fld.method,
        "target": fld.target,
        "query_named": bool(dec.query_named),
        "query_keywords": list(dec.query_named),
        "sql_metacharacters": list(dec.meta),
        "sql_keywords": [k.upper() for k in dec.keywords],
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_REPLAY, _NEXT_CONFIRM],
    }
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{dec.kind}",
        title=title,
        severity=dec.severity,
        confidence=dec.confidence,
        evidence=evidence,
        location=location,
        detail=detail,
        references=_REFERENCES,
    )


def _make_error_signal(hit: _ErrorHit) -> Signal:
    phrase = _ERROR_WORDS.get(hit.marker, "a database error signature")
    location = clip(f"{hit.method} {hit.target} [response]", 300)
    title = clip("SQL review candidate: the captured response contains a database "
                 "error signature", 200)
    observed = [
        f"The captured response body contains {phrase} — the server's own "
        "captured output, reported for a manual look.",
    ]
    inferred = [
        "A verbose database error in a response often marks a statement whose "
        "input a reviewer can influence; check which captured request produced "
        "it; this is a place to look, not an established finding."
    ]
    detail = {
        "source": "response",
        "method": hit.method,
        "target": hit.target,
        "error_signature": hit.marker,
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED_ERROR],
        "next_steps": [_NEXT_ERROR],
    }
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.sql-error-in-response",
        title=title,
        severity="medium",
        confidence=0.6,
        evidence=clip(f"response: {hit.excerpt}", EVIDENCE_CHARS),
        location=location,
        detail=detail,
        references=_REFERENCES,
    )


def analyze_sql_injection_surface(
    requests: "CapturedRequest | Iterable[CapturedRequest] | None",
) -> list[Signal]:
    """Map the classic-SQL-injection review surface of captured requests. Executes nothing.

    Accepts one :class:`CapturedRequest` or an iterable of them. Returns a
    deterministic, review-priority-sorted list of :class:`Signal`, one per
    query-named field, metacharacter- or keyword-carrying value, or captured
    response that holds a database error signature. Evidence is the researcher's
    own captured data (request value or response excerpt), clipped and redacted;
    no SQL string or payload to try is ever produced.

    Raises ``TypeError`` when an item is not a ``CapturedRequest``; hostile
    *content* (oversized, malformed or binary values) never raises.
    """
    if requests is None:
        return []
    if isinstance(requests, CapturedRequest):
        requests = [requests]
    elif isinstance(requests, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_sql_injection_surface expects CapturedRequest instances")
    try:
        iterator = iter(requests)
    except TypeError:
        raise TypeError("analyze_sql_injection_surface expects CapturedRequest instances") from None

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    capped = False
    for index, req in enumerate(iterator):
        if not isinstance(req, CapturedRequest):
            raise TypeError("analyze_sql_injection_surface expects CapturedRequest instances")
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        if capped:
            break
        for fld in _collect_fields(req):
            dec = _decide(fld)
            if dec is None:
                continue
            key = ("field", dec.kind, fld.source, clip(fld.name, 120),
                   tuple(sorted(dec.meta)), tuple(sorted(dec.keywords)),
                   dec.query_named, fld.target)
            if key in seen:
                continue
            seen.add(key)
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(_make_field_signal(fld, dec))
        if capped:
            break
        for hit in _collect_errors(req):
            key = ("error", hit.marker, hit.target)
            if key in seen:
                continue
            seen.add(key)
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(_make_error_signal(hit))
    if dropped or capped:
        reasons = []
        if dropped:
            reasons.append(f"{dropped} request(s) beyond the first {MAX_REQUESTS} were ignored")
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        signals.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.input-truncated",
            title="SQL surface map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "signal_cap_reached": capped}))
    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
