"""Passive VERBOSE-ERROR review of captured HTTP responses.

Golden rule
-----------
Signals are review priorities, never verdicts. This module reads responses the
researcher has ALREADY captured against an authorized, in-scope target and
points a human at error / response bodies whose *content* has the shape of an
information disclosure. It never claims a response is sensitive, leaky or
exploitable, only that the captured data leaves the question open "to be
confirmed".

Scope
-----
This analyzer is strictly about disclosure CONTENT inside error / response
bodies (and the version banners a response declares), with special attention to
``4xx`` / ``5xx`` responses. It deliberately does NOT repeat two neighbours:

* ``debug_endpoints.py`` flags debug / management / console *endpoints* by their
  URL *path* (``/actuator``, ``/phpinfo``, a GraphiQL page, …). Here the path is
  not read at all; the *body text* decides.
* ``content_type_review.py`` reviews the *content-type / sniffing posture* of a
  response. Here the media type is irrelevant; what the body *says* decides.

Because the angle differs, more than one analyzer may flag one response, by
design. Every ``error_verbosity.*`` kind lives in its own namespace and is never
shared with another module.

What is reported
----------------
* ``error_verbosity.stack-trace`` — a language / framework stack trace in the
  body (a Python ``Traceback``, a Java / Spring / Node / .NET frame, a
  ``file:line`` trace marker).
* ``error_verbosity.database-error`` — a database error string (``SQLSTATE``,
  ``ORA-#####``, an ``SQLSyntaxError``, a ``PG::`` driver error, the MySQL "you
  have an error in your SQL syntax" message, …).
* ``error_verbosity.path-disclosure`` — an absolute server filesystem path in the
  body (``/var/www/…``, ``/home/…``, ``/app/…``, ``C:\\…``). The disclosed path
  is redacted with :func:`raven.analyzers.base.redact` before it is shown.
* ``error_verbosity.version-banner`` — a server / framework version banner in a
  header (``X-Powered-By``, a ``Server`` value carrying a version) or in the body
  (``Werkzeug``, an ``Express`` banner, ``nginx/…``, ``PHP/…``).
* ``error_verbosity.debug-page`` — a debug-page marker (``DEBUG = True``, a
  Spring Boot Whitelabel Error Page, a Rails exception page).

A ``4xx`` / ``5xx`` status raises the review priority (verbose output is most
telling on an error); a ``200`` carrying the same text is reported just the same.

Limits
------
* Offline and pure: the function only transforms the data it is given; Python
  standard library (``re``, ``json``) plus the ``raven`` package only. Nothing is
  fetched, resolved, probed or run, and no error, path or payload to try is ever
  generated — every ``evidence`` string is the researcher's OWN captured body or
  header excerpt, clipped and credential-masked (and, for a filesystem path,
  redacted).
* Detection-only: the markers are small, bounded, needle-gated patterns; a match
  is a place to look, not an established finding.
* Each rule is gated by a cheap lower-case needle and then reads only the first
  match, so work per response is bounded no matter how hostile the body.
* All input is bounded (responses, body characters via ``MAX_INPUT_CHARS``,
  header pairs, header-value bytes); anything past a cap is dropped and recorded
  with an ``error_verbosity.input-truncated`` signal, and an item that cannot be
  read as a response is recorded with ``error_verbosity.input-ignored``.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from raven.analyzers.base import (
    MAX_INPUT_CHARS,
    SEVERITIES,
    Signal,
    bound,
    clip,
    redact,
    sort_signals,
)

__all__ = [
    "ANALYZER",
    "KINDS",
    "CapturedResponse",
    "MAX_RESPONSES",
    "MAX_INPUT_CHARS",
    "MAX_HEADER_PAIRS",
    "MAX_HEADER_VALUE_CHARS",
    "MAX_SIGNALS",
    "analyze_error_verbosity",
]

ANALYZER = "error_verbosity"

#: Every ``error_verbosity.*`` kind this analyzer can emit.
KINDS = (
    "error_verbosity.stack-trace",
    "error_verbosity.database-error",
    "error_verbosity.path-disclosure",
    "error_verbosity.version-banner",
    "error_verbosity.debug-page",
    "error_verbosity.input-truncated",
    "error_verbosity.input-ignored",
)

# ------------------------------------------------------------------ input caps
MAX_RESPONSES = 2_000
MAX_HEADER_PAIRS = 2_000
MAX_HEADER_VALUE_CHARS = 8_192
MAX_SIGNALS = 1_000
EVIDENCE_CHARS = 160

_DIGITS = frozenset("0123456789")
_RANK = list(SEVERITIES)   # ("info", "low", "medium", "high")

# --------------------------------------------------------------- references
_WSTG_ERRORS = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/"
    "01-Testing_For_Improper_Error_Handling"
)
_WSTG_SQLI = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/07-Input_Validation_Testing/"
    "05-Testing_for_SQL_Injection"
)
_WSTG_FINGERPRINT = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/01-Information_Gathering/"
    "02-Fingerprint_Web_Server"
)
_CWE_209 = "https://cwe.mitre.org/data/definitions/209.html"   # info in error message
_CWE_200 = "https://cwe.mitre.org/data/definitions/200.html"   # information exposure
_CWE_215 = "https://cwe.mitre.org/data/definitions/215.html"   # debug info

_REFS = {
    "stack-trace": (_WSTG_ERRORS, _CWE_209),
    "database-error": (_WSTG_SQLI, _CWE_209),
    "path-disclosure": (_CWE_200, _WSTG_ERRORS),
    "version-banner": (_WSTG_FINGERPRINT, _CWE_200),
    "debug-page": (_CWE_215, _WSTG_ERRORS),
}

# Headers whose value declares a server / framework version banner.
_VERSION_HEADERS = ("x-powered-by", "server", "x-aspnet-version", "x-aspnetmvc-version")
_TRACKED_HEADERS = frozenset(_VERSION_HEADERS)


# --------------------------------------------------------------- ladder helpers

def _bump(severity: str, steps: int) -> str:
    try:
        idx = _RANK.index(severity)
    except ValueError:
        idx = 1
    idx = max(0, min(len(_RANK) - 1, idx + steps))
    return _RANK[idx]


def _clamp_conf(value: float) -> float:
    return max(0.0, min(1.0, round(float(value), 3)))


def _status_adjust(base_severity: str, status: int | None) -> tuple[str, float]:
    """A 4xx/5xx status raises the review priority one step; others keep it.

    Verbose output is most telling on an error response, but a ``200`` carrying a
    stack trace is reported at the base priority just the same.
    """
    if isinstance(status, int) and 400 <= status <= 599:
        return _bump(base_severity, 1), 0.05
    return base_severity, 0.0


# --------------------------------------------------------------- credential masking

_SECRET_PARAM_RE = re.compile(
    r"(?i)\b((?:access[_-]?token|refresh[_-]?token|api[_-]?key|apikey|auth|key|password|passwd|"
    r"pwd|secret|sig|signature|token|session|sid|bearer|client[_-]?secret)\s{0,2}[=:]\s{0,2})"
    r"([^\s&;,\"'<>)]+)"
)
_USERINFO_RE = re.compile(r"(://)([^/@\s]+)@")


def _mask(value: Any, limit: int = MAX_HEADER_VALUE_CHARS) -> str:
    text = bound(value, limit)
    text = _USERINFO_RE.sub(lambda mo: mo.group(1) + redact(mo.group(2), keep=0) + "@", text)
    return _SECRET_PARAM_RE.sub(lambda mo: mo.group(1) + redact(mo.group(2)), text)


def _show(value: Any, limit: int = EVIDENCE_CHARS) -> str:
    return clip(_mask(value), limit)


# --------------------------------------------------------------- detection rules

@dataclass(frozen=True)
class _Rule:
    category: str             # one of _REFS keys -> the kind namespace suffix
    marker: str               # stable id for this rule
    severity: str             # base review priority
    confidence: float
    description: str          # neutral noun phrase
    needles: tuple            # lower-case; at least one must be present to run
    regex: re.Pattern
    redact_match: bool = False   # redact the whole matched text (filesystem paths)


def _rule(category, marker, severity, confidence, description, needles, pattern,
          *, redact_match=False) -> _Rule:
    return _Rule(
        category=category, marker=marker, severity=severity, confidence=confidence,
        description=description, needles=tuple(needles),
        regex=re.compile(pattern), redact_match=redact_match,
    )


# -- stack traces -----------------------------------------------------------
_STACK_RULES = (
    _rule(
        "stack-trace", "python-traceback", "medium", 0.9,
        "a Python traceback",
        ("traceback (most recent call last)",),
        r"Traceback \(most recent call last\)",
    ),
    _rule(
        "stack-trace", "python-frame", "medium", 0.85,
        "a Python stack frame (file and line)",
        ('.py", line ', ".pyw\", line "),
        r'File "[^"\n<>]{1,260}?\.pyw?", line \d{1,7}',
    ),
    _rule(
        "stack-trace", "java-frame", "medium", 0.85,
        "a Java stack frame (file and line)",
        (".java:", ".kt:", ".scala:"),
        r"\bat (?:[\w$]{1,40}\.){1,}[\w$<>]{1,80}\([\w$ .-]{1,80}\."
        r"(?:java|kt|scala)(?::\d{1,7})?\)",
    ),
    _rule(
        "stack-trace", "java-package", "medium", 0.8,
        "a Java / Spring framework trace marker",
        ("org.springframework", "at com.", "at org.", "javax.servlet"),
        r"\bat (?:com|org|net|io)\.[\w$.]{2,120}\("
        r"|\borg\.springframework\.[\w$.]{2,120}",
    ),
    _rule(
        "stack-trace", "dotnet-frame", "medium", 0.82,
        "a .NET stack frame marker",
        ("at system.", "at microsoft.", ":line "),
        r"\bat (?:System|Microsoft)\.[\w.`<>\[\],+]{1,160}\("
        r"|\) in [^\n<>:\"]{1,260}\.(?:cs|vb|fs):line \d{1,7}",
    ),
    _rule(
        "stack-trace", "node-frame", "medium", 0.82,
        "a Node.js stack frame (file and line)",
        (".js:", ".ts:", ".mjs:", ".cjs:"),
        r"\bat (?:[\w$.<>\[\] ]{1,120}? \()?"
        r"(?:/|[A-Za-z]:[\\/]|file:///)[^\s():\"'<>]{1,260}?\.(?:[cm]?js|[cm]?ts):\d{1,7}:\d{1,7}",
    ),
)

# -- database errors --------------------------------------------------------
_DATABASE_RULES = (
    _rule(
        "database-error", "sqlstate", "medium", 0.85,
        "a SQLSTATE database error code",
        ("sqlstate[",),
        r"SQLSTATE\[[0-9A-Za-z]{3,5}\]",
    ),
    _rule(
        "database-error", "oracle-ora", "medium", 0.85,
        "an Oracle ORA-##### database error",
        ("ora-",),
        r"\bORA-\d{5}\b",
    ),
    _rule(
        "database-error", "sql-syntax-exception", "medium", 0.85,
        "an SQLSyntaxError database error class",
        ("sqlsyntaxerror",),
        r"\bSQLSyntaxError(?:Exception)?\b",
    ),
    _rule(
        "database-error", "postgres-driver", "medium", 0.85,
        "a PostgreSQL driver error (PG::)",
        ("pg::",),
        r"\bPG::[A-Za-z]\w{1,40}",
    ),
    _rule(
        "database-error", "mysql-syntax", "medium", 0.9,
        "a MySQL / MariaDB SQL-syntax error string",
        ("error in your sql syntax", "manual that corresponds to your"),
        r"You have an error in your SQL syntax"
        r"|check the manual that corresponds to your (?:MySQL|MariaDB)",
    ),
    _rule(
        "database-error", "mssql-syntax", "medium", 0.82,
        "a Microsoft SQL Server syntax error string",
        ("incorrect syntax near", "unclosed quotation mark"),
        r"Incorrect syntax near|Unclosed quotation mark after the character string",
    ),
    _rule(
        "database-error", "python-dbapi", "medium", 0.8,
        "a Python database driver error module",
        ("psycopg", "sqlalchemy.exc", "pymysql.err", "sqlite3."),
        r"\bpsycopg2?\.[\w.]{1,40}"
        r"|\bsqlalchemy\.exc\.\w{1,40}"
        r"|\bpymysql\.err\.\w{1,40}"
        r"|\bsqlite3\.(?:OperationalError|IntegrityError|ProgrammingError|DatabaseError)\b",
    ),
)

# -- filesystem path disclosure ---------------------------------------------
_PATH_RULES = (
    _rule(
        "path-disclosure", "unix-path", "low", 0.7,
        "an absolute server filesystem path (Unix)",
        ("/var/www", "/home/", "/app/", "/usr/", "/opt/", "/srv/"),
        r"(?:/var/www|/home/[\w.-]{1,40}|/app|/usr/(?:local|share|lib)|/opt|/srv)"
        r"/[^\s\"'<>:]{1,200}",
        redact_match=True,
    ),
    _rule(
        "path-disclosure", "windows-path", "low", 0.7,
        "an absolute server filesystem path (Windows)",
        (":\\",),
        r"[A-Za-z]:\\{1,2}(?:[^\s\"'<>|?*\n\\]{1,80}\\{1,2}){1,}[^\s\"'<>|?*\n\\]{0,80}",
        redact_match=True,
    ),
)

# -- version banners in the body --------------------------------------------
_BODY_BANNER_RULES = (
    _rule(
        "version-banner", "werkzeug-banner", "low", 0.7,
        "a Werkzeug server version banner",
        ("werkzeug/",),
        r"Werkzeug/[\d.]{1,20}",
    ),
    _rule(
        "version-banner", "server-banner", "low", 0.65,
        "a server software version banner",
        ("nginx/", "apache/", "php/", "python/", "openssl/"),
        r"(?:nginx|Apache|PHP|Python|OpenSSL)/[\d.]{1,20}[a-z\d.+-]{0,16}",
    ),
    _rule(
        "version-banner", "express-banner", "low", 0.6,
        "an Express framework banner",
        ("x-powered-by: express", "powered by express"),
        r"[Xx]-[Pp]owered-[Bb]y:\s{0,2}Express|[Pp]owered by Express",
    ),
)

# -- debug-page markers ------------------------------------------------------
_DEBUG_PAGE_RULES = (
    _rule(
        "debug-page", "django-debug", "medium", 0.9,
        "a Django debug page (DEBUG = True)",
        ("debug=true", "debug = true"),
        r"DEBUG\s{0,2}=\s{0,2}True",
    ),
    _rule(
        "debug-page", "spring-whitelabel", "medium", 0.9,
        "a Spring Boot Whitelabel Error Page",
        ("whitelabel error page", "no explicit mapping for /error"),
        r"Whitelabel Error Page|This application has no explicit mapping for /error",
    ),
    _rule(
        "debug-page", "rails-exception", "medium", 0.88,
        "a Rails exception / routing page",
        ("action controller: exception caught", "rails.root:",
         "application trace</a>", "no route matches ["),
        r"Action Controller: Exception caught|\bRails\.root:\s"
        r"|Application Trace</a>|No route matches \[",
    ),
    _rule(
        "debug-page", "werkzeug-debugger", "high", 0.85,
        "a Werkzeug interactive debugger page",
        ("werkzeug debugger", "the debugger caught an exception"),
        r"Werkzeug Debugger|The debugger caught an exception",
    ),
)

_ALL_BODY_RULES = (
    _STACK_RULES + _DATABASE_RULES + _PATH_RULES + _BODY_BANNER_RULES + _DEBUG_PAGE_RULES
)


# --------------------------------------------------------------- input model

@dataclass(frozen=True)
class CapturedResponse:
    """One captured HTTP response, as the researcher already recorded it.

    ``url`` labels the signal. ``status`` raises the review priority of an error
    (4xx/5xx) response. ``headers`` is a mapping or an iterable of
    ``(name, value)`` pairs; it is read only for version-banner headers. ``body``
    is the captured response body as text, bytes, or already-parsed JSON
    (mapping / list). All fields are optional so a partial capture can still be
    analysed. Nothing here is sent anywhere.
    """

    url: str = ""
    status: Any = None
    headers: Any = ()
    body: Any = None


# --------------------------------------------------------------- normalisation

def _coerce_status(status: Any) -> int | None:
    if isinstance(status, bool):
        return None
    if isinstance(status, int):
        return status
    if isinstance(status, float) and status.is_integer():
        return int(status)
    if isinstance(status, (str, bytes, bytearray)):
        text = bound(status, 16).strip()
        if text and all(c in _DIGITS for c in text):
            return int(text)
    return None


def _body_text(body: Any) -> tuple[str, bool]:
    """Return ``(sniffable text bounded to MAX_INPUT_CHARS, truncated)``."""
    if body is None:
        return "", False
    if isinstance(body, (Mapping, list, tuple)):
        try:
            text = json.dumps(body, ensure_ascii=False, default=str)
        except (TypeError, ValueError, RecursionError):
            try:
                text = str(body)
            except Exception:
                return "", False
        truncated = len(text) > MAX_INPUT_CHARS
        return text[:MAX_INPUT_CHARS], truncated
    if isinstance(body, (bytes, bytearray)):
        truncated = len(body) > MAX_INPUT_CHARS
        return bytes(body[:MAX_INPUT_CHARS]).decode("utf-8", "replace"), truncated
    if isinstance(body, bool) or not isinstance(body, (str, int, float)):
        return "", False
    text = str(body)
    truncated = len(text) > MAX_INPUT_CHARS
    return text[:MAX_INPUT_CHARS], truncated


def _version_headers(headers: Any) -> tuple[list[tuple[str, str]], bool]:
    """Collect tracked version-banner headers as ``[(name, value)]``, bounded."""
    if isinstance(headers, Mapping):
        pairs: Iterable = headers.items()
    elif headers is None or isinstance(headers, (str, bytes, bytearray, int, float, bool)):
        return [], False
    else:
        try:
            pairs = iter(headers)
        except TypeError:
            return [], False
    found: list[tuple[str, str]] = []
    truncated = False
    for count, entry in enumerate(pairs):
        if count >= MAX_HEADER_PAIRS:
            truncated = True
            break
        if isinstance(entry, (str, bytes, bytearray)):
            continue
        try:
            name, value = entry
        except (TypeError, ValueError):
            continue
        if isinstance(name, (bytes, bytearray)):
            key = bytes(name[:128]).decode("latin-1").strip().lower()
        elif isinstance(name, str):
            key = name.strip().lower()
        else:
            continue
        if key not in _TRACKED_HEADERS:
            continue
        if isinstance(value, (list, tuple)):
            value = value[0] if value else ""
        if isinstance(value, bool) or not isinstance(value, (str, bytes, bytearray, int, float)):
            continue
        found.append((key, bound(value, MAX_HEADER_VALUE_CHARS)))
    return found, truncated


# --------------------------------------------------------------- signal build

_NOTE = (
    "Review priority only. Confirm by hand what this error response discloses "
    "before treating it as a finding; the excerpt shown is your own captured "
    "data, not a conclusion."
)
_NEXT = (
    "Open this captured response by hand and read what the body or banner "
    "reveals; check whether an error page is meant to reach end users."
)


def _sig(category: str, title: str, severity: str, confidence: float, *,
         location: str, evidence: str, detail: dict) -> Signal:
    return Signal(
        analyzer=ANALYZER, kind=f"{ANALYZER}.{category}", title=title,
        severity=severity, confidence=_clamp_conf(confidence),
        evidence=evidence, location=location, detail=detail,
        references=_REFS[category],
    )


def _excerpt(head: str, match: re.Match) -> str:
    start = max(0, match.start() - 40)
    end = min(len(head), match.end() + 120)
    return _show(head[start:end], EVIDENCE_CHARS)


def _loc(url_show: str, index: int, suffix: str) -> str:
    base = url_show or f"response[{index}]"
    return clip(f"{base} [{suffix}]", 300)


def _analyze_one(resp: CapturedResponse, index: int) -> tuple[list[Signal], bool]:
    status = _coerce_status(resp.status)
    body_text, body_trunc = _body_text(resp.body)
    low = body_text.lower()
    url_text = resp.url if isinstance(resp.url, (str, bytes, bytearray)) else ""
    url_show = _show(url_text, 200) if url_text else ""
    out: list[Signal] = []

    # ---- body-content rules ----
    for rule in _ALL_BODY_RULES:
        if not body_text or not any(n in low for n in rule.needles):
            continue
        match = rule.regex.search(body_text)
        if match is None:
            continue
        severity, dconf = _status_adjust(rule.severity, status)
        if rule.redact_match:
            evidence = clip(redact(match.group(0), keep=4), EVIDENCE_CHARS)
        else:
            evidence = _excerpt(body_text, match)
        title = clip(
            f"Review candidate: response body discloses {rule.description} "
            "(to be confirmed)", 200)
        out.append(_sig(
            rule.category, title, severity, rule.confidence + dconf,
            location=_loc(url_show, index, f"body:{rule.marker}"),
            evidence=evidence,
            detail={
                "url": url_show, "status": status, "marker": rule.marker,
                "surface": rule.description, "redacted": rule.redact_match,
                "note": _NOTE, "next_steps": [_NEXT],
            },
        ))

    # ---- header version banners ----
    header_hits, header_trunc = _version_headers(resp.headers)
    for name, value in header_hits:
        # Server banner is only a signal when it carries a version (a digit).
        if name == "server" and not any(c in _DIGITS for c in value):
            continue
        severity, dconf = _status_adjust("low", status)
        title = clip(
            f"Review candidate: response declares a version banner in '{name}' "
            "(to be confirmed)", 200)
        out.append(_sig(
            "version-banner", title, severity, 0.72 + dconf,
            location=_loc(url_show, index, f"header:{name}"),
            evidence=_show(f"{name}: {value}", EVIDENCE_CHARS),
            detail={
                "url": url_show, "status": status, "marker": f"header-{name}",
                "header": name, "surface": "a server / framework version banner",
                "note": _NOTE, "next_steps": [_NEXT],
            },
        ))

    return out, (body_trunc or header_trunc)


# --------------------------------------------------------------- entry point

def _as_items(responses: Any) -> tuple[list[Any], bool]:
    if responses is None:
        return [], False
    if isinstance(responses, (CapturedResponse, Mapping, str, bytes, bytearray)):
        return [responses], False
    try:
        iterator = iter(responses)
    except TypeError:
        return [responses], False
    items: list[Any] = []
    truncated = False
    for count, item in enumerate(iterator):
        if count >= MAX_RESPONSES:
            truncated = True
            break
        items.append(item)
    return items, truncated


def _coerce(item: Any) -> CapturedResponse | None:
    if isinstance(item, CapturedResponse):
        return item
    if isinstance(item, (str, bytes, bytearray)):
        # A bare string / bytes is treated as a captured body.
        return CapturedResponse(body=item)
    if isinstance(item, Mapping):
        low: dict[str, Any] = {}
        for key, value in item.items():
            name = key.lower() if isinstance(key, str) else key
            if name in ("url", "status", "headers", "body"):
                low[name] = value
        if low:
            return CapturedResponse(**low)
        # A mapping with none of the known keys: a parsed JSON body.
        return CapturedResponse(body=item)
    return None


def analyze_error_verbosity(responses: Any) -> list[Signal]:
    """Flag verbose-error / information-disclosure content in captured responses.

    ``responses`` is a :class:`CapturedResponse`, a mapping (a response spec, or a
    parsed JSON body), a captured body string / bytes, or an iterable of those.
    Accepts one object or a list. Malformed items are skipped and recorded with an
    ``error_verbosity.input-ignored`` signal; the function never raises on bad
    input. Returns a deterministic, review-priority-sorted list of
    :class:`Signal`. Evidence is the researcher's own captured body or header
    excerpt, clipped and credential-masked (filesystem paths are redacted) — no
    error, path or payload to try is produced.
    """
    items, truncated = _as_items(responses)
    signals: list[Signal] = []
    ignored = 0
    capped = False
    for index, item in enumerate(items):
        resp = _coerce(item)
        if resp is None:
            ignored += 1
            continue
        try:
            produced, item_truncated = _analyze_one(resp, index)
        except Exception:
            ignored += 1
            continue
        truncated = truncated or item_truncated
        for signal in produced:
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(signal)
        if capped:
            break

    if ignored:
        signals.append(Signal(
            analyzer=ANALYZER, kind="error_verbosity.input-ignored",
            title="Some supplied items could not be read as responses and were skipped",
            severity="info", confidence=1.0, location="input",
            detail={"ignored_items": ignored},
            references=(_WSTG_ERRORS,),
        ))
    if truncated or capped:
        reasons = []
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        if truncated:
            reasons.append("some input was dropped because an analysis bound was reached")
        signals.append(Signal(
            analyzer=ANALYZER, kind="error_verbosity.input-truncated",
            title="Verbose-error review is incomplete: a cap was reached",
            severity="info", confidence=0.9, location="input",
            evidence="; ".join(reasons),
            detail={
                "max_responses": MAX_RESPONSES,
                "max_input_chars": MAX_INPUT_CHARS,
                "max_header_pairs": MAX_HEADER_PAIRS,
                "signal_cap_reached": capped,
            },
            references=(_WSTG_ERRORS,),
        ))

    # Stable pre-sort so output is order-independent, then by review priority.
    signals.sort(key=lambda s: (s.kind, s.location, s.evidence))
    return sort_signals(signals)
