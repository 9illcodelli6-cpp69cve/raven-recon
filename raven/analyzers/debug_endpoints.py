"""Passive review of exposed debug / management / console endpoints.

Golden rule
-----------
Signals are review priorities, never verdicts. This module reads traffic the
researcher has ALREADY captured against an authorized, in-scope target and
points a human at responses whose *URL path* or *body shape* looks like a
debug, management, profiler or API-documentation surface. It never claims an
endpoint is exposed-and-dangerous, open or exploitable, only that the captured
data leaves the question open "to be confirmed".

Scope
-----
This analyzer is a *surface* map: it flags that a request landed on, or a
response rendered, a whole debug/management surface (a Spring Boot Actuator
endpoint, a phpinfo() page, a Symfony profiler, a Werkzeug debugger, an H2
console, a GraphiQL / GraphQL Playground / Swagger UI / ReDoc page, and the
like). It deliberately does NOT repeat ``error_leak.py``: that module reads the
*error / stack-trace text* inside a body and makes a request a candidate for
manual injection testing. Here the question is different — does a management or
console surface answer at all — so the two may both flag one response from
different angles, by design.

What is reported
----------------
* ``debug_endpoints.debug-path`` — the request URL path matches a known
  debug / management / console surface (``/actuator``, ``/actuator/env``,
  ``/debug``, ``/console``, ``/__debug__``, ``/phpinfo``, ``/server-status``,
  ``/metrics``, ``/trace``, ``/.env``, ``/swagger-ui``, ``/graphql``,
  ``/graphiql``, ``/h2-console``, ``/wp-json``, ``/_profiler`` …).
* ``debug_endpoints.debug-body`` — the response body has the *shape* of a debug
  surface (an Actuator JSON document, a phpinfo() page, a Symfony profiler, a
  Werkzeug debugger, an H2 console), by structure, not by error string.
* ``debug_endpoints.playground-exposed`` — an interactive GraphQL IDE
  (GraphiQL / GraphQL Playground) or an API-documentation UI (Swagger UI /
  ReDoc) is served in the body.

A ``200`` response raises the review priority; a ``401`` / ``403`` / ``404``
lowers it (the surface is still noted, because the path was reached).

Limits
------
* Offline and pure: the function only transforms the data it is given; Python
  standard library plus the ``raven`` package only. Nothing is fetched,
  resolved, probed or run, and no debug URL, path or payload to try is ever
  generated — every ``evidence`` string is the researcher's OWN captured path
  or body excerpt, clipped and credential-masked.
* Detection-only: path and body heuristics are small, bounded lists; a match is
  a place to look, not an established finding.
* Body matching reads only the first ``MAX_SNIFF_CHARS`` of a bounded body, so a
  surface marker buried far down a very large body can be missed.
* All input is bounded (responses, URL bytes, body bytes); anything past a cap
  is dropped and recorded with a ``debug_endpoints.input-truncated`` signal, and
  an item that cannot be read as a response is recorded with
  ``debug_endpoints.input-ignored``.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from raven.analyzers.base import (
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
    "MAX_URL_CHARS",
    "MAX_BODY_CHARS",
    "MAX_SNIFF_CHARS",
    "MAX_SIGNALS",
    "analyze_debug_endpoints",
]

ANALYZER = "debug_endpoints"

#: Every ``debug_endpoints.*`` kind this analyzer can emit.
KINDS = (
    "debug_endpoints.debug-path",
    "debug_endpoints.debug-body",
    "debug_endpoints.playground-exposed",
    "debug_endpoints.input-truncated",
    "debug_endpoints.input-ignored",
)

# ------------------------------------------------------------------ input caps
MAX_RESPONSES = 2_000
MAX_URL_CHARS = 8_192
MAX_BODY_CHARS = 1_000_000
MAX_SNIFF_CHARS = 16_384
MAX_HEADER_PAIRS = 2_000
MAX_HEADER_VALUE_CHARS = 8_192
MAX_PATH_SEGMENTS = 40
MAX_SIGNALS = 1_000
EVIDENCE_CHARS = 160

# --------------------------------------------------------------- references
_WSTG_ADMIN = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/02-Configuration_and_Deployment_"
    "Management_Testing/05-Enumerate_Infrastructure_and_Application_Admin_Interfaces"
)
_CWE_215 = "https://cwe.mitre.org/data/definitions/215.html"   # debug info
_CWE_489 = "https://cwe.mitre.org/data/definitions/489.html"   # active debug code
_CWE_200 = "https://cwe.mitre.org/data/definitions/200.html"   # information exposure

_REFS_PATH = (_WSTG_ADMIN, _CWE_489)
_REFS_BODY = (_CWE_215, _CWE_489)
_REFS_PLAYGROUND = (_WSTG_ADMIN, _CWE_200)

# Status codes that lower, rather than raise, the review priority.
_LOWER_STATUS = frozenset({401, 403, 404})
_DIGITS = frozenset("0123456789")

_RANK = list(SEVERITIES)   # ("info", "low", "medium", "high")


def _bump(severity: str, steps: int) -> str:
    """Move ``severity`` up (steps>0) or down the review-priority ladder, clamped."""
    try:
        idx = _RANK.index(severity)
    except ValueError:
        idx = 1
    idx = max(0, min(len(_RANK) - 1, idx + steps))
    return _RANK[idx]


def _clamp_conf(value: float) -> float:
    return max(0.0, min(1.0, round(float(value), 3)))


# --------------------------------------------------------------- path markers
# segment (lower-case) -> (marker id, base severity, surface description)
_PATH_MARKERS: dict[str, tuple[str, str, str]] = {
    "actuator": ("actuator", "medium", "a Spring Boot Actuator management endpoint"),
    "debug": ("debug", "low", "a debug endpoint"),
    "__debug__": ("werkzeug-debug", "medium", "a Werkzeug debugger surface"),
    "console": ("console", "medium", "a management / console surface"),
    "h2-console": ("h2-console", "medium", "an H2 database web console"),
    "phpinfo": ("phpinfo", "medium", "a phpinfo() information page"),
    "server-status": ("server-status", "low", "an Apache server-status page"),
    "server-info": ("server-info", "low", "an Apache server-info page"),
    "metrics": ("metrics", "low", "a metrics endpoint"),
    "trace": ("trace", "low", "a request-trace endpoint"),
    "swagger-ui": ("swagger-ui", "low", "a Swagger UI API documentation surface"),
    "graphql": ("graphql", "low", "a GraphQL endpoint (possible in-browser IDE)"),
    "graphiql": ("graphiql", "low", "a GraphiQL in-browser GraphQL IDE"),
    "wp-json": ("wp-json", "low", "the WordPress REST API root"),
    "_profiler": ("symfony-profiler", "medium", "the Symfony profiler"),
    "_wdt": ("symfony-wdt", "low", "the Symfony web debug toolbar"),
    ".env": ("dotenv", "medium", "a .env configuration file path"),
}

# Segments that carry a file extension on a UI / info page.
_EXT_SEGMENTS = frozenset({"swagger-ui", "graphiql", "phpinfo", "console"})

# Actuator sub-endpoints worth raising the base severity for (config / secret dumps).
_ACTUATOR_SENSITIVE = frozenset({
    "env", "heapdump", "shutdown", "configprops", "beans", "mappings",
    "threaddump", "httptrace", "httpexchanges", "loggers", "sessions",
    "jolokia", "gateway", "auditevents",
})


def _match_segment(seg: str) -> tuple[str, str, str] | None:
    s = seg.lower()
    if s in _PATH_MARKERS:
        return _PATH_MARKERS[s]
    base = s.split(".", 1)[0]
    if base and base in _EXT_SEGMENTS and base in _PATH_MARKERS:
        return _PATH_MARKERS[base]
    return None


# --------------------------------------------------------------- body markers

@dataclass(frozen=True)
class _BodyRule:
    id: str
    kind: str                 # "debug-body" | "playground-exposed"
    severity: str
    description: str
    needles: tuple            # lower-case; at least one must be present
    regex: re.Pattern
    references: tuple


def _brule(rule_id, severity, description, needles, pattern) -> _BodyRule:
    return _BodyRule(rule_id, "debug-body", severity, description, needles,
                     re.compile(pattern, re.IGNORECASE), _REFS_BODY)


def _prule(rule_id, description, needles, pattern) -> _BodyRule:
    return _BodyRule(rule_id, "playground-exposed", "medium", description, needles,
                     re.compile(pattern, re.IGNORECASE), _REFS_PLAYGROUND)


# Debug-surface body shapes — the WHOLE surface, not an error string.
_DEBUG_BODY_RULES: tuple[_BodyRule, ...] = (
    _brule(
        "actuator-json", "medium", "a Spring Boot Actuator JSON document",
        ('"_links"', '"activeprofiles"', '"propertysources"', '"systemenvironment"',
         '"systemproperties"', '"contexts"'),
        r'"_links"\s{0,2}:\s{0,2}\{\s{0,8}"self"\s{0,2}:\s{0,2}\{\s{0,8}"href"'
        r'|"(?:activeProfiles|propertySources|systemEnvironment|systemProperties|contexts)"\s{0,2}:',
    ),
    _brule(
        "phpinfo", "medium", "a phpinfo() information page",
        ("phpinfo()", "php version", "zend engine", "php credits", "php license"),
        r"<title>phpinfo\(\)</title>|>phpinfo\(\)<|PHP Version\s|Zend Engine v\d"
        r"|PHP Credits|PHP License|Configuration File \(php\.ini\)",
    ),
    _brule(
        "symfony-profiler", "medium", "a Symfony profiler / web debug toolbar surface",
        ("sf-toolbar", "symfony web debug toolbar", "sf-dump", "/_profiler/"),
        r'class="[^"<>]{0,40}sf-toolbar|Symfony Web Debug Toolbar'
        r'|<pre class="?sf-dump|/_profiler/[0-9a-f]{4,8}\b',
    ),
    _brule(
        "werkzeug-debugger", "high", "a Werkzeug interactive debugger surface",
        ("werkzeug debugger", "__debugger__", "the debugger caught an exception"),
        r"Werkzeug Debugger|\?__debugger__=yes|The debugger caught an exception",
    ),
    _brule(
        "h2-console", "medium", "an H2 database web console",
        ("h2 console", "h2-console"),
        r"<title>H2 Console|H2 Console|/h2-console/",
    ),
)

# Interactive IDE / API-documentation body shapes.
_PLAYGROUND_RULES: tuple[_BodyRule, ...] = (
    _prule(
        "graphiql", "a GraphiQL in-browser GraphQL IDE",
        ("graphiql",),
        r'<title>GraphiQL|id="graphiql"|renderGraphiQL|graphiql(?:\.min)?\.(?:js|css)|GraphiQL\.',
    ),
    _prule(
        "graphql-playground", "a GraphQL Playground IDE",
        ("graphql playground", "graphql-playground"),
        r"GraphQL Playground|graphql-playground(?:-react)?",
    ),
    _prule(
        "swagger-ui", "a Swagger UI API documentation surface",
        ("swagger",),
        r"<title>Swagger UI|SwaggerUIBundle|swagger-ui(?:-bundle|-standalone-preset)?\.(?:js|css)"
        r'|url:\s{0,2}["\'][^"\'\n]{0,160}swagger',
    ),
    _prule(
        "redoc", "a ReDoc API documentation surface",
        ("redoc",),
        r"<title>ReDoc|Redoc\.init|redoc(?:\.standalone)?\.js|redoc@\d",
    ),
)


# --------------------------------------------------------------- input model

@dataclass(frozen=True)
class CapturedResponse:
    """One captured HTTP response, as the researcher already recorded it.

    ``url`` may be an absolute URL or just a path (with an optional query).
    ``status`` adjusts the review priority. ``headers`` is a mapping or an
    iterable of ``(name, value)`` pairs; it is read only to note a declared
    content type. ``body`` is the captured response body as text, bytes, or
    already-parsed JSON (mapping / list). All fields are optional so a partial
    capture can still be analysed. Nothing here is sent anywhere.
    """

    url: str = ""
    status: Any = None
    headers: Any = ()
    body: Any = None


# --------------------------------------------------------------- redaction

_SECRET_PARAM_RE = re.compile(
    r"(?i)\b((?:access[_-]?token|refresh[_-]?token|api[_-]?key|apikey|auth|key|password|passwd|"
    r"pwd|secret|sig|signature|token|session|sid|bearer|client[_-]?secret)\s{0,2}[=:]\s{0,2})"
    r"([^\s&;,\"'<>)]+)"
)
_USERINFO_RE = re.compile(r"(://)([^/@\s]+)@")


def _mask(value: Any, limit: int = MAX_HEADER_VALUE_CHARS) -> str:
    text = bound(value, limit)
    text = _USERINFO_RE.sub(lambda m: m.group(1) + redact(m.group(2), keep=0) + "@", text)
    return _SECRET_PARAM_RE.sub(lambda m: m.group(1) + redact(m.group(2)), text)


def _show(value: Any, limit: int = 120) -> str:
    return clip(_mask(value), limit)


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


def _content_type(headers: Any) -> str:
    """Declared media type (lower-case) from a bounded header read, or ''."""
    if isinstance(headers, Mapping):
        pairs: Iterable = headers.items()
    elif headers is None or isinstance(headers, (str, bytes, bytearray, int, float, bool)):
        return ""
    else:
        try:
            pairs = iter(headers)
        except TypeError:
            return ""
    for count, entry in enumerate(pairs):
        if count >= MAX_HEADER_PAIRS:
            break
        if isinstance(entry, (str, bytes, bytearray)):
            continue
        try:
            name, value = entry
        except (TypeError, ValueError):
            continue
        key = name.strip().lower() if isinstance(name, str) else (
            bound(name, 64).strip().lower() if isinstance(name, (bytes, bytearray)) else "")
        if key == "content-type":
            if isinstance(value, (list, tuple)):
                value = value[0] if value else ""
            return bound(value, 256).partition(";")[0].strip().lower()
    return ""


def _url_text(url: Any) -> tuple[str, bool]:
    if url is None:
        return "", False
    if isinstance(url, (bytes, bytearray)):
        raw = bytes(url[:MAX_URL_CHARS + 1]).decode("utf-8", "replace")
    else:
        raw = str(url)
    truncated = len(raw) > MAX_URL_CHARS
    return raw[:MAX_URL_CHARS].strip(), truncated


def _body_text(body: Any) -> tuple[str, bool]:
    """Return ``(sniffable text, truncated)`` for the captured body."""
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
        truncated = len(text) > MAX_BODY_CHARS
        return text[:MAX_BODY_CHARS], truncated
    if isinstance(body, (bytes, bytearray)):
        truncated = len(body) > MAX_BODY_CHARS
        return bytes(body[:MAX_BODY_CHARS]).decode("utf-8", "replace"), truncated
    if isinstance(body, bool) or not isinstance(body, (str, int, float)):
        return "", False
    text = str(body)
    truncated = len(text) > MAX_BODY_CHARS
    return text[:MAX_BODY_CHARS], truncated


# --------------------------------------------------------------- detection

def _path_of(url_text: str) -> str:
    if not url_text:
        return ""
    try:
        path = urlsplit(url_text).path
    except ValueError:
        path = url_text.split("?", 1)[0].split("#", 1)[0]
    return path or ("/" if url_text.startswith("/") else "")


@dataclass(frozen=True)
class _Hit:
    marker: str
    base_severity: str
    surface: str
    segment: str
    extra: str          # e.g. actuator sub-endpoint, or ""


def _scan_path(path: str) -> list[_Hit]:
    if not path:
        return []
    segments = [s for s in path.split("/", MAX_PATH_SEGMENTS + 2) if s][:MAX_PATH_SEGMENTS]
    hits: list[_Hit] = []
    seen: set[str] = set()
    for i, seg in enumerate(segments):
        found = _match_segment(seg)
        if found is None:
            continue
        marker, base_sev, surface = found
        if marker in seen:
            continue
        seen.add(marker)
        extra = ""
        if marker == "actuator" and i + 1 < len(segments):
            sub = segments[i + 1].lower().split(".", 1)[0]
            if sub in _ACTUATOR_SENSITIVE:
                extra = sub
                base_sev = "high"
        hits.append(_Hit(marker, base_sev, surface, clip(seg, 80), extra))
    return hits


def _excerpt(head: str, match: re.Match) -> str:
    start = max(0, match.start() - 40)
    end = min(len(head), match.end() + 120)
    return _show(head[start:end], EVIDENCE_CHARS)


def _status_adjust(base_severity: str, status: int | None) -> tuple[str, float]:
    """Return ``(severity, confidence delta)`` from the response status.

    A ``200`` raises the review priority one step but caps that *raise* at
    ``medium`` — only a base that is already ``high`` (a config / secret dump, an
    interactive debugger) stays ``high`` — so an ordinary reached surface does
    not inflate to the top of the ladder. A ``401`` / ``403`` / ``404`` lowers it
    to ``info`` while still reporting the surface.
    """
    if status in _LOWER_STATUS:
        return "info", -0.1
    if status == 200:
        raised = _bump(base_severity, 1)
        capped = _RANK[min(_RANK.index(raised), _RANK.index("medium"))]
        final = _RANK[max(_RANK.index(capped), _RANK.index(base_severity))]
        return final, 0.1
    return base_severity, 0.0


_NOTE = (
    "Review priority only. Confirm by hand whether this surface is actually "
    "reachable and what it discloses before treating it as a finding; the path "
    "or excerpt shown is your own captured data, not a verdict."
)
_NEXT = (
    "Open this captured response by hand and read what the surface returns; "
    "check whether it requires authentication and whether it leaks configuration."
)


def _sig(kind: str, title: str, severity: str, confidence: float, *,
         location: str, evidence: str, detail: dict, refs: tuple) -> Signal:
    return Signal(
        analyzer=ANALYZER, kind=f"{ANALYZER}.{kind}", title=title,
        severity=severity, confidence=_clamp_conf(confidence),
        evidence=evidence, location=location, detail=detail, references=refs,
    )


def _loc(url_show: str, path: str, index: int, suffix: str) -> str:
    base = url_show or (path if path else f"response[{index}]")
    return clip(f"{base} [{suffix}]", 300)


def _analyze_one(resp: CapturedResponse, index: int) -> tuple[list[Signal], bool]:
    url_text, url_trunc = _url_text(resp.url)
    path = _path_of(url_text)
    status = _coerce_status(resp.status)
    ctype = _content_type(resp.headers)
    body_text, body_trunc = _body_text(resp.body)
    head = body_text[:MAX_SNIFF_CHARS]
    low = head.lower()
    url_show = _show(url_text, 200) if url_text else ""
    out: list[Signal] = []

    # ---- 1. debug / management path ----
    for hit in _scan_path(path):
        severity, dconf = _status_adjust(hit.base_severity, status)
        surface = hit.surface
        if hit.extra:
            surface += f" ('{clip(hit.extra, 40)}' endpoint)"
        title = clip(
            f"Review candidate: request path matches {surface}"
            + (" (reached, to be confirmed)" if status == 200 else " (to be confirmed)"),
            200)
        out.append(_sig(
            "debug-path", title, severity, 0.55 + dconf,
            location=_loc(url_show, path, index, "path"),
            evidence=_show(path, EVIDENCE_CHARS) or "(path)",
            detail={
                "url": url_show, "status": status, "path": _show(path, 300),
                "marker": hit.marker, "surface": surface,
                "matched_segment": hit.segment,
                "actuator_endpoint": hit.extra or "",
                "content_type": ctype or "(none)",
                "note": _NOTE, "next_steps": [_NEXT],
            },
            refs=_REFS_PATH,
        ))

    # ---- 2. debug-surface body shape ----
    body_markers: set[str] = set()
    if head:
        for rule in _DEBUG_BODY_RULES:
            if not any(n in low for n in rule.needles):
                continue
            match = rule.regex.search(head)
            if match is None:
                continue
            body_markers.add(rule.id)
            severity, dconf = _status_adjust(rule.severity, status)
            conf = 0.72 + dconf + (0.05 if "json" in ctype or "html" in ctype else 0.0)
            out.append(_sig(
                "debug-body",
                clip(f"Review candidate: response body has the shape of {rule.description} "
                     "(to be confirmed)", 200),
                severity, conf,
                location=_loc(url_show, path, index, f"body:{rule.id}"),
                evidence=_excerpt(head, match),
                detail={
                    "url": url_show, "status": status, "marker": rule.id,
                    "surface": rule.description, "content_type": ctype or "(none)",
                    "note": _NOTE, "next_steps": [_NEXT],
                },
                refs=rule.references,
            ))

    # ---- 3. interactive IDE / API-documentation surface ----
    if head:
        for rule in _PLAYGROUND_RULES:
            if not any(n in low for n in rule.needles):
                continue
            match = rule.regex.search(head)
            if match is None:
                continue
            severity, dconf = _status_adjust(rule.severity, status)
            out.append(_sig(
                "playground-exposed",
                clip(f"Review candidate: response serves {rule.description} "
                     "(to be confirmed)", 200),
                severity, 0.7 + dconf,
                location=_loc(url_show, path, index, f"playground:{rule.id}"),
                evidence=_excerpt(head, match),
                detail={
                    "url": url_show, "status": status, "marker": rule.id,
                    "surface": rule.description, "content_type": ctype or "(none)",
                    "note": _NOTE, "next_steps": [_NEXT],
                },
                refs=rule.references,
            ))

    return out, (url_trunc or body_trunc)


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


def analyze_debug_endpoints(responses: Any) -> list[Signal]:
    """Flag exposed debug / management / console surfaces in captured responses.

    ``responses`` is a :class:`CapturedResponse`, a mapping (a response spec, or
    a parsed JSON body), a captured body string / bytes, or an iterable of those.
    Accepts one object or a list. Malformed items are skipped and recorded with a
    ``debug_endpoints.input-ignored`` signal; the function never raises on bad
    input. Returns a deterministic, review-priority-sorted list of
    :class:`Signal`. Evidence is the researcher's own captured path or body
    excerpt, clipped and redacted — no debug URL or payload to try is produced.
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
            analyzer=ANALYZER, kind="debug_endpoints.input-ignored",
            title="Some supplied items could not be read as responses and were skipped",
            severity="info", confidence=1.0, location="input",
            detail={"ignored_items": ignored},
            references=(_WSTG_ADMIN,),
        ))
    if truncated or capped:
        reasons = []
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        if truncated:
            reasons.append("some input was dropped because an analysis bound was reached")
        signals.append(Signal(
            analyzer=ANALYZER, kind="debug_endpoints.input-truncated",
            title="Debug-endpoint review is incomplete: a cap was reached",
            severity="info", confidence=0.9, location="input",
            evidence="; ".join(reasons),
            detail={
                "max_responses": MAX_RESPONSES,
                "max_url_chars": MAX_URL_CHARS,
                "max_body_chars": MAX_BODY_CHARS,
                "max_sniff_chars": MAX_SNIFF_CHARS,
                "signal_cap_reached": capped,
            },
            references=(_WSTG_ADMIN,),
        ))

    # Stable pre-sort so output is order-independent, then by review priority.
    signals.sort(key=lambda s: (s.kind, s.location, s.evidence))
    return sort_signals(signals)
