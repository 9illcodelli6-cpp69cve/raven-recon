"""Passive detection of error messages, stack traces and debug output.

Purpose
    Scan a response body RAVEN has *already captured* for text that a server
    normally keeps to itself: stack traces, database driver errors, template
    engine and XML parser errors, filesystem paths, internal addresses, debug
    pages (phpinfo, Django ``DEBUG = True``, Werkzeug debugger, Spring Boot
    actuator ...), verbose cloud SDK errors and version strings in error footers.

How it decides
    The body decides. Every rule in :data:`RULES` is a bounded regular
    expression with a set of cheap lower-case *needles*; the expression only
    runs in small windows around needle positions, so the work per rule is
    bounded no matter how large or hostile the body is. An HTTP status of 4xx or
    5xx raises confidence only slightly (``+0.05``); a 200 response carrying a
    stack trace is reported just the same, and a 500 with no matching text
    reports nothing. Static assets (JavaScript, CSS, source maps) contain many
    error strings as literals, so their confidence is lowered.

What a signal means
    A review priority, never a verdict. In particular ``database-error``,
    ``template-error`` and ``xml-error`` signals say that error *text* was
    observed; they make the request a candidate for manual injection testing
    and nothing more.

Evidence handling
    Excerpts are clipped to one short line. Before clipping, the user name in
    home-directory paths is replaced with ``[user]``, cloud account numbers are
    partially masked, and credential-like values (passwords, tokens, cookies,
    URL credentials, JWTs, key ids) are masked with
    :func:`raven.analyzers.base.redact`.

Limits
    * Only the first ``MAX_INPUT_CHARS`` characters are scanned, and each rule
      examines a bounded number of candidate positions, so a body stuffed with
      decoy needles can hide a later match from that rule.
    * HTML entities and JSON escapes are tolerated by the patterns but the body
      is not decoded; text hidden behind other encodings (base64, gzip inside
      JSON ...) is not seen.
    * Redaction is pattern based. A secret in a format the patterns do not
      know, or a quoted secret longer than a few hundred characters whose key
      lies far before the excerpt, can survive in ``evidence``.
    * IPv6 unique-local addresses and loopback addresses are not reported.
    * Line numbers count ``\\n`` in the bounded body; a minified single-line
      body always reports line 1 (``detail['offset']`` gives the position).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Iterator, Mapping

from .base import MAX_INPUT_CHARS, SEVERITIES, Signal, bound, clip, redact

__all__ = [
    "ANALYZER",
    "CATEGORIES",
    "MAX_SIGNALS_PER_RULE",
    "MAX_SIGNALS_TOTAL",
    "RULES",
    "Rule",
    "scan_errors",
    "summarize_errors",
]

ANALYZER = "error_leak"

CATEGORIES = (
    "stack-trace",
    "database-error",
    "template-error",
    "xml-error",
    "path-disclosure",
    "internal-address",
    "debug-output",
    "error-page",
    "version-disclosure",
)

MAX_SIGNALS_PER_RULE = 5
MAX_SIGNALS_TOTAL = 200

# Work bounds. A rule looks at no more than _MAX_HITS positions per needle and a
# window of _BEFORE/_AFTER characters around each, so regex input per rule is
# bounded independently of the body size.
_MAX_HITS = 64
_MAX_MATCHES = 256
_MAX_DISTINCT = 64
_BEFORE = 300
_AFTER = 500
_WIDE_HINT_MATCHES = 8     # matches per rule that get the wide (hint_span) framework context

# Excerpt shape: a little context before the match, the rest of its line after.
_CTX_BEFORE = 80
_CTX_AFTER = 160
_MAX_SHOWN = 420
_REDACT_MARGIN = 320

_STATUS_BONUS = 0.05
_STATIC_PENALTY = 0.2

_REF_ERROR_HANDLING = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/"
    "01-Testing_For_Improper_Error_Handling"
)
_REF_CWE_209 = "https://cwe.mitre.org/data/definitions/209.html"
_REF_CWE_200 = "https://cwe.mitre.org/data/definitions/200.html"
_REF_CWE_215 = "https://cwe.mitre.org/data/definitions/215.html"
_REF_SQLI = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/07-Input_Validation_Testing/"
    "05-Testing_for_SQL_Injection"
)
_REF_SSTI = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/07-Input_Validation_Testing/"
    "18-Testing_for_Server-side_Template_Injection"
)
_REF_XML = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/07-Input_Validation_Testing/"
    "07-Testing_for_XML_Injection"
)

_REFERENCES = {
    "stack-trace": (_REF_ERROR_HANDLING, _REF_CWE_209),
    "database-error": (_REF_SQLI, _REF_CWE_209),
    "template-error": (_REF_SSTI, _REF_CWE_209),
    "xml-error": (_REF_XML, _REF_CWE_209),
    "path-disclosure": (_REF_CWE_200,),
    "internal-address": (_REF_CWE_200,),
    "debug-output": (_REF_CWE_215, _REF_ERROR_HANDLING),
    "error-page": (_REF_ERROR_HANDLING,),
    "version-disclosure": (_REF_CWE_200,),
}

_NOTES = {
    "database-error": (
        "Database error text observed. Review candidate for manual injection "
        "testing; not a verdict."
    ),
    "template-error": (
        "Template engine error text observed. Review candidate for manual "
        "template injection testing; not a verdict."
    ),
    "xml-error": (
        "XML parser error text observed. Review candidate for manual XML "
        "input testing; not a verdict."
    ),
}

# Categories that make a request a candidate for manual input testing.
_CANDIDATE_CATEGORIES = ("database-error", "template-error", "xml-error")


@dataclass(frozen=True)
class Rule:
    """One detection rule: needles gate a bounded regex, metadata labels the signal."""

    id: str                         # stable id, e.g. "java.stack-frame"
    category: str                   # one of CATEGORIES
    technology: str                 # framework / product reported in detail
    title: str                      # factual one-liner ("... observed")
    regex: re.Pattern
    needles: tuple                  # lower-case substrings; at least one must be present
    severity: str = "low"
    confidence: float = 0.7
    frameworks: tuple = ()          # (label, compiled pattern) hints searched near matches
    hint_span: int = 0              # characters after a match also searched for hints
    aggregate: int = 0              # >0: one signal, needs this many distinct markers
    veto_before: re.Pattern | None = None   # match is dropped if this matches just before it
    check: Callable[[re.Match, str], bool] | None = field(default=None, repr=False, compare=False)
    note: str = ""
    references: tuple = ()
    before: int = _BEFORE
    after: int = _AFTER
    max_hits: int = _MAX_HITS

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "kind": f"{ANALYZER}.{self.id}",
            "category": self.category,
            "technology": self.technology,
            "title": self.title,
            "severity": self.severity,
            "confidence": round(float(self.confidence), 3),
            "pattern": self.regex.pattern,
            "ignore_case": bool(self.regex.flags & re.IGNORECASE),
            "needles": list(self.needles),
            "frameworks": [label for label, _ in self.frameworks],
            "aggregate": self.aggregate,
            "note": self.note,
            "references": list(self.references),
        }


def _hints(*pairs: tuple) -> tuple:
    return tuple((label, re.compile(pattern)) for label, pattern in pairs)


def _rule(
    rule_id: str,
    category: str,
    technology: str,
    title: str,
    pattern: str,
    needles: tuple,
    *,
    severity: str = "low",
    confidence: float = 0.7,
    ignore_case: bool = False,
    frameworks: tuple = (),
    hint_span: int = 0,
    aggregate: int = 0,
    veto_before: str = "",
    check: Callable[[re.Match, str], bool] | None = None,
    before: int = _BEFORE,
    after: int = _AFTER,
    max_hits: int = _MAX_HITS,
) -> Rule:
    if category not in CATEGORIES:
        raise ValueError(f"unknown category for rule {rule_id}: {category}")
    if severity not in SEVERITIES:
        raise ValueError(f"unknown severity for rule {rule_id}: {severity}")
    if not needles or any(not n or n != n.lower() for n in needles):
        raise ValueError(f"rule {rule_id} needs non-empty lower-case needles")
    return Rule(
        id=rule_id,
        category=category,
        technology=technology,
        title=title,
        regex=re.compile(pattern, re.IGNORECASE if ignore_case else 0),
        needles=tuple(needles),
        severity=severity,
        confidence=confidence,
        frameworks=frameworks,
        hint_span=hint_span,
        aggregate=aggregate,
        veto_before=re.compile(veto_before, re.IGNORECASE) if veto_before else None,
        check=check,
        note=_NOTES.get(category, ""),
        references=_REFERENCES[category],
        before=before,
        after=after,
        max_hits=max_hits,
    )


# Quote characters as they appear raw, HTML-escaped or JSON-escaped.
_Q1 = r"(?:'|`|&#0?39;|&#x27;|&apos;|\u2019)"
_Q2 = r'(?:"|&quot;|&#0?34;|&#x22;|\\")'

_JAVA_FRAMEWORKS = _hints(
    ("Spring", r"org\.springframework\."),
    ("Hibernate", r"org\.hibernate\."),
    ("Struts", r"org\.apache\.struts2?\.|com\.opensymphony\.xwork2\.|\bognl\."),
    ("Tomcat", r"org\.apache\.(?:catalina|coyote|tomcat|jasper)\."),
    ("Jetty", r"org\.eclipse\.jetty\."),
    ("JBoss/WildFly", r"org\.jboss\.|io\.undertow\.|org\.wildfly\."),
    ("WebLogic", r"\bweblogic\."),
    ("MyBatis", r"org\.apache\.ibatis\."),
)

_PYTHON_FRAMEWORKS = _hints(
    ("Django", r"\bdjango[./\\]"),
    ("Flask", r"\bflask[./\\]"),
    ("Werkzeug", r"\bwerkzeug[./\\]"),
    ("FastAPI", r"\bfastapi[./\\]"),
    ("Starlette", r"\bstarlette[./\\]"),
    ("Tornado", r"\btornado[./\\]"),
    ("aiohttp", r"\baiohttp[./\\]"),
    ("SQLAlchemy", r"\bsqlalchemy[./\\]"),
    ("Celery", r"\bcelery[./\\]"),
    ("Gunicorn", r"\bgunicorn[./\\]"),
    ("Uvicorn", r"\buvicorn[./\\]"),
)

_PHP_FRAMEWORKS = _hints(
    ("WordPress", r"wp-(?:content|includes|admin)"),
    ("Laravel", r"vendor[\\/]{1,2}laravel|Illuminate\\"),
    ("Symfony", r"vendor[\\/]{1,2}symfony|Symfony\\"),
    ("Drupal", r"core[\\/]{1,2}lib[\\/]{1,2}Drupal|sites[\\/]{1,2}all[\\/]{1,2}modules"),
    ("CodeIgniter", r"CodeIgniter|system[\\/]{1,2}core[\\/]{1,2}"),
    ("Magento", r"Magento|app[\\/]{1,2}code[\\/]{1,2}"),
    ("Yii", r"vendor[\\/]{1,2}yiisoft"),
    ("CakePHP", r"vendor[\\/]{1,2}cakephp"),
    ("Joomla", r"libraries[\\/]{1,2}joomla|Joomla\\"),
)

_NODE_FRAMEWORKS = _hints(
    ("Express", r"node_modules[\\/]{1,2}express[\\/]"),
    ("Koa", r"node_modules[\\/]{1,2}koa[\\/-]"),
    ("NestJS", r"node_modules[\\/]{1,2}@nestjs[\\/]"),
    ("Next.js", r"node_modules[\\/]{1,2}next[\\/]"),
    ("Fastify", r"node_modules[\\/]{1,2}fastify[\\/]"),
    ("hapi", r"node_modules[\\/]{1,2}@hapi[\\/]"),
)

_DOTNET_FRAMEWORKS = _hints(
    ("ASP.NET MVC", r"System\.Web\.Mvc\."),
    ("ASP.NET", r"System\.Web\."),
    ("ASP.NET Core", r"Microsoft\.AspNetCore\."),
    ("Entity Framework", r"System\.Data\.Entity\.|Microsoft\.EntityFrameworkCore\."),
    ("WCF", r"System\.ServiceModel\."),
)

_GO_FRAMEWORKS = _hints(
    ("Gin", r"gin-gonic/gin"),
    ("Echo", r"labstack/echo"),
    ("Fiber", r"gofiber/fiber"),
    ("gorilla/mux", r"gorilla/mux"),
    ("chi", r"go-chi/chi"),
    ("net/http", r"net/http"),
)

_RUST_FRAMEWORKS = _hints(
    ("Actix", r"\bactix[-_]"),
    ("Rocket", r"\brocket[-_:]"),
    ("Axum", r"\baxum[-_:]"),
    ("Tokio", r"\btokio[-_:]"),
    ("hyper", r"\bhyper[-_:]"),
)

_XML_FRAMEWORKS = _hints(
    ("Xerces/SAX", r"org\.xml\.sax|[Xx]erces|in prolog|must be well-formed|DOCTYPE is disallowed"),
    ("libxml2", r"libxml|xmlParse|EntityRef|tag mismatch|Premature end of data"),
    ("Expat", r"[Ee]xpat|not well-formed \(invalid token\)"),
    (".NET System.Xml", r"System\.Xml\."),
    ("PHP DOM/SimpleXML", r"DOMDocument::|simplexml_load_|xml_parse"),
    ("lxml", r"\blxml\."),
    ("REXML", r"REXML::"),
    ("Nokogiri", r"Nokogiri::"),
)

# Contexts in which an absolute path is far more likely a URL than a file.
_URL_CONTEXT = (
    r"(?:\b(?:href|src|action|formaction|poster|srcset|content|data-[\w-]{1,24})\s{0,2}=\s{0,2}[\"']?"
    r"|\burl\(\s{0,2}[\"']?"
    r"|\"(?:url|uri|href|link|next|redirect\w{0,12}|location|self|icon|image|avatar)\"\s{0,2}:\s{0,2}\")$"
)

_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"

# First labels that mark "a.b.local" as a property access rather than a host name.
_NOT_HOST_LABELS = frozenset(
    "this self window document module exports config options settings props state "
    "data e t n r i o a s el obj that ctx req res".split()
)


def _check_internal_host(match: re.Match, text: str) -> bool:
    """Keep ``x.internal`` style names only when they look like host names.

    ``foo.local`` is also how code spells a property access, so a bare
    two-label name needs supporting context (a scheme, ``user@``, a port or a
    path, or a label with a digit or hyphen).
    """
    start, end = match.span("value")
    raw_labels = match.group("value").split(".")
    labels = [label.lower() for label in raw_labels]
    before = text[max(0, start - 3):start]
    if before.endswith("//") or before.endswith("@"):
        return True
    if labels[0] in _NOT_HOST_LABELS:
        return False
    # camelCase labels, an assignment or a call right after: source code, not a host.
    if any(label != label.lower() and label != label.upper() for label in raw_labels):
        return False
    after = text[end:end + 4]
    if after.lstrip(" ")[:1] in ("=", "("):
        return False
    if after[:1] == "/" or (len(after) >= 2 and after[0] == ":" and after[1].isdigit()):
        return True
    suffix_labels = 2 if labels[-2:] == ["home", "arpa"] else 1
    if len(labels) - suffix_labels >= 2:
        return True
    return any(ch.isdigit() or ch == "-" for ch in labels[0])


_PAGE_SUFFIXES = (".html", ".htm")


def _check_home_path(match: re.Match, text: str) -> bool:
    """Tell ``/home/<user>/...`` on disk from an application route such as ``/home/news/today``.

    A route rarely goes two levels below the second segment, names a dotfile or
    ends in a non-page file extension; a disclosed path nearly always does.
    """
    rest = match.group("rest").rstrip("/.")
    if "/" in rest or rest.startswith("."):
        return True
    return "." in rest and not rest.lower().endswith(_PAGE_SUFFIXES)


def _database(rule_id: str, technology: str, pattern: str, needles: tuple, **kw: Any) -> Rule:
    kw.setdefault("severity", "medium")
    kw.setdefault("confidence", 0.75)
    return _rule(
        f"db.{rule_id}", "database-error", technology,
        f"{technology} database error text observed", pattern, needles, **kw,
    )


def _template(rule_id: str, technology: str, pattern: str, needles: tuple, **kw: Any) -> Rule:
    kw.setdefault("severity", "medium")
    kw.setdefault("confidence", 0.7)
    return _rule(
        f"template.{rule_id}", "template-error", technology,
        f"{technology} template error text observed", pattern, needles, **kw,
    )


def _version(rule_id: str, technology: str, pattern: str, needles: tuple) -> Rule:
    return _rule(
        f"version.{rule_id}", "version-disclosure", technology,
        f"{technology} version string observed", pattern, needles,
        severity="info", confidence=0.75,
    )


RULES: tuple = (
    # ------------------------------------------------------------------ Java
    _rule(
        "java.exception", "stack-trace", "Java", "Java exception class name observed",
        r"(?<![\w.$])(?P<key>(?:java|javax|jakarta|org|com|net|io|kotlin|scala|groovy|sun|oracle)\."
        r"(?:[a-z_][\w$]{0,40}\.){1,8}(?:[A-Z][\w$]{0,80})?(?:Exception|Error|Throwable))\b"
        r"(?::[^\n<]{0,200})?",
        ("exception", "throwable", "java.lang.", "error:"),
        confidence=0.8, frameworks=_JAVA_FRAMEWORKS,
    ),
    _rule(
        "java.stack-frame", "stack-trace", "Java", "Java stack trace frame observed",
        # Tomcat's error report prints frames without "at "; JSON bodies escape the tab.
        r"(?:(?<![\w$./])|(?<=\\t)|(?<=\\n))(?:[\w$.-]{1,40}/{1,2})?(?:[\w$]{1,60}\.){1,14}"
        r"(?:[\w$]{1,80}|<(?:cl)?init>|&lt;(?:cl)?init&gt;)"
        r"\((?:[\w$ -]{1,80}\.(?:java|kt|scala|groovy)(?::\d{1,7})?|Native Method|Unknown Source)\)",
        (".java:", ".java)", ".kt:", ".scala:", ".groovy:", "(native method)", "(unknown source)"),
        confidence=0.9, frameworks=_JAVA_FRAMEWORKS,
    ),
    _rule(
        "java.tomcat-error-report", "error-page", "Tomcat", "Tomcat error report page observed",
        r"<h1>HTTP Status \d{3} (?:\u2013|-|&#8211;|&ndash;) [^<\n]{1,80}</h1>"
        r"|\bType Exception Report\b"
        r"|<b>(?:type|description|exception|root cause|note)</b>\s{0,2}<u>"
        r"|The server encountered an (?:internal error|unexpected condition) that prevented it from "
        r"fulfilling (?:this|the) request",
        ("<h1>http status ", "type exception report", "</b> <u>", "</b><u>",
         "prevented it from fulfilling"),
        severity="info", confidence=0.75,
    ),
    _rule(
        "java.struts-devmode", "debug-output", "Struts", "Struts development-mode error page observed",
        r"Struts Problem Report|Struts has detected an unhandled exception"
        r"|You are seeing this page because development mode is enabled",
        ("struts problem report", "struts has detected", "development mode is enabled"),
        severity="medium", confidence=0.85,
    ),
    _rule(
        "java.spring-whitelabel", "error-page", "Spring Boot",
        "Spring Boot Whitelabel error page observed",
        r"Whitelabel Error Page|This application has no explicit mapping for /error",
        ("whitelabel error page", "no explicit mapping for /error"),
        severity="info", confidence=0.9,
    ),
    _rule(
        "java.spring-error-json", "error-page", "Spring Boot",
        "Spring Boot default error document observed",
        r"\"timestamp\"\s{0,2}:\s{0,2}\"?[\w:.+-]{8,40}\"?\s{0,2},\s{0,2}\"status\"\s{0,2}:\s{0,2}\d{3}"
        r"\s{0,2},\s{0,2}\"error\"\s{0,2}:\s{0,2}\"[^\"\n]{1,80}\"",
        ("\"timestamp\"",),
        severity="info", confidence=0.75,
    ),
    _rule(
        "java.spring-actuator", "debug-output", "Spring Boot", "Spring Boot actuator output observed",
        r"(?P<links>\"_links\"\s{0,2}:\s{0,2}\{\s{0,8}\"self\"\s{0,2}:\s{0,2}\{\s{0,8}\"href\")"
        r"|\"(?P<key>activeProfiles|propertySources|systemProperties|systemEnvironment"
        r"|dispatcherServlets|configprops)\"\s{0,2}:"
        r"|(?P<endpoint>/actuator/(?:env|heapdump|beans|mappings|configprops|loggers|threaddump"
        r"|httptrace|httpexchanges|trace|jolokia|gateway|logfile|scheduledtasks|caches|conditions"
        r"|shutdown|sessions|auditevents)\b)",
        ("\"_links\"", "activeprofiles", "propertysources", "systemproperties",
         "systemenvironment", "dispatcherservlets", "configprops", "/actuator/"),
        severity="medium", confidence=0.8, aggregate=2,
    ),
    # ---------------------------------------------------------------- Python
    _rule(
        "python.traceback", "stack-trace", "Python", "Python traceback observed",
        r"Traceback \(most recent call last\)",
        ("traceback (most recent call last)",),
        confidence=0.95, frameworks=_PYTHON_FRAMEWORKS, hint_span=3000,
    ),
    _rule(
        "python.stack-frame", "stack-trace", "Python", "Python stack trace frame observed",
        r"File " + _Q2 + r"[^\"\n<>]{1,260}?\.pyw?" + _Q2 + r", line \d{1,7}(?:, in [\w<>&;.]{1,80})?",
        (".py\", line ", ".py&quot;, line ", ".py\\\", line ", ".py&#34;, line ",
         ".py&#x22;, line ", ".pyw\", line "),
        confidence=0.9, frameworks=_PYTHON_FRAMEWORKS,
    ),
    _rule(
        "python.exception", "stack-trace", "Python", "Python exception text observed",
        r"\b(?P<key>KeyError|ValueError|AttributeError|ImportError|ModuleNotFoundError|IndexError"
        r"|UnicodeDecodeError|UnicodeEncodeError|FileNotFoundError|PermissionError|RecursionError"
        r"|NotImplementedError)(?:: [^\n<]{1,160}| at /[^\s<]{0,160})"
        r"|\bException (?:Type|Value):(?:</th>)?\s{0,12}(?:<td>)?(?:<pre>)?[^\n<]{1,160}",
        ("keyerror", "valueerror", "attributeerror", "importerror", "modulenotfounderror",
         "indexerror", "unicodedecodeerror", "unicodeencodeerror", "filenotfounderror",
         "permissionerror", "recursionerror", "notimplementederror", "exception type:",
         "exception value:"),
        confidence=0.65,
    ),
    _rule(
        "python.django-debug", "debug-output", "Django",
        "Django debug page observed (DEBUG = True)",
        r"seeing this (?:error|help|page) because you have (?:<code>)?DEBUG\s?=\s?True"
        r"|Django tried these URL patterns"
        r"|Using the URLconf defined in ",
        ("because you have", "django tried these url patterns", "using the urlconf defined in"),
        severity="medium", confidence=0.9,
    ),
    _rule(
        "python.django-settings", "debug-output", "Django", "Django settings dump observed",
        r"\b(?P<key>SECRET_KEY|INSTALLED_APPS|ROOT_URLCONF|MIDDLEWARE(?:_CLASSES)?|DATABASES"
        r"|ALLOWED_HOSTS|DJANGO_SETTINGS_MODULE|STATICFILES_DIRS|SESSION_COOKIE_NAME"
        r"|CSRF_COOKIE_NAME|WSGI_APPLICATION|EMAIL_HOST_PASSWORD|AUTH_PASSWORD_VALIDATORS)\b",
        ("secret_key", "installed_apps", "root_urlconf", "middleware", "databases",
         "allowed_hosts", "django_settings_module", "staticfiles_dirs", "session_cookie_name",
         "csrf_cookie_name", "wsgi_application", "email_host_password",
         "auth_password_validators"),
        severity="medium", confidence=0.8, aggregate=4, before=4, after=40,
    ),
    _rule(
        "python.werkzeug-debugger", "debug-output", "Werkzeug",
        "Werkzeug interactive debugger page observed",
        r"Werkzeug Debugger|The debugger caught an exception in your WSGI application"
        r"|\?__debugger__=yes|\bCONSOLE_MODE\s?=\s?(?:true|false)|\bEVALEX(?:_TRUSTED)?\s?=\s?(?:true|false)",
        ("werkzeug debugger", "debugger caught an exception", "__debugger__", "console_mode",
         "evalex"),
        severity="high", confidence=0.8,
    ),
    # ------------------------------------------------------------------- PHP
    _rule(
        "php.error", "stack-trace", "PHP", "PHP error message with file path observed",
        r" in (?:<b>)?(?:/|[A-Za-z]:[\\/])[^\n<>:\"']{1,260}?(?:</b>)? on line (?:<b>)?\d{1,7}",
        (" on line ",),
        confidence=0.85, frameworks=_PHP_FRAMEWORKS,
    ),
    _rule(
        "php.uncaught", "stack-trace", "PHP", "PHP uncaught error or stack trace observed",
        r"\bPHP (?:Fatal error|Warning|Notice|Parse error|Deprecated):\s{1,3}[^\n<]{1,200}"
        r"|Fatal error(?:</b>)?:\s{1,3}Uncaught [^\n<]{1,200}"
        r"|Stack trace:\s{0,4}(?:<br\s?/?>)?\s{0,4}#0 [^\n<]{1,200}"
        r"|#\d{1,3} \{main\}"
        r"|\bthrown in (?:<b>)?(?:/|[A-Za-z]:[\\/])[^\n<]{1,260}",
        ("php fatal error:", "php warning:", "php notice:", "php parse error:", "php deprecated:",
         "uncaught ", "stack trace:", "{main}", "thrown in "),
        confidence=0.85, frameworks=_PHP_FRAMEWORKS,
    ),
    _rule(
        "php.laravel-ignition", "debug-output", "Laravel",
        "Laravel debug error output observed (Ignition/Whoops)",
        r"Whoops! There was an error\.|Whoops\\{1,2}(?:Run|Handler|Exception)\b|window\.ignite\("
        r"|\"notifier\"\s{0,2}:\s{0,2}\"Laravel Client\"|Facade\\{1,2}Ignition|Spatie\\{1,2}LaravelIgnition"
        r"|Illuminate\\{1,2}[A-Z]\w{1,40}\\{1,2}[\w\\]{0,80}Exception",
        ("whoops! there was an error", "whoops\\", "window.ignite(", "laravel client",
         "ignition", "illuminate\\"),
        severity="medium", confidence=0.85,
    ),
    _rule(
        "php.symfony-profiler", "debug-output", "Symfony",
        "Symfony debug toolbar or profiler output observed",
        r"/_profiler/[0-9a-f]{6,8}\b|/_wdt/[0-9a-f]{6,8}\b|class=\"sf-toolbar|Symfony Web Debug Toolbar"
        r"|Symfony\\{1,2}Component\\{1,2}[\w\\]{1,120}Exception|<pre class=\"?sf-dump",
        ("/_profiler/", "/_wdt/", "sf-toolbar", "symfony web debug toolbar",
         "symfony\\", "sf-dump"),
        severity="medium", confidence=0.85,
    ),
    _rule(
        "php.xdebug", "debug-output", "Xdebug", "Xdebug error output observed",
        r"class=" + _Q1 + r"?\"?xdebug-error|\bxdebug-error xe-|\bphpdebugbar\b|\bPhpDebugBar\.DebugBar\b",
        ("xdebug-error", "phpdebugbar"),
        confidence=0.85,
    ),
    _rule(
        "php.phpinfo", "debug-output", "PHP", "phpinfo() output observed",
        r"(?P<title><title>phpinfo\(\)</title>)"
        r"|(?P<php_version>PHP Version (?:</td><td class=\"v\">)?\d\.\d{1,2}\.\d{1,3})"
        r"|(?P<php_license>PHP License)"
        r"|(?P<zend_engine>Zend Engine v\d)"
        r"|(?P<ini_path>Configuration File \(php\.ini\) Path)"
        r"|(?P<loaded_ini>Loaded Configuration File)"
        r"|(?P<server_api>Server API\s{0,2}</td>)"
        r"|(?P<php_credits>PHP Credits)"
        r"|(?P<disable_functions>disable_functions\s{0,2}</td>)"
        r"|(?P<php_variables>(?:PHP|Apache) (?:Variables|Environment)</h2>|\$_SERVER\[(?:'|&#0?39;|\"|&quot;))",
        ("phpinfo()", "php version", "php license", "zend engine", "configuration file",
         "server api", "php credits", "disable_functions", "variables</h2>",
         "environment</h2>", "$_server["),
        severity="medium", confidence=0.85, aggregate=3, before=40, after=120,
    ),
    # --------------------------------------------------------------- Node.js
    _rule(
        "node.stack-frame", "stack-trace", "Node.js", "Node.js stack trace frame observed",
        r"\bat (?:async )?(?:[\w$.<>\[\] ]{1,120}? \()?"
        r"(?:(?:/|[A-Za-z]:\\{1,2}|[A-Za-z]:/|file:///|webpack(?:-internal)?:///)"
        r"[^\s():\"'<>]{1,260}?\.(?:[cm]?js|[cm]?ts|jsx|tsx)"
        r"|node:internal/[\w/.-]{1,120}|node:[a-z_/]{1,40}|internal/[\w/.-]{1,120}\.js)"
        r":\d{1,7}:\d{1,7}",
        (".js:", ".ts:", ".mjs:", ".cjs:", ".jsx:", ".tsx:", ".mts:", ".cts:", "node:"),
        confidence=0.85, frameworks=_NODE_FRAMEWORKS, before=420,
    ),
    _rule(
        "node.runtime-error", "stack-trace", "Node.js", "Node.js runtime error text observed",
        r"\bError: (?:ENOENT|EACCES|ECONNREFUSED|ECONNRESET|ETIMEDOUT|EADDRINUSE|ENOTFOUND|EPERM"
        r"|EISDIR|EMFILE)\b[^\n<\"]{0,200}"
        r"|\bUnhandledPromiseRejection(?:Warning)?\b"
        r"|\bCannot find module " + _Q1 + r"[^'\n&`]{1,200}"
        r"|\bCannot read propert(?:y|ies) of (?:undefined|null)[^\n<\"]{0,80}",
        ("error: e", "unhandledpromiserejection", "cannot find module", "cannot read propert"),
        confidence=0.7,
    ),
    _rule(
        "node.express-default", "error-page", "Express", "Express default error response observed",
        r"<pre>Cannot (?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) [^<\n]{1,200}</pre>",
        ("<pre>cannot ",),
        severity="info", confidence=0.9,
    ),
    # ------------------------------------------------------------------ Ruby
    _rule(
        "ruby.exception", "stack-trace", "Ruby on Rails", "Ruby on Rails exception name observed",
        r"\b(?P<key>(?:Action(?:Controller|View|Dispatch)|ActiveRecord|ActiveModel|AbstractController"
        r"|ActiveSupport|ActiveJob)::[A-Z]\w{1,60}(?:::[A-Z]\w{1,60}){0,3})"
        r"|\bNoMethodError\b[^\n<]{0,120}"
        r"|\bundefined (?:local variable or )?method " + _Q1 + r"[^\n'&`]{1,80}" + _Q1 + r" for [^\n<]{1,120}"
        r"|\buninitialized constant [A-Z][\w:]{1,80}",
        ("actioncontroller::", "actionview::", "actiondispatch::", "activerecord::",
         "activemodel::", "abstractcontroller::", "activesupport::", "activejob::",
         "nomethoderror", "undefined method", "undefined local variable", "uninitialized constant"),
        confidence=0.8,
    ),
    _rule(
        "ruby.rails-debug-page", "debug-output", "Ruby on Rails",
        "Rails development error page observed",
        r"Action Controller: Exception caught|\bRails\.root: [^\n<]{1,200}"
        r"|Application Trace</a>|Framework Trace</a>|<h1>Routing Error</h1>"
        r"|No route matches \[(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\]",
        ("action controller: exception caught", "rails.root:", "application trace</a>",
         "framework trace</a>", "<h1>routing error</h1>", "no route matches ["),
        severity="medium", confidence=0.85,
    ),
    _rule(
        "ruby.stack-frame", "stack-trace", "Ruby", "Ruby stack trace frame observed",
        r"(?<![\w.:/-])(?:/|[A-Za-z]:[\\/]|\w)[^\s:\"'<>]{0,260}\.(?:rb|erb|haml|slim|rake|ru)"
        r":\d{1,7}:in ",
        (".rb:", ".erb:", ".haml:", ".slim:", ".rake:", ".ru:"),
        confidence=0.9,
    ),
    # ------------------------------------------------------------------ .NET
    _rule(
        "dotnet.ysod", "debug-output", "ASP.NET",
        "ASP.NET error page observed (yellow screen)",
        r"Server Error in " + _Q1 + r"[^'\n<&]{0,120}" + _Q1 + r" Application\.",
        ("server error in ",),
        confidence=0.9,
    ),
    _rule(
        "dotnet.developer-exception-page", "debug-output", "ASP.NET Core",
        "ASP.NET Core developer exception page observed",
        r"An unhandled exception occurred while processing the request\."
        r"|\bDeveloperExceptionPageMiddleware\b",
        ("unhandled exception occurred while processing the request",
         "developerexceptionpagemiddleware"),
        severity="medium", confidence=0.85,
    ),
    _rule(
        "dotnet.custom-errors-hint", "error-page", "ASP.NET",
        "ASP.NET customErrors hint observed (details hidden from remote clients)",
        r"current custom error settings for this application prevent the details"
        r"|(?:<|&lt;)customErrors mode=" + _Q2 + r"(?:Off|On|RemoteOnly)",
        ("current custom error settings", "customerrors mode="),
        severity="info", confidence=0.9,
    ),
    _rule(
        "dotnet.iis-detailed-error", "debug-output", "Microsoft IIS",
        "IIS detailed error page observed",
        r"\bHTTP Error \d{3}\.\d{1,3} - [^\n<]{1,80}|\bDetailed Error Information\b"
        r"|<th>Physical Path</th>",
        ("http error ", "detailed error information", "physical path</th>"),
        confidence=0.8,
    ),
    _rule(
        "dotnet.exception", "stack-trace", ".NET", ".NET exception class name observed",
        r"(?<![\w.])(?P<key>(?:System|Microsoft)\.(?:[A-Z]\w{0,60}\.){0,8}(?:[A-Z]\w{0,80})?Exception)\b"
        r"(?::[^\n<]{0,200})?",
        ("exception",),
        confidence=0.8, frameworks=_DOTNET_FRAMEWORKS,
    ),
    _rule(
        "dotnet.stack-frame", "stack-trace", ".NET", ".NET stack trace frame observed",
        r"\bat (?:System|Microsoft|lambda_method)[\w.`<>\[\],+]{1,200}\([^()\n]{0,300}\)"
        r"|\) in (?:[A-Za-z]:\\{1,2}|/)[^\n<>:\"]{1,260}?\.(?:cs|vb|fs|cshtml|aspx|ascx|razor)"
        r":line \d{1,7}",
        ("at system.", "at microsoft.", "at lambda_method", ":line "),
        confidence=0.85, frameworks=_DOTNET_FRAMEWORKS,
    ),
    # -------------------------------------------------------------- Go / Rust
    _rule(
        "go.panic", "stack-trace", "Go", "Go panic output observed",
        r"\bpanic: runtime error: [^\n<]{1,200}"
        r"|\bgoroutine \d{1,9} \[(?:running|select|chan receive|chan send|IO wait|sleep|semacquire"
        r"|syscall)[^\]\n]{0,40}\]:"
        r"|\bhttp: panic serving [^\n<]{1,200}"
        r"|\[signal SIG[A-Z]{3,5}: [^\n\]]{1,120}\]",
        ("panic: runtime error", "goroutine ", "http: panic serving", "[signal sig"),
        confidence=0.9, frameworks=_GO_FRAMEWORKS, hint_span=2000,
    ),
    _rule(
        "go.stack-frame", "stack-trace", "Go", "Go stack trace frame observed",
        r"(?<![\w.:/-])(?:/|[A-Za-z]:[\\/])[^\s:\"'<>]{1,260}\.go:\d{1,7}(?: \+0x[0-9a-f]{1,12})?",
        (".go:",),
        confidence=0.8, frameworks=_GO_FRAMEWORKS,
    ),
    _rule(
        "rust.panic", "stack-trace", "Rust", "Rust panic output observed",
        r"\bthread " + _Q1 + r"[^'\n&`]{1,80}" + _Q1 + r" panicked at [^\n<]{1,200}"
        r"|\bRUST_BACKTRACE=(?:1|full)\b"
        r"|called `(?:Result|Option)::unwrap\(\)` on an? `(?:Err|None)` value",
        (" panicked at ", "rust_backtrace=", "::unwrap()` on a"),
        confidence=0.9, frameworks=_RUST_FRAMEWORKS, hint_span=2000,
    ),
    # --------------------------------------------------------------- Database
    _database(
        "mysql", "MySQL",
        r"You have an error in your SQL syntax"
        r"|check the manual that corresponds to your (?:MySQL|MariaDB) server version"
        r"|\bmysqli?_(?:query|fetch_\w{1,12}|num_rows|connect|real_escape_string|result|error"
        r"|select_db|prepare|stmt_\w{1,20})\(\)"
        r"|\bmysqli_sql_exception\b"
        r"|\bMySql(?:\.Data\.MySqlClient\.MySql)?Exception\b"
        r"|\bcom\.mysql\.(?:cj\.)?jdbc\.[\w.]{1,80}"
        r"|\bUnknown column [^\n<]{1,80} in " + _Q1 + r"?(?:field list|where clause|order clause"
        r"|on clause|group statement|having clause)"
        r"|\bTable " + _Q1 + r"?[\w.$-]{1,120}" + _Q1 + r"? doesn" + _Q1 + r"t exist"
        r"|\bDuplicate entry " + _Q1 + r"[^\n<]{0,120}? for key"
        r"|MySQL server has gone away"
        r"|\bERROR \d{4} \((?P<code>[0-9A-Z]{5})\):"
        r"|supplied argument is not a valid MySQL"
        r"|\bpymysql\.err\.\w{1,40}|\bMySQLdb\.\w{0,20}Error\b|\b_mysql_exceptions\.\w{1,40}"
        r"|\bMysql2::Error\b",
        ("error in your sql syntax", "manual that corresponds to your", "mysql_", "mysqli_",
         "mysqlexception", "com.mysql.", "unknown column", "t exist", "duplicate entry",
         "mysql server has gone away", "error 1", "error 2", "valid mysql", "pymysql.err",
         "mysqldb.", "_mysql_exceptions", "mysql2::error"),
        ignore_case=True,
    ),
    _database(
        "postgresql", "PostgreSQL",
        r"\bPG::[A-Z]\w{1,40}"
        r"|\borg\.postgresql\.util\.PSQLException\b"
        r"|\bpsycopg2?\.(?:errors\.)?[A-Z]\w{1,40}"
        r"|\basyncpg\.exceptions\.\w{1,40}"
        r"|\bNpgsql\.\w{0,20}Exception\b"
        r"|\bpg_(?:query|exec|prepare|execute|connect|send_query|query_params)\(\)"
        r"|syntax error at or near " + _Q2 +
        r"|unterminated quoted string at or near"
        r"|\bERROR:\s{1,3}(?:relation|column|function|operator|type|schema|database|role) "
        r"[^\n<]{1,120} does not exist"
        r"|invalid input syntax for (?:type )?\w{1,30}"
        r"|PostgreSQL query failed",
        ("pg::", "psqlexception", "psycopg", "asyncpg.exceptions", "npgsql.", "pg_",
         "syntax error at or near", "unterminated quoted string", "does not exist",
         "invalid input syntax for", "postgresql query failed"),
        ignore_case=True,
    ),
    _database(
        "mssql", "Microsoft SQL Server",
        r"Unclosed quotation mark after the character string"
        r"|Incorrect syntax near"
        r"|Microsoft OLE DB Provider for (?:SQL Server|ODBC Drivers)"
        r"|\[Microsoft\]\[ODBC (?:SQL Server )?Driver[^\]\n]{0,40}\]"
        r"|\[SQL Server\]"
        r"|\b(?:System|Microsoft)\.Data\.SqlClient\.SqlException\b"
        r"|\bcom\.microsoft\.sqlserver\.jdbc\.[\w.]{1,80}"
        r"|\bMsg \d{1,6}, Level \d{1,2}, State \d{1,3}"
        r"|Conversion failed when converting (?:the )?[\w ]{1,40}(?:value|to data type)"
        r"|\bSQLServerException\b"
        r"|\bInvalid (?:column|object) name " + _Q1 +
        r"|Must declare the scalar variable"
        r"|String or binary data would be truncated"
        r"|\bmssql_(?:query|connect)\(\)|\bsqlsrv_(?:query|connect|execute|prepare)\(\)"
        r"|\[SqlException \(0x[0-9A-Fa-f]{8}\)"
        r"|ODBC Driver \d{1,2} for SQL Server",
        ("unclosed quotation mark", "incorrect syntax near", "microsoft ole db provider",
         "[microsoft][odbc", "[sql server]", "sqlclient.sqlexception", "com.microsoft.sqlserver",
         ", level ", "conversion failed when converting", "sqlserverexception",
         "invalid column name", "invalid object name", "must declare the scalar variable",
         "string or binary data would be truncated", "mssql_", "sqlsrv_", "[sqlexception (",
         "for sql server"),
        ignore_case=True,
    ),
    _database(
        "oracle", "Oracle",
        r"\b(?P<code>ORA-\d{5})\b(?::[^\n<]{0,160})?"
        r"|\boracle\.jdbc\.[\w.]{1,80}"
        r"|\b(?:PLS|TNS)-\d{5}\b"
        r"|quoted string not properly terminated"
        r"|SQL command not properly ended"
        r"|\boci_(?:parse|execute|connect|fetch\w{0,12})\(\)"
        r"|\bOracle(?:\.(?:Managed)?DataAccess\.Client\.Oracle)?Exception\b"
        r"|\bcx_Oracle\.\w{1,40}Error\b|\boracledb\.\w{1,40}Error\b",
        ("ora-", "oracle.jdbc", "pls-", "tns-", "not properly terminated", "not properly ended",
         "oci_", "oracleexception", "cx_oracle.", "oracledb."),
    ),
    _database(
        "sqlite", "SQLite",
        r"\bSQLite3?::\w{0,24}(?:Exception|Error)\b"
        r"|\bSQLite3::(?:query|exec|prepare|querySingle)\(\)"
        r"|\bsqlite3\.(?:OperationalError|IntegrityError|ProgrammingError|DatabaseError|InterfaceError)\b"
        r"|\bSQLITE_(?:ERROR|CONSTRAINT|MISUSE|BUSY|LOCKED|CANTOPEN|CORRUPT|READONLY|MISMATCH|RANGE)\b"
        r"|\bSystem\.Data\.SQLite\.SQLiteException\b|\bMicrosoft\.Data\.Sqlite\.SqliteException\b"
        r"|\borg\.sqlite\.SQLiteException\b"
        r"|\bnear " + _Q2 + r"[^\"\n&<]{1,80}" + _Q2 + r": syntax error"
        r"|\bunrecognized token: " + _Q2 +
        r"|\bSQLite error \d{1,5}\b|\bSQL logic error\b"
        r"|\bno such (?:table|column): [\w.]{1,80}"
        r"|\bsqlite_(?:query|open|exec)\(\)",
        ("sqlite", ": syntax error", "unrecognized token", "sql logic error", "no such table",
         "no such column"),
        ignore_case=True,
    ),
    _database(
        "mongodb", "MongoDB",
        r"\bMongo(?:Server|Network|Parse|ServerSelection|Bulk|Write|Runtime|Timeout|API|Driver"
        r"|Invalid\w{0,20})?Error\b"
        r"|\bcom\.mongodb\.[\w.]{1,80}Exception\b"
        r"|\bpymongo\.errors\.\w{1,40}"
        r"|\bE11000 duplicate key error"
        r"|\bMongoDB\\{1,2}Driver\\{1,2}Exception\\{1,2}\w{1,40}"
        r"|\bMongo::Error(?:::\w{1,40})?"
        r"|\bunknown (?:top level )?operator: \$\w{1,30}"
        r"|\$where (?:is not allowed|not supported)"
        r"|Cast to ObjectId failed for value"
        r"|\bCastError: Cast to \w{1,30} failed"
        r"|\bBSON(?:Type)?Error\b|\bbson\.errors\.\w{1,40}"
        r"|must be a (?:single )?[Ss]tring of 12 bytes or a string of 24 hex characters"
        r"|\bMongooseError\b|\bmongoose[\\/]{1,2}lib[\\/]"
        r"|\bFailedToParse: |\bBadValue: ",
        ("mongo", "e11000", "operator: $", "$where", "objectid failed", "casterror: cast to",
         "bson", "24 hex characters", "failedtoparse: ", "badvalue: "),
    ),
    _database(
        "redis", "Redis",
        r"\bWRONGTYPE Operation against a key"
        r"|\bERR (?:unknown command|wrong number of arguments for|syntax error"
        r"|value is not an integer or out of range|invalid password|Client sent AUTH"
        r"|DB index is out of range|no such key|Protocol error)"
        r"|\bNOAUTH Authentication required"
        r"|\bMISCONF Redis is configured|\bLOADING Redis is loading"
        r"|\bREADONLY You can" + _Q1 + r"t write against a read only replica"
        r"|\bOOM command not allowed"
        r"|\bredis\.exceptions\.\w{1,40}"
        r"|\bRedis(?:Cluster)?Exception\b"
        r"|\bJedis(?:Connection|Data|Exhausted\w{0,10})?Exception\b"
        r"|\bredis\.clients\.jedis\.[\w.]{1,80}"
        r"|\bRedis::(?:CommandError|CannotConnectError|TimeoutError|BaseError|ConnectionError)\b"
        r"|\bReplyError: [^\n<\"]{1,160}"
        r"|\bio\.lettuce\.core\.[\w.]{1,80}Exception\b|\bStackExchange\.Redis\.\w{1,60}Exception\b"
        r"|\bPredis\\{1,2}\w[\w\\]{1,80}Exception\b"
        r"|\bRedis connection to [^\s<\"]{1,120} failed"
        r"|\bECONNREFUSED [\d.]{7,15}:6379\b",
        ("wrongtype operation", "err unknown command", "err wrong number", "err syntax error",
         "err value is not", "err invalid password", "err client sent auth", "err db index",
         "err no such key", "err protocol error", "noauth authentication", "misconf redis",
         "loading redis", "read only replica", "oom command not allowed", "redis.exceptions",
         "redisexception", "redisclusterexception", "jedis", "redis::", "replyerror: ",
         "io.lettuce.core", "stackexchange.redis", "predis\\", "redis connection to", ":6379"),
    ),
    _database(
        "sql", "SQL",
        r"\bSQLSTATE\[(?P<code>[0-9A-Z]{5})\]"
        r"|\bjava\.sql\.SQL\w{0,40}Exception\b"
        r"|\bSQLSyntaxErrorException\b|\bSQLGrammarException\b|\bJDBCException\b"
        r"|\borg\.hibernate\.(?:exception\.)?\w{1,60}Exception\b"
        r"|\borg\.springframework\.(?:jdbc|dao)\.[\w.]{1,80}Exception\b"
        r"|\bcould not (?:execute|extract) (?:query|statement|ResultSet)\b"
        r"|\bPDOException\b|\bPDO(?:Statement)?::(?:query|prepare|execute|exec)\(\)"
        r"|\bSystem\.Data\.(?:OleDb\.OleDb|Odbc\.Odbc|Common\.Db)Exception\b"
        r"|Syntax error or access violation"
        r"|\bsqlalchemy\.exc\.\w{1,40}"
        r"|\[SQL: [^\n\]]{1,200}"
        r"|\bActiveRecord::(?:StatementInvalid|JDBCError)\b"
        r"|\bSequelize\w{0,30}Error\b|\bQueryFailedError\b|\bPrismaClient\w{1,30}Error\b"
        r"|\bADODB\.(?:Field|Recordset|Connection|Command)\b"
        r"|\[ODBC [\w ]{1,40}Driver\]|Microsoft JET Database Engine|Microsoft Access Driver"
        r"|\bDB2 SQL error\b|\bSQLCODE=-?\d{1,5}\b|\bDynamic SQL Error\b"
        r"|\bIlluminate\\{1,2}Database\\{1,2}QueryException\b"
        r"|\bDoctrine\\{1,2}DBAL\\{1,2}[\w\\]{1,80}Exception\b"
        r"|\bdjango\.db\.utils\.\w{1,40}Error\b",
        ("sqlstate[", "java.sql.sql", "sqlsyntaxerrorexception", "sqlgrammarexception",
         "jdbcexception", "org.hibernate.", "org.springframework.jdbc",
         "org.springframework.dao", "could not execute", "could not extract", "pdoexception",
         "pdo::", "pdostatement::", "system.data.", "syntax error or access violation",
         "sqlalchemy.exc", "[sql: ", "activerecord::statementinvalid", "activerecord::jdbcerror",
         "sequelize", "queryfailederror", "prismaclient", "adodb.", "[odbc ",
         "jet database engine", "microsoft access driver", "db2 sql error", "sqlcode=",
         "dynamic sql error", "queryexception", "doctrine\\", "django.db.utils"),
    ),
    # -------------------------------------------------------------- Templates
    _template(
        "jinja2", "Jinja2",
        r"\bjinja2\.exceptions\.\w{1,40}"
        r"|\bjinja2[\\/]{1,2}\w{1,30}\.py\b"
        r"|\b(?:UndefinedError|TemplateSyntaxError|TemplateAssertionError|TemplateNotFound): "
        r"[^\n<]{1,160}",
        ("jinja2", "undefinederror: ", "templatesyntaxerror: ", "templateassertionerror: ",
         "templatenotfound: "),
    ),
    _template(
        "django", "Django templates",
        r"\bdjango\.template\.(?:exceptions|base|loader)\.\w{1,40}"
        r"|\bTemplate(?:SyntaxError|DoesNotExist) at /[^\s<]{0,160}"
        r"|\bInvalid block tag on line \d{1,6}"
        r"|\bCould not parse the remainder: "
        r"|\bInvalid filter: " + _Q1,
        ("django.template.", "templatesyntaxerror at", "templatedoesnotexist at",
         "invalid block tag", "could not parse the remainder", "invalid filter: "),
    ),
    _template(
        "twig", "Twig",
        r"\bTwig[\\_]{1,2}Error(?:[\\_]{1,2}\w{1,30})?"
        r"|\bTwig\\{1,2}(?:Environment|Template|Loader\\{1,2}\w{1,30}|Sandbox\\{1,2}\w{1,40})"
        r"|\bvendor[\\/]{1,2}twig[\\/]{1,2}twig\b"
        r"|\.twig" + _Q2 + r"? (?:at|on) line \d{1,6}"
        r"|\b__string_template__[0-9a-f]{8,64}"
        r"|\bUnexpected token " + _Q2 + r"[^\"\n&]{1,60}" + _Q2 + r" of value " + _Q2 +
        r"|\bUnknown " + _Q2 + r"[^\"\n&]{1,60}" + _Q2 + r" (?:filter|function|tag|test)\b"
        r"|\bUnexpected " + _Q2 + r"[^\"\n&]{1,60}" + _Q2 + r" tag \(expecting",
        ("twig", "__string_template__", "unexpected ", "unknown "),
    ),
    _template(
        "freemarker", "FreeMarker",
        r"\bfreemarker\.(?:core|template|ext)\.[\w.]{1,80}"
        r"|\bFreeMarker template error\b"
        r"|\bFTL stack trace\b"
        r"|The following has evaluated to null or missing"
        r"|\[in template " + _Q2 + r"[^\"\n&]{1,160}" + _Q2 + r" at line \d{1,6}, column \d{1,6}\]"
        r"|\bTemplate inclusion failed\b"
        r"|\bSyntax error in template " + _Q2 + r"[^\"\n&]{1,160}" + _Q2 + r" in line \d"
        r"|\bTemplateModelException\b|\bInvalidReferenceException\b"
        r"|Tip: If the failing expression is known to be legally",
        ("freemarker", "ftl stack trace", "evaluated to null or missing", "[in template ",
         "template inclusion failed", "syntax error in template", "templatemodelexception",
         "invalidreferenceexception", "failing expression"),
    ),
    _template(
        "velocity", "Velocity",
        r"\borg\.apache\.velocity\.[\w.]{1,80}"
        r"|\b(?:Velocity|ParseError|MethodInvocation|TemplateInit)Exception\b"
        r"|\bEncountered " + _Q2 + r"[^\n]{0,80}?" + _Q2 + r" at [^\n\[]{0,160}\[line \d{1,6}, column \d{1,6}\]"
        r"|\bUnable to find resource " + _Q1 + r"[^'\n&]{1,160}"
        r"|\bInvocation of method " + _Q1 + r"[^'\n&]{1,80}" + _Q1 + r" in\s{1,3}class"
        r"|\.vm\[line \d{1,6}, column \d{1,6}\]",
        ("org.apache.velocity", "velocityexception", "parseerrorexception",
         "methodinvocationexception", "templateinitexception", "encountered ",
         "unable to find resource", "invocation of method", ".vm[line"),
    ),
    _template(
        "erb", "ERB",
        r"\bActionView::Template::Error\b"
        r"|\(erb\):\d{1,6}:in "
        r"|(?<![\w./-])[\w./-]{1,200}\.erb:\d{1,6}:in "
        r"|\bERB::\w{1,30}"
        r"|\.erb(?:</i>)? where line (?:<b>)?#\d{1,6}(?:</b>)? raised",
        ("actionview::template::error", "(erb):", ".erb", "erb::"),
    ),
    _template(
        "handlebars", "Handlebars",
        r"\bcom\.github\.jknack\.handlebars\.[\w.]{1,80}"
        r"|\bHandlebarsException\b"
        r"|\bnode_modules[\\/]{1,2}handlebars[\\/]"
        r"|\bMissing helper: " + _Q2 + r"[^\"\n&]{1,80}"
        r"|\bExpecting " + _Q1 + r"(?:ID|OPEN|CLOSE|EOF|STRING|NUMBER|OPEN_SEXPR|CLOSE_SEXPR|OPEN_BLOCK"
        r"|INVERSE|EQUALS|DATA|SEP|CLOSE_RAW_BLOCK|OPEN_ENDBLOCK|CONTENT|COMMENT|OPEN_UNESCAPED"
        r"|CLOSE_UNESCAPED)" + _Q1 +
        r"|You must pass a string or Handlebars AST to Handlebars\.compile"
        r"|" + _Q2 + r"[^\"\n&]{1,80}" + _Q2 + r" not defined in \[object Object\]"
        r"|\bParse error on line \d{1,6}:",
        ("handlebars", "missing helper: ", "expecting ", "not defined in [object object]",
         "parse error on line "),
    ),
    _template(
        "thymeleaf", "Thymeleaf",
        r"\borg\.thymeleaf\.[\w.]{1,80}"
        r"|\bTemplate(?:Processing|Input)Exception\b"
        r"|Exception evaluating SpringEL expression"
        r"|\bCould not parse as expression: ",
        ("org.thymeleaf", "templateprocessingexception", "templateinputexception",
         "evaluating springel", "could not parse as expression"),
    ),
    _template(
        "expression-language", "OGNL/SpEL/EL",
        r"\bognl\.\w{1,40}Exception\b"
        r"|\borg\.springframework\.expression\.[\w.]{1,80}Exception\b"
        r"|\bSpel(?:Evaluation|Parse)Exception\b"
        r"|\b(?:javax|jakarta)\.el\.\w{1,40}Exception\b|\bELException\b"
        r"|\bEL1\d{3}E: ",
        ("ognl.", "org.springframework.expression", "spelevaluationexception",
         "spelparseexception", "javax.el.", "jakarta.el.", "elexception", "el1"),
    ),
    _template(
        "smarty", "Smarty",
        r"\bSmarty(?:Compiler)?Exception\b|\bSmarty error: |\bSmarty_Internal_\w{1,40}"
        r"|\bSyntax error in template " + _Q2 + r"[^\"\n&]{1,160}" + _Q2 + r"\s{1,3}on line \d",
        ("smarty", "syntax error in template"),
    ),
    _template(
        "mako", "Mako",
        r"\bmako\.exceptions\.\w{1,40}|\bmako[\\/]{1,2}(?:runtime|template|lookup|codegen)\.py\b",
        ("mako",),
    ),
    _template(
        "liquid", "Liquid",
        r"\bLiquid(?: syntax)? error(?: \([^)\n]{1,80}\))?: [^\n<]{1,160}|\bLiquid::\w{1,40}Error\b",
        ("liquid",),
    ),
    # -------------------------------------------------------------------- XML
    _rule(
        "xml.parser-error", "xml-error", "XML parser", "XML parser error text observed",
        r"\borg\.xml\.sax\.SAX\w{0,20}Exception\b"
        r"|\bjavax\.xml\.(?:parsers|stream|bind|transform)\.\w{1,60}Exception\b"
        r"|\b(?:XMLStream|JAXB|Unmarshal|DocumentException|XmlPullParser)Exception\b|\borg\.dom4j\.\w{1,40}"
        r"|\bxml\.etree\.ElementTree\.ParseError\b|\blxml\.etree\.XMLSyntaxError\b"
        r"|\bxml\.parsers\.expat\.ExpatError\b|\bExpatError: "
        r"|\bSystem\.Xml\.\w{0,40}XmlException\b"
        r"|\bDOMDocument::load(?:XML|HTML)?\(\)|\bsimplexml_load_(?:string|file)\(\)|\bxml_parse\w{0,20}\(\)"
        r"|\bXML Parsing Error: [^\n<]{1,160}|\bXMLSyntaxError: [^\n<]{1,160}"
        r"|The markup in the document (?:preceding|following) the root element must be well-formed"
        r"|\bContent is not allowed in prolog"
        r"|\bDOCTYPE is disallowed when the feature"
        r"|\bThe entity " + _Q2 + r"[^\"\n&]{1,60}" + _Q2 + r" was referenced, but not declared"
        r"|\bOpening and ending tag mismatch"
        r"|\bStartTag: invalid element name"
        r"|\bEntityRef: expecting " + _Q1 +
        r"|\bPremature end of data in tag"
        r"|\bnot well-formed \(invalid token\)"
        r"|\bREXML::ParseException\b|\bNokogiri::XML::SyntaxError\b"
        r"|\bxmlParse\w{1,30}\b",
        ("org.xml.sax", "javax.xml.", "xmlstreamexception", "jaxbexception", "unmarshalexception",
         "documentexception", "xmlpullparserexception", "org.dom4j", "elementtree.parseerror",
         "xmlsyntaxerror", "expat", "system.xml.", "domdocument::load", "simplexml_load_",
         "xml_parse", "xml parsing error", "must be well-formed", "not allowed in prolog",
         "doctype is disallowed", "was referenced, but not declared", "tag mismatch",
         "invalid element name", "entityref:", "premature end of data", "not well-formed",
         "rexml::", "nokogiri::xml", "xmlparse"),
        confidence=0.75, frameworks=_XML_FRAMEWORKS,
    ),
    # ------------------------------------------------------------------ Paths
    _rule(
        "path.unix-home", "path-disclosure", "Unix", "Unix home directory path observed",
        r"(?<![\w.~:/-])/(?:home|Users|export/home)/[A-Za-z0-9._-]{1,64}"
        r"/(?P<rest>[^\s\"'<>:;,)(\\|]{1,200})",
        ("/home/", "/users/"),
        confidence=0.6, veto_before=_URL_CONTEXT, check=_check_home_path,
    ),
    _rule(
        "path.unix-system", "path-disclosure", "Unix", "Server filesystem path observed",
        r"(?<![\w.~:/-])/(?:var/(?:www|lib|log|run|opt|app|task)|usr/(?:local|share|lib(?:64|exec)?|src)"
        r"|opt|srv|etc)/[^\s\"'<>:;,)(\\|]{3,200}",
        ("/var/", "/usr/", "/opt/", "/srv/", "/etc/"),
        confidence=0.55, veto_before=_URL_CONTEXT,
    ),
    _rule(
        "path.windows", "path-disclosure", "Windows", "Windows filesystem path observed",
        r"(?<![\w\\/])[A-Za-z]:\\{1,2}(?:[^\\/:*?\"<>|\r\n]{1,80}\\{1,2}){1,12}"
        r"[^\\/:*?\"<>|\r\n\s&]{1,80}",
        (":\\",),
        confidence=0.65,
    ),
    # ----------------------------------------------------- Internal addresses
    _rule(
        "net.private-ip", "internal-address", "Network", "Private (RFC 1918) IPv4 address observed",
        r"(?<![\w.])(?P<value>(?:10\." + _OCTET + r"|192\.168|172\.(?:1[6-9]|2\d|3[01]))\."
        + _OCTET + r"\." + _OCTET + r")(?!\w|\.\d)",
        ("10.", "192.168.", "172."),
        confidence=0.6, veto_before=r"\b(?:version|ver|build|release|firmware)\s{0,2}[:=/]?\s{0,2}$",
        before=0, after=18, max_hits=1500,
    ),
    _rule(
        "net.internal-hostname", "internal-address", "Network", "Internal host name observed",
        r"(?<![\w.-])(?P<value>(?:[a-z0-9_][a-z0-9_-]{0,62}\.){1,8}"
        r"(?:internal|local|corp|lan|intranet|localdomain|home\.arpa))(?![\w-]|\.[a-z0-9])",
        (".internal", ".local", ".corp", ".lan", ".intranet", ".home.arpa"),
        confidence=0.55, ignore_case=True, check=_check_internal_host,
        before=260, after=24, max_hits=256,
    ),
    # ------------------------------------------------------------ Debug output
    _rule(
        "debug.graphql-stacktrace", "debug-output", "GraphQL",
        "GraphQL error extensions with stack trace observed",
        r"\"extensions\"\s{0,2}:\s{0,2}\{[\s\S]{0,400}?\"(?:stacktrace|exception|debugMessage)\"\s{0,2}:"
        r"|\"debugMessage\"\s{0,2}:\s{0,2}\""
        r"|\"stacktrace\"\s{0,2}:\s{0,2}\[",
        ("\"extensions\"", "\"debugmessage\"", "\"stacktrace\""),
        confidence=0.8,
        frameworks=_hints(("Apollo Server", r"INTERNAL_SERVER_ERROR|[Aa]pollo"),
                          ("graphql-php", r"debugMessage")),
        hint_span=400,
    ),
    _rule(
        "cloud.aws-arn", "debug-output", "AWS", "AWS resource name (ARN) observed",
        r"\barn:aws(?:-cn|-us-gov|-iso(?:-b)?)?:(?P<service>[a-z0-9-]{1,40}):[a-z0-9-]{0,30}:"
        r"(?P<acct>\d{12}):[^\s\"'<>\\,;)]{1,200}",
        ("arn:aws",),
        confidence=0.85,
    ),
    _rule(
        "cloud.aws-sdk-error", "debug-output", "AWS", "Verbose AWS error output observed",
        r"\bAn error occurred \((?P<code>\w{1,60})\) when calling the \w{1,60} operation[^\n<\"]{0,200}"
        r"|\b(?:com\.amazonaws|software\.amazon\.awssdk)\.[\w.]{1,120}(?:Exception|Error)\b"
        r"|\bStatus Code: \d{3}; Error Code: \w{1,60}; Request ID: [\w-]{8,80}"
        r"|\bis not authorized to perform: [\w:*-]{1,80}"
        r"|\bbotocore\.exceptions\.\w{1,40}"
        r"|\"__type\"\s{0,2}:\s{0,2}\"[\w.#]{1,120}(?:Exception|Error|Fault)\"",
        ("an error occurred (", "com.amazonaws.", "software.amazon.awssdk", "request id: ",
         "is not authorized to perform", "botocore.exceptions", "\"__type\""),
        confidence=0.75,
    ),
    _rule(
        "cloud.aws-request-id", "error-page", "AWS", "AWS request id in error body observed",
        r"<RequestId>[\w/+=-]{8,120}</RequestId>"
        r"|\bx-amzn?-request-?id\"?\s?[:=]\s?\"?[0-9A-Za-z/+=-]{12,120}"
        r"|\(RequestId: [0-9A-Fa-f-]{20,40}\)",
        ("<requestid>", "-request-id", "-requestid", "(requestid: "),
        severity="info", confidence=0.7,
    ),
    _rule(
        "cloud.gcp-error", "debug-output", "GCP", "Verbose GCP error output observed",
        r"\bgoogleapi: Error \d{3}: [^\n<]{1,200}"
        r"|\bgoogle\.api_core\.exceptions\.\w{1,60}"
        r"|\bcom\.google\.(?:api|cloud)\.[\w.]{1,120}Exception\b"
        r"|\"@type\"\s{0,2}:\s{0,2}\"type\.googleapis\.com/google\.rpc\.\w{1,40}\""
        r"|\bprojects/[a-z0-9][a-z0-9-]{4,28}[a-z0-9]/(?:locations|zones|regions|instances|topics"
        r"|subscriptions|secrets|serviceAccounts|buckets|datasets|databases)/[^\s\"'<>\\,;)]{1,160}"
        r"|\b[\w-]{1,60}@[a-z][a-z0-9-]{4,28}\.iam\.gserviceaccount\.com\b"
        r"|\bPermission " + _Q1 + r"?[\w.]{1,80}" + _Q1 + r"? denied on resource"
        r"|\bPERMISSION_DENIED: [^\n<\"]{1,160}",
        ("googleapi: error", "google.api_core.exceptions", "com.google.api", "com.google.cloud",
         "type.googleapis.com", "projects/", "iam.gserviceaccount.com", "denied on resource",
         "permission_denied: "),
        confidence=0.75,
    ),
    # ---------------------------------------------------------------- Versions
    _version("apache", "Apache httpd",
             r"\bApache/(?P<version>\d{1,2}\.\d{1,3}(?:\.\d{1,3})?)(?=[^<\n]{0,160}(?:Server at |</address>))",
             ("apache/",)),
    _version("nginx", "nginx",
             r"<center>(?:nginx|openresty|tengine)/(?P<version>\d{1,2}\.\d{1,3}\.\d{1,3}(?:\.\d{1,3})?)",
             ("<center>nginx/", "<center>openresty/", "<center>tengine/")),
    _version("tomcat", "Tomcat",
             r"\bApache Tomcat/(?P<version>\d{1,2}\.\d{1,3}\.\d{1,3}(?:[.-][A-Za-z0-9]{1,12})?)",
             ("apache tomcat/",)),
    _version("jetty", "Jetty",
             r"\bPowered by Jetty://\s?(?P<version>\d{1,2}\.\d{1,3}\.[\w.]{1,24})",
             ("powered by jetty",)),
    _version("iis", "Microsoft IIS",
             r"(?:\bMicrosoft-IIS/|\bInternet Information Services (?:\(IIS\) )?)(?P<version>\d{1,2}\.\d{1,2})",
             ("microsoft-iis/", "internet information services")),
    _version("aspnet", "ASP.NET",
             r"\bASP\.NET Version:\s?(?P<version>\d\.\d{1,2}\.\d{1,5}(?:\.\d{1,5})?)",
             ("asp.net version:",)),
    _version("dotnet-framework", ".NET Framework",
             r"\bMicrosoft \.NET Framework Version:\s?(?P<version>\d\.\d{1,2}\.\d{1,5}(?:\.\d{1,5})?)",
             (".net framework version:",)),
    _version("php", "PHP",
             r"(?:\bPHP/|\bPHP Version (?:</td><td class=\"v\">)?|\"language_version\"\s?:\s?\")"
             r"(?P<version>\d\.\d{1,2}\.\d{1,3})",
             ("php/", "php version", "language_version")),
    _version("django", "Django",
             r"\bDjango Version:\s{0,3}(?:</th>\s{0,12}<td>)?(?P<version>\d\.\d{1,2}(?:\.\d{1,3})?)",
             ("django version:",)),
    _version("python", "Python",
             r"\bPython Version:\s{0,3}(?:</th>\s{0,12}<td>)?(?P<version>\d\.\d{1,2}\.\d{1,3})",
             ("python version:",)),
    _version("werkzeug", "Werkzeug",
             r"\bWerkzeug/(?P<version>\d\.\d{1,2}(?:\.\d{1,3})?)",
             ("werkzeug/",)),
    _version("laravel", "Laravel",
             r"(?:\bLaravel v|\"framework_version\"\s?:\s?\")(?P<version>\d{1,2}\.\d{1,3}\.\d{1,3})",
             ("laravel v", "framework_version")),
    _version("symfony", "Symfony",
             r"\bSymfony (?:v|Version )?(?P<version>\d\.\d{1,2}\.\d{1,3})\b",
             ("symfony ",)),
    _version("rails", "Ruby on Rails",
             r"\bRails (?:version:?\s{0,3})?(?:</t[dh]>\s{0,12}<td[^>]{0,40}>)?"
             r"(?P<version>\d\.\d{1,2}\.\d{1,3}(?:\.\d{1,3})?)\b",
             ("rails ",)),
    _version("ruby", "Ruby",
             r"\bRuby version:?\s{0,3}(?:</t[dh]>\s{0,12}<td[^>]{0,40}>)?(?:ruby )?"
             r"(?P<version>\d\.\d{1,2}\.\d{1,3})",
             ("ruby version",)),
    _version("nodejs", "Node.js",
             r"\bNode\.js v(?P<version>\d{1,2}\.\d{1,3}\.\d{1,3})\b",
             ("node.js v",)),
    _version("spring-boot", "Spring Boot",
             r":: Spring Boot ::\s{1,24}\(v(?P<version>\d\.\d{1,2}\.\d{1,3}[\w.-]{0,16})\)",
             (":: spring boot ::",)),
    _version("jboss", "JBoss",
             r"\bJBoss(?: ?Web| EAP|AS)?[/-](?P<version>\d{1,2}\.\d{1,3}(?:\.[\w.-]{1,24})?)",
             ("jboss",)),
    _version("glassfish", "GlassFish",
             r"\bGlassFish Server(?: Open Source Edition)?\s{1,3}(?P<version>\d{1,2}(?:\.\d{1,3}){1,3})",
             ("glassfish server",)),
    _version("lighttpd", "lighttpd",
             r"\blighttpd/(?P<version>\d\.\d{1,2}\.\d{1,3})",
             ("lighttpd/",)),
    _version("passenger", "Phusion Passenger",
             r"\bPhusion Passenger(?:\(R\))?(?: Enterprise)? (?P<version>\d{1,2}\.\d{1,2}\.\d{1,3})",
             ("phusion passenger",)),
    _version("openssl", "OpenSSL",
             r"\bOpenSSL/(?P<version>\d\.\d{1,2}\.\d{1,2}[a-z]{0,2})",
             ("openssl/",)),
    _version("postgresql", "PostgreSQL",
             r"\bPostgreSQL (?P<version>\d{1,2}\.\d{1,2}(?:\.\d{1,2})?) on [\w-]{3,60}",
             ("postgresql ",)),
    _version("mssql", "Microsoft SQL Server",
             r"\bMicrosoft SQL Server (?P<version>\d{4}(?: R2)?)\b",
             ("microsoft sql server ",)),
    _version("mariadb", "MariaDB",
             r"\b(?P<version>\d{1,2}\.\d{1,2}\.\d{1,3})-MariaDB\b",
             ("-mariadb",)),
    _version("oracle-db", "Oracle",
             r"\bOracle Database (?P<version>\d{1,2}[cg](?: (?:Enterprise|Standard|Express) Edition)?"
             r" Release [\d.]{3,16})",
             ("oracle database ",)),
)

_RULE_INDEX = {rule.id: index for index, rule in enumerate(RULES)}
if len(_RULE_INDEX) != len(RULES):  # pragma: no cover - guards edits to the table
    raise RuntimeError("duplicate rule id in error_leak.RULES")


# --------------------------------------------------------------------------
# Evidence redaction
# --------------------------------------------------------------------------

def _mask_secret(value: str) -> str:
    return redact(value)


def _mask_user(_value: str) -> str:
    return "[user]"


def _mask_account(value: str) -> str:
    """Partial mask for account / project numbers: only the last four digits stay."""
    return "*" * max(len(value) - 4, 0) + value[-4:] if len(value) > 6 else "*" * len(value)


def _mask_key_block(_value: str) -> str:
    return "[private key redacted]"


_SECRET_KEYWORD = (
    r"(?:passw(?:or)?d|passwd|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key"
    r"|private[_-]?key|credentials?|session[_-]?id|signature)"
)

# Each pattern has exactly one participating *named* group: the span to replace.
# Values are not required to be terminated (closing quote, ``@``): the scanned
# region can end inside a long value, and the visible part must still be masked.
# Patterns deliberately have no left word boundary: masking too much in an
# excerpt is harmless, missing a value glued to the previous token is not.
_REDACTORS: tuple = (
    (re.compile(r"-----BEGIN[^-\n]{0,40}PRIVATE KEY-----(?P<v>[^-]{1,8192})"), _mask_key_block),
    (re.compile(
        r"[a-z][a-z0-9+.-]{1,20}://[^\s:/@\"'<>]{0,256}:"
        r"(?:(?P<v>[^\s@/\"'<>]{1,2048})@|(?P<cut>[^\s@/\"'<>]{24,2048})\Z)", re.I),
     _mask_secret),
    (re.compile(
        r"(?:cookie|authorization|x-api-key|x-auth-token"
        r"|x-amz-security-token)[\"']?\s{0,3}[:=]\s{0,3}[\"']?(?P<v>[^\n\"'<]{1,2048})", re.I),
     _mask_secret),
    (re.compile(r"(?:bearer|basic)\s{1,3}(?=\S{0,80}[0-9=])(?P<v>[A-Za-z0-9._~+/=-]{8,2048})", re.I),
     _mask_secret),
    (re.compile(r"(?P<v>eyJ[A-Za-z0-9_-]{8,2048}\.[A-Za-z0-9_-]{4,2048}(?:\.[A-Za-z0-9_-]{0,1024})?)"),
     _mask_secret),
    (re.compile(r"(?P<v>(?:AKIA|ASIA|AIDA|AROA|AGPA)[0-9A-Z]{16})(?![0-9A-Z])"), _mask_secret),
    (re.compile(
        _SECRET_KEYWORD + r"[\w.\-\[\]\"']{0,24}\s{0,3}</t[dh]>\s{0,3}<t[dh][^>]{0,60}>\s{0,3}"
        r"(?:<pre>)?(?P<cell>[^<\n]{1,2048})", re.I),
     _mask_secret),
    (re.compile(
        _SECRET_KEYWORD + r"[\w.\-\[\]]{0,24}"
        r"(?:\"|'|&quot;|&#0?39;|&#x27;|\\\")?\s{0,3}(?:=>|=|:)\s{0,3}"
        r"(?:\"(?P<dq>[^\"\n]{1,2048})"
        r"|'(?P<sq>[^'\n]{1,2048})"
        r"|\\\"(?P<edq>[^\"\n\\]{1,2048})"
        r"|&quot;(?P<hq>[^&\n]{1,2048})"
        r"|&#(?:0?39|x27);(?P<ha>[^&\n]{1,2048})"
        r"|(?P<bare>[^\s\"'<>&;,\\]{1,2048}))", re.I),
     _mask_secret),
    (re.compile(r"/(?:home|Users|export/home)/(?P<v>[A-Za-z0-9._-]{1,64})"), _mask_user),
    (re.compile(
        r"[A-Za-z]:[\\/]{1,2}(?:Users|Documents and Settings)[\\/]{1,2}"
        r"(?P<v>[^\\/:*?\"<>|\r\n]{1,64})", re.I),
     _mask_user),
    (re.compile(r"arn:aws[\w-]{0,12}:[\w-]{0,40}:[\w-]{0,30}:(?P<v>\d{12}):"), _mask_account),
    (re.compile(r"account[ _-]?(?:id|number)?[\"']?\s{0,2}[:=]?\s{0,2}[\"']?(?P<v>\d{12})\b", re.I),
     _mask_account),
    (re.compile(r"projects/(?P<v>\d{6,14})(?![\w-])"), _mask_account),
)


def _sensitive_spans(text: str, lo: int, hi: int) -> list:
    """Non-overlapping ``(start, end, replacement)`` spans inside ``text[lo:hi]``."""
    found = []
    for regex, mask in _REDACTORS:
        for match in regex.finditer(text, lo, hi):
            name = match.lastgroup
            if name is None:
                continue
            start, end = match.span(name)
            if end > start:
                found.append((start, end, mask(match.group(name))))
    found.sort(key=lambda span: (span[0], -span[1]))
    spans = []
    last_end = -1
    for start, end, replacement in found:
        if start >= last_end:
            spans.append((start, end, replacement))
            last_end = end
    return spans


def _excerpt(text: str, start: int, end: int) -> str:
    """Redacted context for a match: a little before it and the rest of its line.

    Sensitive spans are located on the raw text first and the cut points are
    widened to cover any span they touch, so a cut can never expose half of a
    value that would have been masked.
    """
    size = len(text)
    end = min(end, start + _MAX_SHOWN)
    low = max(0, start - _CTX_BEFORE)
    newline = text.rfind("\n", low, start)
    if newline != -1:
        cut_start = newline + 1
    elif low == 0:
        cut_start = 0
    else:
        # Mid-line cut: begin after whitespace so the excerpt never starts in the
        # middle of a token whose key (``password=``) would be out of view.
        cut_start = start
        for index in range(low, start):
            if text[index].isspace():
                cut_start = index + 1
                break
    high = min(size, end + _CTX_AFTER)
    newline = text.find("\n", end, high)
    cut_end = newline if newline != -1 else high

    spans = _sensitive_spans(
        text, max(0, cut_start - _REDACT_MARGIN), min(size, cut_end + _REDACT_MARGIN)
    )
    parts = []
    position = cut_start
    for span_start, span_end, replacement in spans:
        if span_end <= cut_start or span_start >= cut_end:
            continue
        if span_start > position:
            parts.append(text[position:span_start])
        parts.append(replacement)
        position = max(position, span_end)
    if position < cut_end:
        parts.append(text[position:cut_end])
    return "".join(parts)


# --------------------------------------------------------------------------
# Scanning
# --------------------------------------------------------------------------

@dataclass
class _Hit:
    rule: Rule
    start: int
    end: int
    count: int = 1
    fields: dict = field(default_factory=dict)
    excerpt: str | None = None


_ASCII_LOWER = {code: code + 32 for code in range(ord("A"), ord("Z") + 1)}


def _lowered(text: str) -> str:
    """Lower-case copy with identical offsets (``str.lower`` can change the length)."""
    lowered = text.lower()
    return lowered if len(lowered) == len(text) else text.translate(_ASCII_LOWER)


def _windows(rule: Rule, lowered: str) -> list:
    """Merged ``(start, end)`` windows around the rule's needle positions."""
    positions = []
    for needle in rule.needles:
        position = lowered.find(needle)
        taken = 0
        while position != -1 and taken < rule.max_hits:
            positions.append(position)
            taken += 1
            position = lowered.find(needle, position + len(needle))
    if not positions:
        return []
    positions.sort()
    size = len(lowered)
    merged = []
    for position in positions:
        start = max(0, position - rule.before)
        end = min(size, position + rule.after)
        if merged and start <= merged[-1][1]:
            if end > merged[-1][1]:
                merged[-1][1] = end
        else:
            merged.append([start, end])
    return merged


def _matches(rule: Rule, text: str, lowered: str) -> Iterator[re.Match]:
    examined = 0
    for start, end in _windows(rule, lowered):
        for match in rule.regex.finditer(text, start, end):
            if match.end() == match.start():
                continue
            yield match
            examined += 1
            if examined >= _MAX_MATCHES:
                return


def _group(match: re.Match, name: str) -> str | None:
    """Named group value, or ``None`` when the pattern has no such group."""
    if name not in match.re.groupindex:
        return None
    return match.group(name)


def _dedupe_key(match: re.Match) -> str:
    key = _group(match, "key") or _group(match, "value") or _group(match, "version")
    if key is None:
        key = match.group(0)
    return " ".join(key.split()).lower()


def _marker(match: re.Match) -> str:
    return _group(match, "key") or match.lastgroup or _dedupe_key(match)


def _match_fields(match: re.Match) -> dict:
    """Detail fields copied from named groups (all come from narrow character classes)."""
    fields = {}
    for name in ("code", "version", "value", "service"):
        value = _group(match, name)
        if value:
            fields[name] = clip(value, 80)
    account = _group(match, "acct")
    if account:
        fields["account_id"] = _mask_account(account)
    return fields


def _apply(rule: Rule, text: str, lowered: str, per_rule: int) -> tuple:
    """Run one rule. Returns ``(hits, frameworks, suppressed, markers)``.

    Matches are merged by their normalised text first (repeated stack frames
    become one hit with a count), then by identical excerpt, and at most
    ``per_rule`` hits are returned.
    """
    distinct: dict = {}
    frameworks: set = set()
    markers: set = set()
    overflow = 0
    size = len(text)
    wide_hints = _WIDE_HINT_MATCHES
    for match in _matches(rule, text, lowered):
        start, end = match.span()
        if rule.veto_before is not None and rule.veto_before.search(text[max(0, start - 48):start]):
            continue
        if rule.check is not None and not rule.check(match, text):
            continue
        if rule.frameworks:
            span = rule.hint_span if wide_hints > 0 else 0
            wide_hints -= 1
            context = text[max(0, start - 160):min(size, end + span)]
            for label, pattern in rule.frameworks:
                if label not in frameworks and pattern.search(context):
                    frameworks.add(label)
        if rule.aggregate:
            markers.add(_marker(match))
        key = _dedupe_key(match)
        seen = distinct.get(key)
        if seen is not None:
            seen.count += 1
        elif len(distinct) < _MAX_DISTINCT:
            distinct[key] = _Hit(rule, start, end, fields=_match_fields(match))
        else:
            overflow += 1
    hits = list(distinct.values())
    if rule.aggregate:
        if len(markers) < rule.aggregate or not hits:
            return [], frameworks, 0, markers
        first = hits[0]
        first.count = sum(hit.count for hit in hits)
        first.fields = {}
        return [first], frameworks, 0, markers

    # Two different matches on one short line give the same excerpt; report it once,
    # unless they carry different detail fields (two addresses, two error codes).
    emitted: list = []
    by_excerpt: dict = {}
    suppressed = overflow
    for index, hit in enumerate(hits):
        if len(emitted) >= per_rule or index >= per_rule * 3:
            suppressed += 1
            continue
        hit.excerpt = _excerpt(text, hit.start, hit.end)
        merge_key = (clip(hit.excerpt), tuple(sorted(hit.fields.items())))
        same = by_excerpt.get(merge_key)
        if same is not None:
            same.count += hit.count
            continue
        by_excerpt[merge_key] = hit
        emitted.append(hit)
    return emitted, frameworks, suppressed, markers


def _status_code(status: Any) -> int | None:
    if isinstance(status, bool) or status is None:
        return None
    try:
        code = int(str(status).strip()[:8])
    except (TypeError, ValueError):
        return None
    return code if 100 <= code <= 599 else None


_STATIC_SUFFIXES = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".css", ".map")


def _is_static_asset(content_type: Any, url: Any) -> bool:
    media = str(content_type or "")[:200].lower()
    if "javascript" in media or "ecmascript" in media or media.strip().startswith("text/css"):
        return True
    path = str(url or "")[:4096].split("#", 1)[0].split("?", 1)[0].lower()
    return path.endswith(_STATIC_SUFFIXES)


def _per_rule_limit(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return MAX_SIGNALS_PER_RULE
    return min(max(value, 1), _MAX_DISTINCT)


def scan_errors(
    body: Any,
    *,
    status: Any = None,
    content_type: str = "",
    url: str = "",
    max_per_rule: int = MAX_SIGNALS_PER_RULE,
) -> list[Signal]:
    """Review signals for error text, stack traces and debug output in ``body``.

    ``body`` is an already-captured response body (``str`` or ``bytes``); it is
    cut to ``MAX_INPUT_CHARS`` before anything runs. ``None`` and empty bodies
    give an empty list.

    The content decides. ``status`` only nudges confidence: a 4xx/5xx status
    adds ``0.05`` to a signal that the body already produced, and never creates
    or removes one. ``content_type`` and ``url`` are used only to recognise
    static assets (JavaScript, CSS, source maps), whose signals lose ``0.2``
    confidence because such files hold error strings as literals.

    Each signal carries the technology in ``detail['technology']`` (framework
    hints in ``detail['frameworks']``), the 1-based line in ``location``
    (``"line:N"``) and a clipped, redacted excerpt in ``evidence``. Repeated
    matches of the same text are merged (``detail['occurrences']``) and each
    rule emits at most ``max_per_rule`` signals; ``detail['suppressed']``
    counts further distinct matches that were dropped. ``database-error``
    signals mean "database error text observed": a candidate for manual
    injection testing, never a verdict.

    Output is deterministic: review priority first, then confidence, rule and
    position.
    """
    if body is None:
        return []
    text = bound(body, MAX_INPUT_CHARS)
    if not text or text.isspace():
        return []
    lowered = _lowered(text)
    code = _status_code(status)
    static = _is_static_asset(content_type, url)
    per_rule = _per_rule_limit(max_per_rule)
    delta = (_STATUS_BONUS if code is not None and code >= 400 else 0.0) - (
        _STATIC_PENALTY if static else 0.0
    )

    pending = []
    for rule in RULES:
        hits, frameworks, suppressed, markers = _apply(rule, text, lowered, per_rule)
        for hit in hits:
            pending.append((hit, frameworks, suppressed, markers))
    if not pending:
        return []

    # Line numbers are counted once, walking the matches in body order.
    pending.sort(key=lambda item: (item[0].start, _RULE_INDEX[item[0].rule.id]))
    signals = []
    line = 1
    counted_to = 0
    for hit, frameworks, suppressed, markers in pending:
        line += text.count("\n", counted_to, hit.start)
        counted_to = hit.start
        rule = hit.rule
        detail: dict = {
            "rule": rule.id,
            "category": rule.category,
            "technology": rule.technology,
            "line": line,
            "offset": hit.start,
            "occurrences": hit.count,
        }
        if frameworks:
            detail["frameworks"] = sorted(frameworks)
        detail.update(hit.fields)
        if rule.aggregate:
            detail["markers"] = sorted(markers)[:16]
        if suppressed:
            detail["suppressed"] = suppressed
        if code is not None:
            detail["status"] = code
        if static:
            detail["static_asset"] = True
        if rule.note:
            detail["note"] = rule.note
        signals.append(
            Signal(
                analyzer=ANALYZER,
                kind=f"{ANALYZER}.{rule.id}",
                title=rule.title,
                severity=rule.severity,
                confidence=round(min(max(rule.confidence + delta, 0.05), 0.99), 3),
                evidence=hit.excerpt if hit.excerpt is not None else _excerpt(text, hit.start, hit.end),
                location=f"line:{line}",
                detail=detail,
                references=rule.references,
            )
        )
    signals.sort(
        key=lambda s: (-s.rank, -s.confidence, s.kind, s.detail["line"], s.detail["offset"])
    )
    return signals[:MAX_SIGNALS_TOTAL]


def _signal_parts(item: Any) -> tuple | None:
    """``(analyzer, severity, detail)`` from a Signal or its ``to_dict()`` form."""
    if isinstance(item, Signal):
        analyzer, severity, detail = item.analyzer, item.severity, item.detail
    elif isinstance(item, Mapping):
        analyzer, severity, detail = item.get("analyzer"), item.get("severity"), item.get("detail")
    else:
        return None
    return analyzer, severity, detail if isinstance(detail, Mapping) else {}


def summarize_errors(signals: Iterable[Any]) -> dict:
    """Roll signals from :func:`scan_errors` up into one JSON-serialisable dict.

    Accepts ``Signal`` objects or their ``to_dict()`` form; anything else, and
    signals from other analyzers, are ignored. Keys:

    * ``total`` - number of signals counted
    * ``technologies`` - sorted technologies and framework hints seen
    * ``frameworks`` - sorted framework hints only
    * ``categories`` / ``severities`` - counts per category / review priority
    * ``highest_severity`` - highest review priority seen (``""`` when empty)
    * ``versions`` - version strings per technology
    * ``review_candidates`` - categories present that suggest manual input
      testing (database, template, XML). Candidates, not verdicts.
    """
    technologies: set = set()
    frameworks: set = set()
    categories: dict = {}
    severities: dict = {}
    versions: dict = {}
    total = 0
    if signals is None or isinstance(signals, (str, bytes, Mapping)):
        signals = ()
    for item in signals:
        parts = _signal_parts(item)
        if parts is None or parts[0] != ANALYZER:
            continue
        _, severity, detail = parts
        total += 1
        if isinstance(severity, str) and severity in SEVERITIES:
            severities[severity] = severities.get(severity, 0) + 1
        category = detail.get("category")
        if isinstance(category, str) and category in CATEGORIES:
            categories[category] = categories.get(category, 0) + 1
        technology = detail.get("technology")
        if isinstance(technology, str) and technology:
            technology = clip(technology, 60)
            technologies.add(technology)
            version = detail.get("version")
            if isinstance(version, str) and version:
                versions.setdefault(technology, set()).add(clip(version, 60))
        hints = detail.get("frameworks")
        if isinstance(hints, (list, tuple)):
            for hint in hints[:32]:
                if isinstance(hint, str) and hint:
                    frameworks.add(clip(hint, 60))
    highest = ""
    for name in SEVERITIES:
        if name in severities:
            highest = name
    return {
        "total": total,
        "technologies": sorted(technologies | frameworks),
        "frameworks": sorted(frameworks),
        "categories": {name: categories[name] for name in CATEGORIES if name in categories},
        "severities": {name: severities[name] for name in SEVERITIES if name in severities},
        "highest_severity": highest,
        "versions": {name: sorted(found) for name, found in sorted(versions.items())},
        "review_candidates": [name for name in _CANDIDATE_CATEGORIES if name in categories],
    }
