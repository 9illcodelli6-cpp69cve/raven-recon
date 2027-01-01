"""Exposed files, consoles and backup copies, proven by their content.

``exposure.files`` (host) asks for a short table of well-known paths, most valuable first. A
status code is never a reason to report: every entry has its own content test, the same test must
fail on a random sibling path, and the answer must repeat. Secrets stay where they are: evidence
carries setting *names*, counts and marker strings, never values, and archives, keys, logs and
databases are only recognised by a HEAD and the first few bytes (``Range``).

``exposure.backup_of_page`` (request) looks for editor and backup copies of the requested script
and accepts only server-side source code that the live page does not show.

Requests, worst case: ``exposure.files`` stops at ``MAX_REQUESTS`` (100, plus a verification in
progress) per host, about 87 on a host with nothing exposed and about 58 on one that answers every
path with the same page (only medium and higher entries are tried there); hosts that refuse
everything, move to another origin, or give every path a different page, cost 3.
``exposure.backup_of_page``: 10 per script URL.

A host that answers for ``DECOY_STACKS`` or more products that do not share one origin is a honeypot:
its exposures are replaced by a single informational finding. That is why findings come at the end.

Limits: only the site root is checked, not application sub-folders. A heap dump is not requested in
the safe profile, because on Spring Boot even HEAD makes the server write one (it pauses the
application); its link in the actuator index is reported, and a HEAD is sent only with ``intrusive``.
"""
from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass, replace
from typing import Callable
from urllib.parse import urljoin, urlsplit, urlunsplit

from ...analysis import inspect_body
from ...analyzers.directory_listing import analyze_directory_listing
from ...analyzers.sourcemap import SourceMapError, parse_sourcemap
from ..compare import similarity
from ..http import CREDENTIAL_HEADERS, Req, Resp, StopScan
from ..model import SEVERITIES, Check, CheckInfo
from ..registry import register

MAX_REQUESTS = 100
MAX_BUNDLES = 3
_WINDOW = 200_000            # characters of a body any validator looks at


# ── validators: Resp -> evidence text, (evidence, severity) or None ──────────

def _looks_html(resp: Resp) -> bool:
    """Judged by the body: many servers label every file without a known extension ``text/html``."""
    start = resp.body[:300].lstrip("\ufeff \t\r\n").lower()
    return start.startswith(("<!doctype html", "<html")) or resp.is_html and (not start or start[0] == "<" and start[:2] != "<?")


def _all(*patterns: str, flags=re.M) -> Callable:
    """Every pattern must match. The patterns match fixed markers, so quoting them is safe."""
    compiled = [re.compile(p, flags) for p in patterns]

    def test(resp: Resp):
        found = [c.search(resp.body[:_WINDOW]) for c in compiled]
        return "content has " + " and ".join(repr(m.group(0).strip()[:60]) for m in found) if all(found) else None
    return test


def _json(*keys: str, where: Callable = lambda doc: True) -> Callable:
    """A JSON object with all these top-level keys."""
    def test(resp: Resp):
        try:
            doc = json.loads(resp.body)
        except (ValueError, RecursionError):
            return None
        if isinstance(doc, dict) and all(k in doc for k in keys) and where(doc):
            return "JSON object" + (" with " + ", ".join(keys) if keys else "")
        return None
    return test


_ASSIGN = re.compile(r"(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.]{1,80})[ \t]*=")
_SECRET_NAME = re.compile(r"SECRET|PASS|PWD|TOKEN|PRIVATE|CREDENTIAL|DSN|DATABASE_URL|(?:API|APP|ACCESS|ENC\w*)_?KEY", re.I)


def _names(names) -> str:
    return ", ".join(list(dict.fromkeys(names))[:12])


def _dotenv(resp: Resp):
    lines = [ln.strip() for ln in resp.body[:_WINDOW].splitlines()]
    lines = [ln for ln in lines if ln and ln[0] != "#"]
    names = [m.group(1) for m in map(_ASSIGN.match, lines) if m]
    risky = [n for n in names if _SECRET_NAME.search(n)]
    if len(names) < (1 if risky else 2) or len(names) < 0.6 * len(lines) or not any(re.fullmatch(r"[A-Z][A-Z0-9_]{2,}", n) for n in names):
        return None
    text = f"{len(names)} KEY=VALUE lines; names (values withheld): {_names(risky + names)}"
    return text, "high" if risky else "medium"


def _git_config(resp: Resp):
    if not re.search(r"^[ \t]*\[core\]", resp.body[:4000], re.M) or "repositoryformatversion" not in resp.body[:4000]:
        return None
    creds = re.search(r"^[ \t]*url[ \t]*=[ \t]*https?://[^/\s@]{1,300}@", resp.body[:20_000], re.M)
    return "git configuration with a [core] section" + ("; a remote URL embeds credentials (withheld)" if creds else "")


def _php_config(resp: Resp):
    names = re.findall(r"define\(\s*['\"](DB_\w{2,20}|[A-Z_]{2,20}_(?:KEY|SALT))['\"]", resp.body[:_WINDOW])
    return f"PHP source defining (values withheld): {_names(names)}" if "<?php" in resp.body[:_WINDOW] and names else None


def _compose(resp: Resp):
    b = resp.body[:_WINDOW]
    return "compose file with a services section" if re.search(r"^services:\s*$", b, re.M) and \
        re.search(r"^[ \t]+(?:image|build):", b, re.M) else None


def _hg(resp: Resp):
    lines = resp.body[:2000].split()
    ok = {"revlogv1", "store", "fncache", "dotencode", "generaldelta"} & set(lines)
    return "Mercurial requirements: " + ", ".join(sorted(ok)) if len(ok) > 1 and len(lines) < 30 else None


def _htpasswd(resp: Resp):
    n = len(re.findall(r"^[^:\s]{1,64}:(?:\$(?:apr1|2[aby]|5|6)\$|\{SHA\})\S+$", resp.body[:_WINDOW], re.M))
    return f"{n} user:password-hash line(s) (withheld)" if n else None


def _actuator_env(resp: Resp):
    try:
        doc = json.loads(resp.body)
    except (ValueError, RecursionError):
        return None
    if isinstance(doc, dict) and "activeProfiles" in doc and isinstance(doc.get("propertySources"), list):
        return f"Spring environment with {len(doc['propertySources'])} property sources (values withheld)"
    return None


_RISKY_LINKS = ("heapdump", "env", "configprops", "threaddump", "httptrace", "httpexchanges", "loggers",
                "logfile", "mappings", "jolokia", "gateway", "shutdown", "sessions", "beans")


def _actuator_index(resp: Resp):
    try:
        links = json.loads(resp.body)["_links"]
    except (ValueError, KeyError, TypeError, RecursionError):
        return None
    if not isinstance(links, dict) or "self" not in links:
        return None
    risky = [n for n in _RISKY_LINKS if n in links]
    return ("Spring Actuator index linking " + ", ".join(risky), "medium") if risky \
        else ("Spring Actuator index with default endpoints only", "info")


def _prometheus(resp: Resp):
    n = len(re.findall(r"^# TYPE [A-Za-z_:][\w:]* (?:counter|gauge|histogram|summary|untyped)\s*$", resp.body[:_WINDOW], re.M))
    return f"Prometheus text format, {n} metric families" if n >= 2 else None


def _openapi(resp: Resp):
    b = resp.body[:_WINDOW]
    version = re.search(r"[\"']?(?:swagger|openapi)[\"']?\s*:\s*[\"']?[23]\.\d", b)
    return f"API description ({version.group(0)[:30]!r})" if version and re.search(r"[\"']?paths[\"']?\s*:", resp.body) else None


def _listing(resp: Resp):
    hit = next((s for s in analyze_directory_listing([{"url": "", "status": 200, "headers": resp.headers,
                                                       "body": resp.body[:_WINDOW]}])
                if "server_shape" in s.detail and s.detail["server_shape"] != "generic-listing"), None)
    return f"{hit.detail['surface']}, {hit.detail['entry_count_seen']} entries" if hit else None


def _bucket(resp: Resp):
    m = re.search(r"<(ListBucketResult|EnumerationResults)[\s>]", resp.body[:2000])
    return f"storage listing <{m.group(1)}> with {len(re.findall('<(?:Key|Name)>', resp.body))} names" if m else None


def _magic(*prefixes: bytes) -> Callable:
    # The sender hands bodies over as text, so compare with the same lossy decoding.
    heads = [p.decode("utf-8", "replace") for p in prefixes]

    def test(resp: Resp):
        return "file signature matches" if resp.body.startswith(tuple(heads)) else None
    return test


_ZIP = _magic(b"PK\x03\x04")
_GZ = _magic(b"\x1f\x8b\x08")
_SQL = _all(r"\A(?:-- MySQL dump|-- MariaDB dum|--\s+-- PostgreSQL|-- phpMyAdmin SQ|/\*M?!\d)")
_SQLITE = _magic(b"SQLite format 3\x00")
_KEY = _all(r"\A-----BEGIN (?:OPENSSH |RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY", r"\A-----BEGIN")
_PHPINFO = _all(r"<title>(?:PHP [\w.+-]+ - )?phpinfo\(\)", r"PHP Version", flags=re.I)
_SWP = _magic(b"b0VIM ")


# ── the table ────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Entry:
    path: str
    title: str
    severity: str
    test: Callable
    html: bool = False           # an HTML answer is expected (otherwise it is refused)
    peek: int = 0                # only HEAD plus the first ``peek`` bytes: the file itself is sensitive
    family: str = ""
    cwe: str = "CWE-538"


def _family(name: str, cwe: str, *rows) -> list:
    """Rows are (path, title, severity, test, options). One hit ends the family."""
    return [Entry(r[0], r[1], r[2], r[3], family=name, cwe=cwe, **(r[4] if len(r) > 4 else {})) for r in rows]


_H = {"html": True}


def _peek(n: int = 16) -> dict:
    return {"peek": n}


TABLE = (
    _family("git", "CWE-527",
            ("/.git/config", "Git repository exposed", "high", _git_config),
            ("/.git/HEAD", "Git repository exposed", "high", _all(r"\A(?:ref: refs/\w+/[\w./-]{1,100}|[0-9a-f]{40})\s*\Z", flags=0)))
    + _family("svn", "CWE-527", ("/.svn/wc.db", "Subversion working copy exposed", "high", _SQLITE, _peek()))
    + _family("hg", "CWE-527", ("/.hg/requires", "Mercurial repository exposed", "high", _hg))
    + _family("env", "CWE-538", *((p, "Environment file exposed", "high", _dotenv) for p in (
        "/.env", "/.env.local", "/.env.production", "/.env.bak", "/api/.env")))
    + _family("aws", "CWE-522", ("/.aws/credentials", "AWS credentials file exposed", "critical",
                                 _all(r"^\[[\w -]{1,40}\]", r"^[ \t]*aws_access_key_id(?=\s*=)")))
    + _family("sshkey", "CWE-522",
              ("/.ssh/id_rsa", "Private key exposed", "critical", _KEY, _peek(40)),
              ("/id_rsa", "Private key exposed", "critical", _KEY, _peek(40)))
    + _family("wpconfig", "CWE-530", *((p, "WordPress configuration backup exposed", "high", _php_config) for p in (
        "/wp-config.php~", "/wp-config.php.bak", "/wp-config.php.old")),
        ("/.wp-config.php.swp", "WordPress configuration backup exposed", "high", _SWP, _peek()))
    + _family("config", "CWE-538",
              ("/config/database.yml", "Database configuration exposed", "high", _all(r"^[ \t]*adapter(?=:\s)", r"^[ \t]*database(?=:\s)")),
              ("/.npmrc", "npm configuration with a registry token exposed", "high", _all(r":_auth(?:Token)?(?==\S)")),
              ("/appsettings.json", ".NET settings exposed", "medium", _json("ConnectionStrings")),
              ("/web.config", "IIS configuration exposed", "medium", _all(r"<configuration\b", r"<system\.web(?:Server)?\b")),
              ("/WEB-INF/web.xml", "Java deployment descriptor exposed", "medium", _all(r"<web-app\b", r"<servlet\b|<filter\b|<listener\b")))
    + _family("htpasswd", "CWE-522", ("/.htpasswd", "Password hash file exposed", "high", _htpasswd))
    + _family("archive", "CWE-530",
              ("/{host}.zip", "Backup archive exposed", "high", _ZIP, _peek()),
              ("/{host}.tar.gz", "Backup archive exposed", "high", _GZ, _peek()),
              ("/backup.zip", "Backup archive exposed", "high", _ZIP, _peek()),
              ("/backup.tar.gz", "Backup archive exposed", "high", _GZ, _peek()),
              ("/www.zip", "Backup archive exposed", "high", _ZIP, _peek()))
    + _family("sqldump", "CWE-530", *((p, "Database dump exposed", "high", _SQL, _peek()) for p in (
        "/backup.sql", "/dump.sql", "/db.sql")))
    + _family("applog", "CWE-532",
              ("/storage/logs/laravel.log", "Application log exposed", "medium",
               _all(r"\A\[\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d[^\]]{0,16}\] \w+\.[A-Z]+:", flags=0), _peek(64)),
              ("/wp-content/debug.log", "Application log exposed", "medium",
               _all(r"\A\[\d\d-\w{3}-\d{4} \d\d:\d\d:\d\d [^\]]{1,30}\] PHP ", flags=0), _peek(64)))
    + _family("jenkins", "CWE-306",
              ("/script", "Jenkins script console open without sign-in", "critical",
               _all(r"Script Console", r"println\(Jenkins\.instance\.pluginManager\.plugins\)"), _H),
              ("/api/json", "Jenkins readable without sign-in", "medium", _json("_class", "jobs", "mode")))
    + _family("console", "CWE-489",
              ("/console", "Werkzeug interactive console exposed", "high", _all(r"Interactive Console", r"EVALEX\s*="), _H),
              ("/_ignition/health-check", "Laravel Ignition can run solutions", "high",
               _json("can_execute_commands", where=lambda d: d["can_execute_commands"] is True)),
              ("/h2-console/", "H2 database console exposed", "medium", _all(r"<title>H2 Console</title>"), _H))
    + _family("elastic", "CWE-306", ("/_cluster/health", "Elasticsearch open without sign-in", "high",
                                     _json("cluster_name", "status", "number_of_nodes")))
    + _family("consul", "CWE-306", ("/v1/agent/self", "Consul API open without sign-in", "high", _json("Config", "Member")))
    + _family("registry", "CWE-306", ("/v2/_catalog", "Container registry open without sign-in", "high",
                                      _json("repositories", where=lambda d: isinstance(d["repositories"], list))))
    + _family("traefik", "CWE-306", ("/api/rawdata", "Traefik API exposed", "medium", _json("routers", "services")))
    + _family("actuator-env", "CWE-489", ("/actuator/env", "Spring Actuator environment exposed", "medium", _actuator_env))
    + _family("actuator", "CWE-489",
              ("/actuator", "Spring Actuator index exposed", "medium", _actuator_index),
              ("/actuator/health", "Spring Actuator health endpoint", "info",
               _json("status", where=lambda d: d["status"] in ("UP", "DOWN", "OUT_OF_SERVICE", "UNKNOWN"))))
    + _family("jolokia", "CWE-306", *((p, "Jolokia JMX bridge exposed", "high",
                                       _json("request", "value", where=lambda d: isinstance(d["value"], dict) and "agent" in d["value"]))
                                      for p in ("/jolokia/version", "/actuator/jolokia/version")))
    + _family("metrics", "CWE-497", *((p, "Prometheus metrics exposed", "low", _prometheus) for p in (
        "/metrics", "/actuator/prometheus")))
    + _family("go", "CWE-489",
              ("/debug/pprof/", "Go profiler exposed", "medium", _all(r"Types of profiles available", r"goroutine"), _H),
              ("/debug/vars", "Go runtime variables exposed", "low", _json("cmdline", "memstats")))
    + _family("phpinfo", "CWE-489",
              ("/phpinfo.php", "phpinfo() page exposed", "low", _PHPINFO, _H),
              ("/info.php", "phpinfo() page exposed", "low", _PHPINFO, _H),
              ("/_profiler/phpinfo", "Symfony profiler exposed", "medium", _PHPINFO, _H))
    + _family("laravel", "CWE-489",
              ("/telescope", "Laravel Telescope exposed", "high", _all(r"<title>Telescope\b", r"window\.Telescope\s*="), _H),
              ("/horizon", "Laravel Horizon exposed", "medium", _all(r"<title>Horizon\b", r"window\.Horizon\s*="), _H))
    + _family("rails", "CWE-489", ("/rails/info/properties", "Rails development information exposed", "medium",
                                   _all(r"Rails version", r"Ruby version", r"Middleware"), _H))
    + _family("dotnet", "CWE-489",
              ("/elmah.axd", "ELMAH error log exposed", "medium", _all(r"Error Log for", r"ELMAH"), _H))
    + _family("apache", "CWE-497",
              ("/server-status", "Apache server-status exposed", "medium", _all(r"Apache Server Status for", r"Server uptime"), _H),
              ("/nginx_status", "nginx status page exposed", "low", _all(r"\AActive connections: \d+", r"server accepts handled requests")))
    + _family("listing", "CWE-548", *((p, "Directory listing enabled", "medium", _listing, _H) for p in (
        "/backup/", "/uploads/")))
    + _family("firebase", "CWE-306", ("/.json?shallow=true", "Firebase database readable without sign-in", "high",
                                      _json(where=lambda d: d and "error" not in d)))
    + _family("compose", "CWE-538", ("/docker-compose.yml", "Docker Compose file exposed", "medium", _compose))
    + _family("dockerfile", "CWE-538", ("/Dockerfile", "Dockerfile exposed", "low",
                                        _all(r"^FROM [\w./:@-]{1,120}", r"^(?:RUN|COPY|CMD|ENTRYPOINT|WORKDIR) ")))
    + _family("dsstore", "CWE-538", ("/.DS_Store", ".DS_Store file exposed", "low", _magic(b"\x00\x00\x00\x01Bud1"), _peek()))
    + _family("ci", "CWE-538", ("/.gitlab-ci.yml", "CI pipeline definition exposed", "low",
                                _all(r"^[ \t]+script(?=:)", r"^(?:stages|image|variables|include|default)(?=:)")))
    + _family("manifest", "CWE-538",
              ("/composer.lock", "Dependency lock file exposed", "low", _json("content-hash", "packages")),
              ("/composer.json", "Dependency manifest exposed", "low", _json("require")),
              ("/package.json", "Dependency manifest exposed", "low",
               _json("name", where=lambda d: {"dependencies", "devDependencies", "scripts"} & set(d))))
    + _family("graphql", "CWE-489", *((p, "GraphQL console exposed", "low", _all(
        r"<title>(?:Graph[iQ]QL|GraphQL Playground|Altair)\b|id=[\"']graphiql[\"']|GraphQLPlayground\.init|EmbeddedSandbox",
        flags=re.I), _H) for p in ("/graphiql", "/graphql", "/playground")))
    + _family("crossdomain", "CWE-942",
              ("/crossdomain.xml", "Flash policy trusts every origin", "low", _all(r"<allow-access-from\s[^>]{0,80}domain=[\"']\*[\"']")))
    + _family("openapi", "CWE-200",
              *((p, "API description published", "info", _openapi) for p in (
                  "/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs", "/swagger/v1/swagger.json")),
              ("/swagger-ui/index.html", "Swagger UI published", "info", _all(r"<title>Swagger UI"), _H))
    + _family("kibana", "CWE-200", ("/api/status", "Kibana status published", "info",
                                    _json("name", "version", "status", where=lambda d: isinstance(d["version"], dict) and "build_hash" in d["version"])))
    + _family("grafana", "CWE-200", ("/api/health", "Grafana version published", "info", _json("database", "version", "commit")))
    + _family("oidc", "CWE-200", ("/.well-known/openid-configuration", "OpenID Connect metadata published", "info",
                                  _json("issuer", "jwks_uri")))
)

# Products that each own an origin, by family. A real host runs one or two of them.
DECOY_STACKS = 4
_STACK = {"wpconfig": "PHP", "phpinfo": "PHP", "laravel": "PHP", "actuator": "Java", "actuator-env": "Java", "jolokia": "Java",
          "rails": "Ruby", "dotnet": ".NET", "go": "Go", "jenkins": "Jenkins", "elastic": "Elasticsearch", "consul": "Consul",
          "registry": "container registry", "traefik": "Traefik", "kibana": "Kibana", "grafana": "Grafana"}

# Free checks on pages that are fetched anyway: the home page and the random "not found" pages.
HOME_TESTS = (
    Entry("/", "Storage bucket listing is public", "medium", _bucket, family="bucket", cwe="CWE-548"),
    Entry("/", "Elasticsearch open without sign-in", "high", _json("cluster_name", "tagline"), family="elastic", cwe="CWE-306"),
)
DEBUG_PAGES = (
    ("Django debug mode enabled", _all(r"seeing this error because you have <code>DEBUG = True</code>")),
    ("Rails development error pages enabled", _all(r"<h\d>Routing Error</h\d>|Routing Error", r"Rails\.root:")),
    ("Symfony debug mode enabled", _all(r"<!--[^>]{0,300}NotFoundHttpException|class=\"exception-message-wrapper\"", r"Symfony Exception|NotFoundHttpException")),
    ("Laravel debug mode enabled", _all(r"NotFoundHttpException", r"vendor/laravel/framework")),
    ("Werkzeug debugger enabled", _all(r"Werkzeug Debugger|The debugger caught an exception", r"EVALEX\s*=")),
)

_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES))}
_CREDENTIAL = re.compile(r"auth|token|key|session|csrf|xsrf|cookie", re.I)


def _rand() -> str:
    return "r" + secrets.token_hex(5)


def sibling(path: str, token: str) -> str:
    """``path`` with ``token`` inside its last name, extension kept: a file nobody has."""
    path, q, query = path.partition("?")
    head, slash, name = path.rstrip("/").rpartition("/")
    stem, dot, ext = name.rpartition(".")
    name = f"{stem}{token}.{ext}" if stem else f"{name}{token}"
    return head + slash + name + ("/" if path.endswith("/") else "") + q + query


def _grade(result, entry_severity: str):
    """Validator result -> (evidence, severity) or None."""
    return None if not result else result if isinstance(result, tuple) else (result, entry_severity)


class _Host:
    """One origin under test: request cap, soft-404 knowledge, verification."""

    def __init__(self, ctx, base_url: str):
        self.ctx, self.base, self.sent, self.silent = ctx, base_url.rstrip("/"), 0, 0
        self.host = (urlsplit(base_url).hostname or "").lower()
        # "Open without sign-in" must be true for a stranger: keep programme headers, drop credentials.
        self.headers = tuple((k, v) for k, v in ctx.client.headers
                             if k.lower() not in CREDENTIAL_HEADERS and not _CREDENTIAL.search(k))

    @property
    def spent(self) -> bool:
        return self.sent >= MAX_REQUESTS or self.silent >= 3

    def get(self, path: str, method: str = "GET", headers=()) -> Resp:
        self.sent += 1
        resp = self.ctx.send(Req(self.base + path, method, self.headers + tuple(headers)), identity=False)
        self.silent = self.silent + 1 if not resp.ok or resp.status in (429, 503) else 0
        return resp

    def probe(self, entry: Entry, path: str):
        """(evidence, severity, request, response) when ``path`` passes the entry's test."""
        if not entry.peek:
            accept = (("Accept", "text/html,*/*;q=0.5"),) if entry.html else ()
            resp = self.get(path, headers=accept)
            if resp.status != 200 or (not entry.html and _looks_html(resp)):
                return None
            graded = _grade(entry.test(resp), entry.severity)
            return graded and (*graded, Req(self.base + path, headers=accept), resp)
        head = self.get(path, "HEAD")
        size = head.header("content-length")
        if head.status != 200 or _looks_html(head) or size == "0":
            return None
        # A server that ignores Range would send the whole file, so ask only when that is impossible or tiny.
        if "bytes" not in head.header("accept-ranges").lower() and not (size.isdigit() and int(size) <= 4096):
            return None
        want = (("Range", f"bytes=0-{entry.peek - 1}"),)
        resp = self.get(path, headers=want)
        if resp.status not in (200, 206):
            return None
        graded = _grade(entry.test(resp), entry.severity)
        return graded and (f"{graded[0]} in the first {entry.peek} bytes, size {size or 'unknown'}", graded[1],
                           Req(self.base + path, headers=want), resp)


@register
class ExposedFiles(Check):
    info = CheckInfo(
        id="exposure.files", title="Sensitive file or console exposed", scope="host", severity="medium",
        cwe="CWE-538", tags=("exposure", "misconfiguration"), model="nuclei exposures, feroxbuster",
        remediation="Remove the file from the web root or block the path at the server; put consoles behind "
                    "sign-in or an internal network, and rotate any secret that was reachable.",
        references=("https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/"
                    "02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
                    "https://docs.spring.io/spring-boot/reference/actuator/endpoints.html"))

    def run_host(self, ctx, base_url):
        found = []
        try:
            for finding in self._scan(ctx, base_url):
                found.append(finding)
        except StopScan:                         # hand over what was proven, then stop
            yield from self._credible(found, base_url)
            raise
        yield from self._credible(found, base_url)

    def _credible(self, found, base_url):
        stacks = sorted({_STACK[f.detail["family"]] for f in found if f.detail.get("family") in _STACK})
        if len(stacks) < DECOY_STACKS:
            return found
        return [self.finding(
            url=base_url, title="Host looks like a honeypot", severity="info", confidence="firm", cwe="", remediation="",
            request=found[0].request, response=found[0].response,
            evidence=f"{len(found)} exposures were proven by content, for products that do not share one origin: {', '.join(stacks)}. "
                     "They are listed in the details only.",
            detail={"decoy": [{"url": f.url, "title": f.title} for f in found]})]

    def _scan(self, ctx, base_url):
        host = _Host(ctx, base_url)
        token = _rand()
        plain, dotted = host.get("/" + token), host.get("/." + token)
        home = host.get("/")
        if not (plain.ok and dotted.ok):
            return
        yield from self._pages(host, home, plain, token)
        catch_all = 200 <= plain.status < 300
        if catch_all and similarity(plain.body.replace(token, ""), dotted.body.replace(token, "")) < 0.9 \
                and dotted.status == plain.status:
            return                       # every path is a different page: nothing here can be told apart
        target = plain.header("location")
        if 300 <= plain.status < 400 and token in target and \
                urlsplit(urljoin(host.base + "/", target))[:2] != urlsplit(host.base)[:2]:
            return                       # the whole origin moved (http -> https)
        if {home.status, plain.status, dotted.status} <= {401, 403}:
            return                       # the whole host refuses this client
        dots_denied = dotted.status in (401, 403) and plain.status not in (401, 403)
        firebase = host.host.endswith((".firebaseio.com", ".firebasedatabase.app"))
        done, actuator = set(), ""
        # A verification asks for the one path it is about, or for none where the home page or a script tells.
        only, table = ctx.only_path, TABLE
        if only:
            same = [e for e in TABLE if e.path.partition("?")[0].replace("{host}", host.host) == only]
            table = same if same or only == "/" or only.endswith(".map") else TABLE
        for entry in sorted(table, key=lambda e: _RANK[e.severity]):
            if host.spent:
                break
            # A Firebase database host serves nothing but its database, and no other host has one.
            if entry.family in done or (entry.family == "firebase") != firebase:
                continue
            if dots_denied and entry.path.startswith("/.") and not entry.path.startswith("/.well-known"):
                continue
            if catch_all and _RANK[entry.severity] > _RANK["medium"]:
                continue                 # single-page app: spend only on what matters
            if "{host}" in entry.path and re.fullmatch(r"[\d.]+|.*:.*", host.host):
                continue
            entry = replace(entry, path=entry.path.replace("{host}", host.host))
            # A "not found" page that satisfies the test makes the entry worthless.
            if any(entry.test(r) for r in (plain, dotted)):
                continue
            hit = host.probe(entry, entry.path)
            if not hit:
                continue
            done.add(entry.family)
            finding = self._verify(host, entry, hit)
            if finding:
                yield finding
                if entry.path.startswith("/actuator"):
                    actuator = actuator or entry.path
        if actuator and ctx.allows_risk("intrusive"):
            yield from self._heapdump(host)
        if not catch_all and (not only or only.endswith(".map")):
            yield from self._maps(host, home)

    def _verify(self, host, entry, hit):
        evidence, severity, req, resp = hit
        other = sibling(entry.path, _rand())
        if host.probe(entry, other):
            return None
        again = bool(host.probe(entry, entry.path))
        # Secret-bearing bodies are dropped here so that no later step can store them.
        kept = replace(resp, body="") if entry.severity in ("high", "critical") else resp
        return self.finding(
            url=host.base + entry.path, title=entry.title, severity=severity, cwe=entry.cwe,
            confidence="confirmed" if again else "firm", request=req, response=kept,
            evidence=f"{evidence}. A random sibling path fails the same test" + ("; the answer repeated." if again else "."),
            steps=[req.with_(url=host.base + other)], detail={"family": entry.family, "status": resp.status})

    def _pages(self, host, home, missing, token):
        """Facts visible on the home page and the 404 page, no extra request except a repeat."""
        for title, test in DEBUG_PAGES:
            if test(missing) and not (home.ok and test(home)):
                path = "/" + _rand()
                again = bool(test(host.get(path)))
                yield self.finding(url=host.base + "/", title=title, severity="medium", cwe="CWE-489",
                                   confidence="confirmed" if again else "firm", request=Req(f"{host.base}/{token}"), response=missing,
                                   evidence=f"The error page for an unknown path shows the framework's debug output ({test(missing)}).",
                                   remediation="Turn the framework's debug mode off in production.")
                break
        if home.status != 200:
            return
        for entry in HOME_TESTS:
            graded = _grade(entry.test(home), entry.severity)
            if graded and not entry.test(missing):
                again = bool(entry.test(host.get("/")))
                yield self.finding(url=host.base + "/", title=entry.title, severity=graded[1], cwe=entry.cwe, request=Req(host.base + "/"),
                                   response=home, confidence="confirmed" if again else "firm",
                                   evidence=graded[0] + ". An unknown path does not show it.", detail={"family": entry.family})
        link = home.header("x-debug-token-link")
        if "_profiler" in link:
            again = "_profiler" in host.get("/").header("x-debug-token-link")
            yield self.finding(url=host.base + "/", title="Symfony profiler enabled", severity="medium", cwe="CWE-489",
                               confidence="confirmed" if again else "firm", request=Req(host.base + "/"), response=home,
                               evidence="Responses carry an X-Debug-Token-Link header pointing to /_profiler.")

    def _heapdump(self, host):
        """HEAD makes Spring create a dump, so this runs once and only with 'intrusive'."""
        other = host.get("/actuator/" + _rand(), "HEAD")
        head = host.get("/actuator/heapdump", "HEAD")
        size = head.header("content-length")
        if head.status == 200 and other.status != 200 and head.content_type == "application/octet-stream" \
                and size.isdigit() and int(size) > 100_000:
            yield self.finding(url=host.base + "/actuator/heapdump", title="Spring Actuator heap dump exposed", severity="high",
                               cwe="CWE-489", confidence="firm", request=Req(host.base + "/actuator/heapdump", "HEAD"), response=head,
                               evidence=f"HEAD answers 200 application/octet-stream with {size} bytes; an unknown actuator name does not. "
                                        "The dump was not downloaded.")

    def _maps(self, host, home):
        """``<bundle>.map`` for the first scripts of the home page on the same origin."""
        if not (home.ok and home.status == 200 and home.is_html):
            return
        scripts = inspect_body(home.body[:_WINDOW].encode("utf-8", "replace"), {"content-type": "text/html"}, host.base + "/")["scripts"]
        own = [u for u in scripts if u.startswith(host.base + "/") and urlsplit(u).path.endswith((".js", ".mjs"))]
        for url in own[:MAX_BUNDLES]:
            path = urlsplit(url).path + ".map"
            entry = Entry(path, "JavaScript source map published", "low", _source_map, family="sourcemap", cwe="CWE-540")
            if host.spent:
                return
            hit = host.probe(entry, path)
            finding = hit and self._verify(host, entry, hit)
            if finding:
                yield finding
                return


def _source_map(resp: Resp):
    head = resp.body[:_WINDOW]
    if not re.match(r"(?:\)\]\}'?[^\n]{0,10}\n)?\s*\{", head) or not re.search(r'"version"\s*:\s*3\b', resp.body) \
            or not re.search(r'"(?:mappings|sections)"\s*:', resp.body):
        return None
    try:
        parsed = parse_sourcemap(resp.body)
    except SourceMapError:
        # Larger than the sender's body limit: the markers still identify it.
        return "source map (cut at the body limit)" if len(resp.body) > 500_000 else None
    full = sum(1 for c in parsed.sources_content if c)
    return f"source map with {len(parsed.sources)} sources, {full} with original source text"


# ── backup copies of a script ────────────────────────────────────────────────

_SCRIPT = re.compile(r"\.(?:php\d?|phtml|inc|jspx?|aspx?|ashx|asmx|cfm|cgi|pl|py|rb)$", re.I)
_SOURCE = re.compile(
    r"<\?php\b|<\?=|<%@\s*(?:page|include|taglib|webhandler|webservice|language)\b|<jsp:\w+|<cf(?:set|query|component)\b|"
    r"\A#![^\n]{0,60}\b(?:perl|python|ruby|sh|php)|\Ab0VIM ", re.I)


def backup_names(path: str) -> list:
    """Names editors and administrators leave next to ``path``."""
    head, slash, name = path.rpartition("/")
    return [f"{path}~", f"{path}.bak", f"{head}{slash}.{name}.swp", f"{path}.old", f"{path}.orig", f"{path}.save"]


@register
class BackupOfPage(Check):
    info = CheckInfo(
        id="exposure.backup_of_page", title="Backup copy of a server-side script exposes its source", scope="request",
        severity="high", cwe="CWE-530", tags=("exposure",), model="nuclei, ffuf backup wordlists",
        remediation="Delete editor and backup copies from the web root and deny these suffixes in the server configuration.",
        references=ExposedFiles.info.references[:1])

    def run_request(self, ctx, req, baseline):
        u = urlsplit(req.url)
        if req.method != "GET" or not 200 <= baseline.status < 400 or not _SCRIPT.search(u.path):
            return
        shown = {m.group(0).lower() for m in _SOURCE.finditer(baseline.body[:_WINDOW])}

        def source(path):
            probe = Req(urlunsplit((u.scheme, u.netloc, path, "", "")),
                        headers=req.with_header("Range", "bytes=0-2047").headers)
            resp = ctx.send(probe)
            m = _SOURCE.search(resp.body[:4096]) if resp.status in (200, 206) else None
            return probe, resp, m.group(0).strip() if m and m.group(0).lower() not in shown else ""

        for path in backup_names(u.path):
            probe, resp, marker = source(path)
            if not marker:
                continue
            control, _, same = source(sibling(path, _rand()))
            if same:
                return                   # the server shows source-like text for any name
            again = source(path)[2] == marker
            yield self.finding(
                url=probe.url, request=probe, response=replace(resp, body=""), confidence="confirmed" if again else "firm",
                evidence=f"{path} returns server-side source: marker {marker!r} is present, absent from the live page and from a "
                         "random sibling name. Only the first 2 KB were requested and the code is not stored.",
                steps=[req, control], detail={"marker": marker, "status": resp.status})
            return
