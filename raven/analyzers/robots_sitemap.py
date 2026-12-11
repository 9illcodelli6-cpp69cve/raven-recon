"""Offline parsing of well-known discovery files RAVEN has already fetched.

Purpose
-------
Turn the content of public discovery files into an inventory a researcher can
review: ``robots.txt`` (RFC 9309), sitemaps (``urlset``, ``sitemapindex`` and
plain-text lists, optionally gzip-compressed), ``security.txt`` (RFC 9116),
``.well-known/openid-configuration`` and ``oauth-authorization-server``
(endpoint inventory only), ``apple-app-site-association`` and ``assetlinks.json``
(deep-link and app-association inventory), ``crossdomain.xml`` and
``clientaccesspolicy.xml`` (legacy cross-domain policies) and ``humans.txt``
(names only, low value). ``ads.txt`` is ignored on purpose.

robots.txt and leads
--------------------
robots.txt expresses the site owner's crawling wishes; RAVEN's crawler honours
it (``Robots.is_allowed`` and ``Robots.crawl_delay`` exist for that). A path
listed under ``Disallow`` is therefore *not* something to crawl automatically.
It is surfaced as a :class:`Lead` for manual, in-scope review within program
rules, and the same note is repeated in every lead's ``detail``. Wildcard
patterns are kept as patterns and never expanded into guessed URLs.

Limits
------
* **Offline and pure.** Nothing here opens a socket, resolves a name, reads or
  writes a file or spawns a process. Only the content passed in is transformed;
  nested sitemaps and linked documents are listed, never fetched.
* **Hostile input.** Every text is size-bounded before it is scanned. XML is read
  with expat and any DOCTYPE or ENTITY declaration is refused
  (:class:`UnsafeXmlError`); the single exception is the fixed, well-known
  ``cross-domain-policy`` DOCTYPE line of crossdomain.xml, which is removed by
  exact shape before parsing. Gzip sitemaps are decompressed with an output cap.
* **Signals are review priorities, not verdicts.** A permissive legacy policy or
  an expired security.txt is reported as an observation for a human to verify.
* **Redaction.** Leads, signals and every ``to_dict()`` drop URL userinfo, mask
  the value of credential-like query parameters and mask a few well-known token
  shapes. Parsed model attributes (for example ``SitemapUrl.loc``) keep the value
  as fetched so the scoped crawler can use it. The token shapes are a short list,
  not a secret scanner: an unlabelled random token inside a path is not detected.
* The ``Expires`` check of security.txt depends on the clock unless ``now`` is
  passed. OpenPGP signatures are detected, never verified.
* User-agent matching accepts a product token (RFC 9309) or a full User-Agent
  string, which is matched word by word; pass the product token for exact
  RFC behaviour.

Documented exceptions: :class:`DiscoveryError` (a ``ValueError``) for unusable
JSON or an unknown well-known kind, :class:`UnsafeXmlError` for refused XML, and
``ValueError`` for a ``base_url`` that is not an absolute HTTP(S) URL.
"""
from __future__ import annotations

import json
import re
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Optional
from urllib.parse import quote, urljoin, urlsplit, urlunsplit
from xml.parsers import expat

from raven.analyzers.base import MAX_INPUT_CHARS, Signal, bound, clip, redact, sort_signals
from raven.scope import canonical_url

__all__ = [
    "DiscoveryError",
    "UnsafeXmlError",
    "Lead",
    "RobotsRule",
    "RobotsGroup",
    "Robots",
    "SitemapUrl",
    "SitemapRef",
    "Sitemap",
    "SecurityTxt",
    "DiscoveryReport",
    "HONOUR_NOTE",
    "LEAD_CATEGORIES",
    "classify_path",
    "parse_robots",
    "robots_leads",
    "parse_sitemap",
    "parse_security_txt",
    "analyze_security_txt",
    "parse_well_known_json",
    "analyze_crossdomain",
    "parse_humans_txt",
    "analyze_discovery",
]

ANALYZER = "discovery"

HONOUR_NOTE = (
    "robots.txt expresses the site owner's crawling wishes; RAVEN's crawler honours it. "
    "Leads are for manual, in-scope review within program rules, not crawl targets."
)

# Hard ceilings. RFC 9309 asks parsers to accept at least 500 KiB of robots.txt;
# the sitemap protocol caps a file at 50 MiB uncompressed and 50,000 URLs.
MAX_ROBOTS_CHARS = min(1_000_000, MAX_INPUT_CHARS)
MAX_LINE_CHARS = 4096
MAX_PATTERN_CHARS = 2048
MAX_ROBOTS_RULES = 100_000
MAX_UNKNOWN_LINES = 200
MAX_ROBOTS_SITEMAPS = 1000
MAX_PATH_CHARS = 8192
MAX_URL_CHARS = 8192
MAX_LEADS = 5000
MAX_SITEMAP_BYTES = 50 * 1024 * 1024
MAX_SITEMAP_URLS = 50_000
MAX_SITEMAP_REFS = 50_000
MAX_SITEMAP_LEADS = 2000
MAX_XML_ELEMENTS = 2_000_000
MAX_XML_DEPTH = 64
MAX_FIELD_CHARS = 4096
MAX_EXTENSION_URLS = 1000
MAX_SECURITY_TXT_CHARS = 100_000
MAX_FIELD_VALUES = 50
MAX_JSON_CHARS = 1_000_000
MAX_JSON_ITEMS = 2000
MAX_POLICY_CHARS = 200_000
MAX_POLICY_ENTRIES = 500
MAX_HUMANS_CHARS = 100_000
MAX_HUMANS_NAMES = 100
MAX_FILES = 200
MAX_LISTED = 50

_REF_ROBOTS = "https://www.rfc-editor.org/rfc/rfc9309"
_REF_SECURITY_TXT = "https://www.rfc-editor.org/rfc/rfc9116"
_REF_SITEMAPS = "https://www.sitemaps.org/protocol.html"
_REF_OAUTH_METADATA = "https://www.rfc-editor.org/rfc/rfc8414"
_REF_CROSSDOMAIN = (
    "https://www.adobe.com/devnet-docs/acrobatetk/tools/AppSec/CrossDomain_PolicyFile_Specification.pdf"
)


class DiscoveryError(ValueError):
    """The supplied content is not a usable document of the expected kind."""


class UnsafeXmlError(DiscoveryError):
    """The XML carries a DOCTYPE or ENTITY declaration and was refused unparsed."""


# --------------------------------------------------------------------------
# Shared helpers: decoding, redaction, URLs
# --------------------------------------------------------------------------

def _decode(data: Any, limit: int) -> str:
    """Bounded text from str/bytes input; a leading BOM is dropped."""
    if data is None:
        return ""
    if isinstance(data, (bytes, bytearray)):
        raw = bytes(data[: limit * 2 + 4])
        if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
            text = raw.decode("utf-16", "replace")[:limit]
        else:
            text = bound(raw, limit)
    else:
        text = bound(data, limit)
    return text[1:] if text[:1] == "\ufeff" else text


def _size(data: Any) -> int:
    return len(data) if isinstance(data, (str, bytes, bytearray)) else 0


# Prefixes of well-known credential formats, assembled from pieces so the source
# never contains a contiguous credential-shaped literal.
_TOKEN_PREFIXES = (
    ("AK" + "IA", 20),
    ("AS" + "IA", 20),
    ("sk_" + "live_", 20),
    ("sk_" + "test_", 20),
    ("rk_" + "live_", 20),
    ("gh" + "p_", 30),
    ("gh" + "o_", 30),
    ("gh" + "s_", 30),
    ("github_" + "pat_", 30),
    ("glpat" + "-", 20),
    ("xox" + "b-", 20),
    ("xox" + "p-", 20),
    ("xox" + "a-", 20),
    ("AI" + "za", 35),
)
# One linear pass over candidate runs; each run is then tested by prefix only.
_TOKEN_RUN = re.compile(r"[A-Za-z0-9_.\-]{16,}")

# name=value pairs. The lookbehind lets a match start only at the beginning of a
# name run, so a long run without "=" is tried once instead of at every offset.
_PAIR = re.compile(r"(?<![A-Za-z0-9_\-])([A-Za-z0-9_\-]{1,64})=([^&\s\"'<>#;,]{1,512})")

_SENSITIVE_PARAM_SUFFIXES = (
    "token", "secret", "password", "passwd", "pwd", "pass", "apikey", "api_key",
    "api-key", "signature", "sig", "sessionid", "session", "sid", "jwt", "auth",
    "credential", "credentials", "key",
)


def _looks_like_token(run: str) -> bool:
    if run.startswith("eyJ") and run.count(".") >= 2:
        return True
    return any(run.startswith(prefix) and len(run) >= size for prefix, size in _TOKEN_PREFIXES)


def _sensitive_param(name: str) -> bool:
    return name.lower().endswith(_SENSITIVE_PARAM_SUFFIXES)


def _pair_repl(match) -> str:
    name, value = match.group(1), match.group(2)
    if set(value) == {"*"} or not _sensitive_param(name):
        return match.group(0)
    return f"{name}={redact(value)}"


def _scrub(text: Any) -> str:
    """Mask credential-like ``name=value`` pairs and well-known token shapes in ``text``."""
    text = str(text)
    if "=" in text:
        text = _PAIR.sub(_pair_repl, text)
    if len(text) < 16:
        return text
    return _TOKEN_RUN.sub(
        lambda m: redact(m.group(0)) if _looks_like_token(m.group(0)) else m.group(0), text
    )


def _show(text: Any, limit: int = 300) -> str:
    """Scrubbed, single-line, bounded text for evidence and detail fields."""
    return clip(_scrub(str(text)[: limit * 8]), limit)


def _split_url(url: str):
    try:
        return urlsplit(url)
    except ValueError:
        return None


def _safe_url(url: Any) -> str:
    """Display form of a URL: no userinfo, no fragment, credential-like values masked."""
    text = str(url)[:MAX_URL_CHARS]
    parts = _split_url(text)
    if parts is None:
        return _scrub(text)
    netloc = parts.netloc.rsplit("@", 1)[-1]
    return _scrub(urlunsplit((parts.scheme, netloc, parts.path, parts.query, "")))


def _without_userinfo(url: str) -> str:
    parts = _split_url(url)
    if parts is None or "@" not in parts.netloc:
        return url
    return urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path, parts.query, ""))


def _url_has_secret(url: str) -> bool:
    if "@" not in url and "=" not in url and len(url) < 24:
        return False
    parts = _split_url(url)
    if parts is None:
        return False
    return "@" in parts.netloc or _scrub(url) != url


def _is_http_url(url: str) -> bool:
    if len(url) > MAX_URL_CHARS or url[:7].lower() not in ("http://", "https:/"):
        return False
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url):
        return False
    parts = _split_url(url)
    return bool(parts is not None and parts.scheme.lower() in ("http", "https") and parts.netloc)


def _host_of(url: str) -> str:
    parts = _split_url(url)
    try:
        return (parts.hostname or "").lower() if parts is not None else ""
    except ValueError:
        return ""


def _origin(base_url: Any) -> str:
    """``scheme://authority`` of an absolute HTTP(S) URL; ``ValueError`` otherwise."""
    if not isinstance(base_url, str):
        raise ValueError("base_url must be an absolute HTTP(S) URL")
    parts = urlsplit(canonical_url(base_url))
    return f"{parts.scheme}://{parts.netloc}"


def _dedupe(values: Iterable[str], limit: int = 10**9) -> list[str]:
    seen: dict[str, None] = {}
    for value in values:
        if value not in seen:
            if len(seen) >= limit:
                break
            seen[value] = None
    return list(seen)


def _signal(kind: str, title: str, severity: str = "info", confidence: float = 0.8, *,
            evidence: Any = "", location: str = "", detail: Optional[dict] = None,
            references: tuple = ()) -> Signal:
    return Signal(
        analyzer=ANALYZER,
        kind=f"discovery.{kind}",
        title=clip(title, 200),
        severity=severity,
        confidence=confidence,
        evidence=_show(evidence),
        location=clip(location, 200),
        detail=detail or {},
        references=references,
    )


# --------------------------------------------------------------------------
# Leads
# --------------------------------------------------------------------------

LEAD_CATEGORIES = (
    "backup", "admin", "internal", "staging", "auth", "api", "user-data", "search",
)

_PRIORITY = {
    "backup": "medium", "admin": "medium", "internal": "medium",
    "staging": "low", "auth": "low", "api": "low", "user-data": "low",
}
_PRIORITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}

# Checked in order; the first category with a matching path word wins.
_CATEGORY_WORDS = (
    ("backup", frozenset({
        "backup", "backups", "bak", "bkp", "dump", "dumps", "old", "archive", "archives",
        "snapshot", "snapshots", "export", "exports", "sql", "db", "database", "databases",
        "mysqldump",
    })),
    ("admin", frozenset({
        "manage", "manager", "management", "console", "dashboard", "cpanel", "backoffice",
        "backend", "panel", "controlpanel", "phpmyadmin", "adminer", "moderator",
        "moderation", "superuser", "sysadmin", "webadmin", "cms", "staff",
    })),
    ("internal", frozenset({
        "internal", "private", "intranet", "corp", "debug", "actuator", "metrics", "phpinfo",
        "config", "configs", "conf", "configuration", "settings", "cgi", "tmp", "temp",
        "logs", "log", "trace", "monitoring", "monitor", "jenkins", "git", "svn", "hg",
        "env", "secret", "secrets", "hidden", "health", "healthz", "status", "includes",
        "system", "cron", "grafana", "kibana", "prometheus", "nagios",
    })),
    ("staging", frozenset({
        "staging", "stage", "stg", "dev", "devel", "development", "test", "tests", "testing",
        "qa", "uat", "beta", "alpha", "sandbox", "preprod", "preproduction", "demo",
        "preview", "canary", "experimental", "lab", "labs",
    })),
    ("auth", frozenset({
        "login", "logout", "signin", "signout", "signup", "register", "registration", "auth",
        "authenticate", "authentication", "authorize", "oauth", "oauth2", "sso", "saml",
        "openid", "oidc", "password", "passwd", "reset", "forgot", "recover", "recovery",
        "token", "tokens", "session", "sessions", "2fa", "mfa", "otp", "verify",
        "verification", "activate", "activation", "invite",
    })),
    ("api", frozenset({
        "api", "apis", "graphql", "graphiql", "rest", "rpc", "jsonrpc", "xmlrpc", "soap",
        "wsdl", "swagger", "openapi", "webhook", "webhooks", "ajax", "v1", "v2", "v3",
        "ws", "websocket", "grpc", "endpoint", "endpoints",
    })),
    ("user-data", frozenset({
        "user", "users", "account", "accounts", "profile", "profiles", "member", "members",
        "customer", "customers", "client", "clients", "order", "orders", "invoice",
        "invoices", "cart", "basket", "checkout", "payment", "payments", "billing",
        "upload", "uploads", "download", "downloads", "files", "documents", "messages",
        "message", "inbox", "my", "me", "wishlist", "address", "addresses", "subscription",
        "subscriptions", "ticket", "tickets", "attachment", "attachments",
    })),
    ("search", frozenset({
        "search", "find", "query", "results", "lookup", "filter", "autocomplete", "suggest",
    })),
)
_SEARCH_PARAMS = frozenset({"q", "s", "query", "search", "keyword", "keywords", "term"})
_BACKUP_SUFFIXES = (
    ".bak", ".old", ".orig", ".sql", ".zip", ".tar", ".tgz", ".7z", ".rar", ".dump",
    ".backup", ".save", ".swp", ".tar.gz", ".tar.bz2", ".sql.gz", "~",
)
_WORD = re.compile(r"[a-z0-9]+")


def classify_path(path: Any) -> str:
    """Review category for a URL path or robots pattern.

    One of :data:`LEAD_CATEGORIES`, or ``"other"``. The match is on whole path
    words (``/badminton`` is not ``admin``), so it is a sorting aid and nothing
    more.
    """
    text = str(path)[:MAX_PATTERN_CHARS].lower()
    route, _, query = text.partition("?")
    if route.rstrip("*$").endswith(_BACKUP_SUFFIXES):
        return "backup"
    words = set(_WORD.findall(route))
    admin_like = any(word.startswith("admin") for word in words)
    for category, vocabulary in _CATEGORY_WORDS:
        if not words.isdisjoint(vocabulary) or (admin_like and category == "admin"):
            return category
    if query:
        names = {piece.partition("=")[0] for piece in query.split("&")}
        if not names.isdisjoint(_SEARCH_PARAMS):
            return "search"
    return "other"


@dataclass(frozen=True)
class Lead:
    """One location worth a manual look. Never a finding and never a crawl order."""

    source: str                 # file kind the lead came from, e.g. "robots.txt"
    category: str               # LEAD_CATEGORIES, "sitemap", "deep-link", "app-association", "other"
    url: str                    # redacted absolute URL; for a pattern, origin + pattern (not fetchable as-is)
    path: str = ""              # path or pattern as written in the source
    is_pattern: bool = False    # wildcard / anchored pattern, kept unexpanded
    priority: str = "info"      # review priority: info | low | medium
    line: int = 0               # source line, when the format has lines
    detail: dict = field(default_factory=dict)

    @property
    def rank(self) -> int:
        return _PRIORITY_RANK.get(self.priority, 0)

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "category": self.category,
            "url": self.url,
            "path": self.path,
            "is_pattern": self.is_pattern,
            "priority": self.priority,
            "line": self.line,
            "detail": dict(self.detail),
        }


def _lead_key(lead: Lead):
    return (-lead.rank, lead.category, lead.url, lead.source, lead.line)


def _make_lead(source: str, raw_url: str, category: str, *, path: str = "",
               is_pattern: bool = False, line: int = 0, detail: Optional[dict] = None,
               scope_url: str = "") -> tuple[Lead, str]:
    """A lead plus the URL its scope decision is made on (never stored).

    The scope URL keeps the query as fetched, so masking a value cannot change
    the decision; only userinfo is dropped, exactly as in the URL that is shown.
    """
    lead = Lead(
        source=source,
        category=category,
        url=_safe_url(raw_url),
        path=_show(path, 400),
        is_pattern=is_pattern,
        priority=_PRIORITY.get(category, "info"),
        line=line,
        detail=detail or {},
    )
    return lead, (scope_url or _without_userinfo(raw_url))


# --------------------------------------------------------------------------
# robots.txt (RFC 9309)
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class RobotsRule:
    allow: bool
    pattern: str        # percent-normalised; "" (an empty Disallow) matches nothing
    line: int = 0

    def to_dict(self) -> dict:
        return {"allow": self.allow, "pattern": _show(self.pattern, 400), "line": self.line}


@dataclass
class RobotsGroup:
    user_agents: list = field(default_factory=list)   # lower-case product tokens, "*" for any
    rules: list = field(default_factory=list)         # list[RobotsRule], file order
    crawl_delay: Optional[float] = None

    def to_dict(self) -> dict:
        return {
            "user_agents": list(self.user_agents),
            "rules": [rule.to_dict() for rule in self.rules],
            "crawl_delay": self.crawl_delay,
        }


_UA_WORD = re.compile(r"[a-z0-9_\-]+")
_AGENT_TOKEN = re.compile(r"[a-z0-9_\-]{1,128}")
_PCT = re.compile(r"%([0-9A-Fa-f]{2})")
_NON_URL_CHARS = re.compile(r"[^\x21-\x7e]+")
_PARTIAL_PCT_TAIL = re.compile(r"%[0-9A-Fa-f]?\Z")
_ABS_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]{0,15}://")
_UNRESERVED = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
_PATH_SAFE = "/%:@!$&'()*+,;=-._~?[]"


def _pct_repl(match) -> str:
    char = chr(int(match.group(1), 16))
    return char if char in _UNRESERVED else "%" + match.group(1).upper()


def _normalize_path(value: str) -> str:
    """RFC 9309 section 2.2.2 comparison form: unreserved octets decoded, the rest encoded."""
    if "%" in value:
        value = _PCT.sub(_pct_repl, value)
    if not value.isascii() or " " in value or not value.isprintable():
        value = _NON_URL_CHARS.sub(
            lambda m: quote(m.group(0).encode("utf-8", "replace"), safe=""), value
        )
    return value


def _pattern_matches(pattern: str, path: str) -> bool:
    """``*`` matches any run of characters; a trailing ``$`` anchors the end."""
    anchored = pattern.endswith("$")
    if anchored:
        pattern = pattern[:-1]
    parts = pattern.split("*")
    if not path.startswith(parts[0]):
        return False
    position = len(parts[0])
    if len(parts) == 1:
        return position == len(path) if anchored else True
    for part in parts[1:-1]:
        found = path.find(part, position)
        if found < 0:
            return False
        position = found + len(part)
    last = parts[-1]
    if anchored:
        return len(path) - len(last) >= position and path.endswith(last)
    return path.find(last, position) >= 0


def _agent_token(value: str) -> str:
    value = value.strip().lower()
    if value.startswith("*"):
        return "*"
    match = _AGENT_TOKEN.match(value)
    return match.group(0) if match else value[:128]


def _request_path(path: Any) -> str:
    text = str(path)[:MAX_PATH_CHARS].strip()
    if _ABS_URL.match(text):
        parts = _split_url(text)
        if parts is not None:
            text = parts.path + ("?" + parts.query if parts.query else "")
    text = text.split("#", 1)[0]
    if not text.startswith("/"):
        text = "/" + text
    return _normalize_path(text)


@dataclass
class Robots:
    """Parsed robots.txt. ``is_allowed`` is what a polite crawler consults."""

    groups: list = field(default_factory=list)      # list[RobotsGroup]
    sitemaps: list = field(default_factory=list)    # as written, de-duplicated
    host: str = ""                                  # non-standard Host directive
    unknown: list = field(default_factory=list)     # (line number, text) of lines not understood
    unknown_count: int = 0
    rule_count: int = 0
    truncated: bool = False
    looks_like_html: bool = False

    def rules_for(self, user_agent: Any) -> list:
        """Rules of every group naming this agent, else of the ``*`` groups (RFC 9309 2.2.1)."""
        return [rule for group in self._groups_for(user_agent) for rule in group.rules]

    def _groups_for(self, user_agent: Any) -> list:
        agent = str(user_agent or "")[:512].strip().lower()
        words = set(_UA_WORD.findall(agent))
        words.add(agent)
        words.discard("*")
        words.discard("")
        specific = [
            group for group in self.groups
            if any(token != "*" and token in words for token in group.user_agents)
        ]
        if specific:
            return specific
        return [group for group in self.groups if "*" in group.user_agents]

    def is_allowed(self, user_agent: Any, path: Any) -> bool:
        """Longest-match decision with ``*`` and ``$`` (RFC 9309 2.2.2).

        ``path`` may be a path (with query) or an absolute URL. The most specific
        (longest) matching pattern wins and ``Allow`` wins a tie. ``/robots.txt``
        is always allowed, and so is everything when no group applies.
        """
        target = _request_path(path)
        if target.split("?", 1)[0] == "/robots.txt":
            return True
        best_length = -1
        allowed = True
        for rule in self.rules_for(user_agent):
            pattern = rule.pattern
            if not pattern or len(pattern) < best_length:
                continue
            if len(pattern) == best_length and (allowed or not rule.allow):
                continue
            if _pattern_matches(pattern, target):
                best_length = len(pattern)
                allowed = rule.allow
        return allowed

    def crawl_delay(self, user_agent: Any) -> Optional[float]:
        """Requested delay in seconds for this agent (the largest one if several apply)."""
        delays = [
            group.crawl_delay for group in self._groups_for(user_agent)
            if group.crawl_delay is not None
        ]
        return max(delays) if delays else None

    def to_dict(self) -> dict:
        return {
            "groups": [group.to_dict() for group in self.groups],
            "sitemaps": [_safe_url(url) for url in self.sitemaps],
            "host": _show(self.host),
            "unknown": [{"line": line, "text": _show(text)} for line, text in self.unknown],
            "unknown_count": self.unknown_count,
            "rule_count": self.rule_count,
            "truncated": self.truncated,
            "looks_like_html": self.looks_like_html,
        }


_ROBOTS_KEYS = {
    "user-agent": "user-agent", "useragent": "user-agent", "user agent": "user-agent",
    "allow": "allow",
    "disallow": "disallow", "dissallow": "disallow", "disalow": "disallow",
    "dissalow": "disallow", "diasllow": "disallow", "disallaw": "disallow",
    "sitemap": "sitemap", "site-map": "sitemap",
    "crawl-delay": "crawl-delay", "crawldelay": "crawl-delay", "crawl delay": "crawl-delay",
    "host": "host",
}


def _looks_like_html(text: str) -> bool:
    head = text[:1024].lstrip().lower()
    return head.startswith(("<!doctype html", "<html", "<head", "<body")) or "<html" in head


def parse_robots(text: Any) -> Robots:
    """Parse robots.txt content (``str`` or ``bytes``). Never raises on malformed input.

    Consecutive ``User-agent`` lines open one group; ``Allow``/``Disallow`` and
    ``Crawl-delay`` belong to the open group; ``Sitemap`` and ``Host`` are
    file-wide. A value that does not start with ``/`` or ``*`` gets a leading
    ``/``; an absolute URL used as a rule is kept as an unknown line. Lines that
    are not understood are kept (bounded) in ``unknown``.
    """
    robots = Robots()
    robots.truncated = _size(text) > MAX_ROBOTS_CHARS
    body = _decode(text, MAX_ROBOTS_CHARS)
    robots.looks_like_html = _looks_like_html(body)
    sitemaps: dict[str, None] = {}
    group: Optional[RobotsGroup] = None
    naming_agents = False

    def unknown(number: int, line: str) -> None:
        robots.unknown_count += 1
        if len(robots.unknown) < MAX_UNKNOWN_LINES:
            robots.unknown.append((number, line[:300]))

    for number, raw in enumerate(body.splitlines(), 1):
        line = raw[:MAX_LINE_CHARS].split("#", 1)[0].strip()
        if not line:
            continue
        name, separator, value = line.partition(":")
        key = _ROBOTS_KEYS.get(" ".join(name.lower().split())) if separator else None
        if key is None:
            # "Disallow /path" without the colon is common enough to accept.
            pieces = line.split(None, 1)
            key = _ROBOTS_KEYS.get(pieces[0].lower()) if len(pieces) == 2 else None
            if key is None:
                unknown(number, line)
                continue
            value = pieces[1]
        value = value.strip()

        if key == "user-agent":
            if group is None or not naming_agents:
                group = RobotsGroup()
                robots.groups.append(group)
            naming_agents = True
            token = _agent_token(value)
            if token and token not in group.user_agents and len(group.user_agents) < 64:
                group.user_agents.append(token)
        elif key in ("allow", "disallow"):
            if group is None or _ABS_URL.match(value):
                unknown(number, line)
                continue
            naming_agents = False
            pattern = _normalize_path(value)
            if pattern and pattern[0] not in "/*":
                pattern = "/" + pattern
            if len(pattern) > MAX_PATTERN_CHARS:
                if key == "allow":
                    unknown(number, line)
                    continue
                # A shortened Disallow only gets broader, which keeps the crawler conservative.
                pattern = _PARTIAL_PCT_TAIL.sub("", pattern[:MAX_PATTERN_CHARS])
            if robots.rule_count >= MAX_ROBOTS_RULES:
                robots.truncated = True
                continue
            robots.rule_count += 1
            group.rules.append(RobotsRule(allow=key == "allow", pattern=pattern, line=number))
        elif key == "crawl-delay":
            if group is None:
                unknown(number, line)
                continue
            naming_agents = False
            try:
                delay = float(value[:32])
            except ValueError:
                unknown(number, line)
                continue
            if not 0 <= delay <= 86_400:    # also rejects NaN
                unknown(number, line)
                continue
            if group.crawl_delay is None or delay > group.crawl_delay:
                group.crawl_delay = delay
        elif key == "sitemap":
            if value and len(sitemaps) < MAX_ROBOTS_SITEMAPS:
                sitemaps[value[:MAX_PATTERN_CHARS]] = None
        elif key == "host":
            if value and not robots.host:
                robots.host = value[:255]
    robots.sitemaps = list(sitemaps)
    return robots


def _robots_lead_pairs(robots: Robots, origin: str) -> list:
    merged: dict[str, dict] = {}
    for group in robots.groups:
        for rule in group.rules:
            pattern = rule.pattern
            if rule.allow or not pattern or not pattern.strip("/*$"):
                continue    # Allow, empty Disallow and whole-site rules are not leads
            entry = merged.get(pattern)
            if entry is None:
                if len(merged) >= MAX_LEADS:
                    continue
                entry = merged[pattern] = {"line": rule.line, "agents": []}
            for agent in group.user_agents:
                if agent not in entry["agents"] and len(entry["agents"]) < 10:
                    entry["agents"].append(agent)
    pairs = []
    for pattern, entry in merged.items():
        is_pattern = "*" in pattern or pattern.endswith("$")
        raw_url = origin + quote(pattern, safe=_PATH_SAFE)
        detail = {
            "note": HONOUR_NOTE,
            "rule": "Disallow",
            "user_agents": sorted(entry["agents"]),
        }
        if is_pattern:
            detail["pattern_note"] = "Wildcard pattern kept as written; it is not expanded into URLs."
        pairs.append(_make_lead(
            "robots.txt", raw_url, classify_path(pattern), path=pattern,
            is_pattern=is_pattern, line=entry["line"], detail=detail,
            scope_url=(origin + "/") if is_pattern else "",
        ))
    pairs.sort(key=lambda pair: _lead_key(pair[0]))
    return pairs


def robots_leads(robots: Robots, *, base_url: str) -> list:
    """Disallowed paths as :class:`Lead` objects for manual review.

    Each distinct ``Disallow`` path is resolved against the origin of
    ``base_url`` and classified with :func:`classify_path`. Wildcard or anchored
    patterns stay patterns (``is_pattern=True``) and are not expanded. Whole-site
    rules (``Disallow: /``) and empty rules are skipped. Ordered by review
    priority, then category and URL. Raises ``ValueError`` for a ``base_url``
    that is not an absolute HTTP(S) URL.
    """
    return [lead for lead, _ in _robots_lead_pairs(robots, _origin(base_url))]


# --------------------------------------------------------------------------
# XML reading (expat, no DOCTYPE, no entities)
# --------------------------------------------------------------------------

class _XmlAbort(Exception):
    """Raised inside a handler to stop parsing once a bound is exceeded."""


# The one DOCTYPE tolerated: the fixed declaration Adobe documents for
# crossdomain.xml. It has no internal subset, so removing it loses nothing.
_CROSSDOMAIN_DOCTYPE = re.compile(
    r"<!DOCTYPE[ \t\r\n]{1,16}cross-domain-policy[ \t\r\n]{1,16}SYSTEM[ \t\r\n]{1,16}"
    r"(?:\"https?://www\.(?:adobe|macromedia)\.com/xml/dtds/cross-domain-policy\.dtd\""
    r"|'https?://www\.(?:adobe|macromedia)\.com/xml/dtds/cross-domain-policy\.dtd')"
    r"[ \t\r\n]{0,16}>"
)
_UNSAFE_MESSAGE = "DOCTYPE or ENTITY declaration present; XML refused"


def _refuse_declarations(*_args) -> None:
    raise UnsafeXmlError(_UNSAFE_MESSAGE)


def _run_xml(data: Any, start, end, chars) -> str:
    """Feed ``data`` (``str`` or ``bytes``) to expat. Returns an error text or ``""``.

    Raises :class:`UnsafeXmlError` on any DOCTYPE or ENTITY declaration. The
    textual pre-check is a second line of defence; the expat handlers are the
    authoritative one and also cover encodings the pre-check cannot read.
    """
    if isinstance(data, str):
        unsafe = "<!DOCTYPE" in data or "<!ENTITY" in data
    else:
        unsafe = b"<!DOCTYPE" in data or b"<!ENTITY" in data
    if unsafe:
        raise UnsafeXmlError(_UNSAFE_MESSAGE)
    parser = expat.ParserCreate()
    parser.buffer_text = True
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    parser.StartDoctypeDeclHandler = _refuse_declarations
    parser.EntityDeclHandler = _refuse_declarations
    parser.UnparsedEntityDeclHandler = _refuse_declarations
    parser.ExternalEntityRefHandler = _refuse_declarations
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = chars
    try:
        # One call on purpose: feeding small chunks makes old expat releases
        # rescan a large token on every chunk.
        parser.Parse(data, True)
    except UnsafeXmlError:
        raise
    except _XmlAbort as exc:
        return str(exc)
    except expat.ExpatError as exc:
        return f"XML parse error: {expat.ErrorString(exc.code)} (line {exc.lineno})"
    except (ValueError, LookupError, RecursionError):
        return "XML could not be decoded"
    return ""


# --------------------------------------------------------------------------
# Sitemaps
# --------------------------------------------------------------------------

@dataclass
class SitemapUrl:
    loc: str
    lastmod: str = ""
    changefreq: str = ""
    priority: Optional[float] = None
    images: list = field(default_factory=list)       # image:loc
    videos: list = field(default_factory=list)       # video content/player/thumbnail locations
    news: dict = field(default_factory=dict)         # publication name, language, date, title
    alternates: list = field(default_factory=list)   # (hreflang, href) from xhtml:link

    def to_dict(self) -> dict:
        return {
            "loc": _safe_url(self.loc),
            "lastmod": _show(self.lastmod, 64),
            "changefreq": _show(self.changefreq, 32),
            "priority": self.priority,
            "images": [_safe_url(url) for url in self.images],
            "videos": [_safe_url(url) for url in self.videos],
            "news": {key: _show(value) for key, value in sorted(self.news.items())},
            "alternates": [
                {"hreflang": _show(lang, 64), "href": _safe_url(href)}
                for lang, href in self.alternates
            ],
        }


@dataclass
class SitemapRef:
    loc: str
    lastmod: str = ""

    def to_dict(self) -> dict:
        return {"loc": _safe_url(self.loc), "lastmod": _show(self.lastmod, 64)}


@dataclass
class Sitemap:
    """Parsed sitemap. ``kind`` is urlset, index, text, unknown or empty."""

    kind: str = "empty"
    urls: list = field(default_factory=list)        # list[SitemapUrl]
    sitemaps: list = field(default_factory=list)    # list[SitemapRef], nested sitemaps (not fetched)
    errors: list = field(default_factory=list)      # human-readable problems, partial data is kept
    skipped: int = 0                                # entries without a usable http(s) URL
    truncated: bool = False
    compressed: bool = False

    @property
    def locs(self) -> list:
        return [entry.loc for entry in self.urls]

    @property
    def image_urls(self) -> list:
        return _dedupe(url for entry in self.urls for url in entry.images)

    @property
    def video_urls(self) -> list:
        return _dedupe(url for entry in self.urls for url in entry.videos)

    @property
    def news_urls(self) -> list:
        return [entry.loc for entry in self.urls if entry.news]

    @property
    def alternates(self) -> list:
        return _dedupe(pair for entry in self.urls for pair in entry.alternates)

    def to_dict(self, limit: int = 1000) -> dict:
        """Redacted, JSON-ready form; at most ``limit`` entries of each list."""
        limit = max(int(limit), 0)
        return {
            "kind": self.kind,
            "url_count": len(self.urls),
            "sitemap_count": len(self.sitemaps),
            "urls": [entry.to_dict() for entry in self.urls[:limit]],
            "sitemaps": [ref.to_dict() for ref in self.sitemaps[:limit]],
            "errors": [_show(error) for error in self.errors[:MAX_LISTED]],
            "skipped": self.skipped,
            "truncated": self.truncated,
            "compressed": self.compressed,
        }


def _namespace_kind(uri: str) -> Optional[str]:
    uri = uri.lower()
    if "sitemap-image" in uri:
        return "image"
    if "sitemap-video" in uri:
        return "video"
    if "sitemap-news" in uri:
        return "news"
    if "1999/xhtml" in uri:
        return "xhtml"
    if "schemas/sitemap/" in uri:
        return ""
    return None


def _clean_loc(text: str, base_url: str) -> str:
    """An absolute http(s) URL from a ``loc`` value, or ``""`` when unusable."""
    text = text.strip()
    if not text or len(text) > MAX_URL_CHARS:
        return ""
    if base_url and not _ABS_URL.match(text):
        try:
            text = urljoin(base_url, text)
        except ValueError:
            return ""
    return text if _is_http_url(text) else ""


class _SitemapReader:
    """expat callbacks that build a :class:`Sitemap` without keeping a tree."""

    _VIDEO_FIELDS = frozenset({"content_loc", "player_loc", "thumbnail_loc"})
    _NEWS_FIELDS = frozenset({"name", "language", "publication_date", "title"})

    def __init__(self, sitemap: Sitemap, base_url: str):
        self.sitemap = sitemap
        self.base_url = base_url
        self.depth = 0
        self.elements = 0
        self.url: Optional[SitemapUrl] = None
        self.ref: Optional[SitemapRef] = None
        self.text: Optional[list] = None
        self.text_size = 0
        # Conventional prefixes apply until an xmlns declaration says otherwise.
        self.prefixes = {"image": "image", "video": "video", "news": "news", "xhtml": "xhtml"}

    def _split(self, name: str) -> tuple[str, str]:
        prefix, _, local = name.rpartition(":")
        kind = self.prefixes.get(prefix, "?") if prefix else ""
        return kind, local.lower()

    def start(self, name: str, attrs: dict) -> None:
        self.elements += 1
        self.depth += 1
        if self.elements > MAX_XML_ELEMENTS:
            raise _XmlAbort(f"element limit reached ({MAX_XML_ELEMENTS}); the rest was not read")
        if self.depth > MAX_XML_DEPTH:
            raise _XmlAbort(f"nesting deeper than {MAX_XML_DEPTH} levels; the rest was not read")
        for key, value in attrs.items():
            if key.startswith("xmlns:") and len(self.prefixes) < 32:
                kind = _namespace_kind(value[:256])
                if kind is not None:
                    self.prefixes[key[6:]] = kind
        kind, local = self._split(name)
        sitemap = self.sitemap
        if self.depth == 1:
            if local == "urlset":
                sitemap.kind = "urlset"
            elif local == "sitemapindex":
                sitemap.kind = "index"
            else:
                sitemap.kind = "unknown"
                sitemap.errors.append(f"unsupported root element <{clip(name, 60)}>")
        elif kind == "" and local == "url" and sitemap.kind == "urlset":
            self.url = SitemapUrl(loc="")
        elif kind == "" and local == "sitemap" and sitemap.kind == "index":
            self.ref = SitemapRef(loc="")
        elif kind == "xhtml" and local == "link" and self.url is not None:
            if attrs.get("rel", "alternate").strip().lower() == "alternate":
                href = _clean_loc(attrs.get("href", ""), self.base_url)
                if href and len(self.url.alternates) < MAX_EXTENSION_URLS:
                    self.url.alternates.append((attrs.get("hreflang", "").strip()[:64], href))
        self.text = []
        self.text_size = 0

    def chars(self, data: str) -> None:
        if self.text is not None and self.text_size < MAX_FIELD_CHARS:
            self.text.append(data[:MAX_FIELD_CHARS])
            self.text_size += len(data)

    def end(self, name: str) -> None:
        self.depth -= 1
        text = "".join(self.text).strip() if self.text else ""
        self.text = None
        kind, local = self._split(name)
        sitemap = self.sitemap
        entry = self.url
        direct = self.depth == 2    # a direct child of <url> / <sitemap>
        if entry is not None:
            if kind == "":
                if local == "loc" and direct:
                    entry.loc = _clean_loc(text, self.base_url)
                elif local == "lastmod" and direct:
                    entry.lastmod = text[:64]
                elif local == "changefreq" and direct:
                    entry.changefreq = text[:32].lower()
                elif local == "priority" and direct:
                    try:
                        value = float(text[:16])
                    except ValueError:
                        value = -1.0
                    entry.priority = value if 0.0 <= value <= 1.0 else None
                elif local == "url":
                    self.url = None
                    if not entry.loc:
                        sitemap.skipped += 1
                    elif len(sitemap.urls) >= MAX_SITEMAP_URLS:
                        sitemap.truncated = True
                    else:
                        sitemap.urls.append(entry)
            elif kind == "image" and local == "loc":
                self._extend(entry.images, text)
            elif kind == "video" and local in self._VIDEO_FIELDS:
                self._extend(entry.videos, text)
            elif kind == "news" and local in self._NEWS_FIELDS and text and local not in entry.news:
                entry.news[local] = text[:300]
        elif self.ref is not None and kind == "":
            ref = self.ref
            if local == "loc" and direct:
                ref.loc = _clean_loc(text, self.base_url)
            elif local == "lastmod" and direct:
                ref.lastmod = text[:64]
            elif local == "sitemap":
                self.ref = None
                if not ref.loc:
                    sitemap.skipped += 1
                elif len(sitemap.sitemaps) >= MAX_SITEMAP_REFS:
                    sitemap.truncated = True
                else:
                    sitemap.sitemaps.append(ref)

    def _extend(self, target: list, text: str) -> None:
        url = _clean_loc(text, self.base_url)
        if url and len(target) < MAX_EXTENSION_URLS:
            target.append(url)


def _gunzip(data: bytes, sitemap: Sitemap) -> bytes:
    """Decompress one gzip member, never producing more than ``MAX_SITEMAP_BYTES``."""
    sitemap.compressed = True
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = decoder.decompress(data, MAX_SITEMAP_BYTES)
    except zlib.error:
        sitemap.errors.append("gzip data is corrupt")
        return b""
    if decoder.unconsumed_tail:
        sitemap.truncated = True
        sitemap.errors.append(f"decompressed output capped at {MAX_SITEMAP_BYTES} bytes")
    elif not decoder.eof:
        sitemap.errors.append("gzip stream is incomplete")
    return out


def parse_sitemap(data: Any, *, base_url: str = "") -> Sitemap:
    """Parse a sitemap: XML ``urlset``/``sitemapindex``, or a plain-text URL list.

    ``data`` is ``str`` or ``bytes``; gzip bytes are decompressed with an output
    cap. Relative ``loc`` values are resolved against ``base_url`` when given;
    entries that are not absolute http(s) URLs are counted in ``skipped``.
    Nested sitemaps are listed in ``Sitemap.sitemaps`` and never fetched.

    Malformed or truncated XML does not raise: what was read is kept and the
    problem is described in ``Sitemap.errors``. A DOCTYPE or ENTITY declaration
    raises :class:`UnsafeXmlError`.
    """
    sitemap = Sitemap()
    base = base_url if isinstance(base_url, str) and _is_http_url(base_url) else ""
    if isinstance(data, (bytes, bytearray)):
        payload: Any = bytes(data[:MAX_SITEMAP_BYTES])
        if _size(data) > MAX_SITEMAP_BYTES:
            sitemap.truncated = True
        if payload[:2] == b"\x1f\x8b":
            payload = _gunzip(payload, sitemap)
        if payload[:3] == b"\xef\xbb\xbf":
            payload = payload[3:]
        head = payload[:256].lstrip()
        is_xml = head[:1] == b"<" or payload[:2] in (b"\xff\xfe", b"\xfe\xff") or b"<\x00" in head[:8]
    elif isinstance(data, str):
        payload = data[:MAX_SITEMAP_BYTES]
        if len(data) > MAX_SITEMAP_BYTES:
            sitemap.truncated = True
        if payload[:1] == "\ufeff":
            payload = payload[1:]
        is_xml = payload[:256].lstrip()[:1] == "<"
    else:
        sitemap.errors.append("sitemap content must be str or bytes")
        return sitemap
    if not payload.strip():
        return sitemap

    if is_xml:
        reader = _SitemapReader(sitemap, base)
        error = _run_xml(payload, reader.start, reader.end, reader.chars)
        if sitemap.kind == "empty":
            sitemap.kind = "unknown"
        if error:
            sitemap.errors.append(error)
        return sitemap

    sitemap.kind = "text"
    text = payload if isinstance(payload, str) else payload.decode("utf-8", "replace")
    for line in text.splitlines():
        line = line[:MAX_URL_CHARS + 1].strip()
        if not line:
            continue
        loc = _clean_loc(line, base) if _ABS_URL.match(line) else ""
        if not loc:
            sitemap.skipped += 1
        elif len(sitemap.urls) >= MAX_SITEMAP_URLS:
            sitemap.truncated = True
            break
        else:
            sitemap.urls.append(SitemapUrl(loc=loc))
    if not sitemap.urls and sitemap.skipped:
        sitemap.errors.append("no http(s) URL found; the content is probably not a sitemap")
    return sitemap


# --------------------------------------------------------------------------
# security.txt (RFC 9116)
# --------------------------------------------------------------------------

_PGP_SIGNED_HEADER = "-----BEGIN PGP " + "SIGNED MESSAGE-----"
_PGP_SIGNATURE_PREFIX = "-----BEGIN PGP " + "SIGNATURE"
_FIELD_NAME = re.compile(r"[A-Za-z0-9\-]{1,64}")
_LANGUAGE_TAG = re.compile(r"[A-Za-z0-9\-]{1,35}")

_SECURITY_FIELDS = {
    "contact": "contact",
    "expires": "expires_raw",
    "encryption": "encryption",
    "acknowledgments": "acknowledgments",
    "acknowledgements": "acknowledgments",
    "canonical": "canonical",
    "policy": "policy",
    "hiring": "hiring",
    "csaf": "csaf",
}


@dataclass
class SecurityTxt:
    contact: list = field(default_factory=list)
    expires: Optional[datetime] = None                # first parseable Expires value, UTC
    expires_raw: list = field(default_factory=list)   # every Expires value as written
    encryption: list = field(default_factory=list)
    acknowledgments: list = field(default_factory=list)
    preferred_languages: list = field(default_factory=list)
    canonical: list = field(default_factory=list)
    policy: list = field(default_factory=list)
    hiring: list = field(default_factory=list)
    csaf: list = field(default_factory=list)
    other: dict = field(default_factory=dict)         # unknown field name -> values
    signed: bool = False                              # OpenPGP cleartext signature present (not verified)
    malformed_lines: int = 0
    looks_like_html: bool = False
    truncated: bool = False

    @property
    def field_count(self) -> int:
        return sum(len(getattr(self, name)) for name in set(_SECURITY_FIELDS.values())) + len(
            self.preferred_languages
        ) + sum(len(values) for values in self.other.values())

    def to_dict(self) -> dict:
        data = {
            name: [_show(value) for value in getattr(self, name)]
            for name in sorted(set(_SECURITY_FIELDS.values()))
        }
        data.update({
            "expires": self.expires.isoformat() if self.expires else None,
            "preferred_languages": list(self.preferred_languages),
            "other": {
                _show(name, 64): [_show(value) for value in values]
                for name, values in sorted(self.other.items())
            },
            "signed": self.signed,
            "malformed_lines": self.malformed_lines,
            "looks_like_html": self.looks_like_html,
            "truncated": self.truncated,
        })
        return data


def _parse_time(value: str) -> Optional[datetime]:
    value = value.strip()
    if not 10 <= len(value) <= 40:
        return None
    if value[-1] in "zZ":
        value = value[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(value)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def parse_security_txt(text: Any) -> SecurityTxt:
    """Parse security.txt content. Never raises on malformed input.

    Field names are case-insensitive. An OpenPGP cleartext-signed file is
    unwrapped (armor headers skipped, dash-escaping removed, signature block
    ignored) and flagged ``signed``; the signature itself is not verified.
    """
    sec = SecurityTxt()
    sec.truncated = _size(text) > MAX_SECURITY_TXT_CHARS
    body = _decode(text, MAX_SECURITY_TXT_CHARS)
    sec.looks_like_html = _looks_like_html(body)
    state = "start"
    for raw in body.splitlines():
        line = raw[:MAX_LINE_CHARS].strip()
        if state == "start":
            if not line:
                continue
            if line == _PGP_SIGNED_HEADER:
                sec.signed = True
                state = "armor"
                continue
            state = "body"
        if state == "armor":
            if not line:
                state = "body"
            continue
        if line.startswith(_PGP_SIGNATURE_PREFIX):
            break
        if sec.signed and line.startswith("- "):
            line = line[2:].strip()
        if not line or line.startswith("#"):
            continue
        name, separator, value = line.partition(":")
        name = name.strip().lower()
        value = value.strip()
        if not separator or not value or not _FIELD_NAME.fullmatch(name):
            sec.malformed_lines += 1
            continue
        value = value[:2048]
        if name == "preferred-languages":
            for tag in value.split(","):
                tag = tag.strip().lower()
                if (_LANGUAGE_TAG.fullmatch(tag) and tag not in sec.preferred_languages
                        and len(sec.preferred_languages) < MAX_FIELD_VALUES):
                    sec.preferred_languages.append(tag)
            continue
        attribute = _SECURITY_FIELDS.get(name)
        if attribute is None:
            if name in sec.other or len(sec.other) < MAX_FIELD_VALUES:
                values = sec.other.setdefault(name, [])
                if len(values) < MAX_FIELD_VALUES:
                    values.append(value)
            continue
        values = getattr(sec, attribute)
        if len(values) < MAX_FIELD_VALUES:
            values.append(value)
    for value in sec.expires_raw:
        sec.expires = _parse_time(value)
        if sec.expires is not None:
            break
    return sec


def _as_utc(now: Any) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if isinstance(now, datetime):
        return (now if now.tzinfo else now.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    if isinstance(now, (int, float)) and not isinstance(now, bool):
        try:
            return datetime.fromtimestamp(now, timezone.utc)
        except (ValueError, OverflowError, OSError):
            pass
    raise ValueError("now must be a datetime or a POSIX timestamp")


def _security_signals(sec: SecurityTxt, now: Any, where: str) -> list:
    refs = (_REF_SECURITY_TXT,)
    moment = _as_utc(now)
    if sec.looks_like_html and not sec.field_count:
        return [_signal(
            "security-txt.not-text", "security.txt content looks like an HTML page, not a text file",
            "info", 0.8, location=where, references=refs,
            detail={"note": "Probably a soft 404; treat security.txt as not published."},
        )]

    prominent = []
    if sec.policy:
        prominent.append(_signal(
            "security-txt.policy", "Program policy link published: read the rules before testing",
            "info", 1.0, evidence=", ".join(sec.policy[:5]), location=f"{where}#Policy",
            references=refs,
            detail={"policy": [_show(v) for v in sec.policy],
                    "note": "The Policy link states what testing is permitted and how to report."},
        ))
    if sec.contact:
        prominent.append(_signal(
            "security-txt.contact", "Reporting channel published in Contact",
            "info", 1.0, evidence=", ".join(sec.contact[:5]), location=f"{where}#Contact",
            references=refs,
            detail={"contact": [_show(v) for v in sec.contact],
                    "note": "Listed in order of preference; report through these channels."},
        ))

    rest = []
    if not sec.contact:
        rest.append(_signal(
            "security-txt.contact-missing", "security.txt has no Contact field",
            "low", 0.9, location=f"{where}#Contact", references=refs,
            detail={"note": "Contact is required by RFC 9116; the reporting channel is unknown."},
        ))
    else:
        loose = [v for v in sec.contact if not v.lower().startswith(("mailto:", "https://", "tel:"))]
        if loose:
            rest.append(_signal(
                "security-txt.contact-format", "Contact value is not a mailto:, https: or tel: URI",
                "info", 0.8, evidence=", ".join(loose[:5]), location=f"{where}#Contact",
                references=refs,
            ))
    if not sec.policy:
        rest.append(_signal(
            "security-txt.policy-missing", "security.txt has no Policy field",
            "info", 0.9, location=f"{where}#Policy", references=refs,
            detail={"note": "Look for the program rules elsewhere before testing."},
        ))

    if not sec.expires_raw:
        rest.append(_signal(
            "security-txt.expires-missing", "security.txt has no Expires field",
            "low", 0.9, location=f"{where}#Expires", references=refs,
            detail={"note": "Expires is required by RFC 9116; freshness cannot be judged."},
        ))
    elif sec.expires is None:
        rest.append(_signal(
            "security-txt.expires-invalid", "Expires value is not an RFC 3339 date-time",
            "low", 0.8, evidence=sec.expires_raw[0], location=f"{where}#Expires", references=refs,
        ))
    else:
        days = (sec.expires - moment).total_seconds() / 86_400
        stamp = sec.expires.isoformat()
        if days < 0:
            rest.append(_signal(
                "security-txt.expired", "security.txt Expires date has passed",
                "low", 0.9, evidence=stamp, location=f"{where}#Expires", references=refs,
                detail={"expires": stamp, "days_ago": int(-days),
                        "note": "Contact and Policy may be stale; confirm them before relying on them."},
            ))
        elif days < 30:
            rest.append(_signal(
                "security-txt.expires-soon", "security.txt expires within 30 days",
                "info", 0.9, evidence=stamp, location=f"{where}#Expires", references=refs,
                detail={"expires": stamp, "days_left": int(days)},
            ))
        elif days > 366:
            rest.append(_signal(
                "security-txt.expires-far", "Expires is more than a year ahead",
                "info", 0.8, evidence=stamp, location=f"{where}#Expires", references=refs,
                detail={"expires": stamp, "days_left": int(days)},
            ))
    if len(sec.expires_raw) > 1:
        rest.append(_signal(
            "security-txt.expires-repeated", "Expires appears more than once",
            "info", 0.9, evidence=", ".join(sec.expires_raw[:5]), location=f"{where}#Expires",
            references=refs,
        ))

    for attribute, label, title in (
        ("hiring", "Hiring", "Hiring link published"),
        ("acknowledgments", "Acknowledgments", "Acknowledgments page published"),
        ("encryption", "Encryption", "Encryption key location published"),
        ("canonical", "Canonical", "Canonical location declared"),
        ("csaf", "CSAF", "CSAF provider metadata link published"),
    ):
        values = getattr(sec, attribute)
        if values:
            rest.append(_signal(
                f"security-txt.{attribute}", title, "info", 0.9,
                evidence=", ".join(values[:5]), location=f"{where}#{label}", references=refs,
                detail={attribute: [_show(v) for v in values]},
            ))
    if sec.preferred_languages:
        rest.append(_signal(
            "security-txt.languages", "Preferred report languages declared",
            "info", 0.9, evidence=", ".join(sec.preferred_languages),
            location=f"{where}#Preferred-Languages", references=refs,
            detail={"preferred_languages": list(sec.preferred_languages)},
        ))
    if sec.signed:
        rest.append(_signal(
            "security-txt.signed", "security.txt carries an OpenPGP cleartext signature",
            "info", 0.9, location=where, references=refs,
            detail={"note": "Signature presence only; it is not verified offline."},
        ))
    else:
        rest.append(_signal(
            "security-txt.unsigned", "security.txt is not signed",
            "info", 0.7, location=where, references=refs,
        ))
    if sec.malformed_lines:
        rest.append(_signal(
            "security-txt.malformed-lines", "security.txt has lines that are not fields or comments",
            "info", 0.7, location=where, references=refs,
            detail={"count": sec.malformed_lines},
        ))
    return prominent + sort_signals(rest)


def analyze_security_txt(sec: SecurityTxt, *, now: Any = None) -> list:
    """Review signals for a parsed security.txt.

    The Policy link and the Contact channels come first in the returned list
    because they tell the researcher where the program rules and the reporting
    channel are; the remaining signals follow in ``sort_signals`` order. ``now``
    is a ``datetime`` (naive means UTC) or a POSIX timestamp and defaults to the
    current time; pass it for reproducible output (``ValueError`` otherwise).
    """
    return _security_signals(sec, now, "security.txt")


# --------------------------------------------------------------------------
# Well-known JSON documents
# --------------------------------------------------------------------------

_WELL_KNOWN_KINDS = {
    "openid-configuration": "openid-configuration",
    "oauth-authorization-server": "oauth-authorization-server",
    "apple-app-site-association": "apple-app-site-association",
    "assetlinks": "assetlinks",
}
_OIDC_EXTRA_KEYS = frozenset({"issuer", "service_documentation"})


def _well_known_kind(kind: Any) -> str:
    name = str(kind)[:512].split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1].lower()
    if name.endswith(".json"):
        name = name[:-5]
    return _WELL_KNOWN_KINDS.get(name, "")


def _load_json(text: Any) -> Any:
    if _size(text) > MAX_JSON_CHARS:
        raise DiscoveryError(f"JSON document larger than {MAX_JSON_CHARS} characters")
    body = _decode(text, MAX_JSON_CHARS).strip()
    if not body:
        raise DiscoveryError("empty document")
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        raise DiscoveryError("content is not valid JSON") from None


def _strings(value: Any, limit: int = MAX_JSON_ITEMS) -> list:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    return [item[:MAX_FIELD_CHARS] for item in value[:limit] if isinstance(item, str) and item]


def _oidc_endpoints(doc: dict) -> tuple[dict, int]:
    """Raw endpoint URLs by metadata name, and the count of non-http(s) values."""
    endpoints: dict[str, str] = {}
    invalid = 0

    def take(prefix: str, mapping: dict) -> None:
        nonlocal invalid
        for key in sorted(k for k in mapping if isinstance(k, str)):
            if len(endpoints) >= MAX_JSON_ITEMS:
                return
            value = mapping[key]
            if not isinstance(value, str):
                continue
            if key.endswith(("_endpoint", "_uri")) or (not prefix and key in _OIDC_EXTRA_KEYS):
                if _is_http_url(value):
                    endpoints[clip(prefix + key, 120)] = value
                else:
                    invalid += 1

    take("", doc)
    aliases = doc.get("mtls_endpoint_aliases")
    if isinstance(aliases, dict):
        take("mtls.", aliases)
    return endpoints, invalid


def _aasa_inventory(doc: dict) -> dict:
    links = []
    app_ids: dict[str, None] = {}
    applinks = doc.get("applinks")
    details = applinks.get("details") if isinstance(applinks, dict) else None
    if isinstance(details, dict):   # oldest format: {"TEAM.bundle": {"paths": [...]}}
        details = [
            dict(value, appID=key) for key, value in details.items()
            if isinstance(key, str) and isinstance(value, dict)
        ]
    for entry in (details if isinstance(details, list) else [])[:MAX_JSON_ITEMS]:
        if not isinstance(entry, dict):
            continue
        ids = _dedupe(_strings(entry.get("appID")) + _strings(entry.get("appIDs")), 100)
        for app_id in ids:
            app_ids[app_id] = None
        for path in _strings(entry.get("paths")):
            exclude = path.upper().startswith("NOT ")
            links.append({
                "app_ids": ids, "pattern": path[4:].strip() if exclude else path.strip(),
                "exclude": exclude, "query": "", "fragment": "",
            })
        components = entry.get("components")
        for component in (components if isinstance(components, list) else [])[:MAX_JSON_ITEMS]:
            if not isinstance(component, dict):
                continue
            query = component.get("?")
            if isinstance(query, dict):
                query = "&".join(
                    f"{key}={value}" for key, value in sorted(query.items())
                    if isinstance(key, str) and isinstance(value, str)
                )
            links.append({
                "app_ids": ids,
                "pattern": component["/"][:MAX_FIELD_CHARS] if isinstance(component.get("/"), str) else "*",
                "exclude": component.get("exclude") is True,
                "query": query[:MAX_FIELD_CHARS] if isinstance(query, str) else "",
                "fragment": component["#"][:MAX_FIELD_CHARS] if isinstance(component.get("#"), str) else "",
            })
    services = {}
    for name in ("webcredentials", "appclips", "activitycontinuation"):
        section = doc.get(name)
        apps = _dedupe(_strings(section.get("apps")), 200) if isinstance(section, dict) else []
        if apps:
            services[name] = sorted(apps)
            for app_id in apps:
                app_ids[app_id] = None
    return {"app_ids": sorted(app_ids)[:MAX_JSON_ITEMS], "deep_links": links[:MAX_JSON_ITEMS],
            "services": services}


def _assetlinks_inventory(doc: Any) -> dict:
    apps: dict[str, dict] = {}
    web: dict[str, set] = {}
    includes: dict[str, None] = {}
    for statement in (doc if isinstance(doc, list) else [doc])[:MAX_JSON_ITEMS]:
        if not isinstance(statement, dict):
            continue
        include = statement.get("include")
        if isinstance(include, str) and include:
            includes[include[:MAX_URL_CHARS]] = None
        target = statement.get("target")
        if not isinstance(target, dict):
            continue
        relations = _strings(statement.get("relation"), 50)
        namespace = target.get("namespace")
        if namespace == "android_app" and isinstance(target.get("package_name"), str):
            app = apps.setdefault(target["package_name"][:256], {"relations": set(), "fingerprints": set()})
            app["relations"].update(relations)
            app["fingerprints"].update(_strings(target.get("sha256_cert_fingerprints"), 50))
        elif namespace == "web" and isinstance(target.get("site"), str):
            web.setdefault(target["site"][:MAX_URL_CHARS], set()).update(relations)
    return {
        "android_apps": [
            {"package_name": name, "relations": sorted(app["relations"]),
             "sha256_cert_fingerprints": sorted(app["fingerprints"])}
            for name, app in sorted(apps.items())
        ],
        "web_targets": [{"site": site, "relations": sorted(rels)} for site, rels in sorted(web.items())],
        "includes": sorted(includes),
    }


def _well_known_raw(kind: Any, text: Any) -> dict:
    """Inventory with URLs as fetched; the public wrapper redacts it."""
    name = _well_known_kind(kind)
    if not name:
        raise DiscoveryError(
            "unknown well-known kind; expected one of: " + ", ".join(sorted(_WELL_KNOWN_KINDS))
        )
    doc = _load_json(text)
    if name == "assetlinks":
        if not isinstance(doc, (list, dict)):
            raise DiscoveryError("assetlinks.json must be a JSON array of statements")
        return dict(_assetlinks_inventory(doc), kind=name)
    if not isinstance(doc, dict):
        raise DiscoveryError(f"{name} must be a JSON object")
    if name == "apple-app-site-association":
        return dict(_aasa_inventory(doc), kind=name)
    endpoints, invalid = _oidc_endpoints(doc)
    issuer = doc.get("issuer") if isinstance(doc.get("issuer"), str) else ""
    return {
        "kind": name,
        "issuer": issuer[:MAX_URL_CHARS],
        "endpoints": endpoints,
        "hosts": sorted({host for host in map(_host_of, endpoints.values()) if host}),
        "invalid_endpoints": invalid,
    }


def _redact_inventory(value: Any) -> Any:
    if isinstance(value, dict):
        return {name: _redact_inventory(item) for name, item in value.items()}
    if isinstance(value, list):
        return [_redact_inventory(item) for item in value]
    if isinstance(value, str):
        if _ABS_URL.match(value):
            return _safe_url(value)
        return _show(value, 400)
    return value


def parse_well_known_json(kind: Any, text: Any) -> dict:
    """Inventory of a well-known JSON document.

    ``kind`` is ``openid-configuration``, ``oauth-authorization-server``,
    ``apple-app-site-association`` or ``assetlinks`` (a path or file name ending
    in one of these, with or without ``.json``, is accepted).

    * OpenID / OAuth metadata: ``issuer``, ``endpoints`` (every ``*_endpoint``
      and ``*_uri`` value that is an http(s) URL, plus mTLS aliases) and their
      ``hosts``. Nothing else is copied, so stray fields never reach the output.
    * apple-app-site-association: ``app_ids``, ``deep_links`` (pattern, exclude
      flag, query and fragment constraints per app) and ``services``.
    * assetlinks.json: ``android_apps`` (package, relations, certificate
      fingerprints), ``web_targets`` and ``includes``.

    URLs in the result are redacted for display. Raises :class:`DiscoveryError`
    for an unknown kind, invalid JSON or an unexpected top-level type.
    """
    return _redact_inventory(_well_known_raw(kind, text))


# --------------------------------------------------------------------------
# crossdomain.xml / clientaccesspolicy.xml
# --------------------------------------------------------------------------

class _PolicyReader:
    def __init__(self):
        self.root = ""
        self.depth = 0
        self.elements = 0
        self.flash_access: list = []       # (domain, secure, to_ports)
        self.flash_headers: list = []      # (domain, headers, secure)
        self.site_control: list = []
        self.silverlight_domains: list = []
        self.silverlight_headers: list = []
        self.silverlight_resources: list = []

    def start(self, name: str, attrs: dict) -> None:
        self.elements += 1
        self.depth += 1
        if self.elements > 20_000 or self.depth > MAX_XML_DEPTH:
            raise _XmlAbort("policy file exceeds the element or nesting limit")
        local = name.rpartition(":")[2].lower()
        if self.depth == 1:
            self.root = local

        def attr(key: str) -> str:
            return attrs.get(key, "").strip()[:512]

        if self.root == "cross-domain-policy":
            if local == "allow-access-from" and len(self.flash_access) < MAX_POLICY_ENTRIES:
                self.flash_access.append((attr("domain"), attr("secure").lower(), attr("to-ports")))
            elif local == "allow-http-request-headers-from" and len(self.flash_headers) < MAX_POLICY_ENTRIES:
                self.flash_headers.append((attr("domain"), attr("headers"), attr("secure").lower()))
            elif local == "site-control" and len(self.site_control) < MAX_POLICY_ENTRIES:
                self.site_control.append(attr("permitted-cross-domain-policies").lower())
        elif self.root == "access-policy":
            if local == "allow-from" and len(self.silverlight_headers) < MAX_POLICY_ENTRIES:
                self.silverlight_headers.append(attr("http-request-headers"))
            elif local == "domain" and len(self.silverlight_domains) < MAX_POLICY_ENTRIES:
                self.silverlight_domains.append(attr("uri"))
            elif local == "resource" and len(self.silverlight_resources) < MAX_POLICY_ENTRIES:
                self.silverlight_resources.append((attr("path"), attr("include-subpaths").lower()))

    def end(self, _name: str) -> None:
        self.depth -= 1

    def chars(self, _data: str) -> None:
        return None


_LEGACY_NOTE = (
    "Legacy plug-in policy (Flash / Silverlight are end-of-life). Relevance depends on "
    "which clients still honour it; verify before treating it as an issue."
)


def _policy_signals(xml: Any, where: str) -> list:
    text = _decode(xml, MAX_POLICY_CHARS)
    if not text.strip():
        return []
    text = _CROSSDOMAIN_DOCTYPE.sub("", text[:4096], count=1) + text[4096:]
    reader = _PolicyReader()
    error = _run_xml(text, reader.start, reader.end, reader.chars)
    signals = []
    refs = (_REF_CROSSDOMAIN,)

    if reader.root == "cross-domain-policy":
        domains = _dedupe(domain for domain, _, _ in reader.flash_access if domain)
        if "*" in domains:
            signals.append(_signal(
                "crossdomain.allow-any-domain",
                'crossdomain.xml: allow-access-from domain="*" observed',
                "low", 0.9, evidence='allow-access-from domain="*"', location=where,
                references=refs, detail={"note": _LEGACY_NOTE},
            ))
        partial = [d for d in domains if d != "*" and "*" in d]
        if partial:
            signals.append(_signal(
                "crossdomain.wildcard-domain",
                "crossdomain.xml: wildcard domain pattern in allow-access-from observed",
                "info", 0.9, evidence=", ".join(partial[:10]), location=where, references=refs,
                detail={"domains": [_show(d) for d in partial[:MAX_LISTED]], "note": _LEGACY_NOTE},
            ))
        insecure = _dedupe(
            domain for domain, secure, _ in reader.flash_access if secure == "false"
        ) + _dedupe(domain for domain, _, secure in reader.flash_headers if secure == "false")
        if insecure:
            signals.append(_signal(
                "crossdomain.secure-false",
                'crossdomain.xml: secure="false" observed (HTTP origins may read HTTPS content)',
                "low", 0.9, evidence=", ".join(_dedupe(insecure)[:10]), location=where,
                references=refs,
                detail={"domains": [_show(d) for d in _dedupe(insecure)[:MAX_LISTED]],
                        "note": _LEGACY_NOTE},
            ))
        for value in _dedupe(v for v in reader.site_control if v):
            signals.append(_signal(
                "crossdomain.site-control",
                f'crossdomain.xml: permitted-cross-domain-policies="{clip(value, 40)}" observed',
                "low" if value == "all" else "info", 0.9,
                evidence=f'site-control permitted-cross-domain-policies="{value}"',
                location=where, references=refs,
                detail={"value": _show(value, 40),
                        "note": "\"all\" lets any policy file on the host grant access. " + _LEGACY_NOTE
                        if value == "all" else _LEGACY_NOTE},
            ))
        header_any = [(d, h) for d, h, _ in reader.flash_headers if d == "*"]
        if header_any:
            signals.append(_signal(
                "crossdomain.headers-any-domain",
                'crossdomain.xml: allow-http-request-headers-from domain="*" observed',
                "low", 0.9, evidence=", ".join(h for _, h in header_any[:10]) or "*",
                location=where, references=refs,
                detail={"headers": [_show(h) for _, h in header_any[:MAX_LISTED]],
                        "note": _LEGACY_NOTE},
            ))
        if domains:
            signals.append(_signal(
                "crossdomain.domains", "crossdomain.xml: domains granted access",
                "info", 0.9, evidence=", ".join(domains[:10]), location=where, references=refs,
                detail={"domains": [_show(d) for d in domains[:MAX_LISTED]], "count": len(domains)},
            ))
    elif reader.root == "access-policy":
        domains = _dedupe(d for d in reader.silverlight_domains if d)
        open_domains = [d for d in domains if d in ("*", "http://*", "https://*")]
        if open_domains:
            signals.append(_signal(
                "clientaccesspolicy.allow-any-domain",
                'clientaccesspolicy.xml: allow-from domain uri="*" observed',
                "low", 0.9, evidence=", ".join(open_domains), location=where,
                detail={"resources": [_show(f"{path} include-subpaths={sub or 'false'}")
                                      for path, sub in reader.silverlight_resources[:MAX_LISTED]],
                        "note": _LEGACY_NOTE},
            ))
        if "*" in reader.silverlight_headers:
            signals.append(_signal(
                "clientaccesspolicy.headers-any",
                'clientaccesspolicy.xml: http-request-headers="*" observed',
                "info", 0.9, evidence='allow-from http-request-headers="*"', location=where,
                detail={"note": _LEGACY_NOTE},
            ))
        if domains:
            signals.append(_signal(
                "clientaccesspolicy.domains", "clientaccesspolicy.xml: domains granted access",
                "info", 0.9, evidence=", ".join(domains[:10]), location=where,
                detail={"domains": [_show(d) for d in domains[:MAX_LISTED]], "count": len(domains)},
            ))
    elif not error:
        signals.append(_signal(
            "crossdomain.unrecognised", "Cross-domain policy file has an unexpected root element",
            "info", 0.6, evidence=reader.root, location=where,
        ))
    if error:
        signals.append(_signal(
            "crossdomain.malformed", "Cross-domain policy file is not well-formed XML",
            "info", 0.7, evidence=error, location=where,
            detail={"note": "Entries read before the error are still reported."},
        ))
    return sort_signals(signals)


def analyze_crossdomain(xml: Any) -> list:
    """Signals for a Flash ``crossdomain.xml`` or Silverlight ``clientaccesspolicy.xml``.

    Reports ``allow-access-from domain="*"``, ``secure="false"``,
    ``permitted-cross-domain-policies`` and the list of granted domains (and the
    Silverlight equivalents). The well-known ``cross-domain-policy`` DOCTYPE line
    is removed by exact shape before parsing; any other DOCTYPE or ENTITY raises
    :class:`UnsafeXmlError`. Malformed XML yields a ``crossdomain.malformed``
    signal next to whatever was read before the error.
    """
    return _policy_signals(xml, "crossdomain.xml")


# --------------------------------------------------------------------------
# humans.txt
# --------------------------------------------------------------------------

_HUMANS_SKIP = (
    "site", "url", "web", "twitter", "contact", "mail", "location", "from", "date",
    "update", "language", "standard", "component", "software", "doctype", "ide", "tool",
    "github", "linkedin", "country", "city", "phone", "tel", "blog", "instagram",
    "facebook", "technolog", "server", "framework", "font", "license", "version",
)
# One to five words; each starts with a letter and may hold letters, ' . and -
_HUMAN_NAME = re.compile(
    r"[^\W\d_](?:[^\W\d_]|['.\-]){0,40}(?:[ ][^\W\d_](?:[^\W\d_]|['.\-]){0,40}){0,4}"
)


def parse_humans_txt(text: Any) -> list:
    """Personal names listed in humans.txt (``Role: Name`` lines). Low value; names only."""
    names: dict[str, None] = {}
    for raw in _decode(text, MAX_HUMANS_CHARS).splitlines():
        key, separator, value = raw[:300].partition(":")
        key = key.strip().lower()
        value = " ".join(value.split())
        if not separator or not key or not value or len(value) > 80:
            continue
        if any(word in key for word in _HUMANS_SKIP):
            continue
        if _HUMAN_NAME.fullmatch(value) and len(names) < MAX_HUMANS_NAMES:
            names[value] = None
    return list(names)


# --------------------------------------------------------------------------
# Everything together
# --------------------------------------------------------------------------

@dataclass
class DiscoveryReport:
    """Result of :func:`analyze_discovery`.

    ``leads`` holds only leads that passed the scope filter (all of them when no
    scope was given); ``out_of_scope`` holds the rest and is never mixed in.
    ``parsed`` maps each analysed path to its parsed model (``Robots``,
    ``Sitemap``, ``SecurityTxt`` or an inventory dict) with values as fetched;
    it is not part of ``to_dict()``.
    """

    base_url: str
    leads: list = field(default_factory=list)
    out_of_scope: list = field(default_factory=list)
    signals: list = field(default_factory=list)
    summary: dict = field(default_factory=dict)
    parsed: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "base_url": self.base_url,
            "summary": self.summary,
            "leads": [lead.to_dict() for lead in self.leads],
            "out_of_scope": [lead.to_dict() for lead in self.out_of_scope],
            "signals": [signal.to_dict() for signal in self.signals],
        }


def _file_kind(path: str) -> str:
    route = path.split("?", 1)[0].split("#", 1)[0].rstrip("/")
    name = route.rsplit("/", 1)[-1].lower()
    if name == "robots.txt":
        return "robots"
    if name == "security.txt":
        return "security"
    if name in ("ads.txt", "app-ads.txt"):
        return "ignored"
    if name == "humans.txt":
        return "humans"
    if name in ("crossdomain.xml", "clientaccesspolicy.xml"):
        return "policy"
    if _well_known_kind(name):
        return "well-known"
    if "sitemap" in name and (name.endswith((".xml", ".gz", ".txt")) or "." not in name):
        return "sitemap"
    return ""


def _file_url(path: str, origin: str) -> str:
    if _ABS_URL.match(path):
        return path if _is_http_url(path) else origin + "/"
    return origin + quote("/" + path.lstrip("/"), safe=_PATH_SAFE)


def analyze_discovery(files: Mapping, *, base_url: str, scope: Any = None, now: Any = None) -> DiscoveryReport:
    """Run every parser over already-fetched discovery files.

    ``files`` maps a path (``/robots.txt``, ``/.well-known/security.txt``,
    ``/sitemap.xml.gz`` ...) or absolute URL to its content (``str`` or
    ``bytes``). Files are recognised by name; ``ads.txt`` is ignored and unknown
    names are listed in the summary. ``base_url`` is the site the files were
    fetched from.

    When ``scope`` (a ``raven.scope.Scope``) is given, every lead is checked
    with ``scope.allows_url``: in-scope leads go to ``leads``, the others are
    counted and listed in ``out_of_scope`` and never mixed in. Pattern leads are
    judged by their origin. ``now`` is forwarded to the security.txt expiry
    check. In ``signals`` the security.txt Policy and Contact entries come first,
    the rest follows in ``sort_signals`` order; ``summary["program"]`` repeats
    both.

    Raises ``ValueError`` for a ``base_url`` that is not an absolute HTTP(S) URL
    or an unusable ``now``, and :class:`DiscoveryError` when ``files`` is not a
    mapping. A file that
    cannot be parsed never aborts the run; it becomes a signal.
    """
    origin = _origin(base_url)
    if not isinstance(files, Mapping):
        raise DiscoveryError("files must be a mapping of path to content")
    moment = _as_utc(now)
    base_host = _host_of(origin)
    items = sorted(((str(key)[:MAX_URL_CHARS], files[key]) for key in files), key=lambda kv: kv[0])

    pairs: list = []
    signals: list = []
    parsed: dict = {}
    analysed: list = []
    ignored: list = []
    unrecognised: list = []
    skipped: list = []
    program = {"policy": [], "contact": []}
    robots_summary: dict = {}
    sitemap_summary = {"files": 0, "urls": 0, "nested_sitemaps": 0, "images": 0, "videos": 0,
                       "news": 0, "alternates": 0, "hosts": {}}
    well_known: dict = {}
    security_seen = False

    for path, content in items[:MAX_FILES]:
        shown = _show(path, 200)
        kind = _file_kind(path)
        if kind == "ignored":
            ignored.append(shown)
            continue
        if not kind:
            unrecognised.append(shown)
            continue
        if not isinstance(content, (str, bytes, bytearray)):
            skipped.append({"path": shown, "reason": "content is not str or bytes"})
            continue
        try:
            if kind == "robots":
                robots = parse_robots(content)
                parsed[path] = robots
                pairs.extend(_robots_lead_pairs(robots, origin))
                for reference in robots.sitemaps[:MAX_SITEMAP_LEADS]:
                    target = _clean_loc(reference, origin + "/")
                    if target:
                        pairs.append(_make_lead(
                            "robots.txt", target, "sitemap", path=reference,
                            detail={"note": "Sitemap listed in robots.txt; it was not fetched here."},
                        ))
                signals.extend(_robots_signals(robots, shown))
                robots_summary = {
                    "groups": len(robots.groups),
                    "rules": robots.rule_count,
                    "disallow_rules": sum(not r.allow for g in robots.groups for r in g.rules),
                    "sitemaps": len(robots.sitemaps),
                    "crawl_delay_any_agent": robots.crawl_delay("*"),
                    "host": _show(robots.host),
                    "unknown_lines": robots.unknown_count,
                    "truncated": robots.truncated,
                }
            elif kind == "sitemap":
                sitemap = parse_sitemap(content, base_url=_file_url(path, origin))
                parsed[path] = sitemap
                _collect_sitemap(sitemap, shown, pairs, signals, sitemap_summary)
            elif kind == "security":
                security_seen = True
                sec = parse_security_txt(content)
                parsed[path] = sec
                signals.extend(_security_signals(sec, moment, shown))
                for name in ("policy", "contact"):
                    for value in getattr(sec, name):
                        value = _show(value)
                        if value not in program[name]:
                            program[name].append(value)
                foreign = [v for v in sec.canonical if _host_of(v) and _host_of(v) != base_host]
                if foreign:
                    signals.append(_signal(
                        "security-txt.canonical-host", "Canonical points at a different host",
                        "info", 0.8, evidence=", ".join(foreign[:5]), location=f"{shown}#Canonical",
                        references=(_REF_SECURITY_TXT,),
                        detail={"note": "The file may belong to another site; check which program rules apply."},
                    ))
            elif kind == "well-known":
                inventory = _well_known_raw(path, content)
                parsed[path] = inventory
                well_known[shown] = _redact_inventory(inventory)
                _collect_well_known(inventory, shown, origin, base_host, pairs, signals)
            elif kind == "policy":
                signals.extend(_policy_signals(content, shown))
            elif kind == "humans":
                names = parse_humans_txt(content)
                parsed[path] = names
                if names:
                    signals.append(_signal(
                        "humans.names", "humans.txt lists personal names",
                        "info", 0.3, evidence=", ".join(names[:5]), location=shown,
                        detail={"names": [_show(n, 80) for n in names], "count": len(names),
                                "note": "Low value; context only."},
                    ))
        except UnsafeXmlError:
            signals.append(_signal(
                "unsafe-xml", "XML with a DOCTYPE or ENTITY declaration was refused unparsed",
                "info", 0.9, location=shown,
                detail={"note": "Not parsed for safety; inspect the file by hand if it matters."},
            ))
        except DiscoveryError as exc:
            signals.append(_signal(
                "parse-error", "Discovery file could not be parsed",
                "info", 0.8, evidence=str(exc), location=shown,
            ))
        analysed.append(shown)

    if not security_seen:
        signals.append(_signal(
            "security-txt.not-supplied", "No security.txt among the supplied files",
            "info", 0.4, location="/.well-known/security.txt", references=(_REF_SECURITY_TXT,),
            detail={"note": "Only says the file was not supplied; find the program rules "
                            "and reporting channel elsewhere before testing."},
        ))

    # De-duplicate, cap, then split by scope. Scope decisions use the raw URL.
    unique: dict = {}
    for lead, scope_url in pairs:
        unique.setdefault((lead.source, lead.url, lead.is_pattern), (lead, scope_url))
    ordered = sorted(unique.values(), key=lambda pair: _lead_key(pair[0]))
    capped = len(ordered) > MAX_LEADS
    ordered = ordered[:MAX_LEADS]
    in_scope: list = []
    out_of_scope: list = []
    for lead, scope_url in ordered:
        if scope is None or _allowed(scope, scope_url):
            in_scope.append(lead)
        else:
            out_of_scope.append(lead)

    signals = _order_signals(signals)
    by_category: dict = {}
    by_source: dict = {}
    for lead in in_scope:
        by_category[lead.category] = by_category.get(lead.category, 0) + 1
        by_source[lead.source] = by_source.get(lead.source, 0) + 1
    by_severity: dict = {}
    for signal in signals:
        by_severity[signal.severity] = by_severity.get(signal.severity, 0) + 1
    hosts = sitemap_summary["hosts"]
    sitemap_summary["hosts"] = dict(sorted(hosts.items(), key=lambda kv: (-kv[1], kv[0]))[:MAX_LISTED])
    if scope is not None:
        sitemap_summary["hosts_out_of_scope"] = sorted(
            host for host in sitemap_summary["hosts"] if not _allowed_host(scope, host)
        )

    summary = {
        "base_url": origin + "/",
        "note": HONOUR_NOTE,
        "program": program,
        "files": {
            "analysed": analysed, "ignored": ignored, "unrecognised": unrecognised[:MAX_LISTED],
            "skipped": skipped, "not_read": max(len(items) - MAX_FILES, 0),
        },
        "leads": {
            "total": len(in_scope), "by_category": dict(sorted(by_category.items())),
            "by_source": dict(sorted(by_source.items())), "capped": capped,
        },
        "scope": {
            "applied": scope is not None, "in_scope": len(in_scope),
            "out_of_scope": len(out_of_scope),
            "base_in_scope": None if scope is None else _allowed(scope, origin + "/"),
        },
        "signals": {"total": len(signals), "by_severity": dict(sorted(by_severity.items()))},
        "robots": robots_summary,
        "sitemaps": sitemap_summary,
        "well_known": well_known,
    }
    return DiscoveryReport(
        base_url=origin + "/", leads=in_scope, out_of_scope=out_of_scope,
        signals=signals, summary=summary, parsed=parsed,
    )


_PINNED_KINDS = ("discovery.security-txt.policy", "discovery.security-txt.contact")


def _order_signals(signals: list) -> list:
    """Policy and Contact first (program rules and reporting channel), then by priority."""
    pinned = sorted(
        (s for s in signals if s.kind in _PINNED_KINDS),
        key=lambda s: (_PINNED_KINDS.index(s.kind), s.location),
    )
    return pinned + sort_signals(s for s in signals if s.kind not in _PINNED_KINDS)


def _allowed(scope: Any, url: str) -> bool:
    try:
        return bool(scope.allows_url(url))
    except (ValueError, UnicodeError, AttributeError, TypeError):
        return False


def _allowed_host(scope: Any, host: str) -> bool:
    try:
        return bool(scope.allows_host(host))
    except (ValueError, UnicodeError, AttributeError, TypeError):
        return False


def _robots_signals(robots: Robots, where: str) -> list:
    refs = (_REF_ROBOTS,)
    signals = []
    if robots.looks_like_html:
        signals.append(_signal(
            "robots.html-body", "robots.txt content looks like an HTML page",
            "info", 0.8, location=where, references=refs,
            detail={"note": "Probably a soft 404; a crawler treats this as no usable rules."},
        ))
    any_agent = [g for g in robots.groups if "*" in g.user_agents]
    if any(not r.allow and r.pattern in ("/", "/*", "*") for g in any_agent for r in g.rules):
        signals.append(_signal(
            "robots.disallow-all", "robots.txt asks all crawlers to stay out of the whole site",
            "info", 0.9, evidence="User-agent: * / Disallow: /", location=where, references=refs,
            detail={"note": HONOUR_NOTE},
        ))
    delay = robots.crawl_delay("*")
    if delay is not None:
        signals.append(_signal(
            "robots.crawl-delay", f"robots.txt requests a crawl delay of {delay:g} s for all agents",
            "info", 0.9, evidence=f"Crawl-delay: {delay:g}", location=where, references=refs,
            detail={"seconds": delay, "note": "Keep automated requests at or below this rate."},
        ))
    if robots.rule_count or robots.sitemaps:
        signals.append(_signal(
            "robots.inventory", "robots.txt parsed",
            "info", 0.9, location=where, references=refs,
            detail={"groups": len(robots.groups), "rules": robots.rule_count,
                    "sitemaps": len(robots.sitemaps), "truncated": robots.truncated,
                    "note": HONOUR_NOTE},
        ))
    return signals


def _collect_sitemap(sitemap: Sitemap, where: str, pairs: list, signals: list, totals: dict) -> None:
    refs = (_REF_SITEMAPS,)
    totals["files"] += 1
    totals["urls"] += len(sitemap.urls)
    totals["nested_sitemaps"] += len(sitemap.sitemaps)
    hosts = totals["hosts"]
    leads = 0
    exposed = []
    for entry in sitemap.urls:
        totals["images"] += len(entry.images)
        totals["videos"] += len(entry.videos)
        totals["news"] += 1 if entry.news else 0
        totals["alternates"] += len(entry.alternates)
        parts = _split_url(entry.loc)
        if parts is None:
            continue
        host = _host_of(entry.loc)
        if host in hosts or len(hosts) < 5000:
            hosts[host] = hosts.get(host, 0) + 1
        if len(exposed) < 5 and _url_has_secret(entry.loc):
            exposed.append(_safe_url(entry.loc))
        if leads < MAX_SITEMAP_LEADS:
            category = classify_path(parts.path + ("?" + parts.query if parts.query else ""))
            if category != "other":
                leads += 1
                pairs.append(_make_lead(
                    "sitemap", entry.loc, category, path=parts.path,
                    detail={"file": where, "note": "Listed in a sitemap; review manually within program rules."},
                ))
    for ref in sitemap.sitemaps[:MAX_SITEMAP_LEADS]:
        pairs.append(_make_lead(
            "sitemap", ref.loc, "sitemap", path=urlsplit(ref.loc).path if _split_url(ref.loc) else "",
            detail={"file": where, "note": "Nested sitemap; it was not fetched here."},
        ))
    signals.append(_signal(
        "sitemap.inventory", "Sitemap parsed",
        "info", 0.9, location=where, references=refs,
        detail={"kind": sitemap.kind, "urls": len(sitemap.urls),
                "nested_sitemaps": len(sitemap.sitemaps), "skipped": sitemap.skipped,
                "truncated": sitemap.truncated, "compressed": sitemap.compressed},
    ))
    if sitemap.errors:
        signals.append(_signal(
            "sitemap.errors", "Sitemap could not be read completely",
            "info", 0.8, evidence="; ".join(sitemap.errors[:3]), location=where, references=refs,
            detail={"errors": [_show(e) for e in sitemap.errors[:MAX_LISTED]]},
        ))
    if exposed:
        signals.append(_signal(
            "sitemap.credential-url", "Sitemap URL carries a credential-like value",
            "low", 0.6, evidence=", ".join(exposed), location=where, references=refs,
            detail={"examples": exposed,
                    "note": "Userinfo or a token-like query parameter in a public sitemap; "
                            "values are masked here. Confirm what it grants before reporting."},
        ))


def _collect_well_known(inventory: dict, where: str, origin: str, base_host: str,
                        pairs: list, signals: list) -> None:
    kind = inventory["kind"]
    if kind in ("openid-configuration", "oauth-authorization-server"):
        refs = (_REF_OAUTH_METADATA,)
        endpoints = inventory["endpoints"]
        for name, url in endpoints.items():
            pairs.append(_make_lead(
                kind, url, "auth", path=urlsplit(url).path,
                detail={"endpoint": name, "file": where,
                        "note": "Advertised authorisation-server endpoint; review within program rules."},
            ))
        if endpoints:
            signals.append(_signal(
                "oidc.endpoints", "Authorisation-server metadata lists endpoints",
                "info", 0.9, evidence=", ".join(sorted(endpoints)[:10]), location=where,
                references=refs,
                detail={"count": len(endpoints), "hosts": inventory["hosts"][:MAX_LISTED]},
            ))
        if "registration_endpoint" in endpoints:
            signals.append(_signal(
                "oidc.registration-endpoint",
                "registration_endpoint advertised (dynamic client registration)",
                "info", 0.9, evidence=_safe_url(endpoints["registration_endpoint"]),
                location=f"{where}#registration_endpoint", references=refs,
                detail={"note": "Whether registration needs authentication is not known from "
                                "metadata; check only if the program rules allow it."},
            ))
        plain = sorted(name for name, url in endpoints.items() if url[:7].lower() == "http://")
        if plain:
            signals.append(_signal(
                "oidc.http-endpoint", "Authorisation-server metadata lists http:// endpoints",
                "low", 0.8, evidence=", ".join(plain[:10]), location=where, references=refs,
                detail={"endpoints": plain[:MAX_LISTED]},
            ))
        issuer_host = _host_of(inventory["issuer"])
        if issuer_host and issuer_host != base_host:
            signals.append(_signal(
                "oidc.issuer-host", "Issuer is on a different host than the site",
                "info", 0.8, evidence=_safe_url(inventory["issuer"]), location=f"{where}#issuer",
                references=refs,
                detail={"note": "The identity provider may belong to a third party and be out of scope."},
            ))
    elif kind == "apple-app-site-association":
        for link in inventory["deep_links"]:
            pattern = link["pattern"]
            if link["exclude"] or not pattern or not pattern.strip("/*?"):
                continue
            normal = _normalize_path(pattern if pattern[0] in "/*" else "/" + pattern)
            is_pattern = "*" in normal or "?" in normal
            category = classify_path(normal.replace("?", ""))
            pairs.append(_make_lead(
                kind, origin + quote(normal, safe=_PATH_SAFE),
                category if category != "other" else "deep-link",
                path=pattern, is_pattern=is_pattern,
                detail={"app_ids": [_show(a, 120) for a in link["app_ids"][:10]], "file": where,
                        "note": "Universal-link path handled by a mobile app; pattern not expanded."},
                scope_url=origin + "/",
            ))
        signals.append(_signal(
            "aasa.inventory", "apple-app-site-association parsed",
            "info", 0.9, evidence=", ".join(inventory["app_ids"][:5]), location=where,
            detail={"app_ids": len(inventory["app_ids"]), "deep_links": len(inventory["deep_links"]),
                    "services": sorted(inventory["services"])},
        ))
    elif kind == "assetlinks":
        for target in inventory["web_targets"]:
            site = target["site"]
            if _is_http_url(site):
                pairs.append(_make_lead(
                    kind, site, "app-association", path=urlsplit(site).path,
                    detail={"relations": [_show(r, 120) for r in target["relations"][:10]], "file": where,
                            "note": "Web origin associated through assetlinks.json."},
                ))
        apps = inventory["android_apps"]
        signals.append(_signal(
            "assetlinks.inventory", "assetlinks.json parsed",
            "info", 0.9, evidence=", ".join(app["package_name"] for app in apps[:5]), location=where,
            detail={"android_apps": len(apps), "web_targets": len(inventory["web_targets"]),
                    "includes": len(inventory["includes"])},
        ))
        sharing = sorted(
            app["package_name"] for app in apps
            if any(rel.endswith("get_login_creds") for rel in app["relations"])
        )
        if sharing:
            signals.append(_signal(
                "assetlinks.login-creds", "assetlinks.json grants get_login_creds (credential sharing)",
                "info", 0.9, evidence=", ".join(sharing[:5]), location=where,
                detail={"packages": [_show(p, 120) for p in sharing[:MAX_LISTED]],
                        "note": "Saved-credential sharing between the site and these apps is declared."},
            ))
