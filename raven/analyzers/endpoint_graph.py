"""API surface map built from URLs and method+URL observations RAVEN already holds.

A flat list of ten thousand URLs hides the structure a reviewer needs. This
module turns observations into a path trie per host, types every path segment,
and derives templated routes such as ``/api/v2/users/{id}/orders/{id}`` with
their counts, methods, statuses, parameter names and a few redacted examples.
It is offline and pure: it sends nothing, builds no requests and proposes
nothing to fetch.

``EndpointMap.from_observations(items)`` accepts URL strings, dicts
``{method, url, status, content_type, auth, source}`` and ``ImportedRequest``
objects. The analyses return plain dataclasses with ``to_dict()``:

* ``resources()`` - REST resource inference (collection and item routes, nested
  ownership chains, which CRUD operations were observed and which were not),
* ``version_siblings()`` - the same route under several API versions, or under
  one version only,
* ``interesting_routes()`` - admin, internal, debug, management, export, auth,
  payment, upload, webhook, GraphQL, impersonation and feature-flag naming,
* ``id_bearing_routes()`` - authorisation-boundary review candidates,
* ``auth_matrix()`` - per route and method, what was observed with and without
  credentials (only when ``auth`` flags were supplied),
* ``host_summary()``, ``coverage()``, ``render_tree()``, ``to_openapi_stub()``
  and ``to_signals()``.

Limits, stated plainly:

* Everything here describes *what was observed*. "Not observed" means the
  capture does not contain it; it never means a method, route or protection is
  absent on the server. No analysis is a vulnerability verdict.
* Segment typing is a shape heuristic. Integers become ``{id}`` and UUIDs
  ``{uuid}`` exactly as ``raven.analysis.family`` does; the map additionally
  types hashes, tokens, dates, e-mail addresses, locales and versions, and keeps
  a one or two digit number directly after ``api``/``rest`` as a version
  (``/rest/api/2/issue``), where ``family`` would write ``{id}``.
* Slugs and names cannot be told from fixed path words by shape, so literal
  siblings are folded into ``{slug}``/``{name}`` only by cardinality
  (``slug_fold`` slug-shaped or digit-bearing siblings, ``literal_fold`` siblings
  of any shape). A parent with that many genuinely different fixed endpoints is
  folded too; pass ``0`` to disable either rule. Folded values are counted and
  sampled, never dropped.
* Distinct identifiers are counted per path position (shared by every route
  through that position) and capped at ``MAX_VALUES``.
* Examples keep the three smallest URLs per route. Query values, matrix
  parameters and token-shaped path segments are redacted by name and shape. A
  secret that looks like an ordinary word, or a token shorter than 16
  characters, is not recognised and stays in the route as a literal segment.
* For ``ImportedRequest`` items the ``auth`` flag is derived from the presence
  of credential headers, and is unknown when no headers were recorded.
* Work is bounded: ``MAX_OBSERVATIONS`` items, ``MAX_NODES`` trie nodes,
  ``MAX_PATH_SEGMENTS`` segments per path (the remainder becomes ``{rest}``).
  What was cut is reported in ``EndpointMap.stats``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, fields, is_dataclass
from itertools import islice
from typing import Any, Iterable, Mapping, Optional
from urllib.parse import quote, unquote, unquote_plus, urljoin, urlsplit

from ..analysis import clean
from ..importers.base import in_scope
from ..scope import Scope, hostname
from .base import Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "CRUD_OPERATIONS",
    "INTEREST_CATEGORIES",
    "SEGMENT_KINDS",
    "AuthRow",
    "Coverage",
    "CoverageItem",
    "EndpointMap",
    "HostSummary",
    "IdRoute",
    "IdSlot",
    "InterestingRoute",
    "MapStats",
    "Resource",
    "Route",
    "VersionSibling",
    "classify_segment",
    "route_template",
]

ANALYZER = "endpoint_graph"

# Work bounds. Every one of them applies before a regular expression runs.
MAX_OBSERVATIONS = 200_000
MAX_URL_CHARS = 8_192
MAX_HOSTS = 5_000
MAX_NODES = 300_000
MAX_PATH_SEGMENTS = 24
MAX_SEGMENT_CHARS = 200
MAX_VALUES = 2_000            # distinct values remembered per variable position
MAX_QUERY_PAIRS = 64
MAX_PARAMS_PER_ROUTE = 100
MAX_PARAM_CHARS = 64
MAX_EXAMPLES = 3
MAX_EXAMPLE_CHARS = 300
MAX_CONTENT_TYPES = 8
MAX_SOURCES = 8
MAX_TESTED = 100_000
MAX_COVERAGE_WALKS = 500_000      # host lookups one coverage() call may spend on bare paths
MAX_RESULTS = 5_000
MAX_TREE_LINES = 5_000
_MAX_CACHE = 100_000

# Cardinality folding: how many literal siblings turn a position into a variable.
SLUG_FOLD = 5                 # slug-shaped or digit-bearing siblings
DATE_FOLD = 6                 # date-shaped "versions" (a blog archive, not an API)
LITERAL_FOLD = 50             # siblings of any shape
SEQUENTIAL_GAP = 16           # median gap at or below this reads as sequential

SEGMENT_KINDS = (
    "literal", "version", "locale", "int", "uuid", "date", "email", "hash",
    "base64", "slug", "name", "file", "opaque", "rest",
)
CRUD_OPERATIONS = ("list", "create", "read", "update", "delete")

_PLACEHOLDER = {
    "int": "{id}", "uuid": "{uuid}", "date": "{date}", "email": "{email}",
    "locale": "{locale}", "hash": "{hash}", "base64": "{token}", "slug": "{slug}",
    "name": "{name}", "opaque": "{blob}", "rest": "{rest}",
}
# Variable kinds that identify an object (dates, locales and tails do not).
_ID_KINDS = frozenset({"int", "uuid", "hash", "base64", "email", "slug", "name", "opaque", "file"})
_ID_WEIGHT = {"int": 30, "email": 22, "file": 20, "uuid": 18, "hash": 18,
              "base64": 12, "slug": 12, "name": 12, "opaque": 8}
_SAMPLE_KINDS = frozenset({"int", "uuid", "slug", "name", "date", "locale"})
_REDACT_KINDS = frozenset({"hash", "base64", "opaque"})

_METHOD_ORDER = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT", "OTHER", "?")
_METHODS = frozenset(_METHOD_ORDER[:-2])
_METHOD_RANK = {name: rank for rank, name in enumerate(_METHOD_ORDER)}
_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_OPENAPI_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE")

_API_PREFIX = frozenset({"api", "apis", "rest", "services", "ws"})
_BARE_LANGS = frozenset({
    "en", "fr", "de", "es", "pt", "nl", "ru", "ja", "zh", "ko", "ar", "tr", "pl",
    "sv", "da", "fi", "cs", "el", "hu", "ro", "uk", "th", "vi",
})
_LANGS = _BARE_LANGS | frozenset({
    "it", "he", "hi", "id", "no", "nb", "bg", "hr", "sk", "sl", "sr", "lt", "lv",
    "et", "ms", "fa", "ur", "bn", "ta", "ca", "eu", "gl", "is", "ga",
})
_REGIONS = frozenset({
    "us", "gb", "uk", "ca", "au", "nz", "ie", "za", "in", "sg", "hk", "de", "at",
    "ch", "fr", "be", "nl", "es", "mx", "ar", "cl", "co", "pt", "br", "it", "ru",
    "ua", "pl", "cz", "sk", "hu", "ro", "gr", "tr", "il", "sa", "ae", "eg", "jp",
    "kr", "cn", "tw", "th", "vn", "id", "my", "ph", "se", "no", "dk", "fi",
})

_STATIC_EXT = frozenset({
    "js", "mjs", "css", "map", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp",
    "avif", "bmp", "woff", "woff2", "ttf", "eot", "otf", "mp4", "webm", "mp3",
    "wav", "ogg", "wasm",
})
_BACKUP_EXT = frozenset({
    "bak", "old", "orig", "backup", "swp", "sql", "db", "sqlite", "dump", "zip",
    "tar", "gz", "tgz", "bz2", "7z", "rar",
})
_EXTENSIONS = _STATIC_EXT | _BACKUP_EXT | frozenset({
    "html", "htm", "xhtml", "pdf", "txt", "csv", "tsv", "xml", "json", "yaml",
    "yml", "md", "rss", "atom", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "rtf", "php", "asp", "aspx", "jsp", "jspx", "do", "action", "cgi", "pl",
    "py", "rb", "cfm", "ashx", "asmx", "svc", "log", "conf", "config", "cfg",
    "ini", "env", "key", "pem", "p12", "pfx", "crt", "cer", "jks", "properties",
    "lock", "toml", "wsdl",
})

# Anchored, bounded patterns: every one runs with fullmatch on at most
# MAX_SEGMENT_CHARS characters and none nests an unbounded quantifier.
_UNSAFE_URL = re.compile(r"[\x00-\x20\x7f\\]")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}")      # the shape raven.analysis.family uses
_DATE = re.compile(
    r"(?:19|20)[0-9]{2}-(?:0[1-9]|1[0-2])"
    r"(?:-(?:0[1-9]|[12][0-9]|3[01])"
    r"(?:[Tt][0-9]{2}:[0-9]{2}(?::[0-9]{2})?(?:\.[0-9]{1,9})?(?:[Zz]|[+-][0-9]{2}:?[0-9]{2})?)?)?"
)
_VERSION = re.compile(
    r"[vV][0-9]{1,4}(?:[._][0-9]{1,4}){0,2}(?:[-_.]?(?:alpha|beta|rc|preview|dev)[0-9]{0,3})?"
)
_DOTTED = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,4}){1,2}")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,6}")
_LOCALE = re.compile(r"([a-z]{2})[-_]([A-Z]{2}|[a-z]{2})")
_HEX = re.compile(r"[0-9a-fA-F]{12,}")
_TOKEN = re.compile(r"[A-Za-z0-9_\-+=.~]{16,}")
_TOKEN_SPLIT = re.compile(r"[_\-+=.~]")
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
_HAS_DIGIT = re.compile(r"[0-9]")
_HAS_LOWER = re.compile(r"[a-z]")
_HAS_UPPER = re.compile(r"[A-Z]")
_HAS_ALPHA = re.compile(r"[A-Za-z]")
_SAFE_SEGMENT = re.compile(r"[A-Za-z0-9._~!$&'()*+,=:@%_-]+")
_SAFE_NAME = re.compile(r"[A-Za-z0-9_.\-\[\]]{1,64}")
_CONTENT_TYPE = re.compile(r"[a-z0-9!#$&^_.+-]{1,60}/[a-z0-9!#$&^_.+-]{1,60}")
_SECRET_VALUE = re.compile(r"[A-Za-z0-9_\-+/=.~]{20,}")
_STEM_SPLIT = re.compile(r"([._-])")
_CAMEL = re.compile(r"([a-z0-9])([A-Z])")
_WORD_SPLIT = re.compile(r"[^a-z0-9]+")
_BRACED = re.compile(r"\{([a-z]{1,10})\}")
_NON_IDENT = re.compile(r"[^A-Za-z0-9]+")
_SLASHES = re.compile(r"/{2,}")

_SECRET_NAME_PARTS = (
    "token", "secret", "passw", "pwd", "apikey", "api_key", "api-key", "signature",
    "session", "credential", "jwt", "auth", "nonce", "csrf", "xsrf", "hmac",
    "bearer", "cookie", "saml", "assertion", "ticket",
)
_SECRET_NAME_WORDS = frozenset({"key", "sig", "sid", "otp", "code", "pin", "hash", "pass"})

_API1 = "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"
_API5 = "https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/"
_API9 = "https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/"

# category -> (queue weight, reason, review priority)
_CATEGORY = {
    "impersonation": (40, "impersonation or act-as function", "medium"),
    "management": (38, "management or actuator-style endpoint", "medium"),
    "debug": (36, "debug or diagnostics surface", "medium"),
    "admin": (35, "administrative surface", "low"),
    "export": (34, "export, download or backup endpoint", "low"),
    "internal": (32, "internal or private naming", "low"),
    "password-reset": (30, "password or account-recovery flow", "low"),
    "payment": (30, "payment or billing function", "low"),
    "upload": (28, "file upload or import", "low"),
    "feature-flags": (26, "feature flags or experiments", "low"),
    "graphql": (25, "GraphQL endpoint", "low"),
    "webhook": (24, "webhook or callback receiver", "low"),
    "auth": (22, "authentication or session flow", "low"),
    "api-docs": (15, "API description or documentation", "info"),
}
INTEREST_CATEGORIES = tuple(_CATEGORY)
_CATEGORY_RANK = {name: rank for rank, name in enumerate(INTEREST_CATEGORIES)}

_CATEGORY_WORDS = {
    "impersonation": (
        "impersonate", "impersonation", "impersonateuser", "masquerade", "sudo",
        "loginas", "actas", "switchuser", "runas", "assumerole",
    ),
    "management": (
        "actuator", "heapdump", "threaddump", "jolokia", "configprops", "httptrace",
        "beans", "loggers", "env", "metrics", "prometheus", "health", "healthz",
        "healthcheck", "readyz", "livez", "serverstatus", "serverinfo", "management",
        "monitoring", "jmx", "hystrix", "druid", "nacos", "eureka", "elmah",
    ),
    "debug": (
        "debug", "debugger", "pprof", "phpinfo", "profiler", "trace", "stacktrace",
        "xdebug", "telescope", "clockwork", "diagnostics", "diag", "test", "testing",
        "dev", "devtools", "sandbox", "staging",
    ),
    "admin": (
        "admin", "admins", "administrator", "administration", "administrative",
        "adm", "backoffice", "console", "dashboard", "cpanel", "controlpanel",
        "manager", "manage", "staff", "superuser", "superadmin", "root", "sysadmin",
        "moderator", "moderation", "wpadmin",
    ),
    "export": (
        "export", "exports", "download", "downloads", "backup", "backups", "dump",
        "dumps", "archive", "archives", "snapshot", "snapshots", "extract",
    ) + tuple(sorted(_BACKUP_EXT)),
    "internal": ("internal", "internals", "private", "intranet", "corp", "hidden", "restricted"),
    "password-reset": (
        "password", "passwords", "passwd", "pwd", "forgot", "forgotten", "recover",
        "recovery", "resetpassword", "passwordreset", "forgotpassword",
    ),
    "payment": (
        "payment", "payments", "pay", "billing", "invoice", "invoices", "checkout",
        "charge", "charges", "refund", "refunds", "subscription", "subscriptions",
        "card", "cards", "wallet", "wallets", "payout", "payouts", "transfer",
        "transfers", "transaction", "transactions", "withdraw", "withdrawal",
        "withdrawals", "deposit", "deposits", "coupon", "coupons", "voucher",
        "vouchers", "credit", "credits", "balance", "balances", "purchase",
        "purchases", "stripe", "paypal", "iban",
    ),
    "upload": (
        "upload", "uploads", "uploader", "fileupload", "import", "imports",
        "attachment", "attachments", "avatar", "avatars", "multipart", "media",
    ),
    "feature-flags": (
        "featureflag", "featureflags", "featuretoggle", "featuretoggles", "flag",
        "flags", "toggle", "toggles", "features", "experiment", "experiments",
        "launchdarkly", "unleash", "flipper", "abtest", "rollout", "rollouts",
    ),
    "graphql": ("graphql", "graphiql", "gql", "playground", "altair", "voyager"),
    "webhook": ("webhook", "webhooks", "hook", "hooks", "callback", "callbacks"),
    "auth": (
        "auth", "oauth", "oauth2", "oidc", "saml", "sso", "login", "logout",
        "signin", "signup", "register", "registration", "token", "tokens",
        "session", "sessions", "authorize", "authorization", "authenticate",
        "authentication", "2fa", "mfa", "otp", "totp", "verify", "verification",
        "invite", "invitation", "magiclink", "apikey", "apikeys", "credentials",
        "jwks", "userinfo", "introspect", "revoke", "refresh",
    ),
    "api-docs": ("swagger", "swaggerui", "openapi", "apidocs", "apidoc", "redoc", "wsdl"),
}
_WORD_CATEGORY: dict[str, str] = {}
for _category in INTEREST_CATEGORIES:                 # first (highest weight) category wins a word
    for _word in _CATEGORY_WORDS[_category]:
        _WORD_CATEGORY.setdefault(_word, _category)
del _category, _word
_RESET_CONTEXT = frozenset({"account", "accounts", "credentials", "user", "users", "auth", "login"})


# --------------------------------------------------------------------------- results

def _plain(value: Any) -> Any:
    """JSON-friendly copy of a result value (results nest two or three levels at most)."""
    if is_dataclass(value) and not isinstance(value, type):
        return {f.name: _plain(getattr(value, f.name)) for f in fields(value)}
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_plain(v) for v in value]
    return value


class _Result:
    def to_dict(self) -> dict:
        return _plain(self)


@dataclass(frozen=True)
class MapStats(_Result):
    """What the build accepted, dropped and cut."""

    observations: int = 0         # items read
    accepted: int = 0
    out_of_scope: int = 0         # dropped by the supplied Scope
    invalid: int = 0              # not an absolute http(s) URL, malformed item
    oversized: int = 0            # URL longer than MAX_URL_CHARS
    capacity_dropped: int = 0     # MAX_NODES or MAX_HOSTS reached
    truncated: bool = False       # more than MAX_OBSERVATIONS items were supplied
    hosts: int = 0
    routes: int = 0
    folded_literals: int = 0      # literal segments folded into {slug}/{name}/{date}


@dataclass(frozen=True)
class Route(_Result):
    """One templated route and what was observed on it."""

    host: str
    path: str
    kinds: tuple                  # segment kind per path segment
    observations: int
    methods: dict                 # method -> count ("?" when no method was recorded)
    statuses: dict                # status -> count ("unknown" when none was recorded)
    params: tuple                 # query parameter names seen
    params_omitted: int           # parameter observations beyond MAX_PARAMS_PER_ROUTE
    content_types: tuple
    sources: tuple
    examples: tuple               # redacted concrete URLs
    folded: int                   # distinct literal values folded into this route's variables


@dataclass(frozen=True)
class Resource(_Result):
    """A REST resource inferred from route shape."""

    host: str
    name: str
    kind: str                     # "collection" | "sub-resource"
    collection: str               # route of the collection (or of the sub-resource)
    collection_observed: bool
    item: str                     # route of one item, "" when none was seen
    item_observed: bool
    parents: tuple                # owning resources, outermost first
    chain: str                    # "users -> orders -> items"
    collection_methods: tuple
    item_methods: tuple
    operations: tuple             # CRUD operations observed
    not_observed: tuple           # CRUD operations absent from the capture
    observations: int
    note: str


@dataclass(frozen=True)
class VersionSibling(_Result):
    """One route compared across the API versions seen under the same prefix."""

    host: str
    route: str                    # the version segment is written {version}
    kind: str                     # "multi-version" | "single-version"
    versions: tuple               # versions the route was observed under
    not_observed_in: tuple        # sibling versions without this route in the capture (first 20)
    only_older: bool              # observed only under versions older than the newest seen
    methods_by_version: dict
    note: str


@dataclass(frozen=True)
class InterestingRoute(_Result):
    host: str
    route: str
    categories: tuple
    reasons: tuple
    score: int
    methods: tuple
    observations: int
    example: str


@dataclass(frozen=True)
class IdSlot(_Result):
    """One identifier position inside a route."""

    position: int                 # 0-based segment index
    placeholder: str
    kind: str
    distinct: int
    capped: bool                  # True when more than MAX_VALUES values were seen
    sequential: bool
    low: Optional[int]            # smallest / largest integer seen
    high: Optional[int]
    sample: tuple


@dataclass(frozen=True)
class IdRoute(_Result):
    """A route that addresses objects by identifier: an authorisation-boundary review candidate."""

    host: str
    route: str
    slots: tuple
    distinct_ids: int
    sequential: bool
    score: int
    methods: tuple
    observations: int
    example: str
    note: str


@dataclass(frozen=True)
class AuthRow(_Result):
    """What one route+method returned with and without credentials."""

    host: str
    route: str
    method: str
    with_auth: dict               # status -> count
    without_auth: dict
    observation: str              # success-both | inconclusive | denied-without | no-status | without-only | with-only
    note: str
    example: str


@dataclass(frozen=True)
class HostSummary(_Result):
    host: str
    schemes: tuple
    observations: int
    routes: int
    methods: dict
    status_classes: dict
    max_depth: int
    id_routes: int
    interesting_routes: int
    versions: tuple
    top_level: tuple
    sources: tuple


@dataclass(frozen=True)
class CoverageItem(_Result):
    host: str
    method: str
    route: str
    observations: int


@dataclass(frozen=True)
class Coverage(_Result):
    """Observed method+route pairs against a list of recorded manual tests."""

    total: int
    tested: int
    percent: float
    untested: tuple               # CoverageItem, capped at MAX_RESULTS
    untested_omitted: int
    unmatched: tuple              # tested entries that match no observed route (first 200)
    truncated: bool               # tested entries beyond MAX_TESTED or the lookup budget were not read


# --------------------------------------------------------------------------- segment typing

def _safe_literal(segment: str) -> str:
    """A path segment that is safe to print and can never look like a placeholder."""
    if _SAFE_SEGMENT.fullmatch(segment):
        return segment
    return quote(clean(segment, MAX_SEGMENT_CHARS), safe="%._~!$&'()*+,=:@-") or "_"


def _slug_shaped(text: str) -> bool:
    """words-joined-by-dashes: three or more parts, or two parts where one is a number."""
    if "-" not in text and "_" not in text:
        return False
    parts = text.replace("_", "-").split("-")
    if len(parts) < 2 or len(parts) > 40:
        return False
    numeric = 0
    for part in parts:
        if not part or not part.isascii():
            return False
        if part.isdigit():
            numeric += 1
        elif not part.isalpha():
            return False
    return len(parts) >= 3 or numeric == 1


def _id_shape(text: str) -> str:
    """Kind of an identifier-shaped text, or "" (no context, used for file stems too)."""
    if text.isdigit():
        return "int"
    if _UUID.fullmatch(text):
        return "uuid"
    if _DATE.fullmatch(text):
        return "date"
    if _HEX.fullmatch(text) and _HAS_DIGIT.search(text) and _HAS_ALPHA.search(text):
        return "hash"
    return ""


def _token_shaped(text: str) -> bool:
    """Random-looking text of 16+ characters: a JWT, mixed-case base64, or a long digit/letter run."""
    n = len(text)
    if n < 16:
        return False
    if _JWT.fullmatch(text):
        return True
    if not _HAS_DIGIT.search(text) or not _TOKEN.fullmatch(text):
        return False
    if _HAS_LOWER.search(text) and _HAS_UPPER.search(text):
        return True
    for part in _TOKEN_SPLIT.split(text):            # "sess_<20 hex>" is a token, "my-post-2024" is not
        size = len(part)
        if size >= 16:
            digits = sum(1 for c in part if c.isdigit())
            if digits >= 3 and size - digits >= 3:
                return True
    return False


def _file_key(stem: str, ext: str) -> tuple[str, bool]:
    """Template for a file segment: identifier-like stems and content hashes become placeholders."""
    kind = _id_shape(stem)
    if kind:
        return _PLACEHOLDER[kind] + "." + ext, True
    parts = _STEM_SPLIT.split(stem)                  # [text, separator, text, ...]
    if len(parts) > 41:
        return "", False
    if len(parts) < 3:
        parts = []                                   # no separator: nothing to template part by part
    variable = False
    for i in range(0, len(parts), 2):
        part = parts[i]
        n = len(part)
        if n < 8 or not part.isascii() or not part.isalnum() or not _HAS_DIGIT.search(part):
            continue
        hexish = _HEX.fullmatch(part) if n >= 12 else all(c in "0123456789abcdefABCDEF" for c in part)
        mixed = _HAS_LOWER.search(part) and _HAS_UPPER.search(part)
        if (hexish and _HAS_ALPHA.search(part)) or mixed:
            parts[i] = "{hash}"
            variable = True
    if variable:
        return "".join(p if p == "{hash}" else _safe_literal(p) for p in parts if p) + "." + ext, True
    if _token_shaped(stem):
        return "{token}." + ext, True
    return "", False


def _classify(segment: str, ctx: int) -> tuple[str, str, bool, int]:
    """(template text, kind, is variable, fold hint) for one raw path segment.

    ``ctx`` is 1 for the first segment, 2 directly after an API prefix word and
    0 elsewhere. Fold hints: 1 slug-shaped, 2 letters and digits, 3 date-shaped
    version.
    """
    if ";" in segment:                                   # matrix parameters are not part of the name
        segment = segment.split(";", 1)[0] or ";"
    n = len(segment)
    if n > MAX_SEGMENT_CHARS:
        return "{blob}", "opaque", True, 0
    text = unquote(segment) if "%" in segment else segment
    if text.isascii():
        if text.isdigit():
            if ctx == 2 and n <= 2:
                return segment, "version", False, 0
            return "{id}", "int", True, 0
        if text.isalpha():
            if n == 2 and ctx == 1 and text in _BARE_LANGS:
                return "{locale}", "locale", True, 0
            return segment, "literal", False, 0
        if "@" in text and _EMAIL.fullmatch(text):
            return "{email}", "email", True, 0
        first = text[0]
        if first in "vV" and _VERSION.fullmatch(text):
            return _safe_literal(segment), "version", False, 0
        if first.isdigit():
            if _DATE.fullmatch(text):
                if ctx:
                    return _safe_literal(segment), "version", False, 3
                return "{date}", "date", True, 0
            if _DOTTED.fullmatch(text):
                return _safe_literal(segment), "version", False, 0
        if n >= 36 and _UUID.fullmatch(text):
            return "{uuid}", "uuid", True, 0
        if n == 5:
            m = _LOCALE.fullmatch(text)
            if m and m.group(1) in _LANGS and (m.group(2).isupper() or m.group(2) in _REGIONS):
                return "{locale}", "locale", True, 0
        if "." in text:
            stem, _, ext = text.rpartition(".")
            if stem and ext.lower() in _EXTENSIONS:
                key, variable = _file_key(stem, ext)
                if variable:
                    return key, "file", True, 0
                return _safe_literal(segment), "file", False, 0
        if n >= 12 and _HEX.fullmatch(text) and _HAS_DIGIT.search(text) and _HAS_ALPHA.search(text):
            return "{hash}", "hash", True, 0
        if _slug_shaped(text):
            return _safe_literal(segment), "literal", False, 1
        if _token_shaped(text):
            return "{token}", "base64", True, 0
        if _HAS_DIGIT.search(text) and _HAS_ALPHA.search(text):
            return _safe_literal(segment), "literal", False, 2
    return _safe_literal(segment), "literal", False, 0


def _context(depth: int, previous: str) -> int:
    if depth == 0:
        return 1
    return 2 if depth <= 2 and previous in _API_PREFIX else 0


def classify_segment(segment: Any, *, index: int = 0, previous: str = "") -> tuple[str, str]:
    """``(kind, template text)`` for one path segment, by shape alone.

    ``index`` is the 0-based position in the path and ``previous`` the segment
    before it; both only matter for versions and locales. Cardinality folding
    (``{slug}``, ``{name}``) needs the whole map and is not applied here.
    """
    text = bound(segment, MAX_SEGMENT_CHARS + 1)
    if not text or "/" in text:
        return "literal", _safe_literal(text.replace("/", "%2F")) if text else ""
    try:
        depth = max(int(index), 0)
    except (TypeError, ValueError):
        depth = 0
    key, kind, _, _ = _classify(text, _context(depth, bound(previous, MAX_SEGMENT_CHARS)))
    return kind, key


def _split_path(path: str) -> tuple[list, bool]:
    """Non-empty segments up to the depth cap, and whether the path goes deeper."""
    if "//" in path:
        path = _SLASHES.sub("/", path)
    segments = [s for s in path.split("/", MAX_PATH_SEGMENTS + 2) if s]
    if len(segments) > MAX_PATH_SEGMENTS:
        return segments[:MAX_PATH_SEGMENTS], True
    return segments, False


def route_template(url: Any) -> str:
    """Path template of one URL or path by shape alone (no folding), e.g. ``/users/{id}``.

    Returns ``""`` for input that is not a URL or path.
    """
    if not isinstance(url, (str, bytes, bytearray)):
        return ""
    text = bound(url, MAX_URL_CHARS + 1)
    if not text or len(text) > MAX_URL_CHARS or _UNSAFE_URL.search(text):
        return ""
    try:
        path = urlsplit(text).path
    except ValueError:
        return ""
    segments, deep = _split_path(path)
    keys, previous = [], ""
    for depth, segment in enumerate(segments):
        previous = _classify(segment, _context(depth, previous))[0]
        keys.append(previous)
    if deep:
        keys.append("{rest}")
    return "/" + "/".join(keys)


# --------------------------------------------------------------------------- redaction

def _secret_name(name: str) -> bool:
    lowered = name.lower()
    if any(part in lowered for part in _SECRET_NAME_PARTS):
        return True
    words = _WORD_SPLIT.split(_CAMEL.sub(r"\1 \2", name).lower())
    return any(word in _SECRET_NAME_WORDS for word in words)


def _secret_value(value: str) -> bool:
    n = len(value)
    if n < 16:
        return False
    if _JWT.match(value):
        return True
    if value.startswith("/") or "://" in value or _UUID.fullmatch(value):
        return False
    if n >= 20 and _SECRET_VALUE.fullmatch(value):
        return bool(_HAS_DIGIT.search(value) and _HAS_ALPHA.search(value))
    return _token_shaped(value)


def _param_name(raw: str) -> str:
    text = raw[: MAX_PARAM_CHARS * 4]
    if "%" in text or "+" in text:
        text = unquote_plus(text)
    if _token_shaped(text):                      # a bare token used as the key
        return redact(text)
    if _SAFE_NAME.fullmatch(text):
        return text
    return clean(text, MAX_PARAM_CHARS)


def _redact_segment(segment: str) -> str:
    name, marker, matrix = segment.partition(";")
    out = ""
    if name:
        key, kind, _, _ = _classify(name, 0)
        # Hashed static assets stay readable; a token-named document or export does not.
        hidden = kind == "file" and ("{token}" in key or "{hash}" in key) and (
            key.rpartition(".")[2].lower() not in _STATIC_EXT)
        out = redact(name) if kind in _REDACT_KINDS or hidden else clean(name, 80)
    if matrix:
        for pair in matrix.split(";", 8)[:8]:
            key, eq, value = pair.partition("=")
            key = redact(key) if _token_shaped(key) else clean(key, 40)
            out += ";" + key + (eq + redact(value) if eq else "")
    elif marker and not name:
        out = ";"
    return out


def _redact_query(query: str) -> str:
    pairs = query.split("&", MAX_QUERY_PAIRS)
    shown, out = pairs[:12], []
    for pair in shown:
        raw_name, eq, raw_value = pair.partition("=")
        name = unquote_plus(raw_name[: MAX_PARAM_CHARS * 4])
        if not eq:
            out.append(redact(name) if _token_shaped(name) else clean(name, MAX_PARAM_CHARS))
            continue
        value = unquote_plus(raw_value[:2048])
        if len(raw_value) > 2048 or _secret_name(name) or _secret_value(value):
            value = redact(value)
        else:
            value = clean(raw_value, 80)
        shown_name = redact(name) if _token_shaped(name) else clean(name, MAX_PARAM_CHARS)
        out.append(shown_name + "=" + value)
    text = "&".join(out)
    if len(pairs) > len(shown):
        text += "&…"
    return text


def _example_url(host: str, example: tuple) -> str:
    path, query, scheme = example
    parts = path.split("/", MAX_PATH_SEGMENTS + 2)
    shown = "/".join(_redact_segment(p) for p in parts[: MAX_PATH_SEGMENTS + 2])
    if len(parts) > MAX_PATH_SEGMENTS + 2:
        shown += "/…"
    text = f"{scheme}://{host}{shown or '/'}"
    if query:
        text += "?" + _redact_query(query)
    return clip(text, MAX_EXAMPLE_CHARS)


# --------------------------------------------------------------------------- trie

class _Node:
    __slots__ = ("key", "kind", "hint", "children", "stats", "values", "over", "folded")

    def __init__(self, key: str, kind: str, hint: int = 0):
        self.key = key
        self.kind = kind
        self.hint = hint
        self.children: Optional[dict] = None
        self.stats: Optional[_Stats] = None
        self.values: Optional[set] = None        # distinct raw values, variable nodes only
        self.over = False
        self.folded = 0


class _Stats:
    __slots__ = ("count", "ms", "params", "params_over", "ctypes", "sources", "examples", "auth")

    def __init__(self):
        self.count = 0
        self.ms: dict = {}                       # (method, status) -> count; status 0 = not recorded
        self.params: dict = {}
        self.params_over = 0
        self.ctypes: dict = {}
        self.sources: dict = {}
        self.examples: list = []                 # smallest (path, query, scheme) tuples, raw
        self.auth: Optional[dict] = None         # (method, bool) -> {status: count}


class _Host:
    __slots__ = ("key", "root", "schemes", "count")

    def __init__(self, key: str):
        self.key = key
        self.root = _Node("", "literal")
        self.schemes: set = set()
        self.count = 0


_INT_INFO = ("{id}", "int", True, 0)
_REST_INFO = ("{rest}", "rest", False, 0)


class _R:
    """Internal route record: the trie path of one terminal node."""

    __slots__ = ("host", "path", "trail", "stats", "interest")

    def __init__(self, host: str, path: str, trail: tuple, stats: _Stats):
        self.host = host
        self.path = path
        self.trail = trail
        self.stats = stats
        self.interest: Optional[tuple] = None


def _bump(counter: dict, key: Any, limit: int, amount: int = 1) -> None:
    if key in counter:
        counter[key] += amount
    elif len(counter) < limit:
        counter[key] = amount


def _keep_example(examples: list, candidate: tuple) -> None:
    if len(examples) < MAX_EXAMPLES:
        if candidate not in examples:
            examples.append(candidate)
            examples.sort()
    elif candidate < examples[-1] and candidate not in examples:
        examples[-1] = candidate
        examples.sort()


def _merge_stats(dst: _Stats, src: _Stats) -> None:
    dst.count += src.count
    for key, n in src.ms.items():
        dst.ms[key] = dst.ms.get(key, 0) + n
    for name, n in src.params.items():
        if name in dst.params:
            dst.params[name] += n
        elif len(dst.params) < MAX_PARAMS_PER_ROUTE:
            dst.params[name] = n
        else:
            dst.params_over += n
    dst.params_over += src.params_over
    for name, n in src.ctypes.items():
        _bump(dst.ctypes, name, MAX_CONTENT_TYPES, n)
    for name, n in src.sources.items():
        _bump(dst.sources, name, MAX_SOURCES, n)
    for example in src.examples:
        _keep_example(dst.examples, example)
    if src.auth:
        if dst.auth is None:
            dst.auth = {}
        for key, statuses in src.auth.items():
            mine = dst.auth.setdefault(key, {})
            for status, n in statuses.items():
                mine[status] = mine.get(status, 0) + n


def _merge_nodes(dst: _Node, src: _Node) -> None:
    """Merge ``src`` (and its subtree) into ``dst`` without recursion."""
    stack = [(dst, src)]
    while stack:
        a, b = stack.pop()
        if b.stats is not None:
            if a.stats is None:
                a.stats = b.stats
            else:
                _merge_stats(a.stats, b.stats)
        if b.values is not None:
            if a.values is None:
                a.values = set()
            if len(a.values) + len(b.values) <= MAX_VALUES:
                a.values |= b.values
            else:                                 # sorted, so the kept subset does not depend on hashing
                for value in sorted(b.values):
                    if value in a.values:
                        continue
                    if len(a.values) >= MAX_VALUES:
                        a.over = True
                        break
                    a.values.add(value)
            a.over = a.over or b.over
        a.folded += b.folded
        if b.children:
            if a.children is None:
                a.children = {}
            for key in sorted(b.children):
                child = b.children[key]
                mine = a.children.get(key)
                if mine is None:
                    a.children[key] = child
                else:
                    stack.append((mine, child))


def _method(value: Any) -> str:
    if value is None or value == "":
        return "?"
    text = str(value)[:16].strip().upper()
    if not text:
        return "?"
    return text if text in _METHODS else "OTHER"


_KNOWN_METHODS = {name: name for name in _METHODS}


def _status(value: Any) -> int:
    if type(value) is int:
        return value if 100 <= value <= 599 else 0
    if isinstance(value, str) and len(value) == 3 and value.isascii() and value.isdigit():
        number = int(value)
        return number if 100 <= number <= 599 else 0
    return 0


def _content_type(value: Any) -> str:
    if not value or not isinstance(value, (str, bytes, bytearray)):
        return ""
    text = bound(value, 200).split(";", 1)[0].strip().lower()
    return text if _CONTENT_TYPE.fullmatch(text) else ""


def _source(value: Any) -> str:
    if not value or not isinstance(value, (str, bytes, bytearray)):
        return ""
    text = clean(bound(value, 200), 40).strip()
    return redact(text) if _secret_value(text) else text      # a label, but never echo a token


_CREDENTIAL_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token"})


def _auth_from_headers(headers: Any) -> Optional[bool]:
    if not isinstance(headers, Mapping) or not headers:
        return None
    for name, value in islice(headers.items(), 200):
        if str(name)[:64].lower() in _CREDENTIAL_HEADERS and value:
            return True
    return False


def _header(headers: Any, wanted: str) -> Any:
    if not isinstance(headers, Mapping):
        return None
    for name, value in islice(headers.items(), 200):
        if str(name)[:64].lower() == wanted:
            return value
    return None


def _status_dict(statuses: Mapping) -> dict:
    out = {str(code): statuses[code] for code in sorted(statuses) if code}
    if statuses.get(0):
        out["unknown"] = statuses[0]
    return out


def _method_counts(stats: _Stats) -> dict:
    seen: dict = {}
    for (method, _), n in stats.ms.items():
        seen[method] = seen.get(method, 0) + n
    return {m: seen[m] for m in _METHOD_ORDER if m in seen}


def _status_counts(stats: _Stats) -> dict:
    seen: dict = {}
    for (_, status), n in stats.ms.items():
        seen[status] = seen.get(status, 0) + n
    return _status_dict(seen)


def _version_key(version: str) -> tuple:
    """Order v1 < v2 < v10 < dates, deterministically."""
    numbers = tuple(int(x) for x in re.findall(r"[0-9]{1,8}", version[:40])[:4])
    dated = 1 if _DATE.fullmatch(version) else 0
    return (dated, numbers, version)


def _singular(word: str) -> str:
    lowered = word.lower()
    if lowered.endswith("ies") and len(word) > 4:
        return word[:-3] + "y"
    if lowered.endswith("s") and not lowered.endswith("ss") and len(word) > 2:
        return word[:-1]
    return word


def _words(key: str) -> list:
    text = unquote(key) if "%" in key else key
    return [w for w in _WORD_SPLIT.split(_CAMEL.sub(r"\1 \2", text[:MAX_SEGMENT_CHARS]).lower()) if w]


# --------------------------------------------------------------------------- the map

class EndpointMap:
    """Path trie per host with typed segments, templated routes and review views.

    Build it with :meth:`from_observations`. The object is read-only afterwards;
    every analysis is deterministic for the same input.
    """

    def __init__(self, *, scope: Optional[Scope] = None, base: Optional[str] = None,
                 slug_fold: int = SLUG_FOLD, literal_fold: int = LITERAL_FOLD):
        self._scope = scope
        self._base = self._check_base(base)
        self._slug_fold = self._threshold(slug_fold)
        self._literal_fold = self._threshold(literal_fold)
        self._hosts: dict[str, _Host] = {}
        self._host_cache: dict = {}
        self._segment_cache: dict = {}
        self._name_cache: dict = {}
        self._ctype_cache: dict = {}
        self._source_cache: dict = {}
        self._word_cache: dict = {}
        self._slot_cache: dict = {}
        self._nodes = 0
        self._counts = {"observations": 0, "accepted": 0, "out_of_scope": 0, "invalid": 0,
                        "oversized": 0, "capacity_dropped": 0, "folded": 0}
        self._truncated = False
        self._routes: Optional[list] = None
        self._by_host: dict[str, list] = {}
        self._index: dict = {}
        self.stats = MapStats()

    # ------------------------------------------------------------------ building

    @staticmethod
    def _threshold(value: Any) -> int:
        try:
            number = int(value)
        except (TypeError, ValueError):
            raise ValueError("fold thresholds must be integers (0 disables folding)") from None
        return 0 if number <= 0 else max(number, 2)

    @staticmethod
    def _check_base(base: Any) -> str:
        if base is None:
            return ""
        text = bound(base, MAX_URL_CHARS + 1)
        if len(text) > MAX_URL_CHARS or _UNSAFE_URL.search(text):
            raise ValueError("base must be an absolute http(s) URL")
        try:
            parts = urlsplit(text)
        except ValueError:
            raise ValueError("base must be an absolute http(s) URL") from None
        if parts.scheme not in ("http", "https") or not parts.netloc:
            raise ValueError("base must be an absolute http(s) URL")
        return text

    @classmethod
    def from_observations(cls, items: Optional[Iterable], *, scope: Optional[Scope] = None,
                          base: Optional[str] = None, slug_fold: int = SLUG_FOLD,
                          literal_fold: int = LITERAL_FOLD) -> "EndpointMap":
        """Build the map from URL strings, observation dicts or ``ImportedRequest`` objects.

        ``scope`` drops out-of-scope observations (counted in ``stats``). ``base``
        resolves relative URLs; without it they are counted as invalid.
        ``slug_fold`` / ``literal_fold`` are the sibling counts that fold literal
        segments into ``{slug}`` / ``{name}``; ``0`` disables a rule.

        Raises ``TypeError`` when ``items`` is not iterable and ``ValueError`` for
        a ``base`` that is not an absolute http(s) URL or a non-integer threshold.
        Malformed items never raise: they are counted as invalid.
        """
        self = cls(scope=scope, base=base, slug_fold=slug_fold, literal_fold=literal_fold)
        if items is None:
            items = ()
        elif isinstance(items, (str, bytes, bytearray, Mapping)) or hasattr(items, "url"):
            items = (items,)
        try:
            iterator = iter(items)
        except TypeError:
            raise TypeError("items must be an iterable of URLs or observation dicts") from None
        counts = self._counts
        add = self._add
        known_methods = _KNOWN_METHODS
        seen = 0
        for item in iterator:
            if seen >= MAX_OBSERVATIONS:
                self._truncated = True
                break
            seen += 1
            kind = type(item)
            if kind is str:
                add(item, "?", 0, None, None, None)
            elif kind is dict or isinstance(item, Mapping):
                url = item.get("url")
                if type(url) is not str:
                    if isinstance(url, (bytes, bytearray)):
                        url = bound(url, MAX_URL_CHARS + 1)
                    elif isinstance(url, str):
                        url = str(url)
                    else:
                        counts["invalid"] += 1
                        continue
                method = item.get("method")
                method = known_methods.get(method) if type(method) is str else None
                if method is None:
                    method = _method(item.get("method"))
                status = item.get("status")
                if status is None:
                    status = item.get("response_status")
                if type(status) is not int or not 100 <= status <= 599:
                    status = _status(status)
                auth = item.get("auth")
                add(url, method, status, item.get("content_type"),
                    auth if auth is True or auth is False else None, item.get("source"))
            elif isinstance(item, (bytes, bytearray)):
                add(bound(item, MAX_URL_CHARS + 1), "?", 0, None, None, None)
            elif isinstance(item, str):
                add(str(item), "?", 0, None, None, None)
            elif isinstance(getattr(item, "url", None), str):
                add(str(item.url), _method(getattr(item, "method", None)),
                    _status(getattr(item, "response_status", None)),
                    _header(getattr(item, "response_headers", None), "content-type"),
                    _auth_from_headers(getattr(item, "headers", None)),
                    getattr(item, "source", None))
            else:
                counts["invalid"] += 1
        counts["observations"] = seen
        self._finish()
        return self

    def _host_entry(self, parts: Any, scheme: str) -> Any:
        """(host key, in scope) for a split URL, or False when the authority is unusable."""
        try:
            host = hostname(parts.hostname or "")
            port = parts.port
        except (ValueError, UnicodeError):
            return False
        if port is not None and not 1 <= port <= 65535:
            return False
        authority = f"[{host}]" if ":" in host else host
        if port and port != (443 if scheme == "https" else 80):
            authority += f":{port}"
        # Scope rules look at host and port only, so one origin check covers the host.
        return authority, in_scope(f"{scheme}://{authority}/", self._scope)

    def _add(self, url: str, method: str, status: int, ctype: Any, auth: Optional[bool], source: Any) -> None:
        counts = self._counts
        if len(url) > MAX_URL_CHARS:
            counts["oversized"] += 1
            return
        if not url or _UNSAFE_URL.search(url):
            counts["invalid"] += 1
            return
        head = url[:8].lower()
        if head != "https://" and head[:7] != "http://":
            if not self._base or "://" in url[:16]:
                counts["invalid"] += 1
                return
            try:
                url = urljoin(self._base, url)
            except ValueError:
                counts["invalid"] += 1
                return
            if len(url) > MAX_URL_CHARS:
                counts["oversized"] += 1
                return
            head = url[:8].lower()
            if head != "https://" and head[:7] != "http://":     # mailto:, javascript:, data: ...
                counts["invalid"] += 1
                return
        if head == "https://":
            scheme, start = "https", 8
        else:
            scheme, start = "http", 7
        # Split by hand (the hot path); the authority is validated once per host below.
        end = url.find("#", start)
        if end < 0:
            end = len(url)
        mark = url.find("?", start, end)
        if mark >= 0:
            query = url[mark + 1:end]
            end = mark
        else:
            query = ""
        slash = url.find("/", start, end)
        if slash >= 0:
            netloc, path = url[start:slash], url[slash:end]
        else:
            netloc, path = url[start:end], ""

        cache_key = (scheme, netloc)
        entry = self._host_cache.get(cache_key)
        if entry is None:
            try:
                entry = self._host_entry(urlsplit(f"{scheme}://{netloc}/"), scheme)
            except ValueError:
                entry = False
            if len(self._host_cache) < _MAX_CACHE:
                self._host_cache[cache_key] = entry
        if entry is False:
            counts["invalid"] += 1
            return
        if not entry[1]:
            counts["out_of_scope"] += 1
            return
        host = self._hosts.get(entry[0])
        if host is None:
            if len(self._hosts) >= MAX_HOSTS:
                counts["capacity_dropped"] += 1
                return
            host = self._hosts[entry[0]] = _Host(entry[0])

        node = host.root
        if path and path != "/":
            if "//" in path:                                  # also keeps a run of slashes cheap
                path = _SLASHES.sub("/", path)
            cache = self._segment_cache
            depth = 0
            previous = ""
            # The split is bounded: whatever follows the depth cap is never looked at.
            for segment in path.split("/", MAX_PATH_SEGMENTS + 2):
                if not segment:
                    continue
                if depth >= MAX_PATH_SEGMENTS:
                    info = _REST_INFO
                elif segment.isdigit() and segment.isascii() and len(segment) <= MAX_SEGMENT_CHARS and (
                        len(segment) > 2 or depth > 2 or previous not in _API_PREFIX):
                    info = _INT_INFO                          # the common case, without a cache entry
                else:
                    ctx = 1 if depth == 0 else (2 if depth <= 2 and previous in _API_PREFIX else 0)
                    cache_key = (segment, ctx)
                    info = cache.get(cache_key)
                    if info is None:
                        info = _classify(segment, ctx)
                        if len(segment) <= 64:
                            if len(cache) >= _MAX_CACHE:      # unique values must not pin the cache
                                cache.clear()
                            cache[cache_key] = info
                key = info[0]
                children = node.children
                if children is None:
                    children = node.children = {}
                child = children.get(key)
                if child is None:
                    if self._nodes >= MAX_NODES:
                        counts["capacity_dropped"] += 1
                        return
                    child = children[key] = _Node(key, info[1], info[3])
                    self._nodes += 1
                    if info[2]:
                        child.values = set()
                if info[2]:
                    values = child.values
                    if ";" in segment:                        # matrix values never enter the value set
                        segment = segment.split(";", 1)[0]
                    if len(segment) > MAX_SEGMENT_CHARS:      # keep long values distinct, cheaply
                        segment = f"{len(segment)}:{segment[:120]}~{segment[-72:]}"
                    if len(values) < MAX_VALUES:
                        values.add(segment)
                    elif segment not in values:
                        child.over = True
                node = child
                if depth >= MAX_PATH_SEGMENTS:
                    break
                previous = key
                depth += 1

        stats = node.stats
        if stats is None:
            stats = node.stats = _Stats()
        stats.count += 1
        pair = (method, status)
        stats.ms[pair] = stats.ms.get(pair, 0) + 1
        if query:
            self._note_params(stats, query)
        examples = stats.examples
        candidate = (path, query, scheme)
        if len(examples) < MAX_EXAMPLES:
            if candidate not in examples:
                examples.append(candidate)
                examples.sort()
        elif candidate < examples[-1] and candidate not in examples:
            examples[-1] = candidate
            examples.sort()
        if ctype:
            label = self._ctype_cache.get(ctype) if type(ctype) is str else None
            if label is None:
                label = self._labelled(ctype, _content_type, self._ctype_cache)
            if label:
                _bump(stats.ctypes, label, MAX_CONTENT_TYPES)
        if source:
            label = self._source_cache.get(source) if type(source) is str else None
            if label is None:
                label = self._labelled(source, _source, self._source_cache)
            if label:
                _bump(stats.sources, label, MAX_SOURCES)
        if auth is not None:
            if stats.auth is None:
                stats.auth = {}
            seen = stats.auth.get((method, auth))
            if seen is None:
                seen = stats.auth[(method, auth)] = {}
            seen[status] = seen.get(status, 0) + 1
        host.count += 1
        host.schemes.add(scheme)
        counts["accepted"] += 1

    @staticmethod
    def _labelled(value: Any, normalise: Any, cache: dict) -> str:
        """Normalised content type or source label, cached for the repeated values."""
        label = normalise(value)
        if type(value) is str and len(value) <= 200 and len(cache) < 10_000:
            cache[value] = label
        return label

    def _note_params(self, stats: _Stats, query: str) -> None:
        params = stats.params
        names = self._name_cache
        for pair in query.split("&", MAX_QUERY_PAIRS)[:MAX_QUERY_PAIRS]:
            raw = pair.partition("=")[0]
            if not raw:
                continue
            name = names.get(raw)
            if name is None:
                name = _param_name(raw)
                if len(raw) <= 64 and len(names) < _MAX_CACHE:
                    names[raw] = name
            if not name:
                continue
            if name in params:
                params[name] += 1
            elif len(params) < MAX_PARAMS_PER_ROUTE:
                params[name] = 1
            else:
                stats.params_over += 1

    def _finish(self) -> None:
        self._fold()
        routes = []
        for host_key in sorted(self._hosts):
            host = self._hosts[host_key]
            mine = []
            stack = [(host.root, ())]
            while stack:
                node, trail = stack.pop()
                if node.stats is not None:
                    mine.append(_R(host_key, "/" + "/".join(n.key for n in trail), trail, node.stats))
                if node.children:
                    for child in node.children.values():
                        stack.append((child, trail + (child,)))
            mine.sort(key=lambda r: r.path)
            self._by_host[host_key] = mine
            routes.extend(mine)
        self._routes = routes
        self._index = {(r.host, r.path): r for r in routes}
        counts = self._counts
        self.stats = MapStats(
            observations=counts["observations"], accepted=counts["accepted"],
            out_of_scope=counts["out_of_scope"], invalid=counts["invalid"],
            oversized=counts["oversized"], capacity_dropped=counts["capacity_dropped"],
            truncated=self._truncated, hosts=len(self._hosts), routes=len(routes),
            folded_literals=counts["folded"],
        )
        for cache in (self._host_cache, self._segment_cache, self._name_cache, self._ctype_cache,
                      self._source_cache):
            cache.clear()

    def _fold(self) -> None:
        slug_min, literal_min = self._slug_fold, self._literal_fold
        thresholds = [t for t in (slug_min, literal_min) if t]
        if not thresholds:
            return
        lowest = min(thresholds)
        for host_key in sorted(self._hosts):
            stack = [self._hosts[host_key].root]
            while stack:
                node = stack.pop()
                children = node.children
                if not children:
                    continue
                if len(children) >= lowest:
                    self._fold_node(node, slug_min, literal_min)
                stack.extend(node.children.values())

    def _fold_node(self, node: _Node, slug_min: int, literal_min: int) -> None:
        children = node.children
        slugs, mixed, plain, dates = [], [], [], []
        files: dict = {}
        for key in sorted(children):
            child = children[key]
            if child.values is not None:
                continue
            kind = child.kind
            if kind == "version":
                if child.hint == 3:
                    dates.append(child)
                continue
            if kind == "file":
                files.setdefault(key.rpartition(".")[2].lower(), []).append(child)
                continue
            if kind != "literal":
                continue
            below = child.children
            if below and ("{id}" in below or "{uuid}" in below):
                continue                      # a collection name with items under it stays a word
            if child.hint == 1:
                slugs.append(child)
            elif child.hint == 2:
                mixed.append(child)
            else:
                plain.append(child)
        if literal_min and len(slugs) + len(mixed) + len(plain) >= literal_min:
            self._collapse(node, slugs + mixed + plain, "{name}", "name")
        elif slug_min:
            if len(slugs) >= slug_min:
                self._collapse(node, slugs, "{slug}", "slug")
            if len(mixed) >= slug_min:
                self._collapse(node, mixed, "{name}", "name")
        if slug_min and len(dates) >= max(slug_min, DATE_FOLD):
            self._collapse(node, dates, "{date}", "date")
        if literal_min:
            for ext in sorted(files):
                if len(files[ext]) >= literal_min:
                    self._collapse(node, files[ext], "{name}." + ext, "file")

    def _collapse(self, parent: _Node, nodes: list, key: str, kind: str) -> None:
        children = parent.children
        target = children.get(key)
        if target is None:
            target = children[key] = _Node(key, kind)
            self._nodes += 1
        if target.values is None:
            target.values = set()
        for child in nodes:
            del children[child.key]
            if len(target.values) < MAX_VALUES:
                target.values.add(child.key)
            else:
                target.over = True
            target.folded += 1
            _merge_nodes(target, child)
        self._counts["folded"] += len(nodes)

    # ------------------------------------------------------------------ lookups

    def hosts(self) -> list[str]:
        """Host keys (``host`` or ``host:port`` for a non-default port), sorted."""
        return sorted(self._hosts)

    def _host_key(self, host: Any) -> str:
        text = bound(host, 600).strip().lower()
        if text in self._hosts:
            return text
        if "://" in text:
            try:
                parts = urlsplit(text)
                entry = self._host_entry(parts, parts.scheme)
            except ValueError:
                entry = False
            if entry and entry[0] in self._hosts:
                return entry[0]
        return ""

    def _selected(self, host: Any) -> list:
        if host is None:
            return self._routes or []
        return self._by_host.get(self._host_key(host), [])

    def _walk(self, host: _Host, path: str) -> Optional[_R]:
        """Route record for a concrete path or a template on one host."""
        segments, deep = _split_path(path)
        node = host.root
        keys, previous = [], ""
        for depth, segment in enumerate(segments):
            children = node.children
            if not children:
                return None
            child = children.get(segment)
            if child is None:
                child = children.get(_classify(segment, _context(depth, previous))[0])
            if child is None and segment.startswith("{") and segment.endswith("}"):
                variables = [c for c in children.values() if c.values is not None]
                if len(variables) == 1:               # a differently named placeholder
                    child = variables[0]
            if child is None:
                for fallback in ("{slug}", "{name}", "{date}"):
                    child = children.get(fallback)
                    if child is not None:
                        break
            if child is None:
                return None
            node = child
            previous = child.key
            keys.append(previous)
        if deep:
            node = (node.children or {}).get("{rest}")
            if node is None:
                return None
            keys.append("{rest}")
        return self._index.get((host.key, "/" + "/".join(keys)))

    def _resolve(self, target: str) -> list:
        """Route records a URL, path or template refers to (several hosts for a bare path)."""
        if not target or len(target) > MAX_URL_CHARS or _UNSAFE_URL.search(target):
            return []
        try:
            parts = urlsplit(target)
        except ValueError:
            return []
        if parts.scheme in ("http", "https") and parts.netloc:
            entry = self._host_entry(parts, parts.scheme)
            host = self._hosts.get(entry[0]) if entry else None
            found = self._walk(host, parts.path) if host else None
            return [found] if found else []
        if parts.scheme or parts.netloc or not parts.path.startswith("/"):
            return []
        out = []
        for host_key in sorted(self._hosts):
            found = self._walk(self._hosts[host_key], parts.path)
            if found:
                out.append(found)
        return out

    def route_for(self, url: Any) -> Optional[str]:
        """Template of the observed route a concrete URL or path belongs to, or ``None``."""
        found = self._resolve(bound(url, MAX_URL_CHARS + 1).strip())
        return found[0].path if found else None

    def _example(self, record: _R) -> str:
        examples = record.stats.examples
        return _example_url(record.host, examples[0]) if examples else ""

    def _public(self, record: _R) -> Route:
        stats = record.stats
        return Route(
            host=record.host,
            path=record.path,
            kinds=tuple(node.kind for node in record.trail),
            observations=stats.count,
            methods=_method_counts(stats),
            statuses=_status_counts(stats),
            params=tuple(sorted(stats.params)),
            params_omitted=stats.params_over,
            content_types=tuple(sorted(stats.ctypes)),
            sources=tuple(sorted(stats.sources)),
            examples=tuple(_example_url(record.host, e) for e in stats.examples),
            folded=sum(node.folded for node in record.trail),
        )

    def routes(self, host: Optional[str] = None) -> list[Route]:
        """Templated routes, sorted by host and path."""
        return [self._public(record) for record in self._selected(host)]

    # ------------------------------------------------------------------ analyses

    def resources(self, host: Optional[str] = None) -> list[Resource]:
        """REST resources inferred from route shape.

        A literal segment followed by an identifier is a collection
        (``/users`` + ``/users/{id}``); a literal directly under an item is a
        sub-resource. ``not_observed`` lists CRUD operations the capture does not
        contain. It describes the capture, never the server.
        """
        wanted = self._host_key(host) if host is not None else None
        out: list[Resource] = []
        for host_key in sorted(self._hosts):
            if wanted is not None and host_key != wanted:
                continue
            # Entries: node, path keys, owning chain, node is an item, parent is an item.
            stack = [(self._hosts[host_key].root, (), (), False, False)]
            while stack and len(out) < MAX_RESULTS:
                node, keys, chain, node_is_item, under_item = stack.pop()
                children = node.children or {}
                id_children = [c for c in children.values() if c.values is not None and c.kind in _ID_KINDS
                               and c.kind != "file"]
                is_word = node.kind == "literal" and bool(keys)
                inner = chain
                if is_word and id_children:
                    out.append(self._resource(host_key, node, keys, chain, id_children))
                    inner = chain + (node.key,)
                elif is_word and under_item and node.stats is not None:
                    out.append(self._resource(host_key, node, keys, chain, []))
                for key in sorted(children, reverse=True):
                    child = children[key]
                    is_item = is_word and child in id_children
                    stack.append((child, keys + (key,), inner if is_item else chain, is_item, node_is_item))
        out.sort(key=lambda r: (r.host, r.collection, r.item))
        return out

    def _resource(self, host: str, node: _Node, keys: tuple, chain: tuple, id_children: list) -> Resource:
        collection = "/" + "/".join(keys)
        coll_stats = node.stats
        coll_methods = _method_counts(coll_stats) if coll_stats else {}
        item_methods: dict = {}
        item_path, item_observed, observations = "", False, coll_stats.count if coll_stats else 0
        if id_children:
            best = sorted(id_children, key=lambda c: (-(c.stats.count if c.stats else 0), c.key))[0]
            item_path = collection + "/" + best.key
            for child in id_children:
                if child.stats is not None:
                    item_observed = True
                    observations += child.stats.count
                    for method, n in _method_counts(child.stats).items():
                        item_methods[method] = item_methods.get(method, 0) + n
        coll_seen = tuple(m for m in _METHOD_ORDER if m in coll_methods)
        item_seen = tuple(m for m in _METHOD_ORDER if m in item_methods)
        recorded = any(m != "?" for m in coll_seen + item_seen)
        operations, missing = [], []
        if id_children:
            seen = {
                "list": "GET" in coll_methods,
                "create": "POST" in coll_methods,
                "read": "GET" in item_methods,
                "update": "PUT" in item_methods or "PATCH" in item_methods,
                "delete": "DELETE" in item_methods,
            }
            operations = [name for name in CRUD_OPERATIONS if seen[name]]
            if recorded:
                missing = [name for name in CRUD_OPERATIONS if not seen[name]]
            kind = "collection"
        else:
            kind = "sub-resource"
        if not recorded:
            note = "Methods were not recorded for these observations, so CRUD coverage is unknown."
        elif kind == "sub-resource":
            note = ("Observed directly under an item: a nested collection or an action. "
                    "Methods seen: " + ", ".join(coll_seen) + ".")
        else:
            note = "Observed: " + (", ".join(operations) or "none") + "."
            if missing:
                note += (" Not observed: " + ", ".join(missing)
                         + ". 'Not observed' describes this capture, not the API.")
        parents = tuple(chain)
        return Resource(
            host=host, name=node.key, kind=kind, collection=collection,
            collection_observed=coll_stats is not None, item=item_path, item_observed=item_observed,
            parents=parents, chain=" -> ".join(parents + (node.key,)),
            collection_methods=coll_seen, item_methods=item_seen,
            operations=tuple(operations), not_observed=tuple(missing),
            observations=observations, note=note,
        )

    def version_siblings(self, host: Optional[str] = None) -> list[VersionSibling]:
        """Routes compared across the API versions observed under the same prefix.

        Review notes only: a route seen under an older version and not under the
        newest one is worth a manual look because older versions sometimes lack
        newer checks. Absence from the capture proves nothing about the server.
        """
        groups: dict = {}
        for record in self._selected(host):
            trail = record.trail
            for index, node in enumerate(trail):
                if node.kind == "version":
                    keys = [n.key for n in trail]
                    prefix = "/".join(keys[:index])
                    keys[index] = "{version}"
                    universe = groups.setdefault((record.host, prefix), {})
                    universe.setdefault("/" + "/".join(keys), {})[node.key] = record
                    break
        out: list[VersionSibling] = []
        for (host_key, _), universe in sorted(groups.items()):
            every = sorted({v for versions in universe.values() for v in versions}, key=_version_key)
            if len(every) < 2:
                continue
            newest = every[-1]
            for route in sorted(universe):
                if len(out) >= MAX_RESULTS:
                    break
                versions = universe[route]
                present = sorted(versions, key=_version_key)
                absent = tuple(islice((v for v in every if v not in versions), 20))
                only_older = newest not in versions
                methods = {
                    v: [m for m in _METHOD_ORDER if m in _method_counts(versions[v].stats)] for v in present
                }
                if len(present) >= 2:
                    kind = "multi-version"
                    note = ("Observed under " + ", ".join(present)
                            + "; compare behaviour by hand, older versions sometimes lack newer checks.")
                    if absent:
                        note += " Not observed under " + ", ".join(absent) + "."
                else:
                    kind = "single-version"
                    note = ("Observed under " + present[0] + " only; not observed under "
                            + ", ".join(absent) + ". A review note about this capture, not a finding.")
                out.append(VersionSibling(
                    host=host_key, route=route, kind=kind, versions=tuple(present),
                    not_observed_in=absent, only_older=only_older, methods_by_version=methods, note=note,
                ))
        out.sort(key=lambda s: (not s.only_older, s.kind != "multi-version", s.host, s.route))
        return out

    def _segment_hits(self, key: str) -> tuple:
        """((category, word), ...) plus loose words for one literal segment, cached."""
        hit = self._word_cache.get(key)
        if hit is not None:
            return hit
        words = _words(key)[:16]
        candidates = list(words)
        candidates += [a + b for a, b in zip(words, words[1:])]
        if len(words) > 2:
            candidates.append("".join(words))
        found, seen = [], set()
        for word in candidates:
            category = _WORD_CATEGORY.get(word)
            if category and category not in seen:
                seen.add(category)
                found.append((category, word))
        hit = (tuple(found), frozenset(words))
        if len(self._word_cache) < _MAX_CACHE:
            self._word_cache[key] = hit
        return hit

    def _interest(self, record: _R) -> tuple:
        """(score, ((category, word), ...)) for a route, cached on the record."""
        if record.interest is not None:
            return record.interest
        found: dict = {}
        loose: set = set()
        for node in record.trail:
            if node.values is not None and node.kind != "file":
                continue
            hits, words = self._segment_hits(node.key)
            for category, word in hits:
                found.setdefault(category, word)
            loose |= words
        if "reset" in loose and loose & _RESET_CONTEXT:
            found.setdefault("password-reset", "reset")
        if not found:
            record.interest = (0, ())
            return record.interest
        ordered = sorted(found, key=_CATEGORY_RANK.__getitem__)
        score = _CATEGORY[ordered[0]][0] + 5 * (len(ordered) - 1)
        if any(method in _WRITE_METHODS for method, _ in record.stats.ms):
            score += 5
        if any(node.values is not None and node.kind in _ID_KINDS for node in record.trail):
            score += 5
        record.interest = (min(score, 99), tuple((c, found[c]) for c in ordered))
        return record.interest

    def interesting_routes(self, host: Optional[str] = None) -> list[InterestingRoute]:
        """Routes whose naming suggests a sensitive function, with the reasons.

        Naming only: the list orders manual review and says nothing about how
        the route behaves.
        """
        return self._interesting(host, MAX_RESULTS)

    def _interesting(self, host: Optional[str], limit: int) -> list[InterestingRoute]:
        ranked = []
        for record in self._selected(host):
            score, hits = self._interest(record)
            if hits:
                ranked.append((-score, record.host, record.path, record))
        ranked.sort(key=lambda entry: entry[:3])
        out = []
        for entry in ranked[:limit]:
            record = entry[3]
            score, hits = self._interest(record)
            out.append(InterestingRoute(
                host=record.host, route=record.path,
                categories=tuple(c for c, _ in hits),
                reasons=tuple(f"{_CATEGORY[c][1]} ('{clip(w, 40)}' in path)" for c, w in hits),
                score=score, methods=tuple(_method_counts(record.stats)),
                observations=record.stats.count, example=self._example(record),
            ))
        return out

    def _slot(self, position: int, node: _Node) -> IdSlot:
        """Identifier position summary; a trie node sits at one depth, so it is cached per node."""
        cached = self._slot_cache.get(id(node))
        if cached is not None:
            return cached
        values = node.values or ()
        low = high = None
        sequential = False
        if node.kind == "int":
            numbers = sorted({int(v) for v in values if len(v) <= 18 and v.isdigit()})
            if numbers:
                low, high = numbers[0], numbers[-1]
            if len(numbers) >= 3:
                gaps = sorted(b - a for a, b in zip(numbers, numbers[1:]))
                sequential = gaps[len(gaps) // 2] <= SEQUENTIAL_GAP
            sample = tuple(str(n) for n in numbers[:5])
        elif node.kind in _SAMPLE_KINDS:
            sample = tuple(clean(v, 40) for v in sorted(values)[:5])
        else:
            sample = ()                       # token-shaped values are never echoed
        slot = IdSlot(position=position, placeholder=node.key, kind=node.kind, distinct=len(values),
                      capped=node.over, sequential=sequential, low=low, high=high, sample=sample)
        self._slot_cache[id(node)] = slot
        return slot

    def id_bearing_routes(self, host: Optional[str] = None) -> list[IdRoute]:
        """Routes that address objects by identifier, ranked for authorisation-boundary review.

        The rank grows with the number of distinct identifiers seen, with
        sequential-looking integers, with nested identifiers and with
        state-changing methods. A high rank is a place to test by hand, not a
        statement that access control is weak.
        """
        return self._id_routes(host, MAX_RESULTS)

    def _id_routes(self, host: Optional[str], limit: int) -> list[IdRoute]:
        ranked = []
        for record in self._selected(host):
            slots = [self._slot(i, n) for i, n in enumerate(record.trail)
                     if n.values is not None and n.kind in _ID_KINDS]
            if not slots:
                continue
            distinct = max(s.distinct for s in slots)
            sequential = any(s.sequential for s in slots)
            score = max(_ID_WEIGHT.get(s.kind, 8) for s in slots)
            score += min(distinct.bit_length() * 4, 30)
            score += 20 if sequential else 0
            score += 5 * min(len(slots) - 1, 3)
            score += 10 if any(method in _WRITE_METHODS for method, _ in record.stats.ms) else 0
            ranked.append((-min(score, 99), -distinct, record.host, record.path, record, slots, sequential))
        ranked.sort(key=lambda entry: entry[:4])
        out = []
        for score, distinct, _, _, record, slots, sequential in ranked[:limit]:
            note = f"{-distinct} distinct identifier(s) observed at the busiest position"
            if any(s.capped for s in slots):
                note += f" (counting stopped at {MAX_VALUES})"
            if sequential:
                note += "; integer identifiers look sequential"
            note += ". Candidate for manual authorisation-boundary review."
            out.append(IdRoute(
                host=record.host, route=record.path, slots=tuple(slots), distinct_ids=-distinct,
                sequential=sequential, score=-score, methods=tuple(_method_counts(record.stats)),
                observations=record.stats.count, example=self._example(record), note=note,
            ))
        return out

    def auth_matrix(self, host: Optional[str] = None) -> list[AuthRow]:
        """Per route and method, the statuses seen with and without credentials.

        Empty unless observations carried an ``auth`` flag. ``success-both``
        (2xx with and without credentials) is a candidate for manual
        access-control verification, never a verdict: the route may be public by
        design.
        """
        order = {"success-both": 0, "inconclusive": 1, "denied-without": 2, "no-status": 3,
                 "without-only": 4, "with-only": 5}
        notes = {
            "success-both": ("Success observed with and without credentials: candidate for manual "
                             "access-control verification (the route may be public by design)."),
            "inconclusive": "No clear pattern between the responses with and without credentials; compare by hand.",
            "denied-without": "Access boundary observed: success with credentials, 401/403 without.",
            "no-status": "Seen with and without credentials, but a response status was not recorded for both.",
            "without-only": "Only observed without credentials; nothing to compare.",
            "with-only": "Only observed with credentials; behaviour without them is not in the capture.",
        }
        ranked = []
        for record in self._selected(host):
            auth = record.stats.auth
            if not auth:
                continue
            for method in _METHOD_ORDER:
                with_auth = auth.get((method, True))
                without = auth.get((method, False))
                if with_auth is None and without is None:
                    continue
                with_auth, without = with_auth or {}, without or {}
                ok_with = any(200 <= s <= 299 for s in with_auth)
                ok_without = any(200 <= s <= 299 for s in without)
                if not with_auth:
                    observation = "without-only"
                elif not without:
                    observation = "with-only"
                elif not any(with_auth) or not any(without):
                    observation = "no-status"
                elif ok_with and ok_without:
                    observation = "success-both"
                elif ok_with and any(s in (401, 403) for s in without):
                    observation = "denied-without"
                else:
                    observation = "inconclusive"
                ranked.append((order[observation], record.host, record.path, _METHOD_RANK[method],
                               record, method, with_auth, without, observation))
        ranked.sort(key=lambda entry: entry[:4])
        return [
            AuthRow(host=record.host, route=record.path, method=method, with_auth=_status_dict(with_auth),
                    without_auth=_status_dict(without), observation=observation, note=notes[observation],
                    example=self._example(record))
            for _, _, _, _, record, method, with_auth, without, observation in ranked[:MAX_RESULTS]
        ]

    def host_summary(self, host: Optional[str] = None) -> list[HostSummary]:
        """One summary per host (or for one host), sorted by host."""
        wanted = self._host_key(host) if host is not None else None
        out = []
        for host_key in sorted(self._hosts):
            if wanted is not None and host_key != wanted:
                continue
            record = self._hosts[host_key]
            routes = self._by_host.get(host_key, [])
            methods: dict = {}
            classes: dict = {}
            sources: dict = {}
            versions: set = set()
            depth = id_routes = interesting = 0
            for route in routes:
                for (method, status), n in route.stats.ms.items():
                    methods[method] = methods.get(method, 0) + n
                    label = f"{status // 100}xx" if status else "unknown"
                    classes[label] = classes.get(label, 0) + n
                for name in route.stats.sources:
                    sources[name] = 1
                depth = max(depth, len(route.trail))
                if any(n.values is not None and n.kind in _ID_KINDS for n in route.trail):
                    id_routes += 1
                if self._interest(route)[1]:
                    interesting += 1
                for node in route.trail:
                    if node.kind == "version" and len(versions) < 50:
                        versions.add(node.key)
            top = sorted(record.root.children or {})
            out.append(HostSummary(
                host=host_key, schemes=tuple(sorted(record.schemes)), observations=record.count,
                routes=len(routes), methods={m: methods[m] for m in _METHOD_ORDER if m in methods},
                status_classes={k: classes[k] for k in sorted(classes)}, max_depth=depth,
                id_routes=id_routes, interesting_routes=interesting,
                versions=tuple(sorted(versions, key=_version_key)), top_level=tuple(top[:20]),
                sources=tuple(sorted(sources)[:20]),
            ))
        return out

    def coverage(self, tested: Optional[Iterable]) -> Coverage:
        """Which observed method+route pairs have no recorded manual test yet.

        ``tested`` holds strings such as ``"GET /api/users/{id}"``; the route may
        be a template, a concrete path or a full URL, and a bare route (no
        method) covers every method. A bare path applies to every host that has
        the route. Entries that match nothing observed are returned in
        ``unmatched``. ``truncated`` is set when entries were left unread
        (more than ``MAX_TESTED``, or the lookup budget ran out).
        """
        covered: dict = {}
        unmatched: list = []
        if tested is None:
            tested = ()
        elif isinstance(tested, (str, bytes, bytearray)):
            tested = (tested,)
        budget = MAX_COVERAGE_WALKS
        cost = max(len(self._hosts), 1)
        truncated = False
        for position, entry in enumerate(tested):
            if position >= MAX_TESTED or budget < 0:
                truncated = True
                break
            budget -= cost
            if isinstance(entry, (bytes, bytearray)):
                entry = bound(entry, MAX_URL_CHARS + 32)
            if not isinstance(entry, str) or len(entry) > MAX_URL_CHARS + 32:
                if len(unmatched) < 200:
                    unmatched.append(clean(entry, 120))
                continue
            head, _, tail = entry.strip().partition(" ")
            if tail:
                method, target = _method(head), tail.strip()
            else:
                method, target = "*", head
            records = self._resolve(target)
            if not records:
                if len(unmatched) < 200:
                    unmatched.append(clean(entry, 120))
                continue
            for record in records:
                covered.setdefault((record.host, record.path), set()).add(method)
        total = done = omitted = 0
        untested: list = []
        for record in self._routes or []:
            methods = _method_counts(record.stats)
            marks = covered.get((record.host, record.path), ())
            known = [m for m in methods if m != "?"]
            for method in known or ["?"]:
                total += 1
                if "*" in marks or method in marks or (method == "?" and marks):
                    done += 1
                elif len(untested) < MAX_RESULTS:
                    count = methods[method] if known else record.stats.count
                    untested.append(CoverageItem(record.host, method, record.path, count))
                else:
                    omitted += 1
        return Coverage(
            total=total, tested=done, percent=round(100.0 * done / total, 1) if total else 0.0,
            untested=tuple(untested), untested_omitted=omitted, unmatched=tuple(unmatched),
            truncated=truncated,
        )

    # ------------------------------------------------------------------ output

    def render_tree(self, host: str, *, max_depth: int = 6, max_children: int = 30) -> str:
        """ASCII tree of one host for the CLI.

        Each line shows a segment, the methods and observation count when the
        path itself was requested, and the number of distinct values for a
        variable segment. Returns a one-line note for a host that is not in the
        map.
        """
        key = self._host_key(host)
        if not key:
            return clip(host, 120) + ": no observations"
        try:
            depth_cap = min(max(int(max_depth), 1), MAX_PATH_SEGMENTS + 1)
            child_cap = min(max(int(max_children), 1), 1_000)
        except (TypeError, ValueError):
            depth_cap, child_cap = 6, 30
        record = self._hosts[key]
        lines = [f"{key}  ({record.count} observations, {len(self._by_host.get(key, []))} routes)"]
        if record.root.stats is not None:
            lines.append("/  " + self._label(record.root).strip())
        # Stack entries: (node or None for a marker line, prefix, is last, depth, marker text).
        stack = self._tree_children(record.root, "", 1, depth_cap, child_cap)
        while stack:
            node, prefix, last, depth, text = stack.pop()
            if len(lines) >= MAX_TREE_LINES:
                lines.append("... (output truncated)")
                break
            branch = "`-- " if last else "|-- "
            if node is None:
                lines.append(prefix + branch + text)
                continue
            lines.append(prefix + branch + node.key + self._label(node))
            stack.extend(self._tree_children(node, prefix + ("    " if last else "|   "),
                                             depth + 1, depth_cap, child_cap))
        return "\n".join(lines)

    @staticmethod
    def _label(node: _Node) -> str:
        text = ""
        if node.stats is not None:
            methods = [m for m in _method_counts(node.stats) if m != "?"]
            if methods:
                text += "  [" + " ".join(methods) + "]"
            text += f"  x{node.stats.count}"
        if node.values is not None:
            text += f"  ({len(node.values)}{'+' if node.over else ''} distinct)"
        return text

    @staticmethod
    def _tree_children(node: _Node, prefix: str, depth: int, depth_cap: int, child_cap: int) -> list:
        """Stack entries for the children of ``node``, in reverse display order."""
        children = node.children
        if not children:
            return []
        if depth > depth_cap:
            return [(None, prefix, True, depth, f"... ({len(children)} below, raise max_depth)")]
        ordered = sorted(children.values(), key=lambda c: (c.values is not None, c.key))
        entries = []
        hidden = len(ordered) - child_cap
        shown = ordered[:child_cap]
        for index, child in enumerate(shown):
            entries.append((child, prefix, hidden <= 0 and index == len(shown) - 1, depth, ""))
        if hidden > 0:
            entries.append((None, prefix, True, depth, f"... ({hidden} more)"))
        entries.reverse()
        return entries

    def to_openapi_stub(self, host: Optional[str] = None) -> dict:
        """A minimal OpenAPI 3.0 document of the observed routes.

        Clearly marked as inferred: it lists only what was observed (routes,
        methods, path parameters, query parameter names, response statuses) and
        is meant for import into other tools, not as a description of the API.
        Routes whose method was never recorded appear as ``get`` with
        ``x-raven-method-assumed``.
        """
        records = self._selected(host)
        hosts = sorted({r.host for r in records})
        servers = []
        for host_key in hosts:
            schemes = self._hosts[host_key].schemes
            servers.append({"url": ("https" if "https" in schemes or not schemes else "http") + "://" + host_key})
        paths: dict = {}
        query_names: dict = {}
        for record in records:
            path, parameters = self._openapi_path(record)
            item = paths.get(path)
            if item is None:
                item = paths[path] = {"parameters": parameters, "x-raven-route": record.path,
                                      "x-raven-hosts": []}
                query_names[path] = set()
            item["x-raven-hosts"].append(record.host)
            stats = record.stats
            known = query_names[path]
            for name in sorted(stats.params):
                if name in known or len(known) >= MAX_PARAMS_PER_ROUTE or "[redacted" in name or "*" in name:
                    continue
                known.add(name)
                item["parameters"].append({"name": name, "in": "query", "required": False,
                                           "schema": {"type": "string"}})
            if stats.ctypes:
                seen = set(item.get("x-raven-content-types", ())) | set(stats.ctypes)
                item["x-raven-content-types"] = sorted(seen)[:MAX_CONTENT_TYPES * 2]
            by_method: dict = {}
            for (method, status), n in stats.ms.items():
                by_method.setdefault(method, {})
                by_method[method][status] = by_method[method].get(status, 0) + n
            other = sorted(m for m in by_method if m in ("CONNECT", "OTHER"))
            if other:
                item["x-raven-other-methods"] = sorted(set(item.get("x-raven-other-methods", ())) | set(other))
            assumed = "?" in by_method and "GET" not in by_method
            if "?" in by_method:
                merged = by_method.setdefault("GET", {})
                for status, n in by_method.pop("?").items():
                    merged[status] = merged.get(status, 0) + n
            for method in _OPENAPI_METHODS:
                statuses = by_method.get(method)
                if statuses is None:
                    continue
                operation = item.get(method.lower())
                if operation is None:
                    operation = item[method.lower()] = {
                        "summary": clip(f"Observed {method} {record.path}", 160),
                        "description": "Inferred from observed traffic; not an authoritative contract.",
                        "responses": {},
                        "x-raven-observations": 0,
                    }
                    if assumed and method == "GET":
                        operation["x-raven-method-assumed"] = True
                elif not (assumed and method == "GET"):
                    operation.pop("x-raven-method-assumed", None)
                operation["x-raven-observations"] += sum(statuses.values())
                for status in sorted(statuses):
                    if status:
                        operation["responses"].setdefault(
                            str(status), {"description": "Observed response status"})
        for item in paths.values():
            item["x-raven-hosts"] = sorted(set(item["x-raven-hosts"]))
            for method in _OPENAPI_METHODS:
                operation = item.get(method.lower())
                if operation is not None and not operation["responses"]:
                    operation["responses"]["default"] = {"description": "No response status was recorded"}
        return {
            "openapi": "3.0.3",
            "info": {
                "title": "Inferred API surface (observed routes)",
                "version": "0.0.0-observed",
                "description": (
                    "Generated by RAVEN from passively observed requests. Inferred from "
                    "observation, not authoritative: anything that was never observed is absent, "
                    "and inferred path parameters may be wrong."
                ),
            },
            "x-raven-inferred": True,
            "servers": servers,
            "paths": {path: paths[path] for path in sorted(paths)},
        }

    @staticmethod
    def _openapi_path(record: _R) -> tuple[str, list]:
        """OpenAPI path with uniquely named path parameters, and their definitions."""
        used: set = set()
        parameters: list = []
        parts: list = []
        previous = ""

        def named(kind: str) -> str:
            stem = _NON_IDENT.sub("_", _singular(previous)).strip("_")[:30]
            suffix = {"int": "id", "base64": "token", "opaque": "blob"}.get(kind, kind)
            base = f"{stem}_{suffix}" if stem and kind not in ("date", "locale", "rest") else suffix
            name, n = base, 1
            while name in used:
                n += 1
                name = f"{base}_{n}"
            used.add(name)
            schema: dict = {"type": "string"}
            if kind == "int":
                schema = {"type": "integer"}
            elif kind in ("uuid", "date", "email"):
                schema["format"] = kind
            parameters.append({"name": name, "in": "path", "required": True, "schema": schema})
            return "{" + name + "}"

        placeholder_kind = {v: k for k, v in _PLACEHOLDER.items()}
        for node in record.trail:
            key = node.key
            if node.values is None and node.kind != "rest":
                parts.append(key)
                previous = key
            elif node.kind == "file":
                parts.append(_BRACED.sub(
                    lambda m: named(placeholder_kind.get(m.group(0), "name")), key))
            else:
                parts.append(named(node.kind))
        return "/" + "/".join(parts), parameters

    def to_signals(self, *, top: int = 100) -> list[Signal]:
        """The strongest review signals of the map, highest priority first.

        Signals are review priorities, never verdicts: every title states an
        observation and a human verifies the behaviour before it becomes a
        finding.
        """
        try:
            limit = min(max(int(top), 0), MAX_RESULTS)
        except (TypeError, ValueError):
            limit = 100
        if not limit:
            return []
        signals: list[Signal] = []
        for row in self.auth_matrix():
            if row.observation != "success-both" or len(signals) >= limit:
                break
            signals.append(Signal(
                analyzer=ANALYZER, kind="endpoint_graph.auth.success-both",
                title=clip(f"{row.method} {row.route} returned success with and without credentials "
                           "(candidate for manual access-control verification)", 200),
                severity="medium", confidence=0.5, evidence=row.example,
                location=f"{row.host}{row.route} {row.method}", detail=row.to_dict(),
                references=(_API1, _API5),
            ))
        for found in self._id_routes(None, limit):
            title = f"Object identifier in route {clip(found.route, 120)}: {found.distinct_ids} distinct value(s) observed"
            if found.sequential:
                title += ", integers look sequential"
            signals.append(Signal(
                analyzer=ANALYZER, kind="endpoint_graph.id-route", title=title,
                severity="medium" if found.sequential else "low",
                confidence=0.6 if found.distinct_ids >= 2 else 0.4, evidence=found.example,
                location=f"{found.host}{found.route}",
                detail={"score": found.score, "methods": list(found.methods), "note": found.note,
                        "slots": [s.to_dict() for s in found.slots]},
                references=(_API1,),
            ))
        for route in self._interesting(None, limit):
            category = route.categories[0]
            reason = _CATEGORY[category][1]
            signals.append(Signal(
                analyzer=ANALYZER, kind=f"endpoint_graph.route.{category}",
                title=f"{reason[0].upper()}{reason[1:]} observed: {clip(route.route, 120)}",
                severity=_CATEGORY[category][2], confidence=0.5, evidence=route.example,
                location=f"{route.host}{route.route}",
                detail={"score": route.score, "categories": list(route.categories),
                        "reasons": list(route.reasons), "methods": list(route.methods)},
                references=(_API5,) if category in ("admin", "impersonation", "management") else (),
            ))
        for sibling in self.version_siblings()[:limit]:
            if sibling.kind == "single-version" and not sibling.only_older:
                continue
            if sibling.only_older:
                kind, severity = "endpoint_graph.version.older-only", "low"
                title = (f"Route observed under {', '.join(sibling.versions)} but not under "
                         f"{', '.join(sibling.not_observed_in)}: {clip(sibling.route, 120)}")
            else:
                kind, severity = "endpoint_graph.version.siblings", "info"
                title = (f"Route observed under several API versions ({', '.join(sibling.versions)}): "
                         f"{clip(sibling.route, 120)}")
            signals.append(Signal(
                analyzer=ANALYZER, kind=kind, title=clip(title, 240), severity=severity, confidence=0.4,
                evidence=sibling.note, location=f"{sibling.host}{sibling.route}",
                detail=sibling.to_dict(), references=(_API9,),
            ))
        return sort_signals(signals)[:limit]

    def to_dict(self) -> dict:
        """Stats, host summaries and routes as plain data."""
        return {
            "analyzer": ANALYZER,
            "stats": self.stats.to_dict(),
            "hosts": [summary.to_dict() for summary in self.host_summary()],
            "routes": [route.to_dict() for route in self.routes()],
        }
