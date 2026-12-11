"""Program-scope importer: a published bug-bounty scope becomes a strict scope proposal.

The researcher exports or pastes the scope a program publishes (HackerOne CSV or
JSON, Bugcrowd, Intigriti or YesWeHack JSON, or plain text / markdown) and gets a
:class:`ScopeProposal` to review before anything is saved. Nothing here saves a
scope, opens a socket or resolves a name: it only transforms the supplied text.

Safety principle: **when in doubt, leave it out; never widen scope.**

* Only rules :class:`raven.scope.Scope` can express are proposed: an exact host,
  a public IP address, or a leading ``*.`` wildcard. Every accepted rule has been
  passed through :func:`raven.scope.rule` and round-trips unchanged.
* Patterns that cannot be expressed (``*-dev.example.com``, ``example.*``,
  ``*.example.*``, mid-label wildcards, regular expressions, placeholders, IP
  ranges, port wildcards) are rejected with a reason, never approximated.
* Wildcards on a bare TLD or on a shared / public suffix (``*.com``, ``*.co.uk``,
  ``*.github.io``, ``*.amazonaws.com``) are rejected. The built-in suffix list is
  small and is not the Public Suffix List.
* Non-public names and addresses (``localhost``, single labels, ``.internal``,
  private, loopback and link-local addresses) are rejected; add them by hand for
  an isolated lab.
* Ambiguous entries (unreadable in-scope flag, a host mixed with free text, an
  unrecognised heading, ``- host`` that may be a bullet or an exclusion) become
  warnings that need a human decision. They never become include rules.
* The only direction in which the importer is deliberately broader than the
  published text is exclusion: an out-of-scope entry limited to a path or a port
  excludes the whole host, and hosts named in out-of-scope free text are excluded.

Limits the reviewer must know about:

* RAVEN scope rules are host based. An in-scope entry limited to a path
  (``example.com/app/*``) is proposed as the whole host together with a warning,
  because the path cannot be enforced.
* Ports are global in a RAVEN scope. A port published for one host is collected
  and then applies to every include rule; a warning says so.
* ``*.example.com`` does not match ``example.com`` itself, and the apex is never
  added on the program's behalf.
* Instructions, descriptions and severity limits are kept as text in ``notes``
  (clipped, with credential-looking values redacted). They are not interpreted.
* Intigriti tiers given only as a numeric id are not trusted, except the
  out-of-scope id, which can only narrow the proposal.
* Plain-text parsing is heuristic. See :func:`parse_plain_text` for the grammar.
* Names are judged by syntax only. A public-looking name that resolves to a
  private address is not detected here.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any, Optional

from ..analyzers.base import MAX_INPUT_CHARS, bound, clip, redact
from ..scope import Scope, rule as scope_rule
from .base import ImportError_

__all__ = [
    "DEFAULT_PORTS",
    "MAX_SCOPE_CHARS",
    "MAX_ENTRIES",
    "ScopeProposal",
    "parse_hackerone_csv",
    "parse_hackerone_json",
    "parse_bugcrowd_json",
    "parse_intigriti_json",
    "parse_yeswehack_json",
    "parse_plain_text",
    "parse_scope",
    "diff_scope",
]

DEFAULT_PORTS = (80, 443)
MAX_SCOPE_CHARS = MAX_INPUT_CHARS
MAX_ENTRIES = 5_000            # scope entries read from one document
MAX_LINES = 50_000             # plain-text lines scanned
MAX_LINE_CHARS = 2_048         # longer lines are skipped, never truncated into a host
MAX_IDENTIFIER_CHARS = 1_024
MAX_TOKENS = 64                # hosts on one line / in one identifier
MAX_LIST_ITEMS = 2_000         # cap for warnings, rejected, notes, non-web assets
MAX_TEXT_CHARS = 300           # one warning / note / rejected entry
MAX_TABLE_CELLS = 24

_WEB_SCHEMES = frozenset({"http", "https", "ws", "wss"})
_SCHEME = re.compile(r"([a-z][a-z0-9+.\-]{0,20})://")
_IDEOGRAPHIC_DOTS = ("\u3002", "\uff0e", "\uff61")
_PATTERN_CHARS = frozenset("\\^$|()[]{}+?<>=!~'\"`,;&")
_PLACEHOLDER_CHARS = frozenset("<>{}")
_TRIVIAL_PATHS = frozenset({"", "/", "/*", "/**", "/*/"})
_IP_RANGE = re.compile(r"\d{1,3}(?:\.(?:\d{1,3}|\*|x)){1,3}(?:-\d{1,3}(?:\.\d{1,3}){0,3})?")
_CIDR = re.compile(r"\[?[0-9a-f:.]{2,45}\]?/\d{1,3}")
_ISO_STAMP = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_WHITESPACE = re.compile(r"\s")
_TLD = re.compile(r"[a-z]{2,63}|xn--[a-z0-9-]{1,59}")

# Names that never belong in a published web scope. Accepting them from pasted
# text would let a hostile scope document point RAVEN at the researcher's own machine.
_RESERVED_TLDS = frozenset({
    "localhost", "local", "localdomain", "internal", "intranet", "lan", "home",
    "corp", "arpa", "onion", "invalid", "test",
})
# Second-level labels registries commonly delegate under a two-letter country TLD.
_REGISTRY_LABELS = frozenset({
    "co", "com", "net", "org", "gov", "edu", "ac", "mil", "or", "ne", "go", "gob",
    "nom", "ltd", "plc", "sch", "me", "info", "biz",
})
# Shared suffixes: a wildcard here would match other organisations' hosts.
_SHARED_SUFFIXES = frozenset({
    "github.io", "gitlab.io", "bitbucket.io", "herokuapp.com", "herokudns.com",
    "cloudfront.net", "azurewebsites.net", "azureedge.net", "azurestaticapps.net",
    "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net", "appspot.com",
    "web.app", "firebaseapp.com", "firebaseio.com", "run.app", "cloudfunctions.net",
    "netlify.app", "netlify.com", "vercel.app", "now.sh", "pages.dev", "workers.dev",
    "r2.dev", "fly.dev", "onrender.com", "glitch.me", "repl.co", "surge.sh",
    "ngrok.io", "ngrok.app", "ngrok-free.app", "blogspot.com", "wordpress.com",
    "wixsite.com", "myshopify.com", "zendesk.com", "atlassian.net", "freshdesk.com",
    "readthedocs.io", "fastly.net", "akamaized.net", "edgekey.net", "edgesuite.net",
    "akamai.net", "cloudflare.net", "digitaloceanspaces.com", "ondigitalocean.app",
    "backblazeb2.com", "force.com", "sharepoint.com", "uk.com", "us.com", "eu.com",
    "co.com", "com.de", "gb.net", "eu.org",
})
# Shared at every depth: any wildcard at or below these is rejected.
_SHARED_TREES = ("amazonaws.com", "amazonaws.com.cn", "windows.net", "googleusercontent.com")
# Hosts where a URL with a path names an app or a repository, not a web target.
_THIRD_PARTY_ASSET_HOSTS = {
    "play.google.com": "mobile", "apps.apple.com": "mobile", "itunes.apple.com": "mobile",
    "testflight.apple.com": "mobile", "appgallery.huawei.com": "mobile",
    "github.com": "source_code", "gitlab.com": "source_code", "bitbucket.org": "source_code",
    "codeberg.org": "source_code", "sourceforge.net": "source_code",
    "npmjs.com": "source_code", "pypi.org": "source_code", "crates.io": "source_code",
    "rubygems.org": "source_code", "packagist.org": "source_code",
    "hub.docker.com": "executable", "chromewebstore.google.com": "executable",
    "chrome.google.com": "executable", "addons.mozilla.org": "executable",
    "apps.microsoft.com": "executable", "marketplace.visualstudio.com": "executable",
    "etherscan.io": "other",
}
_PACKAGE_PREFIXES = frozenset({"com", "org", "net", "edu", "gov"})

_H1_WEB_TYPES = frozenset({"", "URL", "WILDCARD", "DOMAIN", "IP_ADDRESS", "CIDR"})
_H1_NON_WEB_TYPES = {
    "GOOGLE_PLAY_APP_ID": "mobile", "OTHER_APK": "mobile", "APPLE_STORE_APP_ID": "mobile",
    "TESTFLIGHT": "mobile", "OTHER_IPA": "mobile", "SOURCE_CODE": "source_code",
    "DOWNLOADABLE_EXECUTABLES": "executable", "WINDOWS_APP_STORE_APP_ID": "executable",
    "HARDWARE": "hardware", "OTHER": "other", "SMART_CONTRACT": "other", "AI_MODEL": "other",
}
_BUGCROWD_WEB = frozenset({"", "website", "web", "api", "url"})
_BUGCROWD_NON_WEB = {
    "android": "mobile", "ios": "mobile", "mobile": "mobile", "iot": "hardware",
    "hardware": "hardware", "code": "source_code", "sourcecode": "source_code",
    "binary": "executable", "desktop": "executable", "network": "cidr", "other": "other",
}
# Numeric ids used by older Intigriti exports. Tiers are deliberately not mapped
# apart from the out-of-scope id: a wrong guess there can only narrow the proposal.
_INTIGRITI_TYPE_IDS = {1: "url", 2: "android", 3: "ios", 4: "iprange", 5: "device", 6: "other", 7: "wildcard"}
_INTIGRITI_TIER_IDS = {5: "outofscope"}
_INTIGRITI_NON_WEB = {
    "android": "mobile", "ios": "mobile", "mobile": "mobile", "device": "hardware",
    "hardware": "hardware", "other": "other", "sourcecode": "source_code",
}
_YESWEHACK_WEB = frozenset({"", "webapplication", "api", "wildcard", "web", "website", "ipaddress"})

_WRAPPER_KEYS = ("data", "attributes", "program", "team", "relationships", "result", "results", "brief", "node")
_LIST_KEYS = ("data", "edges", "nodes", "items", "content")
_PLATFORMS = {
    "hackerone": "hackerone", "h1": "hackerone",
    "hackerone-csv": "hackerone-csv", "hackerone_csv": "hackerone-csv", "csv": "hackerone-csv",
    "hackerone-json": "hackerone-json", "hackerone_json": "hackerone-json",
    "bugcrowd": "bugcrowd", "bugcrowd-json": "bugcrowd",
    "intigriti": "intigriti", "intigriti-json": "intigriti",
    "yeswehack": "yeswehack", "ywh": "yeswehack", "yeswehack-json": "yeswehack",
    "text": "text", "plain": "text", "plain-text": "text", "markdown": "text",
}

_TRUE_WORDS = frozenset({"true", "yes", "y", "1", "t"})
_FALSE_WORDS = frozenset({"false", "no", "n", "0", "f"})
_IN_FLAGS = frozenset({"in scope", "in-scope", "in", "yes", "y", "true", "included", "eligible"})
_OUT_FLAGS = frozenset({
    "out of scope", "out-of-scope", "out", "oos", "no", "n", "false", "excluded",
    "ineligible", "not in scope", "not eligible",
})
_OUT_WORDS = re.compile(
    r"\b(?:out[ \-]of[ \-]scope|out[ \-]scope|not in[ \-]scope|oos|exclude[ds]?|exclusions?"
    r"|do not|don't|must not|never|forbidden|prohibited|off[ \-]limits|ineligible"
    r"|not eligible|third[ \-]part(?:y|ies))\b"
)
# Wording that speaks about scope itself, as opposed to rules of behaviour.
_SCOPE_OUT_WORDS = re.compile(
    r"\b(?:out[ \-]of[ \-]scope|out[ \-]scope|not in[ \-]scope|oos|exclude[ds]?|exclusions?"
    r"|off[ \-]limits|ineligible|not eligible)\b"
)
_KIND = r"(?:targets?|assets?|domains?|subdomains?|hosts?|urls?|items|websites?|web|apis?|endpoints?|wildcards?|(?:web )?applications?)"
_IN_HEADING = re.compile(r"(?:in[ \-]?scope|scope|included|eligible)(?: " + _KIND + r")?")
# Sub-headings that name a kind of asset keep the mode they appear under.
_NEUTRAL_HEADING = re.compile(_KIND)
_SCOPE_COLUMN = re.compile(r"in[ \-]?scope\??|in ?/ ?out|status|eligible(?: for submission)?")
_PREFIX = re.compile(
    r"(out[ \-]of[ \-]scope|out[ \-]?scope|not in[ \-]scope|out|oos|exclude[ds]?|deny"
    r"|in[ \-]?scope|in|include[ds]?|allow(?:ed)?|scope|targets?|ports?)\s{0,3}[:=]\s{0,3}",
    re.IGNORECASE,
)
_BULLET = re.compile(r"(?:[-+*\u2022\u00b7\u2013\u2014]|\d{1,3}[.)])\s+")
_CHECKBOX = re.compile(r"\[[ xX]\]\s+")
_TABLE_RULE = re.compile(r":?-{1,200}:?")
_MD_LINK = re.compile(r"\[([^\]\n]{1,300})\]\(([^)\s]{1,2048})\)")
_MD_BOLD = re.compile(r"\*\*(\*?[^*\n]{1,300})\*\*")
_SPLIT = re.compile(r"[\s,;]+")
_DASHES = "-\u2013\u2014"

_URL_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]{0,20}://)[^\s/@]{1,256}@")
_BARE_USERINFO = re.compile(r"(?<![\w/@])([^\s/@:]{1,128}):[^\s/@]{1,256}@(?=[\w\[])")
# A bearer / basic value must look like a token so "basic authentication" stays readable.
_AUTH_VALUE = re.compile(
    r"(?i)\b(bearer|basic)(\s{1,3})"
    r"((?=[A-Za-z._~+/\-]{0,64}[0-9=])[A-Za-z0-9._~+/=\-]{8,512}|[A-Za-z0-9._~+/=\-]{24,512})"
)
_KEYED_SECRET = re.compile(
    r"(?i)\b(pass(?:word|wd|phrase)?|pwd|secret|token|api[_\-]?key|access[_\-]?key"
    r"|auth(?:orization)?|cookie|session(?:[_\-]?id)?|credentials?)\b"
    r"(\s{0,3}[:=]\s{0,3})([^\s,;&\"'<>]{1,256})"
)
_SPOKEN_SECRET = re.compile(
    r"(?i)\b(pass(?:word|wd|phrase)?|pwd|secret|token|api[_ \-]?key)(\s{1,3}is\s{1,3})([^\s,;&\"'<>]{1,256})"
)
# Prefixes are assembled from pieces so this file never holds a credential-shaped literal.
_SECRET_SHAPES = re.compile("|".join((
    "(?:AK" "IA|AS" "IA)[0-9A-Z]{16}",
    "gh" "[pousr]_[A-Za-z0-9]{20,255}",
    "(?:sk|rk|pk)_" "(?:live|test)_[A-Za-z0-9]{10,255}",
    "xox" "[abprs]-[A-Za-z0-9\\-]{10,255}",
    "AI" "za[0-9A-Za-z_\\-]{20,255}",
    "ey" "J[A-Za-z0-9_\\-]{8,1024}\\.[A-Za-z0-9_\\-]{8,2048}\\.[A-Za-z0-9_\\-]{0,1024}",
)))
_PEM_BLOCK = re.compile("-{5}BEGIN [A-Z ]{0,40}PRIVATE " "KEY-{5}")

_FREE_TEXT = "a host is mixed with free text; RAVEN cannot tell whether the text restricts it"
_NO_FLAG = "the in-scope status is missing or unreadable"
_UNREADABLE_SECTION = "RAVEN cannot tell whether it is in or out of scope; it is listed after '"


@dataclass
class ScopeProposal:
    """A reviewable scope proposal. Nothing is saved until the researcher accepts it."""

    include: list = field(default_factory=list)          # list[str], valid raven.scope rules
    exclude: list = field(default_factory=list)          # list[str], valid raven.scope rules
    ports: list = field(default_factory=lambda: list(DEFAULT_PORTS))
    non_web_assets: list = field(default_factory=list)   # list[{type, identifier, in_scope, note}]
    warnings: list = field(default_factory=list)         # list[str], each needs a human look
    rejected: list = field(default_factory=list)         # list[{entry, reason}]
    notes: list = field(default_factory=list)            # list[str], instructions and limits as text
    source: str = ""                                     # parser id, e.g. "hackerone-csv"

    def to_scope(self) -> Scope:
        """Build the :class:`raven.scope.Scope`; ``ValueError`` when there is no include rule."""
        if not self.include:
            raise ValueError("The proposal has no include rule, so there is no scope to save")
        return Scope(include=list(self.include), exclude=list(self.exclude), ports=list(self.ports))

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "include": list(self.include),
            "exclude": list(self.exclude),
            "ports": list(self.ports),
            "non_web_assets": [dict(a) for a in self.non_web_assets],
            "warnings": list(self.warnings),
            "rejected": [dict(r) for r in self.rejected],
            "notes": list(self.notes),
            "can_build_scope": bool(self.include),
            "needs_review": bool(self.warnings or self.rejected),
        }


@dataclass
class _Norm:
    """Outcome of normalising one identifier token."""

    kind: str                    # "rule" | "reject" | "asset"
    rule: str = ""
    port: Optional[int] = None
    path: str = ""               # non-trivial path / query that a host rule drops
    reason: str = ""
    ambiguous: bool = False
    asset_type: str = ""
    idn: bool = False


def _reject(reason: str, *, ambiguous: bool = False, asset_type: str = "") -> _Norm:
    return _Norm("reject", reason=reason, ambiguous=ambiguous, asset_type=asset_type)


def _safe(value: Any, limit: int = MAX_TEXT_CHARS) -> str:
    """Single-line, clipped text with credential-looking values masked."""
    text = str(value)[: limit * 4]
    pem = _PEM_BLOCK.search(text)
    if pem:
        text = text[: pem.start()] + "[redacted private key]"
    text = _URL_USERINFO.sub(r"\1[redacted]@", text)
    text = _BARE_USERINFO.sub(r"\1:[redacted]@", text)
    text = _AUTH_VALUE.sub(lambda m: m.group(1) + m.group(2) + redact(m.group(3), 0), text)
    text = _KEYED_SECRET.sub(lambda m: m.group(1) + m.group(2) + redact(m.group(3), 0), text)
    text = _SPOKEN_SECRET.sub(lambda m: m.group(1) + m.group(2) + redact(m.group(3), 0), text)
    text = _SECRET_SHAPES.sub(lambda m: redact(m.group(0), 0), text)
    if len(text) <= limit and text.isprintable() and "  " not in text and text == text.strip():
        return text                      # already what clip() would return
    return clip(text, limit)


def _as_bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if type(value) is int and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        word = value.strip().lower()
        if word in _TRUE_WORDS:
            return True
        if word in _FALSE_WORDS:
            return False
    return None


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _try_ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _is_public_ip(ip) -> bool:
    for attr in ("ipv4_mapped", "sixtofour"):
        inner = getattr(ip, attr, None)
        if inner is not None:
            ip = inner
            break
    return bool(ip.is_global) and not (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
        or ip.is_reserved or ip.is_unspecified
    )


def _registry_suffix(base: str) -> bool:
    labels = base.split(".")
    return len(labels) == 2 and len(labels[1]) == 2 and labels[0] in _REGISTRY_LABELS


def _shared_suffix(base: str) -> bool:
    if base in _SHARED_SUFFIXES:
        return True
    return any(base == tree or base.endswith("." + tree) for tree in _SHARED_TREES)


def _wildcard_reason(host: str) -> str:
    labels = host.split(".")
    if "*" in labels[-1]:
        return "a wildcard in the top-level label (example.*) would match unrelated registrable domains"
    if host.startswith("*."):
        return "more than one wildcard cannot be expressed as a RAVEN rule"
    if any("*" in label and label != "*" for label in labels):
        return "a partial-label wildcard (such as *-dev.example.com) cannot be expressed as a RAVEN rule"
    return "a wildcard is only supported as the leading '*.' label"


def _host_rule(host: str) -> tuple:
    """Return ``(rule, reason, ambiguous)``; ``rule`` is empty when the host is refused."""
    host = host.rstrip(".")
    if not host:
        return "", "no hostname", False
    if host == "*":
        return "", "a bare * would match every host", False
    ip = _try_ip(host)
    if ip is not None:
        if not _is_public_ip(ip):
            return "", ("non-public address (private, loopback, link-local or reserved); "
                        "add it by hand for an isolated lab"), False
        canon = ip.compressed
        try:
            if scope_rule(canon) != canon:
                return "", "the rule does not round-trip through raven.scope", False
        except (ValueError, UnicodeError):
            return "", "not a valid IP address", False
        return canon, "", False
    if _IP_RANGE.fullmatch(host):
        if any(c in host for c in "*x-"):
            return "", "IP ranges cannot be expressed as RAVEN host rules", False
        return "", "not a valid IP address or hostname", False
    bad = set(host) & _PATTERN_CHARS
    if bad:
        if bad & _PLACEHOLDER_CHARS:
            return "", "placeholders cannot be expressed as a RAVEN rule", False
        return "", "regular expressions and pattern syntax are not supported", False
    if host.startswith("."):
        return "", "a leading dot is ambiguous (the domain, its subdomains, or both)", True
    if "%" in host:
        return "", "percent-encoded hostnames are not accepted", False
    wildcard = False
    base = host
    if "*" in host:
        if not host.startswith("*.") or "*" in host[2:]:
            return "", _wildcard_reason(host), False
        wildcard, base = True, host[2:]
    if not base or ".." in base or base.startswith("."):
        return "", "not a valid hostname", False
    try:
        canon = scope_rule(("*." if wildcard else "") + base)
        if scope_rule(canon) != canon:
            return "", "the rule does not round-trip through raven.scope", False
    except (ValueError, UnicodeError):
        return "", "not a valid hostname", False
    # Every remaining check runs on the canonical form RAVEN will actually match.
    base = canon[2:] if wildcard else canon
    if _try_ip(base) is not None:
        return "", "not a valid hostname", False
    labels = base.split(".")
    if len(labels) < 2:
        if wildcard:
            return "", "a bare TLD wildcard (such as *.com) would match unrelated domains", False
        return "", "a single-label name is not a public hostname", False
    tld = labels[-1]
    if not _TLD.fullmatch(tld):
        return "", "the last label is not a valid top-level domain", False
    if tld in _RESERVED_TLDS:
        return "", "reserved or non-public name; add it by hand for an isolated lab", False
    if wildcard and (_registry_suffix(base) or _shared_suffix(base)):
        return "", ("a wildcard on a shared or public suffix would match other "
                    "organisations' hosts"), False
    if _registry_suffix(base):
        return "", "this is a registry suffix, not a host", False
    if not wildcard and labels[0] in _PACKAGE_PREFIXES and len(labels) >= 3:
        return "", ("looks like a reverse-DNS app or package identifier rather than a hostname; "
                    "add it by hand if it really is a host"), True
    return canon, "", False


def _split_port(authority: str) -> tuple:
    """Return ``(host, port, error)`` for a ``host[:port]`` authority."""
    port_text = None
    if authority.startswith("["):
        end = authority.find("]")
        if end == -1:
            return "", None, "unterminated IPv6 literal"
        host, rest = authority[1:end], authority[end + 1:]
        if rest.startswith(":"):
            port_text = rest[1:]
        elif rest:
            return "", None, "not a valid host"
    elif authority.count(":") >= 2:
        host = authority
    elif ":" in authority:
        host, _, port_text = authority.rpartition(":")
    else:
        host = authority
    if not port_text:
        return host, None, ""
    if port_text == "*":
        return "", None, "a port wildcard cannot be expressed; list the ports explicitly"
    if not (port_text.isascii() and port_text.isdigit() and len(port_text) <= 5):
        return "", None, "port ranges and non-numeric ports cannot be expressed"
    port = int(port_text)
    if not 1 <= port <= 65535:
        return "", None, "port is outside 1-65535"
    return host, port, ""


def _normalise(token: str) -> _Norm:
    """Turn one identifier token into a rule, a non-web asset or a rejection."""
    raw = token.strip()
    if not raw:
        return _reject("empty entry")
    if len(raw) > MAX_IDENTIFIER_CHARS:
        return _reject("too long to be a host")
    if _CONTROL.search(raw):
        return _reject("contains control characters")
    text = raw.lower()
    for dot in _IDEOGRAPHIC_DOTS:
        text = text.replace(dot, ".")
    if _WHITESPACE.search(text):
        return _reject("contains whitespace")
    if _CIDR.fullmatch(text):
        try:
            net = ipaddress.ip_network(text.replace("[", "").replace("]", ""), strict=False)
        except ValueError:
            net = None
        if net is not None:
            if net.prefixlen != net.max_prefixlen:
                return _reject("IP ranges cannot be expressed as RAVEN host rules", asset_type="cidr")
            text = net.network_address.compressed
            if net.version == 6:
                text = "[" + text + "]"
    if _IP_RANGE.fullmatch(text) and _try_ip(text) is None and any(c in text for c in "*x-"):
        return _reject("IP ranges cannot be expressed as RAVEN host rules", asset_type="cidr")
    scheme = _SCHEME.match(text)
    if scheme:
        if scheme.group(1) not in _WEB_SCHEMES:
            return _reject("scheme " + scheme.group(1) + ":// is not a web scheme RAVEN tests")
        text = text[scheme.end():]
    elif text.startswith("//"):
        text = text[2:]
    cut = len(text)
    for sep in "/?#":
        pos = text.find(sep)
        if pos != -1:
            cut = min(cut, pos)
    authority, tail = text[:cut], text[cut:]
    if "\\" in authority:
        return _reject("regular expressions and backslashes are not accepted in a host")
    if "@" in authority:
        return _reject("contains '@' (credentials or an e-mail address); such entries are never imported")
    host, port, error = _split_port(authority)
    if error:
        return _reject(error)
    rule_, reason, ambiguous = _host_rule(host)
    if not rule_:
        return _reject(reason, ambiguous=ambiguous)
    path = "" if tail in _TRIVIAL_PATHS else tail
    if path:
        plain = rule_[4:] if rule_.startswith("www.") else rule_
        asset_type = _THIRD_PARTY_ASSET_HOSTS.get(plain)
        if asset_type:
            return _Norm("asset", asset_type=asset_type)
    return _Norm("rule", rule=rule_, port=port, path=path, idn=not host.isascii())


def _clean_token(token: str) -> str:
    token = token.strip().lstrip("(\"'<").rstrip(")\"'>,;!?")
    token = token.rstrip(".")
    if token.endswith(":") and not token.endswith("::"):
        token = token[:-1]
    return token


def _hostlike(token: str) -> bool:
    """Cheap syntactic test: does the token read as a host, URL or host pattern?"""
    if token == "*":
        return True
    text = token.lower()
    for dot in _IDEOGRAPHIC_DOTS:
        text = text.replace(dot, ".")
    scheme = _SCHEME.match(text)
    if scheme:
        text = text[scheme.end():]
    elif text.startswith("//"):
        text = text[2:]
    for sep in "/?#":
        pos = text.find(sep)
        if pos != -1:
            text = text[:pos]
    if not text:
        return False
    if scheme or text.startswith("["):
        return True
    if "." not in text.strip("."):
        return text.count(":") >= 2 and _try_ip(text) is not None
    return any(c.isalnum() or c == "*" for c in text)


def _md_clean(text: str) -> str:
    """Drop markdown link, code and bold markup around hosts."""
    if "](" in text:
        text = _MD_LINK.sub(_link_text, text)
    if "`" in text:
        text = text.replace("`", "")
    if "**" in text:
        text = _MD_BOLD.sub(r"\1", text)
    return text


def _link_text(match) -> str:
    # The visible text is what the program published; the target is only a fallback.
    label = _tokens(match.group(1))
    if label and all(_hostlike(t) for t in label):
        return match.group(1)
    return match.group(2)


def _tokens(text: str) -> list:
    out = []
    for part in _SPLIT.split(text):
        token = _clean_token(part)
        if token and (token == "*" or any(c.isalnum() for c in token)):
            out.append(token)
    return out


def _flag(cell: str) -> Optional[bool]:
    word = " ".join(cell.lower().strip(" .:!?*_").split())
    if word in _IN_FLAGS:
        return True
    if word in _OUT_FLAGS:
        return False
    return None


def _covers(outer: str, inner: str) -> bool:
    """True when rule ``outer`` matches everything rule ``inner`` matches."""
    if outer == inner:
        return True
    if not outer.startswith("*."):
        return False
    base = inner[2:] if inner.startswith("*.") else inner
    return base.endswith("." + outer[2:])


class _Builder:
    """Collects rules, assets, warnings and rejections with caps and de-duplication."""

    def __init__(self, source: str):
        self.source = source
        self.include: dict = {}
        self.exclude: dict = {}
        self.port_hosts: dict = {}          # explicit port -> include rules published with it
        self.declared_ports: list = []
        self.default_ports_used = False
        self.assets: list = []
        self.warnings: list = []
        self.rejected: list = []
        self.notes: list = []
        self.undecided_rules: dict = {}     # rule an undecided entry names -> entry as shown
        self.instructions = 0
        self.entries = 0
        self.over_budget = False
        self._seen: dict = {"w": set(), "r": set(), "n": set(), "a": set()}
        self._dropped: dict = {"w": 0, "r": 0, "n": 0, "a": 0}

    # ---- bookkeeping -------------------------------------------------------
    def _add(self, kind: str, bucket: list, key: Any, item: Any) -> None:
        if key in self._seen[kind]:
            return
        if len(bucket) >= MAX_LIST_ITEMS:
            self._dropped[kind] += 1
            return
        self._seen[kind].add(key)
        bucket.append(item)

    def _full(self, kind: str, bucket: list) -> bool:
        """Count and skip the work once a list is at its cap."""
        if len(bucket) < MAX_LIST_ITEMS:
            return False
        self._dropped[kind] += 1
        return True

    def warn(self, message: str) -> None:
        if not self._full("w", self.warnings):
            message = _safe(message, MAX_TEXT_CHARS * 2)
            self._add("w", self.warnings, message, message)

    def note(self, message: str) -> None:
        if not self._full("n", self.notes):
            message = _safe(message, MAX_TEXT_CHARS * 2)
            self._add("n", self.notes, message, message)

    def reject(self, entry: Any, reason: str, *, ambiguous: bool = False) -> None:
        if self._full("r", self.rejected):
            return
        shown = _safe(entry)
        self._add("r", self.rejected, (shown, reason), {"entry": shown, "reason": reason})
        if ambiguous:
            self.warn("Needs a decision, left out: '" + shown + "': " + reason)

    def undecided(self, raw: str, reason: str) -> None:
        """Leave an ambiguous entry out and remember which hosts it names."""
        self.reject(raw, reason, ambiguous=True)
        if len(self.undecided_rules) >= MAX_LIST_ITEMS or len(raw) > MAX_LINE_CHARS:
            return
        for token in _tokens(_md_clean(raw))[:MAX_TOKENS]:
            if _hostlike(token):
                norm = _normalise(token)
                if norm.kind == "rule":
                    self.undecided_rules.setdefault(norm.rule, _safe(raw, 80))

    def asset(self, type_: str, identifier: Any, in_scope: Optional[bool], note: str = "") -> None:
        if self._full("a", self.assets):
            return
        shown = _safe(identifier)
        item = {"type": type_, "identifier": shown, "in_scope": in_scope, "note": _safe(note)}
        self._add("a", self.assets, (type_, shown, in_scope), item)

    def take(self) -> bool:
        """Spend one entry of the budget; False once the document is over it."""
        self.entries += 1
        if self.entries > MAX_ENTRIES:
            self.over_budget = True
            return False
        return True

    def text(self, value: Any) -> str:
        if not isinstance(value, (str, bytes, bytearray)):
            raise ImportError_("Expected scope text")
        too_long = len(value) > MAX_SCOPE_CHARS
        data = bound(value, MAX_SCOPE_CHARS)
        if too_long:
            # Never keep a cut line: half a hostname can be a different, valid host.
            data = data[: data.rfind("\n") + 1]
            self.warn("The input is longer than " + str(MAX_SCOPE_CHARS)
                      + " characters; everything after that point was not read")
        return data.lstrip("\ufeff")

    def declare_ports(self, text: str) -> None:
        for part in _SPLIT.split(text.strip()):
            if not part:
                continue
            if part.isascii() and part.isdigit() and len(part) <= 5 and 1 <= int(part) <= 65535:
                if int(part) not in self.declared_ports:
                    self.declared_ports.append(int(part))
            else:
                self.reject("ports: " + part, "not a single port between 1 and 65535")

    # ---- entries -----------------------------------------------------------
    def single(self, text: str) -> Optional[_Norm]:
        """The rule a string names when it is exactly one host token, else None."""
        tokens = _tokens(_md_clean(text))
        if len(tokens) != 1 or not _hostlike(tokens[0]):
            return None
        norm = _normalise(tokens[0])
        return norm if norm.kind == "rule" else None

    def web(self, raw: Any, in_scope: Optional[bool]) -> None:
        """Propose host rules for one published identifier or line."""
        if not isinstance(raw, str) or not raw.strip():
            self.reject(raw if isinstance(raw, str) else type(raw).__name__,
                        "the identifier is missing or is not text")
            return
        if len(raw) > MAX_LINE_CHARS:
            self._unread(raw, "too long to be read as hosts", in_scope)
            return
        tokens = _tokens(_md_clean(raw))
        hosts = [t for t in tokens if _hostlike(t)]
        if not hosts:
            self.reject(raw, "free text, not a host")
            return
        if len(tokens) > MAX_TOKENS:
            self._unread(raw, "too many words or hosts in one entry", in_scope)
            return
        mixed = len(hosts) != len(tokens)
        if in_scope is None:
            self.undecided(raw, _NO_FLAG)
            return
        if mixed and in_scope:
            self.undecided(raw, _FREE_TEXT)
            return
        if mixed:
            self.warn("Exclusions were taken from free text, check them: '" + _safe(raw) + "'")
        for token in hosts:
            self._apply(_normalise(token), token, in_scope)

    def _unread(self, raw: str, reason: str, in_scope: Optional[bool]) -> None:
        self.reject(raw, reason)
        if in_scope is False:
            self.warn("Not enforced: an out-of-scope entry was not read (" + reason
                      + "); check it by hand: '" + _safe(raw, 80) + "'")

    def _apply(self, norm: _Norm, token: str, in_scope: bool) -> None:
        if norm.kind == "reject":
            self.reject(token, norm.reason, ambiguous=norm.ambiguous)
            if not in_scope:
                # An exclusion that cannot be enforced matters more than a missing include.
                self.warn("Not enforced: out-of-scope entry '" + _safe(token) + "' could not become "
                          "an exclude rule (" + norm.reason + "); avoid it by hand.")
            if norm.asset_type:
                self.asset(norm.asset_type, token, in_scope, norm.reason)
            return
        if norm.kind == "asset":
            self.asset(norm.asset_type, token, in_scope,
                       "store or repository URL on a third-party host; not a host rule")
            return
        if norm.idn:
            self.warn("'" + _safe(token) + "' is an internationalised name and was converted to "
                      + norm.rule + "; confirm it is the intended domain")
        if in_scope:
            self.include.setdefault(norm.rule, None)
            if norm.port is None:
                self.default_ports_used = True
            else:
                self.port_hosts.setdefault(norm.port, set()).add(norm.rule)
            if norm.path and not self._full("w", self.warnings):
                self.warn("Path restriction lost: '" + _safe(token) + "' is in scope only under '"
                          + _safe(norm.path, 120) + "', but a RAVEN rule covers the whole host "
                          + norm.rule + ". Stay inside that path by hand or remove the rule.")
            return
        self.exclude.setdefault(norm.rule, None)
        if (norm.path or norm.port is not None) and not self._full("w", self.warnings):
            what = "path '" + _safe(norm.path, 120) + "'" if norm.path else "port " + str(norm.port)
            self.warn("Broader exclusion: '" + _safe(token) + "' is out of scope only for " + what
                      + ", but RAVEN can only exclude the whole host " + norm.rule
                      + ". Remove the exclusion by hand only if you will avoid it yourself.")

    # ---- result ------------------------------------------------------------
    def finish(self) -> ScopeProposal:
        include, exclude = list(self.include), list(self.exclude)
        explicit = sorted(self.port_hosts)
        if self.declared_ports:
            ports = sorted(set(self.declared_ports) | set(explicit))
        elif explicit and not self.default_ports_used:
            ports = explicit
        else:
            ports = sorted(set(DEFAULT_PORTS) | set(explicit))
        if not include:
            ports = list(DEFAULT_PORTS) if not self.declared_ports else sorted(self.declared_ports)
        all_rules = set(include)
        for port in explicit:
            hosts = self.port_hosts[port]
            if hosts != all_rules:
                self.warn("Port " + str(port) + " was published only for "
                          + ", ".join(sorted(hosts)[:5])
                          + ", but RAVEN ports apply to every include rule.")
            self.note("Port " + str(port) + " published for: " + ", ".join(sorted(hosts)[:20]))
        excluded = set(exclude)
        for rule_ in include:
            by = _covered_by(rule_, excluded)
            if by:
                self.warn("Include rule " + rule_ + " is also excluded by " + by
                          + "; exclusions win, so it will not be testable.")
        # Leaving an entry out of the includes does not keep RAVEN away from it
        # when a wildcard still matches it; say so instead of implying safety.
        for rule_, shown in self.undecided_rules.items():
            by = "" if _covered_by(rule_, excluded) else _covered_by(rule_, all_rules)
            if by:
                self.warn("Still in scope: the undecided entry '" + shown + "' names " + rule_
                          + ", which include rule " + by + " covers. Exclude it by hand if it "
                          "is out of scope.")
        wildcards = [r for r in include if r.startswith("*.") and r[2:] not in all_rules]
        if wildcards:
            self.note("Wildcard rules match subdomains only; the apex is not included for: "
                      + ", ".join(wildcards[:20]))
        # Summary lines are appended directly so the cap can never drop them.
        if self.instructions:
            self.warnings.append(str(self.instructions) + " in-scope asset(s) carry instructions that "
                                 "RAVEN does not interpret; read the notes before saving.")
        if self.over_budget:
            self.warnings.append("Only the first " + str(MAX_ENTRIES)
                                 + " entries were read; the rest were ignored.")
        for kind, label in (("w", "warnings"), ("r", "rejected entries"),
                            ("n", "notes"), ("a", "non-web assets")):
            if self._dropped[kind]:
                self.warnings.append(str(self._dropped[kind]) + " further " + label + " were omitted.")
        if not include:
            self.warnings.append("No include rule was produced; there is no scope to save yet.")
        return ScopeProposal(
            include=include, exclude=exclude, ports=ports, non_web_assets=self.assets,
            warnings=self.warnings, rejected=self.rejected, notes=self.notes, source=self.source,
        )


def _covered_by(rule_: str, rules: set) -> str:
    """The rule in ``rules`` that matches everything ``rule_`` matches, or ""."""
    if rule_ in rules:
        return rule_
    parts = (rule_[2:] if rule_.startswith("*.") else rule_).split(".")
    for i in range(1, len(parts)):
        candidate = "*." + ".".join(parts[i:])
        if candidate in rules:
            return candidate
    return ""


# ---------------------------------------------------------------------------
# JSON helpers
# ---------------------------------------------------------------------------

def _load_json(value: Any) -> Any:
    if isinstance(value, (dict, list)):
        return value
    if not isinstance(value, (str, bytes, bytearray)):
        raise ImportError_("Expected JSON text, a dict or a list")
    if len(value) > MAX_SCOPE_CHARS:
        raise ImportError_("The scope document is too large")
    try:
        return json.loads(bound(value, MAX_SCOPE_CHARS).lstrip("\ufeff"))
    except (ValueError, RecursionError):
        raise ImportError_("The scope document is not valid JSON") from None


def _find_key(obj: Any, keys: tuple, depth: int = 0) -> Optional[dict]:
    """The nearest dict holding one of ``keys``, looking only through known wrappers."""
    if depth > 5 or not isinstance(obj, dict):
        return None
    if any(k in obj for k in keys):
        return obj
    for wrapper in _WRAPPER_KEYS:
        found = _find_key(obj.get(wrapper), keys, depth + 1)
        if found is not None:
            return found
    return None


def _as_list(value: Any) -> list:
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        for key in _LIST_KEYS:
            if isinstance(value.get(key), list):
                return value[key]
    return []


def _attrs(item: Any) -> Optional[dict]:
    """Unwrap GraphQL ``node`` and JSON:API ``attributes`` envelopes."""
    for _ in range(3):
        if not isinstance(item, dict):
            return None
        inner = item.get("node") if isinstance(item.get("node"), dict) else item.get("attributes")
        if not isinstance(inner, dict):
            return item
        item = inner
    return item if isinstance(item, dict) else None


def _first(mapping: dict, *keys: str) -> Any:
    for key in keys:
        if key in mapping:
            return mapping[key]
    return None


def _label(value: Any, ids: dict) -> str:
    """Normalised label of an Intigriti-style ``{"id": .., "value": ..}`` field."""
    if isinstance(value, dict):
        for key in ("value", "name", "label"):
            if _text(value.get(key)):
                value = value[key]
                break
        else:
            value = value.get("id")
    if isinstance(value, str):
        return re.sub(r"[^a-z0-9]", "", value[:64].lower())
    if type(value) is int:
        return ids.get(value, "")
    return ""


def _describe(b: _Builder, identifier: str, in_scope: Optional[bool], *, instruction: Any = None,
              severity: Any = None, bounty: Any = None, extra: str = "") -> None:
    """Keep per-asset instructions and limits as text."""
    name = _safe(identifier, 120)
    if _text(instruction):
        b.note(name + ": instruction: " + _text(instruction))
        if in_scope:
            b.instructions += 1
    if _text(severity):
        b.note(name + ": max severity " + _text(severity))
    if in_scope and _as_bool(bounty) is False:
        b.note(name + ": in scope but not eligible for bounty")
    if extra:
        b.note(name + ": " + extra)


# ---------------------------------------------------------------------------
# HackerOne
# ---------------------------------------------------------------------------

def _h1_asset(b: _Builder, identifier: Any, asset_type: Any, submission: Any, bounty: Any,
              instruction: Any, severity: Any) -> None:
    if not _text(identifier):
        b.reject(identifier if isinstance(identifier, str) else type(identifier).__name__,
                 "the identifier is missing or is not text")
        return
    identifier = identifier.strip()
    kind = _text(asset_type).upper()[:64]
    in_scope = _as_bool(submission)
    if kind in _H1_WEB_TYPES:
        b.web(identifier, in_scope)
    else:
        known = _H1_NON_WEB_TYPES.get(kind)
        b.asset(known or "other", identifier, in_scope, "HackerOne asset type " + kind)
        if (known is None or kind == "OTHER") and b.single(identifier) is not None:
            b.warn("'" + identifier + "' is published with asset type " + kind
                   + " and was not imported as a host rule; add it by hand if it is a web host.")
    _describe(b, identifier, in_scope, instruction=instruction, severity=severity, bounty=bounty)


def _cell(row: list, index: Optional[int]) -> str:
    return row[index] if index is not None and index < len(row) else ""


def _delimiter(header_line: str) -> str:
    counts = {d: header_line.count(d) for d in (",", ";", "\t")}
    return max(counts, key=lambda d: (counts[d], d == ","))


def parse_hackerone_csv(text: Any) -> ScopeProposal:
    """Parse HackerOne's structured-scope CSV export.

    ``URL`` and ``WILDCARD`` rows become host rules; ``eligible_for_submission``
    false goes to ``exclude``; an unreadable or missing flag leaves the row out
    with a warning. Raises :class:`ImportError_` when there is no identifier column.
    """
    b = _Builder("hackerone-csv")
    data = b.text(text)
    first_line = data.lstrip().split("\n", 1)[0][:MAX_LINE_CHARS]
    reader = csv.reader(io.StringIO(data, newline=""), delimiter=_delimiter(first_line))
    cols: dict = {}
    ident_col = type_col = flag_col = None
    try:
        for row in reader:
            if not any(cell.strip() for cell in row):
                continue
            if not cols:
                for index, name in enumerate(row[:200]):
                    cols.setdefault(name.strip().strip("\ufeff").lower().replace(" ", "_"), index)
                ident_col = _first(cols, "identifier", "asset_identifier")
                if ident_col is None:
                    raise ImportError_("The CSV has no identifier column")
                type_col = _first(cols, "asset_type", "type")
                flag_col = cols.get("eligible_for_submission")
                if flag_col is None:
                    b.warn("The CSV has no eligible_for_submission column, so no row can be "
                           "confirmed as in scope; every row needs a decision.")
                continue
            if not b.take():
                break
            _h1_asset(b, _cell(row, ident_col), _cell(row, type_col), _cell(row, flag_col),
                      _cell(row, cols.get("eligible_for_bounty")),
                      _cell(row, _first(cols, "instruction", "instructions")),
                      _cell(row, cols.get("max_severity")))
    except csv.Error:
        b.warn("The CSV could not be read past row " + str(reader.line_num)
               + "; later rows were ignored.")
    if not cols:
        raise ImportError_("The CSV is empty")
    return b.finish()


def _h1_items(obj: Any) -> Optional[list]:
    if isinstance(obj, list):
        return obj
    holder = _find_key(obj, ("structured_scopes",))
    if holder is not None:
        return _as_list(holder["structured_scopes"])
    if isinstance(obj, dict) and isinstance(obj.get("data"), list):
        return obj["data"]
    return None


def parse_hackerone_json(obj_or_text: Any) -> ScopeProposal:
    """Parse HackerOne structured scopes: a ``structured_scopes`` list, the
    ``relationships.structured_scopes.data`` form or a JSON:API ``data`` list."""
    obj = _load_json(obj_or_text)
    items = _h1_items(obj)
    if items is None:
        raise ImportError_("No structured_scopes list was found")
    b = _Builder("hackerone-json")
    for item in items:
        if not b.take():
            break
        attrs = _attrs(item)
        if attrs is None:
            b.reject(type(item).__name__, "the entry is not an object")
            continue
        identifier = _first(attrs, "asset_identifier", "identifier")
        if attrs.get("archived_at"):
            b.reject(identifier if isinstance(identifier, str) else "(entry)",
                     "archived asset, no longer part of the published scope")
            continue
        _h1_asset(b, identifier, attrs.get("asset_type"), attrs.get("eligible_for_submission"),
                  attrs.get("eligible_for_bounty"), attrs.get("instruction"),
                  attrs.get("max_severity"))
    return b.finish()


# ---------------------------------------------------------------------------
# Bugcrowd
# ---------------------------------------------------------------------------

def _bugcrowd_target(b: _Builder, target: dict, in_scope: Optional[bool], group: str) -> None:
    name, uri = _text(target.get("name")), _text(target.get("uri"))
    category = re.sub(r"[^a-z]", "", _text(target.get("category")).lower()[:64])
    shown = uri or name
    if not shown:
        b.reject("(target)", "the target has neither a name nor a uri")
        return
    if category not in _BUGCROWD_WEB:
        known = _BUGCROWD_NON_WEB.get(category)
        b.asset(known or "other", shown, in_scope, "Bugcrowd category " + (category or "unknown"))
        if known in (None, "other") and b.single(shown) is not None:
            b.warn("'" + shown + "' is published in category " + category
                   + " and was not imported as a host rule; add it by hand if it is a web host.")
        return
    by_uri = b.single(uri) if uri else None
    by_name = b.single(name) if name else None
    if in_scope is False:
        # Excluding both readings can only narrow the proposal.
        b.web(shown, False)
        if uri and by_name is not None:
            b.web(name, False)
        return
    if uri and by_name is not None and (by_uri is None or by_uri.rule != by_name.rule):
        if by_uri is None:
            b.web(uri, in_scope)
            b.undecided(name, "the target name reads as a host but its uri does not agree")
        elif _covers(by_name.rule, by_uri.rule):
            b.web(uri, in_scope)
            b.warn("Target name '" + name + "' is wider than its uri '" + uri
                   + "'; only the narrower " + by_uri.rule + " was imported.")
        elif _covers(by_uri.rule, by_name.rule):
            b.web(name, in_scope)
            b.warn("Target uri '" + uri + "' is wider than its name '" + name
                   + "'; only the narrower " + by_name.rule + " was imported.")
        else:
            b.undecided(name + " / " + uri, "the target name and uri name different hosts")
        return
    b.web(shown, in_scope)
    extra = name if uri and name and by_name is None else ""
    _describe(b, shown, in_scope, instruction=target.get("description"),
              extra=(group + ": " + extra) if group and extra else extra)


def parse_bugcrowd_json(obj_or_text: Any) -> ScopeProposal:
    """Parse Bugcrowd target groups (``in_scope`` flag, targets with name / uri / category)."""
    obj = _load_json(obj_or_text)
    if isinstance(obj, list):
        groups = obj
    else:
        holder = _find_key(obj, ("target_groups", "targetGroups", "groups", "scope"))
        if holder is not None:
            groups = _as_list(_first(holder, "target_groups", "targetGroups", "groups", "scope"))
        elif isinstance(obj, dict) and isinstance(obj.get("data"), list):
            groups = obj["data"]
        else:
            raise ImportError_("No target groups were found")
    included: dict = {}
    if isinstance(obj, dict) and isinstance(obj.get("included"), list):
        for res in obj["included"][:MAX_ENTRIES]:
            if isinstance(res, dict) and isinstance(res.get("id"), (str, int)):
                included[(str(res.get("type")), str(res["id"]))] = res
    b = _Builder("bugcrowd-json")
    for group in groups:
        if b.over_budget:
            break
        attrs = _attrs(group)
        if attrs is None:
            b.reject(type(group).__name__, "the target group is not an object")
            continue
        in_scope = _as_bool(_first(attrs, "in_scope", "inScope"))
        name = _text(attrs.get("name"))[:120]
        targets = attrs.get("targets")
        if targets is None and isinstance(group, dict):
            rel = group.get("relationships")
            targets = rel.get("targets") if isinstance(rel, dict) else None
        if targets is None and ("uri" in attrs or "category" in attrs):
            targets = [group]                      # a bare list of targets, no group
        for target in _as_list(targets):
            if not b.take():
                break
            if isinstance(target, dict) and "attributes" not in target and "id" in target:
                target = included.get((str(target.get("type")), str(target["id"])), target)
            t_attrs = _attrs(target)
            if t_attrs is None:
                b.reject(type(target).__name__, "the target is not an object")
                continue
            _bugcrowd_target(b, t_attrs, in_scope, name)
    return b.finish()


# ---------------------------------------------------------------------------
# Intigriti
# ---------------------------------------------------------------------------

def _intigriti_items(b: _Builder, obj: Any) -> Optional[list]:
    if isinstance(obj, list):
        domains = obj
    else:
        holder = _find_key(obj, ("domains",))
        if holder is None:
            return None
        domains = holder["domains"]
    if isinstance(domains, dict):
        return _as_list(domains)
    if not isinstance(domains, list):
        return []
    versions = [d for d in domains[:200] if isinstance(d, dict) and isinstance(d.get("content"), list)]
    if not versions:
        return domains
    if len(versions) == 1:
        return versions[0]["content"]
    stamps = [v.get("createdAt") for v in versions]
    numeric = all(type(s) in (int, float) and s == s for s in stamps)
    iso = all(isinstance(s, str) and _ISO_STAMP.match(s) for s in stamps) and len({len(s) for s in stamps}) == 1
    if numeric or iso:
        if len(set(stamps)) == len(stamps):
            b.warn("The document holds " + str(len(versions))
                   + " scope versions; only the newest by createdAt was read.")
            return max(versions, key=lambda v: v["createdAt"])["content"]
    b.warn("The document holds several scope versions and the current one cannot be "
           "identified; none was read.")
    return []


def parse_intigriti_json(obj_or_text: Any) -> ScopeProposal:
    """Parse Intigriti ``domains`` (endpoint, type, tier); the out-of-scope tier goes to exclude."""
    obj = _load_json(obj_or_text)
    b = _Builder("intigriti-json")
    items = _intigriti_items(b, obj)
    if items is None:
        raise ImportError_("No domains list was found")
    for item in items:
        if not b.take():
            break
        if not isinstance(item, dict):
            b.reject(type(item).__name__, "the entry is not an object")
            continue
        endpoint = _first(item, "endpoint", "domain", "name")
        if not _text(endpoint):
            b.reject("(entry)", "the endpoint is missing or is not text")
            continue
        endpoint = endpoint.strip()
        kind = _label(item.get("type"), _INTIGRITI_TYPE_IDS)
        tier_raw = _first(item, "tier", "bountyTierId", "bountyTier")
        tier = _label(tier_raw, _INTIGRITI_TIER_IDS)
        in_scope: Optional[bool] = None
        if tier == "outofscope":
            in_scope = False
        elif tier.startswith("tier") or tier in ("nobounty", "inscope"):
            in_scope = True
        if kind in ("", "url", "wildcard", "iprange"):
            if in_scope is None:
                reason = ("the tier is a numeric id without a label and is not trusted"
                          if tier_raw is not None and not tier else "the tier is missing or unknown")
                b.undecided(endpoint, reason)
            else:
                b.web(endpoint, in_scope)
        else:
            b.asset(_INTIGRITI_NON_WEB.get(kind, "other"), endpoint, in_scope, "Intigriti type " + kind)
        _describe(b, endpoint, in_scope, instruction=item.get("description"),
                  extra="no bounty tier" if tier == "nobounty" else "")
    return b.finish()


# ---------------------------------------------------------------------------
# YesWeHack
# ---------------------------------------------------------------------------

def parse_yeswehack_json(obj_or_text: Any) -> ScopeProposal:
    """Parse a YesWeHack program: ``scopes`` (in scope) and ``out_of_scope`` lists."""
    obj = _load_json(obj_or_text)
    holder = {"scopes": obj} if isinstance(obj, list) else _find_key(obj, ("scopes", "out_of_scope"))
    if holder is None:
        raise ImportError_("No scopes or out_of_scope list was found")
    b = _Builder("yeswehack-json")
    for item in _as_list(holder.get("scopes")):
        if not b.take():
            break
        if isinstance(item, str):
            b.web(item, True)
            continue
        if not isinstance(item, dict):
            b.reject(type(item).__name__, "the entry is not an object")
            continue
        scope = item.get("scope")
        if not _text(scope):
            b.reject("(entry)", "the scope is missing or is not text")
            continue
        scope = scope.strip()
        kind = re.sub(r"[^a-z]", "", _text(item.get("scope_type")).lower()[:64])
        if kind in _YESWEHACK_WEB:
            b.web(scope, True)
        elif kind.startswith("mobile"):
            b.asset("mobile", scope, True, "YesWeHack type " + kind)
        else:
            known = {"opensource": "source_code", "sourcecode": "source_code",
                     "application": "executable", "desktopapplication": "executable",
                     "iot": "hardware", "hardware": "hardware"}.get(kind, "other")
            b.asset(known, scope, True, "YesWeHack type " + kind)
            if known == "other" and b.single(scope) is not None:
                b.warn("'" + scope + "' is published with type " + kind
                       + " and was not imported as a host rule; add it by hand if it is a web host.")
        value = _text(item.get("asset_value"))
        _describe(b, scope, True, extra=("asset value " + value) if value else "")
    for item in _as_list(holder.get("out_of_scope")):
        if not b.take():
            break
        text = item.get("scope") if isinstance(item, dict) else item
        if not _text(text):
            continue
        if any(_hostlike(t) for t in _tokens(_md_clean(text[:MAX_LINE_CHARS]))):
            b.web(text, False)
        else:
            b.note("Out of scope: " + text)
    return b.finish()


# ---------------------------------------------------------------------------
# Plain text / markdown
# ---------------------------------------------------------------------------

def _heading_mode(text: str, hashes: int) -> str:
    """"in", "out", "unknown" or "" for a line that carries no host.

    A heading is a ``## heading``, a ``Label:`` line, or a short line that is not
    a sentence. Exclusion wording anywhere in it switches to out-of-scope; only
    explicit "in scope" wording switches back. A sub-heading that just names a
    kind of asset ("Domains:") keeps the current mode.
    """
    if len(text) > 120:
        return ""
    norm = " ".join(text.lower().replace("*", " ").replace("_", " ").split())
    colon = norm.endswith(":")
    norm = norm.rstrip(":").strip()
    if not norm:
        return ""
    words = norm.split()
    strong = colon or hashes >= 2
    if not strong and (len(words) > 5 or norm.endswith(".")):
        return ""
    if _OUT_WORDS.search(norm):
        return "out"
    if _IN_HEADING.fullmatch(norm):
        return "in"
    if strong and not _NEUTRAL_HEADING.fullmatch(norm) and (hashes or len(words) <= 6):
        return "unknown"
    return ""


def _no_host_line(text: str, hashes: int) -> tuple:
    """Record for a line without a host: a mode switch, a doubt, or nothing."""
    label = text.rstrip(": ")
    mode = _heading_mode(text, hashes)
    if mode:
        return ("mode", mode, label)
    low = text[:MAX_LINE_CHARS].lower().lstrip(" >*_-")
    if _SCOPE_OUT_WORDS.search(low) or _OUT_WORDS.match(low):
        # Prose such as "The following are out of scope." puts what follows in doubt.
        return ("doubt", label)
    return ("skip",)


def _scan_line(line: str) -> tuple:
    """Classify one line without applying it (the dash rule needs the whole document)."""
    if len(line) > MAX_LINE_CHARS:
        return ("long",)
    s = line.strip().strip("\ufeff\u200b").strip()
    if not s:
        return ("skip",)
    if s[0] == "#":
        hashes = len(s) - len(s.lstrip("#"))
        label = s[hashes:].strip()
        # "## Heading" is markdown; a lone "# text" is a comment unless it names a mode.
        return _no_host_line(label, hashes)
    negative = False
    for marker in (" #", "\t#"):
        pos = s.find(marker)
        if pos != -1:
            negative = bool(_OUT_WORDS.search(s[pos + 2:].lower()))
            s = s[:pos].rstrip()
            break
    if "|" in s and (s.startswith("|") or " | " in s):
        cells = [c.strip() for c in s.strip("|").split("|")][:MAX_TABLE_CELLS]
        if cells and all(_TABLE_RULE.fullmatch(c) for c in cells):
            return ("sep",)
        return ("table", cells, negative, s)
    if s != "*" and not any(c.isalnum() for c in s):
        return ("skip",)
    body = _md_clean(s)
    bulleted = dash = False
    bullet = _BULLET.match(body)
    if bullet:
        bulleted, dash = True, body[0] in _DASHES
        body = body[bullet.end():]
    box = _CHECKBOX.match(body)
    if box:
        body = body[box.end():]
    prefix = ""
    if body[:1] == "!":
        prefix, body = "out", body[1:].lstrip()
    elif body[:1] in _DASHES and len(body) > 1 and body[1] not in _DASHES:
        prefix, body = "out", body[1:]
    elif body[:1] == "+" and len(body) > 1:
        prefix, body = "in", body[1:].lstrip()
    else:
        named = _PREFIX.match(body)
        if named and body[named.end():].strip():        # "In scope:" alone is a heading
            word = named.group(1).lower()
            body = body[named.end():]
            if word.startswith("port"):
                return ("ports", body)
            prefix = "out" if word.startswith(("out", "oos", "exclu", "not", "deny")) else "in"
    if "." not in body and ":" not in body and "*" not in body:
        hosts = 0                           # fast path: no token can be a host
    else:
        tokens = _tokens(body)
        hosts = sum(1 for t in tokens if _hostlike(t))
    if not hosts:
        return ("skip",) if prefix else _no_host_line(body, 0)
    # "Hosts such as a.example.com are out of scope:" is an entry and a heading at once.
    doubt = False
    if not prefix and hosts != len(tokens):
        low = body.lower()
        doubt = bool(_SCOPE_OUT_WORDS.search(low) or (low.rstrip().endswith(":") and _OUT_WORDS.search(low)))
    return ("entry", body, prefix, dash, bulleted, negative, s, doubt)


def _table_row(b: _Builder, cells: list, mode: str, label: str, scope_col: Optional[int],
               negative: bool, shown: str) -> None:
    cleaned = [_md_clean(c).strip() for c in cells]
    hosts = []
    for index, cell in enumerate(cleaned):
        tokens = _tokens(cell)
        if tokens and all(_hostlike(t) for t in tokens):
            hosts.append(index)
    if not hosts or not b.take():
        return
    if len(hosts) > 1:
        b.undecided(shown, "the table row has more than one host cell")
        return
    identifier = cleaned[hosts[0]]
    others = [c for i, c in enumerate(cleaned) if i != hosts[0] and c]
    if scope_col is not None:
        in_scope = _flag(cleaned[scope_col]) if scope_col < len(cleaned) and scope_col != hosts[0] else None
        if in_scope is None:
            b.undecided(shown, "the scope column of this row is empty or unreadable")
            return
    else:
        flags = {f for f in (_flag(c) for c in others) if f is not None}
        if len(flags) > 1:
            b.undecided(shown, "the row carries both in-scope and out-of-scope markers")
            return
        if flags:
            in_scope = flags.pop()
        elif mode == "unknown":
            b.undecided(shown, _UNREADABLE_SECTION + _safe(label, 80) + "'")
            return
        else:
            in_scope = mode == "in"
    if negative and in_scope:
        b.undecided(shown, "the trailing comment reads like an exclusion")
        return
    b.web(identifier, in_scope)
    extra = [c for c in others if _flag(c) is None]
    if extra:
        b.note(_safe(identifier, 120) + ": " + " | ".join(extra))


def parse_plain_text(text: Any) -> ScopeProposal:
    """Parse pasted scope text, one entry per line.

    * ``in:`` / ``out:`` (also ``include:``, ``exclude:``, ``oos:``), ``!host`` and
      ``-host`` (no space) set the direction of one line; ``ports: 80, 8443`` gives
      the ports.
    * A line reading "In scope" / "Out of scope" (plain, ``#`` heading or ending in
      a colon) switches the mode for the lines below. Lines start in-scope. A
      heading with exclusion wording ("do not test", "third party") switches to
      out-of-scope, and only explicit "in scope" wording switches back. An
      unrecognised ``## heading`` or ``Label:`` line, or a sentence that speaks of
      exclusions, makes the in-scope entries below it ambiguous until the next
      recognised heading.
    * ``# text`` is a comment, and so is anything after `` #`` on a line. A trailing
      comment that reads like an exclusion makes an in-scope entry ambiguous.
    * Markdown bullets, numbered lists, links, bold, code spans and tables are
      tolerated. In a table a column headed "In scope" / "Status" decides each row;
      without one, a cell that says "out of scope" / "no" excludes the row.
    * ``- host`` (dash and a space) is a bullet only when every entry line under
      the same heading is bulleted; otherwise, in an in-scope section, it is
      ambiguous and left out with a warning.
    * A host mixed with other words is left out when in scope, and excluded (with
      a warning) when out of scope.
    """
    b = _Builder("text")
    lines = b.text(text).splitlines()
    if len(lines) > MAX_LINES:
        del lines[MAX_LINES:]
        b.warn("Only the first " + str(MAX_LINES) + " lines were read.")
    records = []
    entries = long_lines = 0
    for line in lines:
        record = _scan_line(line)
        if record[0] == "long":
            long_lines += 1
        elif record[0] != "skip":
            records.append(record)
            if record[0] in ("entry", "table"):
                entries += 1
                if entries > MAX_ENTRIES:
                    b.over_budget = True
                    break
    if long_lines:
        b.warn(str(long_lines) + " line(s) longer than " + str(MAX_LINE_CHARS)
               + " characters were skipped.")
    # Sections (runs between headings) that hold an entry line without a bullet.
    section, sections, bare_sections = 0, [], set()
    for record in records:
        if record[0] in ("mode", "doubt"):
            section += 1
        elif record[0] == "entry" and not record[4]:
            bare_sections.add(section)
        sections.append(section)
        if record[0] == "entry" and record[7]:
            section += 1
    mode, label, scope_col = "in", "", None
    for index, record in enumerate(records):
        kind, section = record[0], sections[index]
        if kind not in ("table", "sep"):
            scope_col = None
        if kind == "mode":
            mode, label = record[1], record[2]
        elif kind == "doubt":
            if mode == "in":
                mode, label = "unknown", record[1]
        elif kind == "ports":
            b.declare_ports(record[1])
        elif kind == "table":
            if index + 1 < len(records) and records[index + 1][0] == "sep":
                scope_col = None
                for col, cell in enumerate(record[1]):
                    if _SCOPE_COLUMN.fullmatch(" ".join(cell.lower().strip(" *_:").split())):
                        scope_col = col
                        break
                continue
            _table_row(b, record[1], mode, label, scope_col, record[2], record[3])
        elif kind == "entry":
            _, body, prefix, dash, _bulleted, negative, shown, doubt = record
            if not b.take():
                break
            direction = prefix or mode
            if dash and direction == "in" and not prefix and section in bare_sections:
                b.undecided(shown, "a leading '- ' may be a list bullet or an exclusion; "
                                "write 'out:' or '!' to exclude")
            elif direction == "unknown":
                b.undecided(shown, _UNREADABLE_SECTION + _safe(label, 80) + "'")
            elif negative and direction == "in":
                b.undecided(shown, "the trailing comment reads like an exclusion")
            else:
                b.web(body, direction == "in")
            if doubt and mode == "in":
                mode, label = "unknown", shown
    return b.finish()


# ---------------------------------------------------------------------------
# Auto-detection and diff
# ---------------------------------------------------------------------------

def _detect(obj: Any) -> str:
    if isinstance(obj, list):
        for item in obj[:20]:
            attrs = _attrs(item)
            if attrs is None:
                continue
            if "asset_identifier" in attrs or "asset_type" in attrs:
                return "hackerone-json"
            if any(k in attrs for k in ("targets", "in_scope", "inScope")) or (
                    "uri" in attrs and "category" in attrs):
                return "bugcrowd"
            if "endpoint" in attrs:
                return "intigriti"
            if "scope" in attrs and ("scope_type" in attrs or "asset_value" in attrs):
                return "yeswehack"
        return ""
    if not isinstance(obj, dict):
        return ""
    if _find_key(obj, ("structured_scopes",)) is not None:
        return "hackerone-json"
    if _find_key(obj, ("target_groups", "targetGroups")) is not None:
        return "bugcrowd"
    if _find_key(obj, ("domains",)) is not None:
        return "intigriti"
    if _find_key(obj, ("scopes", "out_of_scope")) is not None:
        return "yeswehack"
    return _detect(obj["data"]) if isinstance(obj.get("data"), list) else ""


_JSON_PARSERS = {
    "hackerone-json": parse_hackerone_json,
    "bugcrowd": parse_bugcrowd_json,
    "intigriti": parse_intigriti_json,
    "yeswehack": parse_yeswehack_json,
}


def _looks_like_h1_csv(text: str) -> bool:
    header = text.lstrip("\ufeff \t\r\n").split("\n", 1)[0][:MAX_LINE_CHARS].lower()
    return "identifier" in header and ("asset_type" in header or "eligible_for_submission" in header)


def parse_scope(text_or_obj: Any, *, platform: Optional[str] = None) -> ScopeProposal:
    """Parse a published scope, detecting the format unless ``platform`` names it.

    ``platform`` is one of ``hackerone`` (CSV or JSON), ``hackerone-csv``,
    ``hackerone-json``, ``bugcrowd``, ``intigriti``, ``yeswehack`` or ``text``.
    Raises ``ValueError`` for an unknown platform and :class:`ImportError_` for a
    document that is not what the platform (or the detected format) expects.
    """
    is_text = isinstance(text_or_obj, (str, bytes, bytearray))
    if not is_text and not isinstance(text_or_obj, (dict, list)):
        raise ImportError_("Expected scope text, a dict or a list")
    if is_text and len(text_or_obj) > MAX_SCOPE_CHARS:
        head = bound(text_or_obj, 64).lstrip("\ufeff \t\r\n")
        if head[:1] in ("{", "["):
            raise ImportError_("The scope document is too large")
    looks_json = is_text and bound(text_or_obj, 256).lstrip("\ufeff \t\r\n")[:1] in ("{", "[")
    if platform is not None:
        name = _PLATFORMS.get(str(platform).strip().lower())
        if name is None:
            raise ValueError("Unknown scope platform; use one of: " + ", ".join(sorted(set(_PLATFORMS.values()))))
        if name == "hackerone":
            name = "hackerone-json" if (looks_json or not is_text) else "hackerone-csv"
        if name == "text" or name == "hackerone-csv":
            if not is_text:
                raise ImportError_("This platform format needs text input")
            return parse_plain_text(text_or_obj) if name == "text" else parse_hackerone_csv(text_or_obj)
        return _JSON_PARSERS[name](text_or_obj)
    if not is_text:
        name = _detect(text_or_obj)
        if not name:
            raise ImportError_("The scope document format was not recognised")
        return _JSON_PARSERS[name](text_or_obj)
    if looks_json:
        try:
            obj = _load_json(text_or_obj)
        except ImportError_:
            # Broken JSON is never re-read as plain text: a quoted host from an
            # out-of-scope list would come back as an include. Only markdown that
            # merely starts with "[" (a link or a checkbox) is plain text.
            first = bound(text_or_obj, MAX_LINE_CHARS).lstrip("\ufeff \t\r\n").split("\n", 1)[0]
            if not (_MD_LINK.match(first) or _CHECKBOX.match(first)):
                raise
            return parse_plain_text(text_or_obj)
        name = _detect(obj)
        if not name:
            raise ImportError_("The scope document format was not recognised")
        return _JSON_PARSERS[name](obj)
    if _looks_like_h1_csv(bound(text_or_obj, MAX_LINE_CHARS * 2)):
        return parse_hackerone_csv(text_or_obj)
    return parse_plain_text(text_or_obj)


def _rule_set(values: Any) -> set:
    return {scope_rule(v) for v in (values or ())}


def diff_scope(old: Optional[Scope], proposal: Any) -> dict:
    """What accepting ``proposal`` would change relative to ``old`` (or to no scope).

    ``proposal`` is a :class:`ScopeProposal` or anything with ``include``,
    ``exclude`` and ``ports``. ``widens`` is a conservative hint: true when any
    include rule or port is added or any exclude rule is removed. Raises
    ``ValueError`` when either side holds a rule ``raven.scope`` refuses.
    """
    old_inc, old_exc = _rule_set(getattr(old, "include", ())), _rule_set(getattr(old, "exclude", ()))
    new_inc, new_exc = _rule_set(getattr(proposal, "include", ())), _rule_set(getattr(proposal, "exclude", ()))
    old_ports = set(getattr(old, "ports", ()) or ())
    new_ports = set(getattr(proposal, "ports", ()) or ())
    result = {
        "added_include": sorted(new_inc - old_inc),
        "removed_include": sorted(old_inc - new_inc),
        "added_exclude": sorted(new_exc - old_exc),
        "removed_exclude": sorted(old_exc - new_exc),
        "added_ports": sorted(new_ports - old_ports),
        "removed_ports": sorted(old_ports - new_ports),
    }
    result["unchanged"] = not any(result.values())
    result["widens"] = bool(result["added_include"] or result["removed_exclude"] or result["added_ports"])
    return result
