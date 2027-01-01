"""Which findings could be combined into something worse? Suggestions to prove, never findings.

Reads the JSON of earlier runs (``scan``, ``crawl``, ``fingerprint`` and the other tools), builds the
attack-surface graph of :mod:`raven.active.graph` and evaluates a fixed table of well-known chains on it.
No model and no request: the same input always gives the same answer.

    raven-active scan ... --json scan.json
    raven-active chains --findings scan.json --more crawl.json --scope-hosts '*.example.com' --json chains.json

How a chain is made
-------------------
* A rule names the evidence it needs and how the pieces must relate: same origin, same page, a cookie's
  Domain, the registered redirect_uri, the origin a CORS policy was seen to trust. If one piece or one
  relation is missing there is no suggestion, so two bugs on unrelated hosts never form a chain.
* Confidence is that of the weakest link and never above ``firm``: nobody has run the steps together.
  It drops to ``tentative`` when a relation was only judged by proximity or a page only by its name.
* ``severity_before`` is the best single link, ``severity_after`` the usual rating of the class once
  proven. A chain without gain is still listed when it shows the impact of a finding.
* Every suggestion says what would refute it. Read that line first.

Limits: it only knows what the input holds, so no suggestion does not mean that no chain exists. At most
``MAX_PER_ORIGIN`` suggestions per rule and origin, each with the count of similar starting points.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import parse_qsl, urlsplit

from ...analysis import clean
from ...analyzers.endpoint_graph import classify_segment
from ..graph import Fact, Graph, facts, mermaid, parse, site_of, split
from ..model import CONFIDENCES, SEVERITIES
from ..report import _line, _span
from ..session import Param, ToolResult

NAME = "chains"
HELP = "combine the findings of earlier runs into suggested attack chains, with the step that would prove each (offline)"
NEEDS_TARGET = False
PARAMS = (
    Param("findings", "JSON result of a scan or tool; several documents may follow one another", kind="text", file=True, required=True),
    Param("more", "further JSON result files (crawl, fingerprint, authz ...)", kind="list", local=True),
    Param("scope_hosts", "hosts in scope, such as example.com or *.example.com; anything else is left out", kind="list"),
    Param("exclude_hosts", "hosts that are out of scope", kind="list"),
    Param("graph", "include the whole surface graph in the result", kind="bool", default=False),
    Param("report", "print the full Markdown report instead of the summary", kind="bool", default=False),
)

MAX_PER_ORIGIN = 2
MAX_CHAINS = 200
MAX_POOL = 400                  # facts per kind of evidence
MAX_TESTS = 1_000_000           # relation tests per call
MAX_FILE = 200 * 1024 * 1024
NOTE = "SUGGESTION to prove by hand. The links were seen separately; nobody has shown that they work together."


# ── evidence classes ─────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Trait:
    """Facts that can play one part: check ids, signal kinds or ``tech:`` names, plus a test on the fact.

    ``cwe`` applies only to findings of checks this table does not know by id (templates, other tools)."""

    names: tuple
    cwe: tuple = ()
    test: Optional[Callable] = None


def _trait(*names, cwe=(), test=None) -> Trait:
    return Trait(names, cwe, test)


def _tech(*names) -> Trait:
    return Trait(tuple("tech:" + n.lower() for n in names))


def _level(f: Fact) -> int:
    return SEVERITIES.index(f.severity)


def _get(f: Fact, name: str) -> str:
    value = f.detail.get(name)
    return value if isinstance(value, str) else ""


def _names(f: Fact, name: str) -> list:
    value = f.detail.get(name)
    return [v for v in value[:200] if isinstance(v, str)] if isinstance(value, (list, tuple)) else []


_BY_LINK = ("header", "cookie")          # an attacker cannot set these with a link


def _xss(f):
    if f.name == "redirect.open" and f.cwe != "CWE-79":
        return False
    return f.point not in _BY_LINK and not f.detail.get("csp") and _get(f, "audience") != "writer only" and _level(f) >= 1


def _blocked_xss(f):
    return f.point not in _BY_LINK and bool(f.detail.get("csp")) and _get(f, "audience") != "writer only"


def _redirect(f):
    """Followed as a real 3xx and reachable with a plain link."""
    return f.cwe != "CWE-79" and f.method == "GET" and f.point not in ("form", "json", *_BY_LINK) \
        and _get(f, "mechanism") in ("", "Location header") and "javascript" not in _get(f, "variant")


def _session_cookie(f):
    return _get(f, "class") in ("session", "auth")


def _family(*wanted):
    return lambda f: _get(f, "family") in wanted


def _on_path(pattern):
    rx = re.compile(pattern, re.I)
    return lambda f: bool(rx.search(f.path[:2000]))


_LOGIN = r"(?:^|[/_-])(?:log-?in|sign-?in|sessions?|authenticate)(?:[/._-]|$)"
_RESET = (r"(?:forgot|reset|recover|lost)[-_/]?(?:my[-_]?)?(?:password|passwd|pwd)"
          r"|(?:password|passwd|pwd)[-_/]?(?:reset|forgot|recover)")
_ADMIN = r"/(?:(?:super|sys)?admins?|administrat(?:or|ion)|back-?office|superusers?|admin[-_][\w-]{1,40})(?=[/.]|$)"
_SPEND = r"withdraw|payout|cash-?out|transfer|checkout|purchase|place-?order|/orders?(?:/|$)"
_CREDIT = r"coupon|voucher|redeem|gift|promo|balance|credit|wallet|bonus|reward|points|top-?up|refund|claim"
_ACCOUNT = re.compile(r"account|profile|settings|/users?(?:/|$)|/me(?:/|$)|e-?mail|phone|security|password", re.I)
_NOT_ACCOUNT = re.compile(r"log-?in|sign-?(?:in|up)|register|subscri|newsletter|contact|search|forgot|reset|recover", re.I)
_ONE_CLICK = re.compile(r"delete|remove|disable|deactivate|close|transfer|approve|authori[sz]e|confirm|grant|allow|revoke|"
                        r"unsubscribe|unlink", re.I)
_GUESSABLE_KEYS = ("generic-api-key", "generic-password", "generic-unquoted-assignment")
_LOGIN_PATH = re.compile(_LOGIN, re.I)


def _form_fields(f) -> list:
    """``[(name, type)]`` of a crawled form or of a form signal (names only)."""
    value = f.detail.get("fields")
    out = []
    for x in value[:100] if isinstance(value, (list, tuple)) else ():
        if isinstance(x, dict):
            out.append((str(x.get("name") or "").lower(), str(x.get("type") or "").lower()))
        elif isinstance(x, str):
            out.append((x.lower(), ""))
    return out


def _posts(f) -> bool:
    return (_get(f, "method") or f.method).upper() == "POST"


def _account_form(f):
    """Changes the e-mail, phone or password of the account without asking for the current password."""
    names = [re.sub(r"[^a-z]", "", n) for n, _ in _form_fields(f)]
    target = urlsplit(_get(f, "action")).path[:2000] or f.path
    return (_posts(f) and bool(_ACCOUNT.search(target)) and not _NOT_ACCOUNT.search(target)
            and any(re.search(r"(?:email|phone|mobile)(?:address|number)?$|newpass", n) for n in names)
            and not any(re.search(r"(?:current|old|existing)(?:password|pass|pwd)|^(?:password|passwd|pwd|otp|code)$", n) for n in names))


def _login_form(f):
    return _posts(f) and any(re.search(r"pass|pwd", n) for n, _ in _form_fields(f)) \
        and bool(_LOGIN_PATH.search(urlsplit(_get(f, "action")).path[:2000] or f.path))


def _one_click(f):
    """Nothing to type: one click on the button does it."""
    return _posts(f) and bool(_ONE_CLICK.search(urlsplit(_get(f, "action")).path[:2000])) \
        and all(t in ("hidden", "submit", "button", "image") for _, t in _form_fields(f))


def _unguessable_id(f):
    """The object id is a UUID, hash or token, so the finding needs a place that gives the id away."""
    values = f.path.split("/") + [v for _, v in parse_qsl(urlsplit(f.url).query)]
    return any(v and classify_segment(v[:200], index=3)[0] in ("uuid", "hash", "base64") for v in values[:60])


def _role_field(f):
    return bool(re.search(r"role|admin|permission|privilege|scope|plan|tier|verified|balance|credit",
                          _get(f, "term") + " " + _get(f, "path"), re.I))


def _csp_hole(f):
    if f.name == "csp.missing-base-uri":
        return f.detail.get("script_policy_uses_nonce_or_strict_dynamic") is True
    return "script-src" in f.location or "default-src" in f.location


TRAITS = {
    # script in the victim's browser
    "xss": _trait("xss.*", "stored.xss", "csti.reflected", "redirect.open", cwe=("CWE-79", "CWE-80"), test=_xss),
    "xss_blocked": _trait("xss.*", "stored.xss", test=_blocked_xss),
    "xss_self": _trait("stored.xss", test=lambda f: _get(f, "audience") == "writer only"),
    "xss_header": _trait("xss.*", test=lambda f: f.point == "header"),
    "xss_cookie": _trait("xss.*", test=lambda f: f.point == "cookie"),
    "csp_hole": _trait("csp.allowlist-indicator-host", "csp.wildcard-source", "csp.scheme-source", "csp.missing-base-uri", test=_csp_hole),
    "message_sink": _trait("dom.flow.*", test=lambda f: _get(f, "source_kind") == "message.data"),
    "message_any_origin": _trait("dom.sink.message-listener-no-origin-check", "dom.sink.message-listener-weak-origin-check"),
    "client_merge": _trait("dom.flow.*", test=lambda f: _get(f, "category") == "prototype-pollution"),
    "client_gadget": _tech("jQuery", "Lodash", "Google Analytics", "Google Tag Manager", "Google reCAPTCHA", "Segment", "Backbone.js",
                           "Knockout", "Vue.js", "Adobe Experience Platform Launch"),
    # sessions and cookies
    "token_storage": _trait("dom.sink.storage-sensitive-write"),
    "cookie_readable": _trait("cookies.httponly-missing", test=_session_cookie),
    "cookie_parent": _trait("cookies.domain-broad", test=_session_cookie),
    "cookie_cross_site": _trait("cookies.samesite-none", test=_session_cookie),
    "cookie_echo": _trait("exposure.files", test=_family("phpinfo")),
    "login_unbound": _trait("oauth.missing_state_pkce"),
    "login_form_open": _trait("html_forms.csrf-token-missing", test=_login_form),
    "account_form": _trait("surface.form", "html_forms.csrf-token-missing", test=_account_form),
    "account_form_open": _trait("html_forms.csrf-token-missing", test=_account_form),
    "framing_open": _trait("security_headers.framing.missing"),
    "one_click": _trait("surface.form", test=_one_click),
    "ws_open": _trait("ws.cross_origin", cwe=("CWE-1385",)),
    # hosts and trust between them
    "takeover": _trait("takeover.*"),
    "cors_sibling": _trait("cors.same-site-origin-allowed", "cors.subdomain_trust",
                           test=lambda f: f.kind == "finding" or f.detail.get("allow_credentials") is True),
    "cors_open": _trait("cors.misconfig", "cors.origin-reflected-with-credentials", "cors.null-origin-allowed", cwe=("CWE-942",),
                        test=lambda f: _get(f, "bypass") != "http-downgrade" and _level(f) >= 2
                        and f.detail.get("allow_credentials") is not False),
    "page_script": _trait("surface.script"),
    "redirect": _trait("redirect.open", cwe=("CWE-601",), test=_redirect),
    "oauth_loose": _trait("oauth.redirect_uri", test=lambda f: f.severity != "high" and bool(_get(f, "registered"))),
    "oauth_tested": _trait("oauth.redirect_uri"),
    "oauth_request": _trait("surface.oauth-request"),
    # caches, headers
    "cache_seen": _trait("waf.layer.cdn", "cache.deception-candidate", "tech:cloudflare", "tech:akamai", "tech:fastly", "tech:varnish",
                         "tech:amazon cloudfront", "tech:azure front door", "tech:bunnycdn", "tech:keycdn", "tech:squid",
                         "tech:apache traffic server",
                         test=lambda f: f.name != "cache.deception-candidate"
                         or isinstance(f.detail.get("observed"), dict) and f.detail["observed"].get("cache_state") == "hit"),
    "cache_unkeyed": _trait("cache.unkeyed_header", "cache.unkeyed_param"),
    "cache_deception": _trait("cache.deception", cwe=("CWE-524", "CWE-525")),
    "header_injection": _trait("crlf.*", cwe=("CWE-113",)),
    "host_links": _trait("host.reflection"),
    "smuggling": _trait("smuggling.*", cwe=("CWE-444",)),
    # server side
    "ssrf": _trait("ssrf.inband", "ssrf.oob", cwe=("CWE-918",), test=lambda f: f.detail.get("any_host") is not False),
    "ssrf_limited": _trait("ssrf.inband", test=lambda f: f.detail.get("any_host") is False),
    "cloud": _trait("error_leak.cloud.*", "tech:amazon web services", "tech:aws elastic load balancing", "tech:microsoft azure",
                    "tech:google cloud", "tech:azure application gateway"),
    "xxe_read": _trait("xxe.external_file", "xxe.oob", cwe=("CWE-611",)),
    "file_read": _trait("lfi.read", "lfi.php_filter", "lfi.normalisation", cwe=("CWE-22", "CWE-23", "CWE-36", "CWE-73", "CWE-98")),
    "php_include": _trait("lfi.php_filter", cwe=("CWE-98",)),
    "signed_sessions": _tech("Laravel", "Symfony", "Django", "Flask", "Ruby on Rails", "ASP.NET", "WordPress", "CakePHP", "CodeIgniter",
                             "Yii", "NextAuth.js"),
    "debug_console": _trait("exposure.files", "tech:werkzeug debugger", "error_leak.python.werkzeug-debugger",
                            test=lambda f: f.kind != "finding" or "Werkzeug" in f.title),
    "upload_stored": _trait("upload.*"),
    "upload_inline": _trait("upload.active_content"),
    "server_merge": _trait("sspp.json", cwe=("CWE-1321",)),
    "server_gadget": _tech("Express", "Node.js", "Next.js", "Nuxt", "Kibana", "Strapi", "Ghost"),
    # leaks
    "source_leak": _trait("exposure.files", "exposure.backup_of_page", cwe=("CWE-527", "CWE-530"),
                          test=lambda f: f.name != "exposure.files" or _family("git", "svn", "hg", "env", "wpconfig", "config", "archive")(f)),
    "js_secret": _trait("js.secret", *("secrets." + n for n in _GUESSABLE_KEYS),
                        test=lambda f: _get(f, "rule") in _GUESSABLE_KEYS and f.path.lower().endswith((".js", ".mjs", ".map"))),
    "js_endpoint": _trait("surface.url", test=lambda f: bool(_get(f, "script"))),
    "secret_field": _trait("api_schema.sensitive-field.credentials"),
    "id_list": _trait("api_schema.user-identifier-in-list"),
    # access control, logic
    "jwt_forge": _trait("jwt.weak_secret", "jwt.weak-secret", "jwt.alg_none", "jwt.signature_not_verified", "jwt.key_confusion",
                        "jwt.kid_path", "jwt.embedded_jwk"),
    "jwt_role": _trait("jwt.authz-claim"),
    "graphql_schema": _trait("graphql.introspection", "graphql.introspection_bypass", "graphql.field_suggestions", "graphql.introspection-enabled"),
    "graphql_id": _trait("graphql.id-argument", test=lambda f: bool(re.search(r"\.(?:nodes?|entity|entities|_entities|object)$", f.location, re.I))),
    "graphql_cross_site": _trait("graphql.csrf", "graphql.get_mutation", test=lambda f: bool(f.detail.get("cookie_authentication"))),
    "graphql_sensitive": _trait("graphql.sensitive-mutation"),
    "mass_assign": _trait("massassign.reflected", cwe=("CWE-915",)),
    "role_field": _trait("api_schema.sensitive-field.internal", test=_role_field),
    "bypass": _trait("access.bypass_403", test=_on_path(_ADMIN)),
    "admin_page": _trait("surface.url", test=_on_path(_ADMIN)),
    "bola": _trait("authz.bola", cwe=("CWE-639",), test=_unguessable_id),
    "race": _trait("race.limit_overrun", test=_on_path(_CREDIT)),
    "spend": _trait("surface.url", test=_on_path(_SPEND)),
    "reset_page": _trait("surface.url", test=_on_path(_RESET)),
}
_EXACT, _GLOB = defaultdict(list), []
for _name, _t in TRAITS.items():
    for _n in _t.names:
        if "*" in _n:
            _GLOB.append((_n, _name))
        else:
            _EXACT[_n].append(_name)
_KNOWN_PREFIX = {n.partition(".")[0] for t in TRAITS.values() for n in t.names if ":" not in n} | {
    "cmdi", "sqli", "nosqli", "ssti", "tls", "params", "api", "authz", "android", "ios", "mobile", "contract"}


def traits_of(f: Fact) -> list:
    key = "tech:" + f.name.lower() if f.kind == "technology" else f.name
    found = [*_EXACT.get(key, ()), *(t for glob, t in _GLOB if fnmatchcase(key, glob))]
    if f.kind == "finding" and f.cwe and not found and f.name.partition(".")[0] not in _KNOWN_PREFIX and _level(f) >= 1:
        found = [t for t, v in TRAITS.items() if f.cwe.upper() in v.cwe]
    return [t for t in dict.fromkeys(found) if TRAITS[t].test is None or TRAITS[t].test(f)]


# ── relations ────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Relation:
    """``test(a, b)``: 0 = not related, 1 = related by proximity only, 2 = established by the evidence.
    ``attribute`` of ``b`` must equal ``key(a)``, which also keeps the search short."""

    label: str
    attribute: str
    test: Callable = lambda a, b: 2
    key: Optional[Callable] = None

    def value(self, a: Fact) -> str:
        return self.key(a) if self.key else getattr(a, self.attribute)


def _registered(f: Fact):
    return urlsplit(_get(f, "registered"))


def _registered_origin(f: Fact) -> str:
    u = _registered(f)
    return f"{u.scheme}://{u.netloc}"


def _accepted(f: Fact) -> str:
    return " | ".join([_get(f, "variant"), *_names(f, "also_accepted")])


def _redirect_allowed(oauth: Fact, redirect: Fact) -> int:
    if oauth.name == "surface.oauth-request":
        return 1                                    # nothing known about how the server compares paths
    accepted = _accepted(oauth)
    if "any path" in accepted or "../ out of" in accepted:
        return 2
    below = _registered(oauth).path.rstrip("/") + "/"
    return 2 if "anything below" in accepted and redirect.path.startswith(below) else 0


def _same_input(cache: Fact, script: Fact) -> int:
    """The input the cache ignores is the one that carries the script; a keyed parameter next to it is no use."""
    return 2 if script.param and script.param.lower() in re.split(r"[\s:+,]+", cache.param.lower()) else 0


def _below_registered(oauth: Fact, other: Fact) -> int:
    return 2 if "any subdomain" in _accepted(oauth) and other.host.endswith("." + (_registered(oauth).hostname or "\0")) else 0


def _cookie_reaches(cookie: Fact, other: Fact) -> int:
    domain = _get(cookie, "domain").lower().lstrip(".")
    return 2 if domain and other.host != cookie.host and (other.host == domain or other.host.endswith("." + domain)) else 0


def _cors_trusts(policy: Fact, other: Fact) -> int:
    """The very origin that was seen to be accepted, or any subdomain when an invented one was."""
    if other.host == policy.host:
        return 0
    seen = _names(policy, "request_origins") + [_get(policy, "origin")]
    if other.origin in seen:
        return 2
    invented = [h for h in (urlsplit(o).hostname or "" for o in seen[:50]) if h.startswith(("raven-probe.", "rvn"))]
    return 2 if any(other.host.endswith("." + h.partition(".")[2]) for h in invented) else 0


def _admin_root(f: Fact) -> str:
    m = re.search(_ADMIN, f.path[:2000], re.I)
    return f.origin + f.path[:m.end()] if m else ""


def _same_area(a: Fact, b: Fact) -> int:
    return 2 if a.endpoint != b.endpoint and _admin_root(a) and _admin_root(a) == _admin_root(b) else 0


def _from_script(secret: Fact, endpoint: Fact) -> int:
    return 2 if _get(endpoint, "script").partition("?")[0] == secret.url.partition("?")[0] else 0


RELATIONS = {
    "same_origin": Relation("same origin", "origin"),
    "same_host": Relation("same host (cookies ignore the port)", "host"),
    "same_page": Relation("same page, or the same origin", "origin", lambda a, b: 2 if a.endpoint == b.endpoint else 1),
    "same_endpoint": Relation("same endpoint", "endpoint"),
    "same_input": Relation("same endpoint and same input", "endpoint", _same_input),
    "same_script": Relation("same script", "url"),
    "same_cookie": Relation("same cookie", "host", lambda a, b: 2 if _get(a, "cookie") and _get(a, "cookie") == _get(b, "cookie") else 0),
    "same_site": Relation("same site", "site"),
    "other_page": Relation("another endpoint of the same origin", "origin", lambda a, b: 2 if a.endpoint != b.endpoint else 0),
    "cookie_reaches": Relation("the cookie's Domain includes this host", "site", _cookie_reaches),
    "cors_trusts": Relation("the CORS policy accepts this origin", "site", _cors_trusts),
    "redirect_allowed": Relation("the registered redirect_uri is on this origin", "origin", _redirect_allowed, _registered_origin),
    "registered_host": Relation("the registered redirect_uri is on this host", "host", key=lambda f: _registered(f).hostname or ""),
    "below_registered": Relation("a subdomain that redirect_uri may name", "site", _below_registered,
                                 lambda f: site_of(_registered(f).hostname or "")),
    "loads_from": Relation("the application loads a script from this host", "host"),
    "same_area": Relation("same administration area", "origin", _same_area),
    "from_script": Relation("named in the same script", "site", _from_script),
}


# ── rules ────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Rule:
    """``needs``: one trait per link (``a|b`` = either). ``links``: ``(earlier, later, relation)`` by position.
    In the texts {a} {b} {c} are the links' addresses, {cookie} {tech} {file} {field} what a link names."""

    id: str
    title: str
    needs: tuple
    links: tuple
    after: str
    gives: str
    prove: str
    refute: str
    cap: str = "firm"
    unless: tuple = ()          # (trait, relation to the first link): better evidence that settles the question


_ab = lambda relation: ((0, 1, relation),)         # noqa: E731
RULES = (
    # ── OAuth ──
    Rule("oauth.redirect-path", "Loose redirect_uri + open redirect on the client: OAuth token theft",
         ("oauth_loose", "redirect"), _ab("redirect_allowed"), "high",
         "The login server sends the victim's answer to the open redirect, which passes the browser on to a foreign host.",
         "With your own test account, start the login at {a} with redirect_uri set to {b} pointing to a host you own. Check in your browser "
         "and your own log whether the code or token arrives.",
         "A 3xx keeps a #fragment but not the query: with response_type=code the code stays behind unless the redirect copies its query or "
         "the Referer leaks it. Also refuted when the token endpoint compares redirect_uri again and refuses."),
    Rule("oauth.redirect-untested", "Open redirect on the origin of a registered redirect_uri: possible OAuth token theft",
         ("oauth_request", "redirect"), _ab("redirect_allowed"), "high",
         "If the login server compares only the host or a path prefix, the victim's answer can be sent through the redirect.",
         "Repeat the authorization request at {a} with your own account and redirect_uri changed to {b}. It matters only if the server accepts "
         "that path; then follow it to a host you own.",
         "The server answers invalid redirect_uri for every other path (exact match, as RFC 9700 asks), or only response_type=code is allowed "
         "and the redirect drops its query.", cap="tentative", unless=("oauth_tested", "same_endpoint")),
    Rule("oauth.redirect-host-takeover", "Registered redirect_uri on a host that can be taken over: OAuth account takeover",
         ("oauth_request|oauth_loose", "takeover"), _ab("registered_host"), "critical",
         "Whoever claims the host receives the codes or tokens of everybody who logs in through this client.",
         "Prove the takeover of {b} first, only as far as the program allows (a harmless text file under a random name). Then complete one login "
         "with your own account and show that the code reaches that host.",
         "The client id is retired, the URI was removed from the registration, or the service refuses to let you claim the name."),
    Rule("oauth.redirect-subdomain", "redirect_uri may name any subdomain + script or takeover on one: OAuth token theft",
         ("oauth_loose", "takeover|xss"), _ab("below_registered"), "high",
         "The code or token is delivered to a subdomain the attacker controls.",
         "Start the login at {a} with your own account and redirect_uri on the host of {b}. Show that the page there can read the code from its URL.",
         "The server accepts subdomains only with the registered path and that path does not run the script, or PKCE binds the code."),

    # ── trust between hosts ──
    Rule("cors.sibling-control", "CORS trusts a sibling host with XSS or a takeover: credentialed cross-origin read",
         ("cors_sibling", "takeover|xss"), _ab("cors_trusts"), "high",
         "Whoever runs script on the trusted sibling can read the victim's answers from this API. The hosts share a site, so SameSite cookies are sent.",
         "Logged in with your own account, use the script execution (or a harmless page on the claimed host) at {b} to fetch {a} with "
         "credentials: 'include' and show your own data in the console.",
         "The answer holds nothing private, the API wants a token in a header that the sibling does not have, or the name cannot be claimed."),
    Rule("cors.secret-response", "CORS open to foreign origins on an answer that holds credentials: account takeover",
         ("cors_open", "secret_field"), _ab("same_endpoint"), "critical",
         "Any web page the victim opens can read the credential field of this answer.",
         "From a page on your own host, fetch {a} with credentials in a browser logged in to your own account, then use the value of {field} to act "
         "as that account.",
         "{field} is empty, masked or only a flag, or the session cookie is SameSite=Lax or Strict, so the cross-site request is anonymous."),
    Rule("cookie.parent-takeover", "Session cookie for the parent domain + subdomain takeover: session theft",
         ("cookie_parent", "takeover"), _ab("cookie_reaches"), "critical",
         "Browsers send the session cookie to every host below the cookie's Domain, the claimed one included. HttpOnly does not help.",
         "Prove the takeover of {b} within the program's rules, open it in a browser logged in to your own account, and show that your own cookie "
         "'{cookie}' arrives. Do not log anybody else's requests.",
         "The name cannot be claimed, the service behind it does not show request headers, the cookie is Secure and the host has no HTTPS, or "
         "'{cookie}' does not carry the session."),
    Rule("cookie.parent-script", "Session cookie for the parent domain, readable by script + XSS on another host: session theft",
         ("cookie_parent", "cookie_readable", "xss"), ((0, 1, "same_cookie"), (0, 2, "cookie_reaches")), "high",
         "XSS on a less important host reads the session of the main application.",
         "Log in with your own account, trigger {c} and print document.cookie. Show that '{cookie}' is there and that it opens your session elsewhere.",
         "'{cookie}' is not the session, or the session is bound to something else (device, second cookie)."),
    Rule("cookie.fixation-script", "XSS through a cookie + a way to set cookies on the same site: XSS by link",
         ("xss_cookie", "header_injection|xss"), _ab("same_site"), "high",
         "The cookie is normally not the attacker's to set. The second bug writes it for the whole site, which turns the first into a real XSS.",
         "In your own browser use {b} to set the cookie with Domain={site}, then open {a} and show the alert.",
         "The injected Set-Cookie is refused (the name has a __Host- prefix, the response is not stored) or the cookie is overwritten on each visit."),
    Rule("script.host-takeover", "The application loads a script from a host that can be taken over: script in every page",
         ("page_script", "takeover"), _ab("loads_from"), "critical",
         "Whoever claims the host decides what this script contains, for every visitor.",
         "Show {a} in the page's source and prove the takeover of {b} with a harmless file under a random name, never by replacing the script.",
         "The script tag has a matching integrity attribute, the page is dead, or CSP refuses the host."),

    # ── caches and headers ──
    Rule("cache.stored-xss", "Cache poisoning + XSS in the same input: stored XSS for every visitor",
         ("cache_unkeyed", "xss|xss_header"), _ab("same_input"), "critical",
         "One request stores the script in the shared cache; everybody who opens the page gets it, without a special link.",
         "Use a URL with your own random query value so that no real visitor is affected: send the payload of {b} once, then open the clean "
         "address of {a} in a second browser.",
         "The cache does not store the answer that carries the payload, or the edge normalises the input before it reaches the page."),
    Rule("cache.header-xss", "XSS in a request header + shared cache: stored XSS",
         ("xss_header", "cache_seen"), _ab("same_origin"), "high",
         "A header cannot be set by link, so the bug is not exploitable alone. A cache that ignores the header delivers it to others.",
         "On {a} with a random query value, send the header once, then request the same URL without it. A hit that shows your marker proves it.",
         "The page is never cached (private, no-store, dynamic) or the header is part of the key (Vary).", cap="tentative"),
    Rule("cache.crlf", "CRLF injection + shared cache: a stored answer of the attacker's choice",
         ("header_injection", "cache_seen"), _ab("same_origin"), "high",
         "Injected headers or a split body can be stored and served to other visitors.",
         "On {a} with a random query value, inject one harmless header and request the same URL again from another connection. Check whether the "
         "cached copy carries it.",
         "The injected answer is not cached, or the cache key includes the injected part and nobody else requests that URL.", cap="tentative"),
    Rule("cache.host-links", "Links built from a host header + shared cache: poisoned links or scripts",
         ("host_links", "cache_seen"), _ab("same_origin"), "high",
         "A cached page whose links or scripts point to a foreign host reaches every visitor.",
         "On {a} with a random query value, send the header {param} with a host you own once, then request the URL without the header.",
         "The header is part of the cache key, the edge overwrites it, or the page is not cached.", cap="tentative"),
    Rule("cache.deception-secret", "Web cache deception on an answer that holds credentials: account takeover",
         ("cache_deception", "secret_field"), _ab("same_endpoint"), "critical",
         "The victim opens a crafted link, the cache stores their answer, and anybody can fetch the credential from it.",
         "With your own two accounts: open the crafted address of {a} as A, fetch it without a session, and use the value of {field} only for account A.",
         "{field} is empty or masked, or the cached copy does not contain it."),
    Rule("reset.host-header", "Links built from a host header + password reset: reset token sent to the attacker",
         ("host_links", "reset_page"), _ab("same_origin"), "high",
         "If the reset mail is built the same way, the victim's reset link points to the attacker's host.",
         "Request a reset at {b} for your own test account with {param} set to a host you own, and look at the link in the mail you receive.",
         "The mail uses a fixed host name. Nothing was sent by RAVEN, so this is open until you read your own mail.", cap="tentative"),
    Rule("smuggling.script", "Request smuggling + XSS: script for visitors who click nothing",
         ("smuggling", "xss|xss_header"), _ab("same_origin"), "critical",
         "A smuggled request can make the next visitor's answer contain the script, also when it sits in a header.",
         "Confirm the desync at {a} on your own connection first, then ask the program before any test that could reach other visitors. Show it only "
         "between two connections of your own.",
         "The desync does not reproduce, back-end connections are not shared between clients, or the finding was only a slow server.", cap="tentative"),

    # ── script in the browser ──
    Rule("xss.self-login", "Self-XSS + login that can be forced: XSS on a victim",
         ("xss_self", "login_form_open|login_unbound"), _ab("same_site"), "medium",
         "The victim is logged in to the attacker's account, where the stored script runs on the real origin.",
         "With two accounts of your own: from a page on your host log the browser of account B in to account A, open {a}, and show what the script can "
         "still reach of B (another tab, a second login, saved data).",
         "Nothing of the victim is left on that origin after the forced login, or the login needs a token, a captcha or a second step."),
    Rule("xss.session-cookie", "XSS + session cookie readable by script: session theft",
         ("xss", "cookie_readable"), _ab("same_host"), "high",
         "The script reads the session cookie and the attacker uses it from elsewhere.",
         "In your own account trigger {a}, print document.cookie, and show that '{cookie}' alone opens your session in a second browser.",
         "'{cookie}' is not the session, is limited to another path, or is bound to the device."),
    Rule("xss.stored-token", "XSS + access token in web storage: lasting account access",
         ("xss", "token_storage"), _ab("same_origin"), "high",
         "The script reads the token from localStorage or sessionStorage; no cookie flag protects it.",
         "In your own account trigger {a}, read the storage key that {b} writes, and call one read-only API of your own account with that token elsewhere.",
         "The stored value is not an access token (a CSRF or analytics token), or the script belongs to another origin than the page with the XSS."),
    Rule("xss.account-change", "XSS + account change without the current password: account takeover",
         ("xss", "account_form"), _ab("same_origin"), "high",
         "HttpOnly cookies do not help: the script submits the form as the victim and then resets the password.",
         "In your own test account let {a} submit the form at {b} with a second address of yours, and show that the change is made without a question.",
         "The change needs the password, a code, or a confirmation from the old address."),
    Rule("xss.httponly-echo", "XSS + page that prints the request's cookies: HttpOnly session theft",
         ("xss", "cookie_echo"), _ab("same_origin"), "high",
         "The script fetches the diagnostic page and reads the HttpOnly cookie from its text.",
         "In your own account trigger {a}, fetch {b} from the script and show your own session cookie in the answer.",
         "The page does not print Cookie values, or the session is not sent to that path."),
    Rule("xss.csp-gap", "XSS held back by CSP + a gap in the policy: script runs after all",
         ("xss_blocked", "csp_hole"), _ab("same_page"), "high",
         "The policy is what stops the injection now, and it allows a source that can serve attacker-chosen script.",
         "Open {a} in your own browser with a harmless payload that uses the gap ({btitle}) and show one console message. Compare with the policy of "
         "exactly that page.",
         "The allowed host serves nothing useful, a nonce with strict-dynamic makes the list ineffective, or that page has another policy."),
    Rule("postmessage.token", "Message handler without origin check writes into the page + token in storage: account access",
         ("message_sink", "message_any_origin", "token_storage"), ((0, 1, "same_script"), (0, 2, "same_origin")), "high",
         "Any site that opens the page can send the message, run script in the page and read the token.",
         "From a page on your own host open the page that loads {a} (in your own account), post a harmless marker, and show that it is inserted as markup.",
         "The handler checks event.origin elsewhere, the data is encoded or must match a format, or the script does not run on a page with a session."),
    Rule("pollution.client-gadget", "Client-side prototype pollution + library with known gadgets: DOM XSS",
         ("client_merge", "client_gadget"), _ab("same_origin"), "high",
         "{tech} has published gadgets that turn a polluted property into script.",
         "In your browser open the page that loads {a} with __proto__[ravenmark]=1 in its parameters, check Object.prototype.ravenmark in the console, "
         "then try the published gadget for the exact version of {tech}.",
         "The merge drops __proto__ and constructor, or the version in use has no gadget on that page.", cap="tentative"),
    Rule("framing.one-click", "Page can be framed + action that needs one click: clickjacking with effect",
         ("framing_open", "one_click"), _ab("same_endpoint"), "medium",
         "The victim clicks something harmless and confirms the action on the framed page, CSRF token included.",
         "Frame {a} on your own host in a browser logged in to your own account and carry out the action with one click on the overlay.",
         "The session cookie is SameSite=Lax or Strict (not sent in a cross-site frame), script breaks out of the frame, or the action asks again.",
         cap="tentative"),
    Rule("csrf.account-change", "Account form without CSRF token + cross-site session cookie: account takeover",
         ("account_form_open", "cookie_cross_site"), _ab("same_host"), "high",
         "A foreign page changes the victim's address and the attacker then resets the password.",
         "From your own host submit the form of {a} in a browser logged in to your own test account, and show the changed value.",
         "The server checks Origin, a header or a token that the page adds by script, or '{cookie}' is not the session."),
    Rule("csrf.graphql", "GraphQL mutations across sites + sensitive mutation + cross-site cookie: action as the victim",
         ("graphql_cross_site", "graphql_sensitive", "cookie_cross_site"), ((0, 1, "same_origin"), (0, 2, "same_host")), "high",
         "A foreign page runs {location} as the victim.",
         "From a page on your own host send the mutation {location} in the accepted encoding, logged in to your own test account, with a harmless value.",
         "The mutation asks for the password or a code, or '{cookie}' does not authenticate the endpoint."),
    Rule("websocket.hijack", "WebSocket open to other origins + cross-site session cookie: cross-site WebSocket hijacking",
         ("ws_open", "cookie_cross_site"), _ab("same_host"), "high",
         "A foreign page opens the socket as the victim and reads or sends messages.",
         "From a page on your own host open {a} in a browser logged in to your own account and show one private message of that account.",
         "The first message must carry a token, the socket holds nothing private, or '{cookie}' does not authenticate it."),

    # ── uploads and files ──
    Rule("upload.inline-session", "Uploaded document opened on the application's origin + session readable by script: account access by link",
         ("upload_inline", "cookie_readable|token_storage"), _ab("same_host"), "high",
         "A link to the uploaded file runs the uploader's script next to the session.",
         "With your own account upload a file whose script only prints your own session marker, open {a} in a second browser with your own account.",
         "Scripts are stripped or a sandbox policy applies to files (RAVEN's test file had no script), or the file is private to its uploader.",
         cap="tentative"),
    Rule("lfi.include-upload", "PHP file inclusion + upload: code execution",
         ("php_include", "upload_stored"), _ab("same_origin"), "critical",
         "An uploaded file of any type is run when the vulnerable script includes it.",
         "Ask the program first. Upload an image that holds a constant echo with your own account, include it through {a}, show the constant, remove it.",
         "Uploads are kept on another machine or in object storage, are re-encoded, or the include adds a fixed suffix.", cap="tentative"),
    Rule("lfi.debug-pin", "File read + Werkzeug console: code execution with a computed PIN",
         ("file_read", "debug_console"), _ab("same_origin"), "critical",
         "The console's PIN is derived from values in readable files (user, module path, MAC address, machine id).",
         "Ask the program first. Read only the files the PIN needs through {a}, compute it offline, unlock {b} and run one harmless expression.",
         "The file read cannot reach /proc and /sys, the console is locked after failed tries, or it only accepts trusted hosts."),
    Rule("lfi.session-secret", "File read + framework with signed sessions: session forging",
         ("file_read", "signed_sessions"), _ab("same_origin"), "critical",
         "{tech} signs its sessions with a secret kept in {file}. Who reads it can sign a session for any user.",
         "Ask whether reading {file} is allowed. Then read only that value through {a} and sign a session for a second test account of your own.",
         "The secret comes from the environment or a vault, {file} is outside the reachable directory, or sessions are kept on the server."),
    Rule("xxe.session-secret", "XXE file read + framework with signed sessions: session forging",
         ("xxe_read", "signed_sessions"), _ab("same_origin"), "critical",
         "{tech} keeps its signing secret in {file}, which the XML parser may be able to read.",
         "Ask whether reading {file} is allowed. Then request only that file through {a} and sign a session for a second test account of your own.",
         "The parser cannot return a file with special characters, {file} is not where the parser runs, or the secret comes from the environment.",
         cap="tentative"),

    # ── server-side requests ──
    Rule("ssrf.cloud", "SSRF + application on a cloud provider: metadata and temporary credentials",
         ("ssrf", "cloud"), _ab("same_origin"), "critical",
         "The instance metadata service may hand out credentials of the machine's role.",
         "Ask the program whether metadata may be requested. If so, request only the path that lists names (never the credential itself) through {a}.",
         "The service demands a header or token the SSRF cannot send (IMDSv2, Metadata-Flavor), the fetcher runs elsewhere, or a proxy blocks link-local "
         "addresses.", cap="tentative"),
    Rule("ssrf.redirect", "URL fetch limited to the own site + open redirect on it: filter bypass to SSRF",
         ("ssrf_limited", "redirect"), _ab("same_site"), "high",
         "The allowed address passes the check and then redirects the server to any host.",
         "Give {a} the address of {b} pointing to a host you own and watch your own log for the server's request.",
         "The fetcher does not follow redirects, or checks the host again after each one."),

    # ── leaks ──
    Rule("leak.session-secret", "Source or configuration leak + framework with signed sessions: session forging",
         ("source_leak", "signed_sessions"), _ab("same_origin"), "critical",
         "If {file} is part of the leak, its signing secret gives a valid session for any user of {tech}.",
         "Look only for the signing secret in {a}, then sign a session for a second test account of your own. Report real keys masked.",
         "The leaked copy has a placeholder, the value differs from production, or sessions are kept on the server."),
    Rule("leak.js-secret-endpoint", "Secret in a script + endpoint named in the same script: authenticated API access",
         ("js_secret", "js_endpoint"), _ab("from_script"), "high",
         "The key sits next to the API it may be meant for.",
         "Send one read-only request to {b} without the key and one with it, and compare. Do not list other customers' data.",
         "The key is a public identifier, is expired, or the endpoint gives the same answer without it.", cap="tentative"),
    Rule("bola.leaked-id", "IDs that cannot be guessed + endpoint that lists them: practical BOLA",
         ("bola", "id_list"), _ab("same_origin"), "high",
         "Triage often lowers a BOLA on UUIDs because nobody can know them. This list may be the missing source.",
         "With your own accounts A and B: take B's id from {b} as A, then use it in {a}.",
         "The list holds ids of another kind, or only objects that A may see anyway.", cap="tentative"),

    # ── access control and logic ──
    Rule("jwt.role", "JWT can be forged + role claim in the token: administrator access",
         ("jwt_forge", "jwt_role"), _ab("same_origin"), "critical",
         "The attacker writes the role into the token. This shows the impact of the forgery.",
         "Forge a token for a second test account of your own first. Change the role claim only if the program allows it, and open one read-only page.",
         "The server reads the role from its database and ignores the claim."),
    Rule("graphql.node-access", "GraphQL schema readable + objects fetched by id: candidate for reading other users' objects",
         ("graphql_schema", "graphql_id"), _ab("same_origin"), "medium",
         "The schema shows which types {location} can return. One type without an ownership check is enough.",
         "With your own accounts A and B: ask {location} as A for an id of B, one type at a time, and compare with an id that does not exist.",
         "Every type answers null or an error for B's ids. Nothing was tested yet.", cap="tentative"),
    Rule("massassign.role", "Mass assignment + privileged field on the same API: privilege escalation",
         ("mass_assign", "role_field"), _ab("same_origin"), "high",
         "The write stores unknown properties, and the API shows {field} on its objects.",
         "On your own test object add {field} with the value it already has, then ask the program before you raise it.",
         "The field is read-only or computed: it comes back unchanged after the write.", cap="tentative"),
    Rule("pollution.server-gadget", "Server-side prototype pollution + framework with known gadgets: possible code execution",
         ("server_merge", "server_gadget"), _ab("same_origin"), "critical",
         "Template engines and child processes in {tech} applications read options from the polluted prototype.",
         "Ask the program first: pollution changes the process for everybody. Reproduce the gadget in your own copy of the stack, then show only a "
         "harmless property such as JSON indentation on the target.",
         "No gadget library is in use, or the pollution only reaches one request's object.", cap="tentative"),
    Rule("access.admin-area", "Access restriction bypass + more endpoints in the same area: whole administration open",
         ("bypass", "admin_page"), _ab("same_area"), "critical",
         "The rule that is bypassed usually protects the whole directory.",
         "Repeat the same bypass on {b} with GET only and compare with the refused plain request. Change nothing.",
         "The application checks the role itself behind the front end, so only the first page opens."),
    Rule("race.spend", "Race on a credit or coupon + place to spend it: money or goods for free",
         ("race", "spend"), _ab("other_page"), "high",
         "The surplus from the race has a value as soon as it can be spent.",
         "With your own account show the surplus balance or discount and stop at the last page of {b} before paying. Ask the program to take it back.",
         "A later job corrects the balance, or the surplus is not accepted when spending."),
)

SECRET_FILE = {
    "laravel": ".env (APP_KEY)", "symfony": ".env (APP_SECRET)", "django": "settings.py (SECRET_KEY)", "flask": "its configuration (SECRET_KEY)",
    "ruby on rails": "config/master.key or config/secrets.yml (secret_key_base)", "asp.net": "web.config (machineKey)",
    "wordpress": "wp-config.php (authentication keys and salts)", "cakephp": "config/app_local.php (Security.salt)",
    "codeigniter": ".env (encryption.key)", "yii": "config/web.php (cookieValidationKey)", "nextauth.js": ".env (NEXTAUTH_SECRET)",
}


# ── evaluation ───────────────────────────────────────────────────────────────

@dataclass
class Chain:
    """A suggestion. ``links`` are the facts used, in the rule's order; ``more`` counts similar starting points."""

    rule: str
    title: str
    severity_before: str
    severity_after: str
    confidence: str
    links: list
    relations: list             # (from, to, text)
    gives: str
    prove: str
    refute: str
    weakest: str
    more: int = 0
    notes: list = field(default_factory=list)
    status: str = "suggestion"

    @property
    def id(self) -> str:
        return "C-" + hashlib.sha256("\0".join([self.rule, *(f.id for f in self.links)]).encode()).hexdigest()[:8]

    @property
    def gain(self) -> int:
        return SEVERITIES.index(self.severity_after) - SEVERITIES.index(self.severity_before)

    @property
    def rank(self) -> tuple:
        return (-self.gain, -CONFIDENCES.index(self.confidence), -SEVERITIES.index(self.severity_after), self.rule, self.id)

    def mermaid(self) -> str:
        return mermaid(self.links, self.title, self.relations)

    def to_dict(self) -> dict:
        return {
            "id": self.id, "status": self.status, "note": NOTE, "rule": self.rule, "title": self.title,
            "severity_before": self.severity_before, "severity_after": self.severity_after, "gain": self.gain,
            "confidence": self.confidence, "weakest_link": self.weakest,
            "links": [{"id": f.id, "kind": f.kind, "check": f.name, "title": f.title, "severity": f.severity, "confidence": f.confidence,
                       "where": f.where, "origin": f.origin} for f in self.links],
            "relations": [{"from": a.id, "to": b.id, "relation": r} for a, b, r in self.relations],
            "gives": self.gives, "prove": self.prove, "refute": self.refute, "similar": self.more, "mermaid": self.mermaid(),
        }


class _Search:
    """Facts by trait, and per trait by the attribute a relation compares."""

    def __init__(self, items):
        self.pools, self.index, self.left, self.notes = defaultdict(list), {}, MAX_TESTS, []
        for f in sorted(items, key=lambda f: f.rank):
            for t in traits_of(f):
                self.pools[t].append(f)
        for t, pool in self.pools.items():
            if len(pool) > MAX_POOL:
                self.notes.append(f"{t}: only the best {MAX_POOL} of {len(pool)} entries were combined")
                del pool[MAX_POOL:]

    def pool(self, need: str) -> list:
        """Facts for ``a|b``, the best first, each once."""
        if need not in self.pools:
            merged = {f.id: f for t in need.split("|") for f in self.pools.get(t, ())}
            self.pools[need] = sorted(merged.values(), key=lambda f: f.rank)
        return self.pools[need]

    def related(self, need: str, relation: Relation, a: Fact) -> list:
        at = (need, relation.attribute)
        if at not in self.index:
            self.index[at] = defaultdict(list)
            for f in self.pool(need):
                self.index[at][getattr(f, relation.attribute)].append(f)
        value = relation.value(a)
        return self.index[at].get(value, ()) if value else ()

    def complete(self, rule: Rule, chosen: list, sure: bool = True):
        """``(facts, sure)`` for the best way to fill the remaining needs, or None."""
        i = len(chosen)
        if i == len(rule.needs):
            return chosen, sure
        links = [(chosen[a], RELATIONS[r]) for a, b, r in rule.links if b == i]
        options = []
        for f in self.related(rule.needs[i], links[0][1], links[0][0]):
            self.left -= 1
            if self.left < 0:
                break
            if f not in chosen:
                strength = min(r.test(a, f) if getattr(f, r.attribute) == r.value(a) else 0 for a, r in links)
                if strength:
                    options.append((-strength, f))
        for strength, f in sorted(options, key=lambda o: o[0]):         # stable: the best evidence stays first
            done = self.complete(rule, [*chosen, f], sure and strength == -2)
            if done:
                return done
        return None


def _fill(text: str, links: list) -> str:
    def first(*names):
        return next((clean(v, 80) for f in links for n in names if (v := _get(f, n))), "")
    tech = next((f.name for f in links if f.kind == "technology"), "the framework")
    at = {"abc"[i]: f.where for i, f in enumerate(links[:3])}
    values = {"a": "", "b": "", "c": "", **at, "btitle": links[1].title, "cookie": first("cookie") or "the cookie", "tech": tech,
              "file": SECRET_FILE.get(tech.lower(), "its configuration"), "field": clean(first("path", "term") or "the field", 80),
              "param": links[0].param or "the header", "site": links[0].site,
              "location": next((f.location for f in links if f.name.startswith("graphql.") and f.location), "the operation")}
    return text.format(**values)


def _chain(rule: Rule, links: list, sure: bool) -> Chain:
    weakest = min(links, key=lambda f: CONFIDENCES.index(f.confidence))
    confidence, why = weakest.confidence, f"{weakest.id} {weakest.name} is {weakest.confidence}"
    limit = "tentative" if not sure else rule.cap
    if CONFIDENCES.index(confidence) > CONFIDENCES.index(limit):
        confidence, why = limit, ("the links are related by proximity only" if not sure else "the combination itself was not tested")
    before = max((f.severity for f in links if f.kind in ("finding", "signal")), key=SEVERITIES.index, default="info")
    after = max(rule.after, before, key=SEVERITIES.index)
    return Chain(rule.id, rule.title, before, after, confidence, links,
                 [(links[a], links[b], RELATIONS[r].label) for a, b, r in rule.links],
                 _fill(rule.gives, links), _fill(rule.prove, links), _fill(rule.refute, links), why)


def evaluate(items, rules=RULES) -> tuple:
    """``(chains, notes)`` for facts of :func:`raven.active.graph.facts`."""
    search, out = _Search(items), []
    for rule in rules:
        per_origin = defaultdict(list)
        for anchor in search.pool(rule.needs[0]):
            per_origin[anchor.origin].append(anchor)
        for anchors in per_origin.values():
            found = []
            for n, anchor in enumerate(anchors):
                if len(found) == MAX_PER_ORIGIN:
                    found[-1].more = len(anchors) - n
                    break
                if rule.unless and search.related(rule.unless[0], RELATIONS[rule.unless[1]], anchor):
                    continue
                done = search.complete(rule, [anchor])
                if done:
                    found.append(_chain(rule, *done))
            out += found
    if search.left < 0:
        search.notes.append(f"stopped combining after {MAX_TESTS} relation tests: some chains may be missing")
    out.sort(key=lambda c: c.rank)
    if len(out) > MAX_CHAINS:
        search.notes.append(f"{len(out) - MAX_CHAINS} suggestions with less gain left out")
    return out[:MAX_CHAINS], search.notes


def suggest(findings, signals=(), surface=None, *, scope=None) -> list:
    """Suggested chains, the largest gain first.

    ``findings``: Finding objects or their dicts. ``signals``: passive signal rows of a scan. ``surface``: crawl or
    fingerprint output (CrawlResult, ToolResult.data, a list of them) or URLs. ``scope``: a Scope, host rules or a
    predicate on URLs; facts outside it are ignored."""
    return evaluate(facts(findings, signals, surface, scope=scope)[0])[0]


# ── output ───────────────────────────────────────────────────────────────────

def to_markdown(chains, notes=()) -> str:
    out = ["# Suggested attack chains", "",
           "Every entry is a **suggestion to prove**, not a finding. The links were seen separately. Test with your own accounts, "
           "inside the program's rules.", ""]
    if not chains:
        out += ["No known chain fits the evidence. That does not mean that none exists.", ""]
    for i, c in enumerate(chains, 1):
        out += [f"## {i}. {_line(c.title)} (suggestion)", "",
                f"- **Severity:** {c.severity_before} alone, {c.severity_after} if proven" + ("" if c.gain else " (no gain: shows the impact)"),
                f"- **Confidence:** {c.confidence} ({_line(c.weakest)})", f"- **Rule:** `{c.rule}`, id `{c.id}`"
                + (f", {c.more} similar starting point(s) on this origin" if c.more else ""), "", "**Links**", ""]
        out += [f"{n}. `{f.id}` {_line(f.title)} ({_line(f.name)}, {f.severity}/{f.confidence}): {_span(f.where)}" for n, f in enumerate(c.links, 1)]
        out += ["", "**Why together:** " + "; ".join(f"`{a.id}` to `{b.id}`: {r}" for a, b, r in c.relations) + ".", "",
                f"**What it would give:** {_line(c.gives)}", "", f"**Next step:** {_line(c.prove)}", "",
                f"**Refuted if:** {_line(c.refute)}", "", "```mermaid", c.mermaid(), "```", ""]
    if notes:
        out += ["## Notes", ""] + [f"- {_line(n)}" for n in notes] + [""]
    return "\n".join(out)


def summary(chains, notes=()) -> list:
    out = [f"{len(chains)} suggested chain(s). Suggestions to prove, not findings."]
    for c in chains:
        out += [f"[{c.severity_before} -> {c.severity_after}, {c.confidence}] {c.title}  ({c.id})",
                *(f"    {f.id} {f.name}: {f.where}" for f in c.links), f"    next: {c.prove}", f"    refuted if: {c.refute}"]
    return out + [f"note: {n}" for n in notes]


def run(session, params) -> ToolResult:
    from ...scope import Scope
    documents = parse(params["findings"])
    for name in params.get("more") or ():
        path = Path(name).expanduser()
        if path.stat().st_size > MAX_FILE:
            raise ValueError(f"{path} is larger than 200 MiB")
        documents += parse(path.read_text(encoding="utf-8", errors="replace"))
    include, exclude = params.get("scope_hosts") or (), params.get("exclude_hosts") or ()
    scope = None
    if include:
        scope = Scope(include=list(include), exclude=list(exclude), ports=[443])
    elif exclude:
        raise ValueError("exclude_hosts needs scope_hosts")
    elif session is not None:
        scope = session.scope
    items, notes = facts(*split(documents), scope=scope)
    chains, more = evaluate(items)
    notes += more
    if scope is None:
        notes.append("no scope given: check that every host named here is in scope")
    graph = Graph(items)
    data = {"chains": [c.to_dict() for c in chains], "notes": notes, "facts": len(items),
            "graph": graph.to_dict() if params.get("graph") else {"nodes": len(graph.nodes), "edges": len(graph.edges)},
            "markdown": to_markdown(chains, notes)}
    json.dumps(data)                                    # the contract: plain JSON, whatever the input held
    return ToolResult(data=data, lines=data["markdown"].split("\n") if params.get("report") else summary(chains, notes))
