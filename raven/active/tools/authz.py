"""Access-control tester: replay account A's requests as your other account(s) and anonymously.

Give it requests captured as account A (HAR, Burp, Postman, curl ...), A's session as the
default headers and your OWN second account as an identity. Every request is replayed with
all of A's credentials removed (session, CSRF and custom token headers, token-like query and
body fields) and the other identity's put in. Covers BOLA/IDOR, BFLA and missing
authentication (the ideas behind Burp's Autorize, AuthMatrix and Auth Analyzer and Akto's tests).

When something is a finding
    "Same status" or "same body" is not enough. The other identity must receive a value that
    is *A's*: present in both of A's answers, absent from the request, from that identity's
    own answers and from its answer for a random id of the same shape, and seen again in a
    repeat. And the request must be tied to A by at least one of:

    * a marker of A in the answer: ``owner_ids``, the claims of A's JWT, or the id/e-mail
      fields that differ between A and the other account on a page without ids (``/me``);
    * an id of A in the request;
    * a collection in the same capture (``/orders``) that lists the object for A and not for
      the other identity (or refuses an anonymous caller).

    * a captured route that refuses the same object to the same identity.

    ``confirmed`` also needs private content (personal or financial fields). Without it, or when
    something suggests that sharing is intended (one workspace, a list that names both accounts),
    the answer is ``firm`` or ``tentative``, or only a "review" line. Public answers, soft denials,
    login pages, empty lists, ``/me`` pages, reduced profiles, objects that name both accounts and
    objects that merely mention A (a comment in somebody's post) are not findings.

Traffic
    Only ids you supplied or that occur in the capture are requested, plus one random,
    non-existing id per control; nothing is enumerated. Per endpoint family (at most three
    captured examples until A gets an answer): A twice, anonymous once, each identity once, then two
    requests per suspect. ``other_ids`` adds at most 10 requests (6 look-ups as their owner, then 4),
    ``variants`` at most 11. With one identity the usual cost is 4-6 requests per family, the worst
    case 10, or 31 with both options. One extra request per account checks at the end that its
    session is still alive, if its last answers were refusals.

Writes (POST, PUT, PATCH, and GETs whose name or ``action`` parameter says so) need
``include_writes`` and the state_changing permission, and are replayed only when they address an
object of A or an admin path. DELETE, destructive actions, payments, messages to people, logout,
login and token-refresh requests are never replayed. GraphQL queries count as reads.

Limits: two accounts in one workspace may legitimately share objects (confidence is capped when
that is visible); a token inside a URL path cannot be removed; response headers are not compared; a shared
cache is noticed only by its usual headers (Age, X-Cache, CF-Cache-Status).
"""
from __future__ import annotations

import base64
import json
import re
import secrets
import uuid
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional
from urllib.parse import quote, unquote, unquote_plus, urlsplit, urlunsplit

from ...analyzers.authz_matrix import _ID_PARAM_RE, _LOGIN_RE, _UUID_RE, _is_object_id, _norm_param
from ...analyzers.json_diff import (DiffOptions, JsonDiffError, _is_volatile_key, _volatile_class, diff_json,
                                    parse_json_lenient)
from ...analyzers.pii_scan import scan_pii
from ..compare import normalise, similarity
from ..http import CREDENTIAL_HEADERS, Req, Resp
from ..model import Finding
from ..session import Param, Session, ToolResult

NAME = "authz"
HELP = "Replay account A's requests as other accounts and anonymously; find BOLA/IDOR, BFLA, missing auth"
PARAMS = (
    Param("requests", "Requests captured as account A (HAR, Burp, OpenAPI, Postman, curl, URLs)", "text", required=True,
          file=True),
    Param("base_url", "Base URL for an OpenAPI file without servers"),
    Param("owner_ids", "Ids, e-mails or uuids that belong to account A (one per line)", "list"),
    Param("other_ids", "Ids that belong to the other account: A will ask for them", "list"),
    Param("include_writes", "Also replay POST/PUT/PATCH (needs the state_changing permission)", "bool", False),
    Param("variants", "For refused reads also try HEAD, .json and the neighbouring API version", "bool", False),
    Param("max_requests", "Upper limit of requests for this run", "int", 500),
)

OWNER, ANON = "owner", "anonymous"
SAME = 0.85                       # similarity from which two answers count as the same content
MAX_IDENTITIES = 8
MAX_NODES = 20_000
MAX_TEXT = 200_000
_SAFE = "-._~@"

_SKIP_STATIC = re.compile(r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|mp[34]|webm)$", re.I)
_SESSION_PATH = re.compile(r"/(?:log-?_?out|sign-?_?out|log-?_?in|sign-?_?in|refresh(?:[-_]?token)?|revoke|"
                           r"oauth2?/(?:token|authorize))(?:/|\.|$)", re.I)
_WRITE_PATH = re.compile(r"/(?:delete|remove|destroy|deactivate|disable|unsubscribe|cancel|reset|purge)(?:[-_/.]|$)", re.I)
# Replaying these would destroy A's data, move money or reach other people, whoever sends it.
_NEVER_PATH = re.compile(r"/(?:delete|remove|destroy|deactivate|purge|wipe|pay|payments?|charge|refund|transfers?|withdraw(?:al)?s?|"
                         r"payouts?|checkout|purchase|send|invite|invitations?|notify)(?:[-_/.]|$)", re.I)
_ACTION_PARAMS = frozenset({"action", "act", "do", "op", "operation", "cmd", "command", "method", "task"})
_ACTION_VALUE = re.compile(r"(?:^|[-_ ])(?:delete|del|remove|destroy|deactivate|disable|unsubscribe|cancel|reset|purge|update|save|"
                           r"add|create|edit|set|pay|send|approve|put|patch|post)", re.I)
_ADMIN_PATH = re.compile(r"/(?:(?:super|sys)?admins?|administrat(?:or|ion)|back-?office|superusers?|"
                         r"admin[-_][\w-]{1,40}|[\w-]{1,40}[-_]admin)(?:/|$)", re.I)
_SELF_PATH = re.compile(r"/(?:me|self|whoami|userinfo|profile|account|session|user|current[-_]?user)/?$", re.I)
_DENY = re.compile(r"\b(?:access (?:is )?denied|not authori[sz]ed|unauthori[sz]ed|unauthenticated|forbidden|"
                   r"permission denied|no permission|not permitted|not allowed|insufficient \w{1,20}|login required|"
                   r"must be logged in|please (?:log|sign) ?in|request access|ask (?:\w{1,12} ){0,3}for access|not found|does(?: not|n't) exist|no such|"
                   r"invalid (?:token|session)|(?:session|token) (?:has |is )?expired)\b", re.I)
_MESSAGE_KEYS = frozenset({"message", "msg", "error", "errors", "errorcode", "errormessage", "errordescription", "detail",
                           "details", "reason", "code", "status", "statuscode", "title", "type", "instance", "path",
                           "success", "ok", "result", "hint"})
_COUNT_KEYS = frozenset({"total", "totalcount", "count", "page", "pages", "totalpages", "limit", "offset", "size",
                         "pagesize", "perpage", "hasmore", "hasnext", "next", "previous", "prev", "cursor", "success",
                         "ok", "status", "code", "message"})
_BAD_STATUS = frozenset({"error", "fail", "failed", "failure", "denied", "unauthorized", "forbidden", "ko"})

_IDENT_KEYS = frozenset({"sub", "email", "mail", "emailaddress", "username", "login", "handle", "phone", "phonenumber",
                         "mobile", "msisdn", "accountnumber"})
_OWNER_WORDS = frozenset({"user", "users", "owner", "account", "accounts", "customer", "customers", "member", "members",
                          "client", "patient", "sub", "uid", "person", "profile", "profiles"})
_AUTHOR_WORDS = frozenset({"author", "authors", "seller", "creator", "vendor", "publisher", "reviewer", "commenter",
                           "assignee", "poster", "host", "merchant", "contributor"})
# People and things a profile page refers to: their ids differ per account without being the account.
_OTHER_WORDS = _AUTHOR_WORDS | {"manager", "agent", "representative", "rep", "support", "advisor", "referrer", "sponsor"}
_WRAPPER_WORDS = frozenset({"data", "result", "response", "payload", "me", "viewer", "current", "self", "identity", "attributes",
                            "login", "session"})
_PUBLIC_VALUES = frozenset({"public", "everyone", "anyone", "world", "unlisted"})
_TENANT_WORDS = frozenset({"org", "organization", "organisation", "tenant", "workspace", "team", "company"})
_PRIVATE_WORDS = frozenset({"email", "mail", "phone", "mobile", "address", "street", "zip", "zipcode", "postcode", "dob",
                            "birth", "birthdate", "birthday", "ssn", "passport", "iban", "card", "balance", "amount",
                            "invoice", "payment", "salary", "payroll", "secret", "token", "password", "apikey", "medical",
                            "diagnosis", "transaction", "revenue", "billing", "tax", "bank", "subtotal"})
_NOT_OBJECT_IDS = frozenset({"clientid", "appid", "applicationid", "requestid", "traceid", "correlationid", "spanid",
                             "deviceid", "buildid", "idempotencyid", "trackingid", "measurementid"})
_PAGE_WORDS = frozenset({"page", "p", "offset", "limit", "year"})
_CRED_PARTS = ("token", "secret", "passw", "session", "apikey", "csrf", "xsrf", "authorization", "credential", "signature")
_CRED_FIELDS = frozenset({"jwt", "sid", "pwd", "pass", "otp", "sig"})
_MAYBE_CRED = frozenset({"key", "code", "auth", "state", "ticket"})
_STANDARD_HEADERS = frozenset({"user-agent", "accept", "accept-language", "accept-encoding", "content-type", "origin",
                               "referer", "priority", "dnt", "traceparent", "tracestate"})
_DROP_HEADERS = frozenset({"if-none-match", "if-modified-since", "range", "content-length", "host", "connection"})
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{4,4000}\.([A-Za-z0-9_-]{4,8000})\.[A-Za-z0-9_-]{0,2000}")
_GQL_ARG = re.compile(r"\b(\w{0,40}?[iI][dD])(\s{0,4}:\s{0,4})(\"[^\"\\\r\n]{1,128}\"|\d{1,20})")

_REFERENCES = {
    "authz.bola": ("https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
                   "https://portswigger.net/web-security/access-control/idor"),
    "authz.bfla": ("https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/",
                   "https://portswigger.net/web-security/access-control"),
    "authz.unauthenticated": ("https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/",
                              "https://portswigger.net/web-security/access-control"),
}
_CWE = {"authz.bola": "CWE-639", "authz.bfla": "CWE-862", "authz.unauthenticated": "CWE-306"}
_FIX = {
    "authz.bola": "On every request load the object through the caller (WHERE id = ? AND owner_id = current_user) and "
                  "answer 404 otherwise. Unguessable ids are not access control.",
    "authz.bfla": "Check the caller's role on the server for every administrative function, denying by default.",
    "authz.unauthenticated": "Require a valid session before the handler runs, then check that the object belongs to it.",
}


_LEGEND = {
    "content": "normal answer that was not compared (the run ended first)",
    "exposed": "received account A's data: reported as a finding",
    "own-data": "answered with something else than A's data (normally its own)",
    "same-content": "same answer as A, not shown to be A's",
    "reduced-view": "a shorter answer about A's object",
    "shared": "the object is in this account's own list too",
    "names-both": "the object names this account as well",
    "not-specific": "a random id gets the same answer",
    "no-control": "a random id was accepted too, so the real one was not sent",
    "unstable": "the repeat gave another answer",
}


class _Spent(Exception):
    """The run's own request limit is used up."""


# ── credentials ──────────────────────────────────────────────────────────────

def _opaque(value: str, size: int = 32) -> bool:
    """Random-looking secret: long, mixed letters and digits, no spaces, not a UUID."""
    return (size <= len(value) <= 8192 and not _UUID_RE.match(value) and bool(re.fullmatch(r"[\w+/=.:~-]+", value))
            and any(c.isdigit() for c in value) and any(c.isalpha() for c in value))


def _cred_field(name: str, value: str) -> bool:
    norm = _norm_param(name)
    return (norm in _CRED_FIELDS or any(p in norm for p in _CRED_PARTS) or bool(_JWT.match(value))
            or (norm in _MAYBE_CRED and len(value) >= 16))


def _cred_header(name: str, value: str, declared: frozenset = frozenset()) -> bool:
    low, norm = name.lower(), _norm_param(name)
    if low in CREDENTIAL_HEADERS or low in declared:
        return True
    if low in _STANDARD_HEADERS or low.startswith("sec-"):
        return False
    return (any(p in norm for p in (*_CRED_PARTS, "auth", "cookie", "jwt", "apikey")) or bool(_JWT.search(value))
            or value.lower().startswith(("bearer ", "basic ")) or _opaque(value))


def _strip_pairs(text: str) -> str:
    return "&".join(p for p in text.split("&")
                    if not _cred_field(unquote_plus(p.partition("=")[0]), unquote_plus(p.partition("=")[2])))


def _strip_json(node):
    if isinstance(node, dict):
        return {k: _strip_json(v) for k, v in node.items() if not _cred_field(k, v if isinstance(v, str) else "")}
    return [_strip_json(v) for v in node] if isinstance(node, list) else node


def strip_credentials(req: Req, declared: Iterable[str] = ()) -> Req:
    """``req`` without anything that could identify its sender: credential headers, cookies,
    CSRF tokens, token-like query/body fields and the headers named in ``declared``."""
    names = frozenset(n.lower() for n in declared) - _STANDARD_HEADERS
    headers = []
    for k, v in req.headers:
        if k.lower() in _DROP_HEADERS or _cred_header(k, v, names):
            continue
        headers.append((k, v.split("?")[0].split("#")[0] if k.lower() == "referer" else v))
    u = urlsplit(req.url)
    path = re.sub(r";(?:jsessionid|phpsessid|sid)=[^/;]*", "", u.path, flags=re.I)
    body = req.body
    if body.lstrip()[:1] in ("{", "["):
        try:
            doc = json.loads(body)
            clean = _strip_json(doc)
            body = body if clean == doc else json.dumps(clean, ensure_ascii=False)
        except (ValueError, RecursionError):
            pass
    elif req.content_type == "application/x-www-form-urlencoded":
        body = _strip_pairs(body)
    return req.with_(url=urlunsplit((u.scheme, u.netloc.rpartition("@")[2], path, _strip_pairs(u.query), "")),
                     headers=tuple(headers), body=body)


def _claims(headers: Iterable) -> set:
    """Identity claims of the JWTs in ``headers`` (decoded, not verified: they are our own)."""
    out = set()
    for _, value in headers:
        for m in _JWT.finditer(value[:16_384]):
            try:
                doc = json.loads(base64.urlsafe_b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4)))
            except (ValueError, RecursionError):
                continue
            if isinstance(doc, dict):
                out |= {str(doc[k]) for k in ("sub", "email", "user_id", "userId", "uid", "username", "preferred_username")
                        if isinstance(doc.get(k), (str, int)) and not isinstance(doc.get(k), bool) and doc[k] != ""}
    return out


# ── object ids in a request ──────────────────────────────────────────────────

def _words(name: str) -> set:
    return {w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", name[:200])}


def _rewrite(req: Req, fn: Callable[[str, str, str], Optional[str]]) -> Req:
    """Visit every value of ``req``; ``fn(kind, name, value)`` returns a replacement or None.
    Untouched parts keep their exact encoding and JSON numbers stay numbers."""
    u = urlsplit(req.url)
    segments = u.path.split("/")
    before = ""
    for i, raw in enumerate(segments):
        if not raw:
            continue
        stem, dot, ext = raw.rpartition(".")
        if not dot or ext.lower() not in ("json", "xml", "pdf", "csv", "html"):
            stem, dot, ext = raw, "", ""
        new = fn("path", before, unquote(stem))
        before = unquote(raw)
        if new is not None:
            segments[i] = quote(new, safe=_SAFE) + dot + ext

    def pairs(kind, text):
        out = []
        for piece in text.split("&"):
            name, eq, value = piece.partition("=")
            new = fn(kind, unquote_plus(name), unquote_plus(value)) if eq else None
            out.append(piece if new is None else f"{name}={quote(new, safe=_SAFE)}")
        return "&".join(out)

    query = pairs("query", u.query) if u.query else ""
    changed = []

    def walk(node, name):
        if isinstance(node, dict):
            return {k: (graphql(v) if k == "query" and isinstance(v, str) else walk(v, k)) for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v, name) for v in node]
        if isinstance(node, bool) or not isinstance(node, (str, int)):
            return node
        new = fn("json", name, str(node))
        if new is None:
            return node
        changed.append(name)
        return int(new) if isinstance(node, int) and new.isdigit() else new

    def graphql(text):
        def one(m):
            quoted = m.group(3)[0] == '"'
            new = fn("graphql", m.group(1), m.group(3).strip('"'))
            if new is None or not re.fullmatch(r"[\w.@:+-]{1,128}", new):
                return m.group(0)
            changed.append(m.group(1))
            return m.group(1) + m.group(2) + (f'"{new}"' if quoted or not new.isdigit() else new)
        return _GQL_ARG.sub(one, text)

    body = req.body
    if body.lstrip()[:1] in ("{", "["):
        try:
            doc = walk(json.loads(body), "")
            body = json.dumps(doc, ensure_ascii=False) if changed else body
        except (ValueError, RecursionError):
            pass
    elif req.content_type == "application/x-www-form-urlencoded":
        body = pairs("form", body)
    headers = []
    for k, v in req.headers:
        new = fn("header", k, v) if k.lower().startswith("x-") and not _cred_header(k, v) else None
        headers.append((k, v if new is None else re.sub(r"[\r\n\x00]", "", new)))
    return req.with_(url=urlunsplit((u.scheme, u.netloc, "/".join(segments), query, "")),
                     headers=tuple(headers), body=body)


@dataclass(frozen=True)
class Slot:
    """One object id in a request. ``name``: the parameter, or the path segment before it."""

    kind: str
    name: str
    value: str


def object_ids(req: Req, known: Iterable[str] = ()) -> list:
    """Object ids in ``req`` in reading order: by shape and parameter name, or because known."""
    known, out = set(known), []

    def see(kind, name, value):
        if not value or len(value) > 200:
            return None
        if kind == "path":
            hit = _is_object_id(value) and name.lower() not in _PAGE_WORDS
        else:
            hit = (bool(_UUID_RE.match(value)) or (bool(_ID_PARAM_RE.search(name)) and bool(re.search(r"\d|@", value)))) \
                and _norm_param(name).removeprefix("x") not in _NOT_OBJECT_IDS
        if hit or value in known:
            out.append(Slot(kind, name, value))
        return None
    _rewrite(req, see)
    return out


def _thing(name: str) -> str:
    """``orders``, ``order`` and ``orderId`` name one kind of object."""
    norm = _norm_param(name)
    return (norm.removesuffix("id") or norm).removesuffix("s")


def substitute(req: Req, mapping: dict) -> Req:
    """``req`` with each id in ``mapping`` replaced wherever that value stands."""
    where = {(s.kind, s.name, s.value) for s in object_ids(req, mapping)}
    return _rewrite(req, lambda kind, name, value: mapping.get(value) if (kind, name, value) in where else None)


def id_kind(value: str) -> str:
    """Shape class; only ids of one class are swapped for each other."""
    if value.isdigit():
        return "number"
    if _UUID_RE.match(value):
        return "uuid"
    if "@" in value:
        return "email"
    if re.fullmatch(r"[0-9a-fA-F]{16,64}", value):
        return f"hex{len(value)}"
    m = re.fullmatch(r"([A-Za-z]{1,16}[-_])\w+", value)
    return m.group(1).lower() if m else f"text{len(value)}"


def random_id(value: str) -> str:
    """An id of the same shape that does not exist. Numbers are large on purpose: a random
    number of the same length could be somebody else's object."""
    if value.isdigit():
        if len(value) < 11:
            return str(2_000_000_000 + secrets.randbelow(147_000_000))
        return "9" + "".join(secrets.choice("0123456789") for _ in value[1:])
    if _UUID_RE.match(value):
        return str(uuid.uuid4())
    if "@" in value:
        return f"{secrets.token_hex(8)}@example.invalid"
    prefix = re.match(r"(?:[A-Za-z]{1,16}[-_])?", value).group(0)
    rest = value[len(prefix):]
    if rest.isdigit():
        return prefix + random_id(rest)

    def one(c):
        if re.fullmatch(r"[0-9a-fA-F]+", rest):
            pool = "0123456789abcdef"
        elif c.isdigit():
            pool = "0123456789"
        else:
            pool = "abcdefghijkmnopqrstuvwxyz"
        new = secrets.choice(pool)
        return new.upper() if c.isupper() else new
    return prefix + "".join(one(c) if c.isalnum() else c for c in rest)


# ── answers ──────────────────────────────────────────────────────────────────

def _trivial(key: str, value: str) -> bool:
    """Values many unrelated objects share (flags, enum words, small numbers, times)."""
    if len(value) < 4 or _volatile_class(value) or _is_volatile_key(key, _norm_param(key)):
        return True
    if re.fullmatch(r"-?[\d.]+", value):
        return sum(c.isdigit() for c in value) < 4
    return bool(re.fullmatch(r"[^\W\d]+(?:[_-][^\W\d]+)*", value)) and not _words(key) & {"name", "city", "street", "address"}


@dataclass
class View:
    """One answer, classified and broken into values.

    ``kind``: content | empty | denied | soft-denied | login | redirect | error.
    ``leaves``: value -> the last two key names it stood under; ``paths``: value per JSON path
    outside lists; ``listed``: ids of objects in lists; ``public``: the object says it is public."""

    resp: Resp
    kind: str = "content"
    doc: object = None
    is_json: bool = False
    leaves: dict = field(default_factory=dict)
    paths: dict = field(default_factory=dict)
    listed: set = field(default_factory=set)
    public: bool = False

    @property
    def text(self) -> str:
        return self.resp.body[:MAX_TEXT]

    @property
    def ok(self) -> bool:
        return self.kind in ("content", "empty")


def _walk(view: View) -> None:
    stack, seen = [(view.doc, (), False)], 0
    while stack and seen < MAX_NODES:
        node, path, in_list = stack.pop()
        seen += 1
        if isinstance(node, dict):
            stack.extend((v, path + (str(k),), in_list) for k, v in node.items())
            if not in_list:
                view.public |= any(
                    v is True and _norm_param(str(k)) in ("public", "ispublic", "published", "ispublished") or isinstance(v, str)
                    and v.lower() in _PUBLIC_VALUES and _norm_param(str(k)) in ("visibility", "privacy", "access", "sharing", "audience")
                    for k, v in node.items())
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, dict):
                    for k, v in item.items():
                        if _norm_param(str(k)) in ("id", "uuid", "guid") and isinstance(v, (str, int)):
                            view.listed.add(str(v))
                stack.append((item, path, True))
        elif node is not None and not isinstance(node, bool):
            value = str(node).strip()[:500]
            if value:
                view.leaves.setdefault(value, set()).add(".".join(path[-2:]))
                if not in_list:
                    view.paths[path] = value


def _classify_json(view: View) -> str:
    doc = view.doc
    if doc is None or doc == {} or doc == []:
        return "empty"
    if isinstance(doc, dict):
        low = {_norm_param(str(k)): v for k, v in doc.items()}
        code = next((low[k] for k in ("code", "statuscode", "status") if str(low.get(k, "")).isdigit()), 0)
        said = " ".join(str(low.get(k))[:300] for k in ("message", "msg", "error", "errors", "detail", "reason", "title")
                        if low.get(k))
        refused = bool(low.get("error") or low.get("errors") or low.get("success") is False or low.get("ok") is False
                       or str(low.get("status")).lower() in _BAD_STATUS or 400 <= int(str(code)[:6]) < 600
                       or _DENY.search(said))
        rest = [v for v, keys in view.leaves.items() for k in keys
                if not {_norm_param(p) for p in k.split(".")} & _MESSAGE_KEYS and not _trivial(k.split(".")[-1], v)]
        if refused and not rest:
            return "soft-denied"
    scalars = [k for keys in view.leaves.values() for k in keys if _norm_param(k.split(".")[-1]) not in _COUNT_KEYS]
    return "content" if scalars else "empty"


def _without_scripts(text: str) -> str:
    """HTML without script and style blocks (linear: an unclosed block drops the rest)."""
    out, pos, low = [], 0, text.lower()
    for m in re.finditer(r"<(script|style)\b", low):
        if m.start() < pos:
            continue
        out.append(text[pos:m.start()])
        end = low.find(f"</{m.group(1)}", m.end())
        pos = len(text) if end < 0 else end
    return " ".join([*out, text[pos:]])


def look(resp: Resp) -> View:
    """Classify an answer by what it says, not only by its status."""
    view = View(resp)
    if not resp.ok or resp.status == 429 or resp.status >= 500:
        view.kind = "error"
    elif resp.status >= 400:
        view.kind = "denied"
    elif resp.status >= 300:
        view.kind = "login" if _LOGIN_RE.search(resp.header("location").lower()) else "redirect"
    elif not resp.body.strip():
        view.kind = "empty"
    if view.kind != "content":
        return view
    try:
        if resp.is_html:
            raise JsonDiffError("html")
        view.doc, view.is_json = parse_json_lenient(resp.body), True
    except (JsonDiffError, RecursionError):
        chunks = [" ".join(c.split()) for c in re.split(r"<[^<>]{0,2000}>|[\r\n]+", _without_scripts(view.text))]
        view.leaves = {c[:500]: {""} for c in chunks if c}
        head = view.text[:20_000].lower()
        if re.search(r"type=[\"']?password", head) and re.search(r"<(?:title|h1|h2)[^>]{0,200}>[^<]{0,80}(?:log|sign) ?in", head):
            view.kind = "login"
        elif len(" ".join(chunks)) < 1500 and _DENY.search(" ".join(chunks)):
            view.kind = "soft-denied"
        return view
    _walk(view)
    view.kind = _classify_json(view)
    return view


_DIFF = DiffOptions(array_mode="auto", max_entries=1, max_nodes=200_000)


def alike(a: View, b: View) -> float:
    """Similarity of two answers, 0..1, ignoring times, nonces and request ids."""
    if a.is_json and b.is_json:
        return diff_json(a.doc, b.doc, options=_DIFF).similarity
    if a.is_json != b.is_json:
        return 0.0
    return similarity(normalise(a.text), normalise(b.text))


def _common(a: View, b: View) -> View:
    """``a`` reduced to what ``b`` has too (two answers to the same request)."""
    return View(a.resp, a.kind, a.doc, a.is_json, {v: k for v, k in a.leaves.items() if v in b.leaves},
                {p: v for p, v in a.paths.items() if b.paths.get(p) == v}, a.listed & b.listed, a.public)


# ── the run ──────────────────────────────────────────────────────────────────

@dataclass
class Evidence:
    verdict: str
    links: set = field(default_factory=set)
    private: list = field(default_factory=list)      # kinds of private data, never values
    strong: bool = False                             # credentials, card, bank or national id data
    shared: int = 0
    fields: list = field(default_factory=list)
    full: bool = False
    similarity: float = 0.0
    confidence: str = "firm"
    notes: list = field(default_factory=list)


@dataclass
class Row:
    """One endpoint family: the request used, A's reference answer and one cell per identity."""

    req: Req
    key: str
    write: bool = False
    admin: bool = False
    ref: Optional[View] = None
    views: dict = field(default_factory=dict)
    cells: dict = field(default_factory=dict)
    finding: str = ""

    def cell(self, label: str, view: View, verdict: str = "") -> None:
        sim = alike(self.ref, view) if self.ref and view.kind == "content" and self.ref.kind == "content" else None
        self.cells[label] = {"status": view.resp.status, "verdict": verdict or view.kind, "bytes": len(view.resp.body),
                             "similarity": None if sim is None else round(sim, 2)}


def is_read(req: Req) -> bool:
    """GET, and POSTs that are GraphQL queries (no mutation in the document). A GET whose
    parameters name a change (``?action=delete``, a GraphQL mutation) is not a read."""
    if req.method == "GET":
        pairs = [(_norm_param(unquote_plus(n)), unquote_plus(v)) for n, _, v in
                 (p.partition("=") for p in urlsplit(req.url).query.split("&"))]
        return not any(n in _ACTION_PARAMS and _ACTION_VALUE.search(v) or n == "query" and re.match(r"\s*mutation\b", v)
                       for n, v in pairs)
    if req.method != "POST" or req.body.lstrip()[:1] != "{":
        return False
    try:
        doc = json.loads(req.body)
    except (ValueError, RecursionError):
        return False
    query = doc.get("query") if isinstance(doc, dict) else None
    return (isinstance(query, str) and set(doc) <= {"query", "variables", "operationName", "extensions"}
            and bool(re.match(r"\s*(?:#[^\n]*\n\s*)*(?:query\b|fragment\b|\{)", query))
            and not re.search(r"\b(?:mutation|subscription)\b", query))


def endpoint_key(req: Req) -> str:
    """Endpoint family: ids replaced, parameter names only; GraphQL by its document."""
    u = urlsplit(strip_credentials(req).url)
    path = "/".join("{id}" if _is_object_id(unquote(s)) else s for s in u.path.split("/"))
    names = sorted({p.partition("=")[0] for p in u.query.split("&") if p})
    extra = ""
    if req.body.lstrip()[:1] == "{":
        try:
            doc = json.loads(req.body)
            extra = " " + (re.sub(r"\s+", " ", _GQL_ARG.sub(r"\1", doc["query"]))[:300] if isinstance(doc.get("query"), str)
                           else ",".join(sorted(doc))[:200])
        except (ValueError, RecursionError):
            pass
    return f"{req.method} {u.scheme}://{u.netloc}{path}{'?' + '&'.join(names) if names else ''}{extra}"


def _path(req: Req) -> str:
    return urlsplit(req.url).path.rstrip("/")


class Matrix:
    @property
    def base(self) -> tuple:
        return self.client.headers               # read each time: a login recipe can renew the session

    def __init__(self, session: Session, requests: Iterable[Req], owner_ids=(), other_ids=(), include_writes=False,
                 variants=False, max_requests=500):
        self.s, self.client = session, session.client
        self.limit = min(int(max_requests), self.client.remaining)
        self.used = self.busy = 0
        self.alive: dict = {}                # label -> the last request it got a normal answer to
        self.refused: dict = {}              # label -> the first request refused since then
        self.people = dict(list(session.identities.items())[:MAX_IDENTITIES])
        if OWNER in self.people or ANON in self.people:
            raise ValueError(f"identity labels {OWNER!r} and {ANON!r} are reserved")
        self.declared = {k.lower() for hs in self.people.values() for k in hs}
        self.has_session = any(_cred_header(k, v, frozenset(self.declared)) for k, v in self.base)
        self.supplied, self.supplied_other = set(owner_ids) - set(other_ids), set(other_ids) - set(owner_ids)
        self.writes = bool(include_writes) and session.allows_risk("state_changing")
        self.variants = variants
        self.rows, self.skipped, self.review, self.warnings, self.findings = [], [], [], [], []
        self.markers = {OWNER: set(self.supplied)}            # values that identify an account
        self.markers.update({p: set() for p in self.people})
        self.derived: set = set()                             # markers learned from /me-like pages
        self.own = {p: set() for p in (OWNER, ANON, *self.people)}   # values from an account's own pages
        self.same_tenant, self.distinct = set(), set()
        self.requests = self._load(requests)
        if include_writes and not self.writes:
            self.warnings.append("writes left out: allow state-changing requests as well")
        if len(session.identities) > MAX_IDENTITIES:
            self.warnings.append(f"only the first {MAX_IDENTITIES} identities are used")

    # -- input --------------------------------------------------------------

    def _load(self, requests) -> dict:
        """Requests worth replaying, grouped by endpoint family (order kept)."""
        out: dict = {}
        for r in requests:
            path, shown = urlsplit(r.url).path, f"{r.method} {strip_credentials(r).url}"[:200]
            write = not is_read(r)
            why = ""
            if r.method in ("HEAD", "OPTIONS") or _SKIP_STATIC.search(path):
                continue
            if not self.client.allows(r.url):
                why = "out of scope"
            elif _SESSION_PATH.search(path):
                why = "login, logout or token request"
            elif r.method == "DELETE" or write and self._overridden(r):
                why = "DELETE is never replayed"
            elif (write or _WRITE_PATH.search(path)) and _NEVER_PATH.search(path) and self.writes:
                why = "destroys data, moves money or contacts people (test it by hand)"
            elif (write or _WRITE_PATH.search(path)) and not self.writes:
                why = "may change data (include_writes plus the state_changing permission)"
            elif not self.has_session and not self._carries_session(r):
                why = "captured without a session of account A"
            if why:
                self.skipped.append(f"{why}: {shown}")
            else:
                out.setdefault(endpoint_key(r), []).append(r)
        return out

    @staticmethod
    def _overridden(req: Req) -> bool:
        """A method override or an action parameter that turns the request into a DELETE."""
        text = " ".join([*(req.header(h) for h in ("x-http-method-override", "x-http-method", "x-method-override")),
                         *(unquote_plus(v) for n, _, v in (p.partition("=") for p in
                           [*urlsplit(req.url).query.split("&"), *req.body[:20_000].split("&")])
                           if _norm_param(unquote_plus(n)) in _ACTION_PARAMS)])
        return bool(re.search(r"\b(?:delete|remove|destroy|purge)", text, re.I))

    @staticmethod
    def _carries_session(req: Req) -> bool:
        clean = strip_credentials(req)
        return any(_cred_header(k, v) for k, v in req.headers) or clean.url != req.url or clean.body != req.body

    # -- sending ------------------------------------------------------------

    def as_identity(self, req: Req, label: str) -> Req:
        """The complete request as ``label`` sends it (client defaults included)."""
        if label == OWNER:
            kept = [(k, v) for k, v in req.headers if k.lower() not in _DROP_HEADERS and not (
                self.has_session and k.lower() in ("authorization", "cookie"))]
            out = req.with_(headers=tuple(kept))
            for k, v in self.base:
                out = out.with_header(k, v)
            return out
        out = strip_credentials(req, self.declared)
        for k, v in self.base:
            if not _cred_header(k, v, frozenset(self.declared)):
                out = out.with_header(k, v)
        for k, v in self.people.get(label, {}).items():
            out = out.with_header(k, v)
        return out

    def shown(self, req: Req, label: str) -> Req:
        """Copy for the report: no credential of any account, whatever its header is called."""
        out = strip_credentials(req, self.declared)
        names = [k for k, _ in self.base] + [k for k, _ in req.headers] if label == OWNER else list(self.people.get(label, {}))
        every = dict([*req.headers, *self.base]) if label == OWNER else self.people.get(label, {})
        for k in dict.fromkeys(names):
            if label != OWNER or _cred_header(k, every.get(k, ""), frozenset(self.declared)):
                out = out.with_header(k, f"<{label}: {k}>")
        return out

    def send(self, req: Req, label: str) -> View:
        if self.used >= self.limit:
            raise _Spent()
        self.used += 1
        view = look(self.client.send(self.as_identity(req, label), identity=False))
        if label == ANON or not view.resp.ok:
            pass
        elif view.resp.status < 300 and view.ok:
            self.alive[label] = req
            self.refused.pop(label, None)
        elif view.kind in ("denied", "soft-denied", "login") and view.resp.status != 404:
            self.refused.setdefault(label, req)
        self.busy += view.resp.status == 429
        return view

    # -- step 1: the matrix ---------------------------------------------------

    def collect(self) -> None:
        for key, group in self.requests.items():
            if not is_read(group[0]):
                continue
            row = None
            for req in group[:3]:
                row = Row(req, key, admin=bool(_ADMIN_PATH.search(urlsplit(req.url).path)))
                view = self.send(req, OWNER)
                row.cell(OWNER, view)
                if view.ok:
                    row.ref = view
                    break
            self.rows.append(row)
            if row.ref is None:
                continue
            if row.ref.kind == "content":
                again = self.send(row.req, OWNER)
                row.ref = _common(row.ref, again) if again.kind == "content" else row.ref
            for label in (ANON, *self.people):
                view = self.send(row.req, label)
                row.views[label] = view
                row.cell(label, view)

    def learn(self) -> None:
        """Who is who: markers, own content and account mix-ups, from answers that differ."""
        self.markers[OWNER] |= _claims([*self.base, *(h for g in self.requests.values() for r in g for h in r.headers)])
        for p, headers in list(self.people.items()):
            self.markers[p] |= _claims(headers.items()) | self.supplied_other
            if (self.markers[p] & self.markers[OWNER]) - self.supplied - self.supplied_other:
                self._drop(p, "its token names the same account as the owner's")
        for p in list(self.people):
            for row in self.rows:
                got = row.views.get(p)
                if not got or not row.ref or row.ref.kind != "content" or got.kind != "content":
                    continue
                if object_ids(row.req, self.supplied) or row.admin:
                    continue
                same, differs = "", False
                for path, mine in row.ref.paths.items():
                    theirs, last = got.paths.get(path), path[-1] if path else ""
                    if theirs is None or len(path) > 4:
                        continue
                    words = set().union(*(_words(x) for x in path[-2:]))
                    if words & _TENANT_WORDS:
                        if mine == theirs and (_ID_PARAM_RE.search(last) or last.lower() in _TENANT_WORDS):
                            self.same_tenant.add(p)
                        continue
                    if not (_ID_PARAM_RE.search(last) or _norm_param(last) in _IDENT_KEYS) \
                            or _norm_param(last) in _NOT_OBJECT_IDS or _is_volatile_key(last, _norm_param(last)):
                        continue
                    if mine != theirs:
                        differs = True
                        if not self._names_account(row, path):
                            continue
                        self.markers[OWNER].add(mine)
                        self.markers[p].add(theirs)
                        self.derived |= {mine, theirs}
                    elif len(path) <= 3 and not _trivial(last, mine):
                        same = last
                if same and not differs and _SELF_PATH.search(_path(row.req)):
                    self._drop(p, f"{_path(row.req)} shows the same {same} for it and for the owner")
                    break
        everyone = [self.markers[OWNER], *(self.markers[p] for p in self.people)]
        for p in self.people:                     # a value two accounts share identifies neither
            both = (self.markers[p] & self.markers[OWNER]) - self.supplied - self.supplied_other
            for m in everyone:
                m -= both
        for p in self.people:
            for row in self.rows:
                got = row.views.get(p)
                if not got or not row.ref:
                    continue
                if got.kind != "content" or row.ref.kind != "content":
                    if got.kind != row.ref.kind:
                        self.distinct.add(p)
                    continue
                if alike(row.ref, got) < SAME:
                    self.distinct.add(p)
                    if not object_ids(row.req, self.markers[OWNER]) and not self._marks(got, OWNER, "", set()):
                        self.own[p] |= set(got.leaves)
                        self.own[OWNER] |= set(row.ref.leaves)
            usable = [r.views[p].kind for r in self.rows if r.ref and p in r.views]
            if usable and not any(k in ("content", "empty") for k in usable):
                self.warnings.append(f"identity {p!r} never got a normal answer: its session may be expired, "
                                     "so its 'denied' cells prove nothing")

    @staticmethod
    def _names_account(row: Row, path: tuple) -> bool:
        """Is the value at ``path`` the account itself, not its favourite store or its account manager?"""
        last, parent = _norm_param(path[-1]), _words(path[-2]) if len(path) > 1 else set()
        if (parent | _words(path[-1])) & _OTHER_WORDS:
            return False
        if last not in ("id", "uuid", "guid"):
            return last in _IDENT_KEYS or bool(_words(path[-1]) & _OWNER_WORDS)
        if parent & _OWNER_WORDS or any(p[:-1] == path[:-1] and _norm_param(p[-1]) in _IDENT_KEYS for p in row.ref.paths):
            return True
        return bool(_SELF_PATH.search(_path(row.req))) and (not parent or parent <= _WRAPPER_WORDS)

    def _drop(self, label: str, why: str) -> None:
        if label in self.people:
            del self.people[label]
            self.warnings.append(f"identity {label!r} left out: {why}")
            for row in self.rows:
                row.views.pop(label, None)
                if label in row.cells:
                    row.cells[label]["verdict"] = "same-account"

    # -- step 2: judging one answer -------------------------------------------

    def _marks(self, view: View, victim: str, sent: str, minus: set) -> set:
        """Key paths under which a marker of ``victim`` stands in ``view`` ("" = plain text)."""
        out = set()
        for m in self.markers.get(victim, ()):
            if m in minus or (sent and _has(sent, m)):
                continue
            number = m.isdigit()
            for k in view.leaves.get(m, ()):
                owner_key = bool(_words(k) & _OWNER_WORDS)
                # 101 under "price" is a coincidence, and 7 under "category_id" too.
                if not number or len(m) >= 6 or owner_key or (len(m) >= 4 and _ID_PARAM_RE.search(k.split(".")[-1])):
                    out.add(k)
            if not out and len(m) >= 8 and ("@" in m or _UUID_RE.match(m)) and _has(view.text, m):
                out.add("")
        return out

    def _private(self, view: View, values: set) -> tuple:
        """(kinds of private data, any of them critical) among ``values``."""
        if not view.is_json:
            groups = {"": sorted(values)}
        else:
            groups = {}
            for v in sorted(values):
                for k in sorted(view.leaves[v]):
                    words = _words(k)
                    if not words & _AUTHOR_WORDS:
                        groups.setdefault(k.split(".")[-1], []).append(v)
                        if words & _PRIVATE_WORDS or (words == {"total"} and "." in v):
                            groups.setdefault("!" + k.split(".")[-1], [])
        kinds, strong = [], False
        for name, found in list(groups.items())[:60]:
            if name.startswith("!"):
                continue
            text = json.dumps([{name: v} for v in found[:50]], ensure_ascii=False) if name else "\n".join(found)
            types = [t for t in scan_pii(text).personal_types if t.pii_type not in ("ip_address", "postcode")]
            strong |= any(t.category in ("credentials", "financial")
                          or (t.category == "identity" and t.pii_type != "date_of_birth") for t in types)
            kinds += [t.label for t in types] or ([f"field {name}"] if "!" + name in groups else [])
        return list(dict.fromkeys(kinds))[:8], strong

    def _parents(self, req: Req):
        """(captured collection row, object id) for each path id of ``req``: /orders for /orders/1001."""
        for slot in object_ids(req):
            parent = _path(req).rsplit(f"/{quote(slot.value, safe=_SAFE)}", 1)[0]
            for row in self.rows if slot.kind == "path" else ():
                if row.ref and _path(row.req) == parent and urlsplit(row.req.url).netloc == urlsplit(req.url).netloc:
                    yield row, slot.value

    def _collection(self, req: Req, attacker: str) -> bool:
        """A's own list holds the object of ``req`` and the attacker's list does not."""
        for row, oid in self._parents(req):
            got = row.views.get(attacker)
            if got is None or oid not in row.ref.listed:
                continue
            if attacker == ANON:
                return got.kind in ("denied", "login", "soft-denied")
            # Overlapping lists mean shared or paged data: no proof of ownership.
            return got.ok and not got.listed & row.ref.listed
        return False

    def _entitled(self, req: Req, attacker: str) -> bool:
        """The attacker's own list shows the object, so the application shares it on purpose
        (a list that leaks everything is reported as its own endpoint)."""
        for row, oid in self._parents(req):
            view = row.ref if attacker == OWNER else row.views.get(attacker)
            if view and oid in view.listed:
                return True
        return False

    def _refused_elsewhere(self, req: Req, attacker: str) -> bool:
        """A captured route for the very object of ``req`` (/orders/1001 for /orders/1001/invoice)
        refuses the attacker. A refused sibling (/teams/9/billing) proves nothing: roles differ."""
        mine = {(_thing(s.name), s.value) for s in object_ids(req, self.markers[OWNER])}
        for row in self.rows if mine and attacker != ANON else ():
            got = row.views.get(attacker)
            if got is None or row.req == req or not row.ref or row.ref.kind != "content" \
                    or got.kind not in ("denied", "soft-denied") or got.resp.status == 401:
                continue
            slots = object_ids(row.req, self.markers[OWNER])
            if mine <= {(_thing(s.name), s.value) for s in slots} and (
                    slots[-1].kind != "path" or unquote(_path(row.req)).endswith("/" + slots[-1].value)):
                return True
        return False

    def _ambiguous(self, slot: Slot) -> bool:
        """A short number that stands for different kinds of object: order 1001 and product 1001."""
        if not slot.value.isdigit() or len(slot.value) >= 6:
            return False
        return len({_thing(s.name) for group in self.requests.values() for r in group for s in object_ids(r)
                    if s.value == slot.value}) > 1

    def judge(self, req: Req, truth: View, got: View, victim: str, attacker: str, minus: set = frozenset(),
              admin: bool = False) -> Evidence:
        """Does ``attacker``'s answer carry content that belongs to ``victim``?"""
        if got.kind != "content" or truth.kind != "content":
            return Evidence(got.kind)
        clean = strip_credentials(req, self.declared)
        sent = "\n".join([unquote(clean.url), clean.body, *(v for k, v in clean.headers if k.lower().startswith("x-"))])
        minus = set(minus) | self.own[attacker]
        path = _path(clean)
        shared = {v for v, keys in truth.leaves.items()
                  if v in got.leaves and v not in minus and not _has(sent, v) and not (path and path in v)
                  and not all(_trivial(k.split(".")[-1], v) for k in keys)}
        sim = alike(truth, got)
        ev = Evidence("own-data", shared=len(shared), full=sim >= SAME, similarity=round(sim, 2))
        ev.private, ev.strong = self._private(truth, shared)
        ev.fields = sorted({k.split(".")[-1] for v in shared for k in truth.leaves[v] if k})[:8]
        marks = self._marks(got, victim, sent, minus)
        if marks:
            inside = set(got.paths.values())
            mention = object_ids(req) and not any(m in inside for m in self.markers[victim]) \
                and any(_norm_param(p[-1]) in ("id", "uuid", "guid") for p in got.paths if p)
            # A comment by A does not make the post around it A's.
            ev.links.add("author" if all(_words(k) & _AUTHOR_WORDS for k in marks) else "mentioned" if mention else "marker")
        for slot in object_ids(req, self.markers[victim]):
            # The user id 101 in /places/101 is a coincidence; in /users/101 it is not.
            if slot.value in self.markers[victim] and (len(slot.value) >= 6 or slot.value not in self.derived
                                                       or _words(slot.name) & _OWNER_WORDS) and not self._ambiguous(slot):
                ev.links.add("request id")
        if victim == OWNER and self._collection(req, attacker):
            ev.links.add("collection")
        if victim == OWNER and self._refused_elsewhere(req, attacker):
            ev.links.add("refused elsewhere")

        if self._entitled(req, attacker):
            ev.verdict = "shared"
            return ev
        if attacker != ANON and object_ids(req) and self._marks(truth, attacker, sent, set()):
            ev.verdict = "names-both"
            return ev
        if attacker != ANON and not object_ids(req) and not ev.full and self._marks(got, attacker, sent, set()):
            return ev                            # its own list, which overlaps with A's (a chat they share)
        if shared and not ev.strong and not admin and (truth.public or re.search(r"/(?:public|published)/", path, re.I)):
            ev.verdict = "public"
            return ev
        if not ev.full and got.is_json and any(
                v not in truth.leaves and _DENY.search(v) and {_norm_param(k.split(".")[-1]) for k in keys} & _MESSAGE_KEYS
                for v, keys in got.leaves.items()):
            ev.verdict = "reduced-view"          # "ask the owner (a@b.c) for access"
            return ev
        linked = ev.links - {"author", "mentioned"}
        if attacker == ANON:
            secret_url = any(s.kind in ("path", "query") and _opaque(s.value) and s.value not in self.supplied
                             and not re.fullmatch(r"[0-9a-fA-F]+", s.value) for s in object_ids(req))
            if shared and ((ev.private and (linked or admin)) or "collection" in linked):
                ev.verdict = "capability-url" if secret_url else "exposed"
                ev.confidence = "confirmed" if ev.private else "firm"
            elif ev.full:
                ev.verdict = "public"
        elif shared and linked and ev.private and (truth.is_json or ev.full or linked != {"request id"}):
            ev.verdict, ev.confidence = "exposed", "confirmed"
        elif shared and ev.full and linked & {"marker", "collection", "refused elsewhere"} and object_ids(req):
            ev.verdict = "exposed"
            if linked == {"marker"}:
                ev.confidence = "tentative"
                ev.notes.append("nothing private was recognised; posts, comments and profiles are often meant for every user, "
                                "so check that this object is not")
        elif shared and ev.full and admin and (truth.is_json or ev.private):
            ev.verdict, ev.confidence = "exposed", "confirmed" if ev.private else "firm"
        elif ev.full:
            ev.verdict = "same-content"
        elif linked:
            ev.verdict = "reduced-view"
        if ev.verdict == "exposed" and ev.confidence == "confirmed" and not admin \
                and set(ev.private) <= {"email address", "phone number"} \
                and any(_words(s.name) & _OWNER_WORDS for s in object_ids(req, self.markers[victim])[-1:]):
            ev.confidence = "firm"
            ev.notes.append("only contact data on a profile: check that the site does not show it to every user on purpose")
        if ev.verdict == "exposed" and attacker != ANON:
            self._doubt(ev, req, got, victim, attacker, admin)
        return ev

    def _doubt(self, ev: Evidence, req: Req, got: View, victim: str, attacker: str, admin: bool) -> None:
        """Reasons why sharing may be intended lower the confidence and are written down."""
        other, before = attacker if attacker != OWNER else victim, len(ev.notes)
        if other in self.same_tenant:
            ev.notes.append("both accounts belong to the same organisation/workspace, so sharing may be intended")
        if not admin and not object_ids(req) and self._marks(got, attacker, "", set()):
            ev.notes.append("the list names both accounts: check that it is not a shared directory")
        if not admin and ev.notes[before:]:
            ev.confidence = "tentative"
        if other not in self.distinct:
            ev.notes.append(f"no answer in this capture differs between {attacker!r} and {victim!r}: "
                            "make sure they are two accounts")
        if ev.notes and ev.confidence == "confirmed":
            ev.confidence = "firm"

    # -- step 3: proof ----------------------------------------------------------

    def control(self, req: Req, victim: str) -> Req:
        """The same request for something that does not exist."""
        slots = object_ids(req, self.markers[victim])
        if slots:
            linked = {s.value for s in slots if s.value in self.markers[victim]} | {slots[-1].value}
            return substitute(req, {v: random_id(v) for v in linked})
        u = urlsplit(req.url)
        parent = u.path.rstrip("/").rpartition("/")[0]
        return req.with_(url=urlunsplit((u.scheme, u.netloc, f"{parent}/{secrets.token_hex(6)}", u.query, "")))

    def prove(self, req: Req, truth: View, first: View, victim: str, attacker: str, minus: set = frozenset(), admin=False):
        """Control and repeat. Returns (evidence, control view); the verdict says why it failed."""
        ctrl = self.send(self.control(req, victim), attacker)
        if not ctrl.resp.ok:
            return Evidence("inconclusive"), ctrl
        again = req
        if self._cached(first.resp):
            u = urlsplit(req.url)
            extra = f"cb{secrets.token_hex(4)}=1"
            again = req.with_(url=urlunsplit((u.scheme, u.netloc, u.path, f"{u.query}&{extra}" if u.query else extra, "")))
        got = self.send(again, attacker)
        # Values the control shows as well are page furniture, not the object.
        ev = self.judge(req, truth, got, victim, attacker, set(minus) | set(ctrl.leaves), admin)
        if ev.verdict != "exposed":
            if again is not req and got.kind != "content":
                ev.verdict = "cached-copy"
            elif got.kind != "content":
                ev.verdict = "unstable"
            elif ctrl.kind == "content":
                ev.verdict = "not-specific"      # a random id gets the same answer
        return ev, ctrl

    @staticmethod
    def _cached(resp: Resp) -> bool:
        marks = f"{resp.header('x-cache')} {resp.header('cf-cache-status')} {resp.header('x-cache-status')}".lower()
        return "hit" in marks or resp.header("age").strip().strip("0").isdigit()

    def decide(self) -> None:
        for row in self.rows:
            if row.ref is None or row.ref.kind != "content" or row.write:
                continue
            public: set = set()
            for label in (ANON, *self.people):
                got = row.views.get(label)
                if got is None:
                    continue
                ev = self.judge(row.req, row.ref, got, OWNER, label, public, row.admin)
                if row.finding:
                    row.cell(label, got, "exposed" if ev.verdict == "exposed" else ev.verdict)
                    continue
                if ev.verdict == "exposed":
                    ev, ctrl = self.prove(row.req, row.ref, got, OWNER, label, public, row.admin)
                    if ev.verdict == "exposed":
                        kind = "authz.unauthenticated" if label == ANON else "authz.bfla" if row.admin else "authz.bola"
                        self.report(row, kind, ev, row.req, got, ctrl, OWNER, label)
                row.cell(label, got, ev.verdict)
                if ev.verdict == "cached-copy":
                    self.note(row, label, "a shared cache served account A's answer; with a cache buster access is refused "
                                          "(look at cache deception instead)")
                elif label == ANON and got.kind == "content" and not row.finding:
                    public = set(got.leaves)
                    if ev.verdict == "public":
                        if ev.links:
                            self.note(row, label, "readable without a session and tied to account A; "
                                                  "check that it is meant to be public")
                        for p in self.people:
                            if p in row.views and row.views[p].kind == "content":
                                row.cell(p, row.views[p], "public")
                        break
                elif ev.verdict == "capability-url":
                    self.note(row, label, "the long random value in the URL may be the permission itself (share link)")
                elif ev.verdict == "names-both":
                    self.note(row, label, "the object names both accounts (member, buyer, shared with ...), so access looks intended")
                elif ev.verdict == "public":
                    self.note(row, label, "the object or its path says that it is public")
                elif ev.verdict == "same-content" and row.admin:
                    self.note(row, label, "the admin page itself opens, but no data was seen in it: look at the requests it makes")
                elif ev.verdict == "same-content" and (ev.links or object_ids(row.req)):
                    self.note(row, label, ("account A only appears inside it (a comment, a member list)" if "mentioned" in ev.links else
                                           "same answer as account A, but nothing shows that the object is A's")
                              + "; if it is private, add its id to owner_ids and run again")
            if self.variants and not row.finding:
                self._try_variants(row)

    def note(self, row: Row, label: str, why: str) -> None:
        self.review.append({"endpoint": row.key, "url": strip_credentials(row.req).url, "identity": label, "why": why})

    # -- object-id swap: A asks for the other account's object ------------------

    def swaps(self, req: Req) -> list:
        """Up to six ``{captured id: supplied id}`` mappings, closest shapes first."""
        out = []
        slots = list(dict.fromkeys(s.value for s in object_ids(req, self.markers[OWNER])))
        like = {v: sorted((o for o in self.supplied_other if id_kind(o) == id_kind(v)),
                          key=lambda o: (abs(len(o) - len(v)), o)) for v in slots}
        slots = [v for v in slots if like[v]]
        if len(slots) > 1:                        # /users/101/orders/1001: change both
            pick, free = {}, set(self.supplied_other)
            for v in slots:
                best = next((o for o in like[v] if o in free), None)
                if best:
                    pick[v] = best
                    free.discard(best)
            out.append(pick)
        for v in reversed(slots):
            out += [{v: o} for o in like[v]]
        return [m for i, m in enumerate(out) if m and m not in out[:i]][:6]

    def swap(self) -> None:
        if not self.supplied_other:
            return
        if not self.people:
            self.warnings.append("other_ids needs the other account as an identity (its own answer is the reference)")
            return
        for row in self.rows:
            if row.finding or row.ref is None or row.write:
                continue
            for mapping in self.swaps(row.req):
                req = substitute(row.req, mapping)
                found = next(((p, v) for p in self.people if (v := self.send(req, p)).kind == "content"), None)
                if not found:
                    continue                      # not this kind of object
                label, truth = found
                got = self.send(req, OWNER)
                mine = set(row.ref.leaves)        # what A sees in its own object proves nothing
                ev = self.judge(req, truth, got, label, OWNER, mine)
                if ev.verdict == "exposed":
                    anon = self.send(req, ANON)
                    public = mine | (set(anon.leaves) if anon.kind == "content" else set())
                    ev, ctrl = self.prove(req, truth, got, label, OWNER, public)
                    if ev.verdict == "exposed":
                        self.report(row, "authz.bola", ev, req, got, ctrl, label, OWNER)
                row.cells["swap"] = {"status": got.resp.status, "verdict": ev.verdict, "bytes": len(got.resp.body),
                                     "similarity": ev.similarity}
                if ev.verdict == "same-content":
                    self.note(row, OWNER, f"account A gets {label}'s object, but nothing in it looks private")
                break                             # one real object of B decides the endpoint

    # -- other routes to a refused read -----------------------------------------

    def _try_variants(self, row: Row) -> None:
        label = next((p for p in self.people if p in row.views and row.views[p].kind in ("denied", "login", "soft-denied")), None)
        if label is None or not (row.admin or object_ids(row.req, self.markers[OWNER])) or row.req.method != "GET":
            return
        u = urlsplit(row.req.url)
        paths = []
        if not re.search(r"\.\w{1,5}$", u.path):
            paths.append(u.path.rstrip("/") + ".json")
        m = re.search(r"/v(\d{1,2})(?=/)", u.path)
        if m:
            n = int(m.group(1))
            paths += [u.path[:m.start()] + f"/v{v}" + u.path[m.end():] for v in (dict.fromkeys((n - 1, 1)) if n > 1 else (2,))]
        for path in paths:
            req = row.req.with_(url=urlunsplit((u.scheme, u.netloc, path, u.query, "")))
            if not self.client.allows(req.url):
                continue
            got = self.send(req, label)
            ev = self.judge(req, row.ref, got, OWNER, label, admin=row.admin)
            if ev.verdict == "exposed":
                ev, ctrl = self.prove(req, row.ref, got, OWNER, label, admin=row.admin)
                if ev.verdict == "exposed":
                    ev.notes.append(f"the captured route refuses {label!r}; this one does not")
                    self.report(row, "authz.bfla" if row.admin else "authz.bola", ev, req, got, ctrl, OWNER, label)
                    row.cells["variant"] = {"status": got.resp.status, "verdict": "exposed", "bytes": len(got.resp.body),
                                            "similarity": ev.similarity}
                    return
        head = self.send(row.req.with_(method="HEAD"), label)
        open_ = lambda v: v.resp.ok and 200 <= v.resp.status < 300
        if row.views[label].resp.status >= 400 and open_(head) \
                and not open_(self.send(self.control(row.req, OWNER).with_(method="HEAD"), label)):
            self.note(row, label, f"GET is refused ({row.views[label].resp.status}) but HEAD answers {head.resp.status} "
                                  "(not for a random id): its headers may reveal the object (size, name, dates)")

    # -- writes -------------------------------------------------------------------

    def write(self) -> None:
        """Replay A's own writes (same values) as the others; only on A's objects or admin paths."""
        for key, group in self.requests.items():
            if is_read(group[0]):
                continue
            req = group[0]
            row = Row(req, key, True, bool(_ADMIN_PATH.search(urlsplit(req.url).path)))
            self.rows.append(row)
            people = [p for p in self.people if row.admin or self._addresses(req, p)]
            if not people:
                self.skipped.append(f"no object known to be A's and no admin path: {req.method} {strip_credentials(req).url}"[:300])
                continue
            row.ref = self.send(req, OWNER)
            row.cell(OWNER, row.ref)
            if not row.ref.ok:
                continue
            for label in (ANON, *people):
                # Control first: when a random object is accepted too, the real one is not touched.
                ctrl = self.send(self.control(req, OWNER), label)
                if ctrl.ok or not ctrl.resp.ok:
                    row.cell(label, ctrl, "no-control")
                    continue
                got = self.send(req, label)
                good = got.ok and got.resp.status == row.ref.resp.status and (
                    got.kind == row.ref.kind == "empty" or alike(row.ref, got) >= SAME)
                row.cell(label, got, "accepted" if good else got.kind if not got.ok else "differs")
                if not good:
                    continue
                again = self.send(req, label)
                if again.kind != got.kind or again.resp.status != got.resp.status:
                    row.cells[label]["verdict"] = "unstable"
                    continue
                ev = self.judge(req, row.ref, again, OWNER, label, set(ctrl.leaves), row.admin)
                ev.confidence = "confirmed" if ev.verdict == "exposed" and not ev.notes else "firm"
                ev.links.add("administrative path" if row.admin else "request id")
                ev.notes.append("the answer matches account A's for the same write; read the object back as A to see the change")
                kind = "authz.unauthenticated" if label == ANON else "authz.bfla" if row.admin else "authz.bola"
                self.report(row, kind, ev, req, got, ctrl, OWNER, label)
                break

    def _addresses(self, req: Req, label: str) -> bool:
        return any(s.value in self.markers[OWNER] for s in object_ids(req, self.markers[OWNER])) \
            or self._collection(req, label)

    # -- output ------------------------------------------------------------------

    def severity(self, kind: str, ev: Evidence, write: bool) -> str:
        level = 3 if ev.strong or write or len(ev.private) >= 2 else 2 if ev.private or "collection" in ev.links else 1
        if kind == "authz.bfla":
            level = max(level, 2)
        elif kind == "authz.unauthenticated" and (ev.strong or level < 3):
            level += 1
        return ("info", "low", "medium", "high", "critical")[level]

    def report(self, row: Row, kind: str, ev: Evidence, req: Req, got: View, ctrl: View, victim: str, attacker: str) -> None:
        row.finding = kind
        who = {OWNER: "account A", ANON: "an anonymous caller"}
        a, v = who.get(attacker, f"identity {attacker!r}"), who.get(victim, f"identity {victim!r}")
        verb = "change" if row.write else "read"
        title = {"authz.bola": f"BOLA/IDOR: {a} can {verb} an object of {v}",
                 "authz.bfla": f"BFLA: {a} can use an administrative function",
                 "authz.unauthenticated": f"Missing authentication: {a} can {verb} data of {v}"}[kind]
        ids = [f"{s.kind}:{s.name}" for s in object_ids(req, self.markers[victim])]
        got_what = (f"the same answer as {v} for this write" if row.write else
                    f"{ev.shared} values found only in {v}'s answer")
        evidence = (f"{a} got status {got.resp.status} with {got_what}"
                    f"{' (fields: ' + ', '.join(ev.fields) + ')' if ev.fields else ''}; similarity {ev.similarity}. "
                    f"Private data: {', '.join(ev.private) or 'none recognised'}. "
                    f"Ownership shown by: {', '.join(sorted(ev.links)) or 'administrative path'}. "
                    f"Control ({'random id' if ids else 'non-existing path'}): status {ctrl.resp.status}, {ctrl.kind}. "
                    "Same result when repeated.")
        anon = row.views.get(ANON)
        if anon is not None and attacker != ANON and victim == OWNER:
            evidence += f" Anonymous: status {anon.resp.status}, {anon.kind}."
        guess = "" if any(s.value.isdigit() for s in object_ids(req, self.markers[victim])) or not ids else \
            " The id is not guessable, so explain in the report how another user learns it."
        if kind == "authz.bfla" and attacker != ANON:
            ev.notes.append(f"make sure that {attacker!r} has no administrator role of its own")
        control = self.control(req, victim)
        self.findings.append(Finding(
            check_id=kind, title=title, severity=self.severity(kind, ev, row.write), confidence=ev.confidence,
            url=strip_credentials(req).url, evidence=evidence, method=req.method, param=", ".join(ids)[:200],
            point="authorization", request=self.shown(req, attacker), response=got.resp,
            description=" ".join([f"All credentials of account A were removed from the replay as {a}." if attacker != OWNER
                                  else f"Account A asked for an id that belongs to {v}; the reference is {v}'s own answer.",
                                  *(f"Note: {n}." for n in ev.notes)]) + guess,
            remediation=_FIX[kind], cwe=_CWE[kind], references=_REFERENCES[kind],
            steps=[self.shown(control, attacker), self.shown(req, victim)],
            detail={"victim": victim, "attacker": attacker, "links": sorted(ev.links), "private": ev.private,
                    "fields": ev.fields, "similarity": ev.similarity, "control_status": ctrl.resp.status,
                    "steps": [f"the request as {attacker}", f"control as {attacker}", f"reference as {victim}"],
                    "notes": ev.notes}))

    def check_sessions(self) -> None:
        """A session that ended half-way turns every later cell into a false "denied"."""
        for label, first in list(self.refused.items()):
            if label not in self.alive or self.used >= self.limit or label != OWNER and label not in self.people:
                continue
            again = self.send(self.alive[label], label)
            if again.resp.ok and not again.ok:
                who = "account A" if label == OWNER else f"identity {label!r}"
                self.warnings.append(f"the session of {who} ended during the run: everything from {first.method} {_path(first)} on "
                                     "was refused for that reason and is NOT tested. Sign in again and repeat")

    def run(self) -> ToolResult:
        stopped = ""
        self.s.partial = self.result
        try:
            self.collect()
        except _Spent:
            stopped = "request limit reached while collecting: endpoints at the end of the capture are missing"
        self.learn()
        try:
            self.decide()
            self.swap()
            if self.writes:
                self.write()
            self.check_sessions()
        except _Spent:
            stopped = stopped or "request limit reached: some suspects were not verified"
        if self.busy:
            self.warnings.append(f"{self.busy} answer(s) were 429 (rate limit): cells marked 'error' are not tested, lower --rate and repeat")
        if stopped:
            self.warnings.append(f"{stopped} (max_requests {self.limit})")
        dead = [r for r in self.rows if r.cells and r.ref is None]
        if dead and len(dead) == len([r for r in self.rows if r.cells]):
            self.warnings.append("account A got no normal answer at all: renew its session and run again")
        if not self.requests:
            self.warnings.append("nothing to replay: see 'skipped' (was account A's session given with -H or captured?)")
        if not self.s.identities:
            self.warnings.append("no second account given: only missing authentication was tested")
        return self.result()

    def result(self) -> ToolResult:
        labels = [OWNER, ANON, *self.s.identities]
        labels += [x for x in ("swap", "variant") if any(x in r.cells for r in self.rows)]
        rows = [r for r in self.rows if r.cells]
        data = {
            "identities": labels,
            "matrix": [{"endpoint": r.key, "method": r.req.method, "url": strip_credentials(r.req).url, "admin": r.admin,
                        "ids": [f"{s.kind}:{s.name}" for s in object_ids(r.req, self.markers[OWNER])],
                        "cells": r.cells, "finding": r.finding} for r in rows],
            "markers": {k: len(v) for k, v in self.markers.items()},
            "review": self.review, "skipped": self.skipped[:300], "warnings": self.warnings, "requests_sent": self.used,
        }
        return ToolResult(data=data, lines=self.table(rows, labels), findings=self.findings)

    def table(self, rows: list, labels: list) -> list:
        def text(cell):
            return f"{cell['status'] or '-'} {cell['verdict']}" if cell else "-"
        grid = [["endpoint", *labels]]
        for r in rows:
            u = urlsplit(strip_credentials(r.req).url)
            name = f"{r.req.method} {u.path}{'?' + u.query if u.query else ''}"
            grid.append([name if len(name) <= 60 else name[:57] + "...", *(text(r.cells.get(x)) for x in labels)])
        width = [max(len(line[i]) for line in grid) for i in range(len(grid[0]))]
        out = ["  ".join(c.ljust(w) for c, w in zip(line, width)).rstrip() for line in grid]
        seen = {c["verdict"] for row in rows for label, c in row.cells.items() if label != OWNER}
        out += [f"  {k}: {v}" for k, v in _LEGEND.items() if k in seen]
        out += [f"! {w}" for w in self.warnings]
        out += [f"check by hand: as {n['identity']}, {n['endpoint'].split(' ')[0]} {n['url'][:160]}: {n['why']}" for n in self.review[:20]]
        if len(self.review) > 20:
            out.append(f"... and {len(self.review) - 20} more to check by hand, see 'review' in the JSON")
        for f in self.findings[:10]:
            who = {OWNER: "account A", ANON: "anonymous"}.get(f.detail["attacker"], f.detail["attacker"])
            out.append(f"reproduce {f.check_id} as {who}: {f.request.to_curl()}")
            out.append(f"  control, same caller, no such object (must not give the same answer): {f.steps[0].to_curl()}")
            out += [f"  before you report it: {n}" for n in f.detail["notes"]]
        reasons: dict = {}
        for text_ in self.skipped:
            why, _, what = text_.partition(": ")
            reasons.setdefault(why, []).append(what)
        out += [f"not tested, {why}: {len(what)} request(s), e.g. {what[0][:120]}" for why, what in reasons.items()]
        out.append(f"{len(self.findings)} finding(s), {len(rows)} endpoint(s), {self.used} request(s)")
        return out


def _has(text: str, value: str) -> bool:
    """``value`` stands in ``text`` as a whole token (cheap substring test first)."""
    if not value or value not in text:
        return False
    return bool(re.search(r"(?<![A-Za-z0-9])" + re.escape(value) + r"(?![A-Za-z0-9])", text))


def run_matrix(session: Session, requests: Iterable[Req], *, owner_ids=(), other_ids=(), include_writes: bool = False,
               variants: bool = False, max_requests: int = 500) -> ToolResult:
    """Replay ``requests`` (captured as the client's default identity) as every identity of
    ``session`` and anonymously; return the matrix and the proven findings."""
    if max_requests < 1:
        raise ValueError("max_requests must be positive")
    return Matrix(session, requests, [str(i) for i in owner_ids], [str(i) for i in other_ids], include_writes, variants,
                  max_requests).run()


def run(session: Session, params: dict) -> ToolResult:
    from ..seeds import parse
    requests = parse(params["requests"], base_url=params.get("base_url") or "")
    if not requests:
        raise ValueError("no requests found in the file")
    return run_matrix(session, requests, owner_ids=params.get("owner_ids") or (), other_ids=params.get("other_ids") or (),
                      include_writes=bool(params.get("include_writes")), variants=bool(params.get("variants")),
                      max_requests=params.get("max_requests") or 500)
