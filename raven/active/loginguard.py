"""Keeps automated checks from locking somebody's account: the one place that counts login attempts.

``Client``, the raw sender and the HTTP/2 sender ask :meth:`LoginGuard.claim` before a request leaves and report the
answer with :meth:`LoginGuard.settle`. Everything else passes untouched.

*Attempt*: a request that carries a password or one-time code to be checked: form, JSON, GraphQL (arguments, variables, each
alias), multipart, XML or query fields, an OAuth password grant, or ``Authorization: Basic``. Sign-up, "forgot password" and
new-password fields are none.

Rules:

* A check may send the credentials the request came with (the first ones seen at a path). A request that changes the password, the code or the account name is a
  guess and is not sent, unless ``fuzz`` was set by the operator.
* At most ``attempts`` refused logins per site and account name, and ``MAX_PER_HOST`` per site. Attempts in flight count,
  so parallel workers cannot overshoot. A password that was accepted once is free; a second password for the same
  account is counted whatever the answer looks like.
* An answer that is not clearly a success counts as refused, because a "wrong password" page with status 200 or a redirect back to the
  form looks like any other page.
* "Account locked", "too many attempts", 423 and 429 end the logins for that account at once.
* The operator's own login (``LoginSession``) is sent, but learned from and bounded (``MAX_OWN``).

Accounts and passwords are kept as keyed hashes. Not recognised: Digest, NTLM, signed or encrypted login bodies, field names
outside the lists below, a login over a WebSocket, OAuth client secrets, and a password in the query of a path that does not read like
a login (parameter discovery sends such names to every page).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import threading
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Iterable, Optional
from urllib.parse import parse_qsl, urljoin, urlsplit

ATTEMPTS = 2                    # refused logins per account before automated checks stop
MAX_PER_HOST = 20               # and per site, over all account names
MAX_PER_HOST_FUZZ = 300         # the same when the operator allowed changed credentials
MAX_OWN = 30                    # submissions of the operator's own login recipe (it stops itself after its first failure)
MAX_TEXT = 256_000
MAX_FIELDS = 40                 # more fields than this, on a path that does not read like a login: a list of guessed names
_KEY = os.urandom(16)

_LOOK = re.compile(r"pass|pwd|pswd|\bpw\b|otp|2fa|mfa|tfa|factor|code|\bpin\b|senha|contrasena|kennwort", re.I)
_PASSWORD = re.compile(r"passw(?:or)?[dt]|passphrase|contrasena|senha|kennwort|mot_de_passe"
                       r"|(?:^|_)(?:user|usr|login|log|txt)?(?:pass|pwd|pw|pswd)(?:_?(?:hash|md5|field|input|value))?$")
_NOT_PASSWORD = re.compile(r"(?:^|_)(?:new|confirm\w*|repeat\w*|again|retype\w*|re|verify|hint|reset|token|strength|policy|forgot\w*|change\w*"
                           r"|remember\w*|expir\w*|length|type|enabled|required)(?:_|$)|[12]$")
_OLD_PASSWORD = re.compile(r"(?:^|_)(?:current|old|existing|previous|present)_")
_OTP = re.compile(r"(?:^|_)(?:otp|totp)(?:_?(?:code|token|value|input|pin|\d+))?$|(?:^|_)(?:passcode|one_?time_?(?:code|password|pin))$"
                  r"|(?:^|_)(?:sms|auth|authenticator|verification|verify|security|login|mfa|2fa|tfa|two_?factor|second_?factor|backup|recovery)_?(?:code|pin)$")
_OTP_ON_PATH = re.compile(r"^(?:code|pin|token|digits?|answer)$")
_OTP_PATH = re.compile(r"(?:^|[/_.-])(?:otp|totp|mfa|2fa|tfa|two-?_?factor|second-?_?factor|verify(?:[_-]?(?:code|otp|login|pin))?|challenge)(?:$|[\s/_.-])", re.I)
_ACCOUNTS = tuple(re.compile(rf"(?:^|_)(?:{p})$") for p in (
    r"e_?mail(?:_?address)?|mail", r"user_?name|uname|usr", r"login(?:_?(?:name|id))?|log|user", r"identifier|identity|principal|account(?:_?(?:name|id|no|number))?",
    r"phone(?:_?(?:no|number))?|mobile(?:_?(?:no|number))?|msisdn", r"user_?id|uid|member(?:_?(?:id|number))?|customer_?(?:id|number)|nick(?:_?name)?", r"name"))
_SIGNUP = re.compile(r"(?:^|[/_.-])(?:regist\w*|sign-?_?up|(?:create|add|new)-?_?(?:account|user|customer|member)|join|enrol\w*|onboard\w*|activat\w*|reset\w*"
                     r"|forgot\w*|recover\w*|(?:set|change|update|new)-?_?password|invit\w*)(?:$|[/_.-])"
                     r"|/(?:users|accounts|customers|members|people)/?$", re.I)
_LOGIN_PATH = re.compile(r"log-?_?[io]n|sign-?_?[io]n|auth|session|sso|verify|2fa|mfa|otp", re.I)
_SESSION_COOKIE = re.compile(r"sess|sid\b|auth|token|jwt|login|logged|remember|identity", re.I)
_TOKEN_KEYS = frozenset({"access_token", "token", "id_token", "jwt", "refresh_token", "auth_token", "session_token", "session_id", "sessionid", "session"})
_YES = frozenset({"success", "ok", "authenticated", "logged_in", "is_authenticated", "valid", "login"})
_MFA = re.compile(r"(?:mfa|2fa|otp|two_?factor|second_?factor)_?(?:required|needed|pending|challenge)|requires?_(?:mfa|2fa|otp|two_?factor)")
_NO = re.compile(r"^(?:false|no|0|err(?:or)?|fail(?:ed|ure)?|invalid\w*|unauthori[sz]ed|denied|ko|refused)$", re.I)
_BADWORD = r"(?:invalid|incorrect|wrong|bad|unknown|unrecogni[sz]ed|not (?:recogni[sz]ed|valid|correct|found|match)|do(?:es)? ?n[o']t (?:match|exist)|fail(?:ed|ure)?|denied|unauthori[sz]ed|ung(?:\u00fc|ue)ltig|falsch|incorrecto|inv\u00e1lid\w+|incorrect\w*)"
_WHAT = r"(?:pass ?(?:word|code)|credential|user ?(?:name)?|log-? ?in|sign-? ?in|e-?mail|account|authenticat\w*|code|otp|token|pin\b|passwor?t|contrase\u00f1a|benutzer)"
_REFUSED = re.compile(rf"\b{_BADWORD}\b.{{0,40}}?{_WHAT}|{_WHAT}.{{0,40}}?\b{_BADWORD}\b", re.I | re.S)
_LOCKED = re.compile(r"(?:account|user|login|access)\W+(?:\w+\W+){0,3}?(?:locked|suspended|blocked|disabled)\b|locked out|too many\W+(?:\w+\W+){0,3}?(?:attempts?|tries|logins?|requests?)"
                     r"|(?:maximum|max|allowed)\W+(?:\w+\W+){0,4}?attempts|attempts?\W+(?:exceeded|exhausted)|temporarily (?:locked|blocked|disabled|suspended)|try again in (?:a few|\d+)", re.I)
_BAD_LOCATION = re.compile(r"err(?:or)?\b|fail|invalid|incorrect|denied|wrong|unauthori", re.I)
_SCRIPT = re.compile(r"<(script|style|template|noscript)\b.*?</\1\s*>", re.I | re.S)
_PASSWORD_INPUT = re.compile(r"<input\b[^<>]{0,2000}\btype\s{0,3}=\s{0,3}[\"']?password\b", re.I)
_PAIR_JSON = re.compile(r'"([^"\\]{1,80})"\s{0,20}:\s{0,20}("(?:[^"\\]|\\.){0,2000}"|[^\s,}\]]{1,200})')
_PAIR_GQL = re.compile(r'\b([A-Za-z_]\w{0,60})\s{0,10}:\s{0,10}("(?:[^"\\]|\\.){0,2000}"|[\w.$-]{1,200})')
_PAIR_XML = re.compile(r"<(?:[\w.-]{1,40}:)?([\w.-]{1,80})(?:\s[^<>]{0,500})?>([^<]{0,2000})</")
_PART = re.compile(r"name=\"([^\"]{1,200})\"[^\r\n]*\r?\n(?:[^\r\n]+\r?\n){0,10}\r?\n(.*?)\r?\n--", re.S)


class LoginHeld(Exception):
    """A login attempt that is not sent; the text says why and what would allow it."""


@dataclass(frozen=True)
class Attempt:
    """One credential a request asks the server to check. ``account`` is "" when the request names none (a second step)."""

    kind: str                   # form | basic
    account: str
    secret: str
    names: tuple = ("", ())     # the fields they were read from: account, secrets

    def shown(self) -> str:
        """The account as a report may name it."""
        name, at, domain = self.account.partition("@")
        return f"{name[:2]}***{at}{domain[:60]}" if name else "the unnamed account"


# ── reading a request ────────────────────────────────────────────────────────

def _plain(name: str) -> str:
    """``user[password]``, ``login.userPassword`` and ``password[$ne]`` as the last word that names the field."""
    name = re.sub(r"\[\$[^\]]*\]|\.\$\w+", "", str(name)[:300])
    parts = [p for p in re.split(r"[\[\].$:/]+", name) if p and not p.isdigit()]
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", parts[-1] if parts else "").lower().replace("-", "_").replace(" ", "_")


def _leaves(node, name: str = "", depth: int = 0) -> Iterable[tuple]:
    """``(field name, value as text)``: a password given as an object (``{"$ne": ""}``) is one value."""
    if isinstance(node, dict) and depth < 12:
        if name and (_PASSWORD.search(_plain(name)) or _OTP.search(_plain(name))) and (not node or any(str(k).startswith("$") for k in node)):
            yield name, json.dumps(node, sort_keys=True)
            return
        for k, v in node.items():
            yield from _leaves(v, str(k), depth + 1)
    elif isinstance(node, list) and node and depth < 12:
        for v in node[:50]:
            yield from _leaves(v, name, depth + 1)
    else:
        yield name, node if isinstance(node, str) else json.dumps(node)


def _bodies(req) -> list:
    """Groups of ``(name, value)``, each group one operation, with the words that say what the operation is."""
    body, kind = req.body[:MAX_TEXT], req.content_type
    if not body:
        return []
    head = body.lstrip()[:1]
    if head in ("{", "["):
        try:
            doc = json.loads(body)
        except (ValueError, RecursionError):
            return [("", [(k, v.strip('"')) for k, v in _PAIR_JSON.findall(body)])]
        out = []
        for item in (doc[:100] if isinstance(doc, list) else [doc]):
            try:
                pairs = list(_leaves(item))
            except RecursionError:
                continue
            query = item.get("query") if isinstance(item, dict) else None
            if isinstance(query, str) and "{" in query:
                out += _graphql(query, [p for p in pairs if p[1] != query])
            else:
                out.append(("", pairs))
        return out
    if kind.startswith("multipart/"):
        return [("", _PART.findall(body))]
    if kind == "application/graphql":
        return _graphql(body, [])
    if head == "<":
        return [("", _PAIR_XML.findall(body))]
    return [("", _form(body))]


def _form(text: str) -> list:
    try:
        return parse_qsl(text, keep_blank_values=True, max_num_fields=1000)
    except ValueError:
        return []


def _graphql(query: str, variables: list) -> list:
    """One group per password argument: aliases put many logins into one request."""
    words = " ".join(re.findall(r"[{}]\s*(?:\w+\s*:\s*)?(\w+)\s*\(", query[:MAX_TEXT])[:50])
    groups, now = [], []
    for name, value in _PAIR_GQL.findall(query[:MAX_TEXT]):
        if value.startswith("$"):                           # filled from the variables
            continue
        if any(n == name for n, _ in now):
            groups.append((words, now))
            now = []
        now.append((name, value.strip('"')))
    return [*groups, (words, now), (words, variables)]


def attempts_in(req, like: Optional[tuple] = None) -> list:
    """The :class:`Attempt` objects in ``req`` (usually none or one). ``like``: the fields that hold the credentials at this
    path (``Attempt.names``); others that merely sound like it are then additions of a check."""
    out = []
    scheme, _, rest = req.header("authorization").strip().partition(" ")
    if scheme.lower() == "basic" and rest:
        try:
            user, _, secret = base64.b64decode(rest.strip(), validate=False).decode("utf-8", "replace").partition(":")
            out.append(Attempt("basic", user, secret))
        except (binascii.Error, ValueError):
            pass
    u = urlsplit(req.url)
    login = like is not None or bool(_LOGIN_PATH.search(u.path))
    groups = [(w, p) for w, p in (_bodies(req) if req.body else []) if login or len(p) <= MAX_FIELDS or _LOGIN_PATH.search(w)]
    if login and u.query and _LOOK.search(u.query):
        groups.append(("", _form(u.query)))
    for words, pairs in groups:
        found = _credentials(f"{u.path} {' '.join(words.split())}", pairs, like)
        if found:
            out.append(found)
    return out


def _credentials(where: str, pairs, like: Optional[tuple] = None) -> Optional[Attempt]:
    """``where``: path and GraphQL operations."""
    fields = [(_plain(k), str(v)) for k, v in pairs[:2000]]
    names = {k for k, _ in fields}
    if like and names & set(like[1]):
        account = "\0".join(v for k, v in fields if k == like[0]) if like[0] else ""
        return Attempt("form", account.strip().lower()[:500], "\0".join(v for k, v in fields if k in like[1]), like)
    old = [k for k, v in fields if _OLD_PASSWORD.search(k) and _PASSWORD.search(k)]
    path, _, operation = where.partition(" ")
    signup = any(_SIGNUP.search(re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "-", part)) for part in (path, *operation.split()))
    signup = signup or any(_PASSWORD.search(k) and _NOT_PASSWORD.search(k) for k in names) and not _LOGIN_PATH.search(where)
    secrets = old if signup else old or [k for k in names if _PASSWORD.search(k) and not _NOT_PASSWORD.search(k)]
    oauth = "grant_type" in names or "redirect_uri" in names or "client_id" in names
    secrets = set(secrets) | {k for k in names if _OTP.search(k) or not oauth and _OTP_ON_PATH.search(k) and _OTP_PATH.search(where)}
    if not secrets:
        return None
    who = next((k for rx in _ACCOUNTS for k, _ in fields if rx.search(k)), "")
    return _credentials(where, pairs, (who, tuple(sorted(secrets))))


# ── reading an answer ────────────────────────────────────────────────────────

def _flat(doc) -> Iterable[tuple]:
    todo = [(doc, 0)]
    while todo:
        node, depth = todo.pop()
        if isinstance(node, dict):
            for k, v in list(node.items())[:200]:
                yield _plain(k), v
                if depth < 3:
                    todo.append((v, depth + 1))
        elif isinstance(node, list) and depth < 3:
            todo += [(v, depth + 1) for v in node[:20]]


def verdict(req, resp) -> str:
    """What an answer says about the credentials of ``req`` (not Basic): ``accepted``, ``refused``, ``locked``, ``none``
    (the server did not look at them) or ``unclear``."""
    if resp.blocked:
        return "none"
    if not resp.ok:
        return "none" if re.match(r"DNS|gaierror|ConnectionRefused|wrong scheme", resp.error) else "unclear"
    if resp.status in (423, 429):
        return "locked"
    if resp.status in (405, 413, 414, 415, 431, 501):
        return "none"
    body = resp.body[:MAX_TEXT]
    text = re.sub(r"<[^<>]{0,2000}>", " ", _SCRIPT.sub(" ", body)) if resp.is_html else body
    cookie = any(_SESSION_COOKIE.search(c.partition("=")[0]) and c.partition("=")[2].partition(";")[0].strip("\"' ") for c in resp.header_all("set-cookie"))
    if resp.status < 300 and resp.is_json:
        try:
            pairs = list(_flat(json.loads(resp.body)))
        except (ValueError, RecursionError):
            pairs = []
        refused = any(k in _YES | {"status", "result"} and (v is False or isinstance(v, str) and _NO.match(v.strip())) or k in ("error", "errors", "error_code") and v
                      for k, v in pairs)
        if not refused and any(k in _TOKEN_KEYS and isinstance(v, str) and len(v) >= 8 or k in _YES and (v is True or v in ("true", "ok", "success"))
                               or _MFA.search(k) and v for k, v in pairs):
            return "accepted"
        if _LOCKED.search(text):
            return "locked"
        return "refused" if refused or _REFUSED.search(text) else "accepted" if cookie else "unclear"
    if 300 <= resp.status < 400:
        try:
            to = urlsplit(urljoin(req.url, resp.header("location")[:4000]))
        except ValueError:
            return "unclear"
        here = urlsplit(req.url)
        if re.search(r"lock|too-?_?many", to.path + "?" + to.query, re.I):
            return "locked"
        if to.path.rstrip("/") == here.path.rstrip("/") or _BAD_LOCATION.search(to.path + "?" + to.query) \
                or re.search(r"log-?_?in|sign-?_?in", to.path, re.I):
            return "refused"
        return "accepted" if cookie or to.path not in ("", "/") else "unclear"
    if resp.status == 204:
        return "accepted"
    if resp.status >= 500:
        return "unclear"
    if _LOCKED.search(text):
        return "locked"
    if resp.status == 404:
        return "refused" if _REFUSED.search(text) else "none"
    if resp.status >= 400:
        return "refused"
    if _PASSWORD_INPUT.search(body) or _REFUSED.search(text):
        return "refused"
    return "accepted" if cookie else "unclear"


# ── the guard ────────────────────────────────────────────────────────────────

@lru_cache(maxsize=4096)
def _site(host: str) -> str:
    from .graph import site_of                  # imports the client's module
    try:
        return site_of(host)
    except ValueError:
        return host


def _digest(*parts: str) -> bytes:
    return hashlib.blake2b("\0".join(parts).encode("utf-8", "surrogatepass"), key=_KEY, digest_size=16).digest()


@dataclass
class _Account:
    shown: str
    site: str
    basic: bool = False
    failed: int = 0
    flying: int = 0
    own: int = 0
    unsent: int = 0
    good: Optional[bytes] = None                # the password that was accepted
    answered: bool = False                      # Basic only: something other than 401 came back
    closed: str = ""


@dataclass
class _Ticket:
    rows: list = field(default_factory=list)    # per request: [(Attempt, digest, _Account)]
    own: bool = False


class LoginGuard:
    """One per client. Thread-safe. ``attempts`` and ``fuzz`` are the operator's to set, never a check's."""

    def __init__(self, attempts: int = ATTEMPTS, fuzz: bool = False):
        if not 1 <= attempts <= 100:
            raise ValueError("login attempts must be 1 to 100")
        self.attempts, self.fuzz = attempts, fuzz
        self._cv = threading.Condition()
        self._accounts: dict = {}               # (site, kind, digest of the account) -> _Account
        self._sites: dict = {}                  # site -> refused logins, all accounts
        self._known: set = set()                # digests of (site, account, secret) the requests came with
        self._ends: dict = {}                   # (site, path) that has such credentials -> the fields that hold them
        self._guesses: dict = {}                # "POST https://host/login" -> changed logins not sent
        self._challenged: set = set()           # URLs that asked for Basic: an answer there proves the password

    def claim(self, reqs, stop, own: bool = False) -> Optional[_Ticket]:
        """Ask for the requests of one send (several: a race). None when none is a login. Raises :class:`LoginHeld`;
        waits while attempts for the same account are undecided and the limit could be passed."""
        found = [(req, attempts_in(req, self._ends.get(self._end(req)))) for req in reqs]
        if not any(a for _, a in found):
            return None
        ticket, want = _Ticket(own=own), {}
        with self._cv:
            for req, attempts in found:
                row = []
                for a in attempts:
                    acc, mark = self._account(req, a), _digest(a.secret)
                    self._check(req, a, acc, own)
                    row.append((a, mark, acc))
                    if not own and mark != acc.good:
                        want.setdefault(id(acc), [acc, 0])[1] += 1
                ticket.rows.append(row)
            while True:
                flying = False
                for acc, n in want.values():
                    limit = MAX_PER_HOST_FUZZ if self.fuzz else MAX_PER_HOST
                    if acc.closed or acc.failed + n > self.attempts or self._sites.get(acc.site, 0) + n > limit:
                        acc.unsent += n
                        raise LoginHeld(f"login guard: {acc.closed or self._why(acc, n)}")
                    flying = flying or acc.flying > 0 and acc.failed + acc.flying + n > self.attempts and not acc.answered
                if not flying:
                    break
                if stop.is_set():
                    from .http import StopScan
                    raise StopScan("stopped")
                self._cv.wait(0.25)
            for row in ticket.rows:
                for _, _, acc in row:
                    acc.flying += 1
                    acc.own += own
        return ticket

    @staticmethod
    def _end(req) -> tuple:
        u = urlsplit(req.url)
        return _site((u.hostname or "").lower()), u.path

    def _account(self, req, a: Attempt) -> _Account:
        host = (urlsplit(req.url).hostname or "").lower()
        site = host if a.kind == "basic" else _site(host)
        key = (site, a.kind, _digest(a.account))
        if key not in self._accounts:
            self._accounts[key] = _Account(a.shown(), site, a.kind == "basic")
        return self._accounts[key]

    def _check(self, req, a: Attempt, acc: _Account, own: bool) -> None:
        if own:
            if acc.closed or acc.own >= MAX_OWN:
                raise LoginHeld(f"login guard: {acc.closed or f'the login recipe was sent {MAX_OWN} times in this run'}")
        if a.kind == "basic":
            return
        u, end = urlsplit(req.url), self._end(req)
        pair = _digest(acc.site, a.account, a.secret)
        if pair not in self._known and end in self._ends and not own and not self.fuzz:
            where = f"{req.method} {u.scheme}://{u.netloc}{u.path}"
            self._guesses[where] = self._guesses.get(where, 0) + 1
            raise LoginHeld("login guard: this would try a changed password, code or account name at a login")
        if not self.fuzz or end not in self._ends or own:
            self._known.add(pair)
        self._ends.setdefault(end, a.names)

    def _why(self, acc: _Account, n: int) -> str:
        if n > self.attempts:
            return f"{n} unproven logins for one account at once; the limit is {self.attempts}"
        if acc.failed >= self.attempts:
            return f"{acc.failed} logins for {acc.shown} were refused; no more, so that the account is not locked"
        return f"too many refused logins on {acc.site}" if acc.failed + n <= self.attempts else "the login limit would be passed"

    def settle(self, ticket: _Ticket, reqs, resps) -> None:
        """The answers to ``reqs``, in the order given to :meth:`claim`."""
        with self._cv:
            for row, req, resp in zip(ticket.rows, reqs, resps):
                for a, mark, acc in row:
                    acc.flying -= 1
                    if a.kind == "basic":
                        self._basic(req, resp, mark, acc)
                        continue
                    said = verdict(req, resp)
                    if said == "locked" and not (mark == acc.good and resp.status < 400):
                        acc.closed = acc.closed or (f"{acc.site} answered a login for {acc.shown} with status {resp.status} and says that it is"
                                                    " locked or has too many attempts; no more logins for this account")
                    if said == "accepted" and acc.good in (None, mark):
                        acc.good = mark
                    elif said != "none" and mark != acc.good and not (ticket.own and said in ("unclear", "accepted")):
                        acc.failed += 1
                        self._sites[acc.site] = self._sites.get(acc.site, 0) + 1
            self._cv.notify_all()

    def _basic(self, req, resp, mark: bytes, acc: _Account) -> None:
        if not resp.ok:
            return
        url = req.url.partition("?")[0]
        if resp.status != 401:
            acc.answered = True
            if url in self._challenged and resp.status < 400:
                acc.good = acc.good or mark
        elif mark != acc.good and self._asks_basic(resp):
            acc.failed += 1
            self._challenged.add(url)

    @staticmethod
    def _asks_basic(resp) -> bool:
        """A 401 that asks only for a Bearer token did not look at the Basic password."""
        asked = " ".join(resp.header_all("www-authenticate")).lower()
        return not asked or "basic" in asked

    def saw(self, req, resp) -> None:
        """Any other answer: a 401 to a request without credentials makes the page one that proves them."""
        if resp.status == 401 and len(self._challenged) < 5000 and self._asks_basic(resp):
            with self._cv:
                self._challenged.add(req.url.partition("?")[0])

    def notes(self) -> list:
        """What was not tested because of the guard."""
        with self._cv:
            out = [f"login of {a.shown} on {a.site}: " + (a.closed or f"{a.failed} refused, stopped there so that the account is not locked (limit {self.attempts})")
                   + (f"; {a.unsent} request(s) with this login not sent" if a.unsent else "")
                   for a in self._accounts.values() if a.closed or a.unsent]
            out += [f"{where}: {n} request(s) that would have tried another password, code or account name were not sent"
                    " (on the command line --fuzz-login allows it, --login-attempts sets the limit per account)" for where, n in self._guesses.items()]
        return out
