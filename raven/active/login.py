"""Keep the operator's OWN test session alive during a scan.

The operator writes a small recipe (JSON) that logs in to their own test account::

    {
      "steps": [
        {"url": "https://app.example.com/login",
         "extract": {"csrf": {"input": "csrf_token"}}},
        {"method": "POST", "url": "https://app.example.com/login",
         "form": {"user": "${env:RAVEN_USER}", "password": "${env:RAVEN_PASSWORD}", "csrf_token": "${csrf}"},
         "expect": 302}
      ],
      "session": {"cookies": ["sid"]},
      "check": {"url": "https://app.example.com/api/me", "status": 200, "json": "user.id"},
      "max_logins": 3
    }

``steps`` (1 to 10)
    ``method`` GET, POST, PUT or PATCH (POST when there is a body), ``url``, ``headers``, and ``form``
    (name to text) or ``json``. ``expect`` is a status or a list of them; without it any status below
    400 is fine. Redirects are not followed: write the next page as a step. Cookies are carried from
    step to step, each only to the host (or ``Domain``) that set it.
``${env:NAME}`` and ``${name}``
    An environment variable, read when the login runs, or a value taken from an earlier answer.
    Allowed in form and JSON values, in headers and (not ``env``) in the path and query of a URL, never
    in its host. A password must come from the environment: written out it is refused. Values are
    inserted once and never expanded again.
``extract`` (name to one of)
    ``{"input": NAME}`` form field, ``{"meta": NAME}`` meta tag, ``{"json": "data.token"}``,
    ``{"regex": "one (group)"}``, ``{"cookie": NAME}``, ``{"header": NAME}``. ``header`` may have a
    ``regex`` as well: ``{"header": "Location", "regex": "code=([^&]+)"}`` (percent-decoded).
``session``
    ``cookies``: names to send afterwards. ``headers``: ``{"Authorization": "Bearer ${token}"}``.
``check``
    ``url`` plus any of ``status`` (default: any 2xx), ``text`` (must be there), ``absent`` (must not),
    ``json`` (a value that is not empty, false or null) with ``equals``, and ``headers``. It must fail
    for an anonymous visitor: that is tried first. ``dead`` says what makes a normal answer suspicious:
    ``{"status": [401], "redirect": ["/login"], "form": true}`` (the defaults; ``redirect`` defaults to
    the paths of the steps, ``form`` is a password field in the page).

``LoginSession.attach`` logs in and hooks into the client. After ``SUSPECTS`` suspicious answers to
requests that carried the exact current session, one thread asks the check URL once. Alive: the
threshold doubles (up to ``MAX_SUSPECTS``), so a target that refuses many pages costs little. Dead:
that thread logs in again while the others wait, and reads that met the dead session are sent again.
Requests without the session or with a changed token never count.

Limits: at most ``max_logins`` logins per run (default 3, never more than 10), and none after the
first one that fails: the scan then stops, because its results would be those of an anonymous
visitor. One password in one step: this is no guessing tool. A CAPTCHA or a second factor ends the
login with that reason. Cookies or tokens the target replaces during the scan are not followed.
Answers below the threshold reach the checks as they came. Requests, all in the normal budget, rate
and scope: at most 1 + steps + 2 for the first login and for each renewal.

Other test accounts
-------------------
``Identity`` is a second account's header dict that can also hold cookies with their domain and path, and a
login of its own. ``open_identities`` fills ``Session.identities`` from login recipes (same format; give each
account its own environment variables) and from files the operator exported after signing in by hand: a browser
state (``{"cookies": [...], "origins": [...]}``, as Playwright writes it) or a HAR. Only what belongs to a host the
operator named is kept. An imported session cannot be renewed: when it ends, that is said.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Optional
from urllib.parse import quote, urlencode, urljoin, urlsplit

from ..reqlab.variables import Extractor, extract
from ..scope import canonical_url
from ..security.redaction import redact, register_secret
from .http import Client, Req, Resp, StopScan, is_credential

MAX_RECIPE = 65_536
MAX_STEPS, MAX_ITEMS, MAX_SESSION = 10, 50, 10
MAX_VALUE = 8192                # one environment or extracted value
MAX_LOGINS = 10
SUSPECTS, MAX_SUSPECTS = 3, 64
_SCANNED = 300_000              # characters of a page searched for forms and walls

_HOLE = re.compile(r"\$\{(env:)?([A-Za-z_][A-Za-z0-9_]{0,63})\}")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,100}")
_ORIGIN = re.compile(r"(?i)https?://[^/?#$\s{}@\\]+(?=[/?#]|$)")
_BAD = re.compile("[\x00-\x08\x0a-\x1f\x7f]")
_PASSWORD = re.compile(r"passw|passphrase|pwd|^pw$|^pass$", re.I)
_SECRET = re.compile(_PASSWORD.pattern + "|secret|api[_-]?key", re.I)
_OWN = frozenset({"host", "content-length", "transfer-encoding", "connection", "proxy-authorization"})
_INPUT = re.compile(r"<input\b[^<>]{0,2000}", re.I)
_PASSWORD_INPUT = re.compile(r"\btype\s{0,3}=\s{0,3}[\"']?password\b", re.I)
_CODE_INPUT = re.compile(
    r"one-time-code|\bname\s{0,3}=\s{0,3}[\"']?(?:[\w-]{0,20}[_-])?(?:otp|totp|mfa|2fa|two_?factor|"
    r"one_?time|verification_?code)", re.I)
_CAPTCHA = re.compile(r"g-recaptcha|recaptcha/(?:api|enterprise)|h-captcha|hcaptcha\.com/1/api|cf-turnstile|cf-chl-|"
                      r"challenges\.cloudflare\.com|arkoselabs|funcaptcha|geetest|name\s{0,3}=\s{0,3}[\"']?captcha", re.I)
_NEED = r"(?:requir|need|challenge|pending|token|ticket|invalid|missing)"
_JSON_CAPTCHA = re.compile(rf"captcha.{{0,12}}{_NEED}|{_NEED}.{{0,12}}captcha", re.I)
_FACTOR = r"(?:mfa|2fa|t?otp|two[_ -]?factor|second[_ -]?factor|multi[_ -]?factor)"
_JSON_MFA = re.compile(rf"{_FACTOR}.{{0,20}}{_NEED}|{_NEED}[_ -]{{0,2}}{_FACTOR}", re.I)
_MFA_PATH = re.compile(r"[/_-](?:mfa|2fa|t?otp|two[_-]?factor|multi[_-]?factor|verify[_-](?:code|otp|login))(?:[/_?.-]|$)", re.I)


class LoginError(ValueError):
    """The recipe is not usable or the login failed. The text never holds a secret."""


# ── the recipe ───────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Step:
    method: str
    url: str
    headers: tuple = ()
    form: Optional[tuple] = None
    json: Any = None
    expect: tuple = ()
    extract: tuple = ()             # raven.reqlab.variables.Extractor

    @property
    def label(self) -> str:
        return f"{self.method} {urlsplit(self.url).path or '/'}"


@dataclass(frozen=True)
class Check:
    url: str
    headers: tuple = ()
    status: tuple = ()
    text: str = ""
    absent: str = ""
    json: Optional[Extractor] = None
    equals: Optional[str] = None
    dead_status: tuple = (401,)
    dead_redirect: tuple = ()
    dead_form: bool = True


@dataclass(frozen=True)
class Recipe:
    steps: tuple
    check: Check
    cookies: tuple = ()
    headers: tuple = ()
    max_logins: int = 3
    env: tuple = ()                 # names of the environment variables it reads


def _object(value, what: str, allowed=None, limit: int = MAX_ITEMS) -> dict:
    if not isinstance(value, dict) or len(value) > limit:
        raise LoginError(f"{what} must be an object with at most {limit} entries")
    extra = sorted(str(k)[:40] for k in value if allowed is not None and k not in allowed)
    if extra:
        raise LoginError(f"{what}: unknown key " + ", ".join(extra[:5]))
    return value


def _text(value, what: str, limit: int = MAX_VALUE, empty: bool = False) -> str:
    if not isinstance(value, str) or len(value) > limit or not (value or empty):
        raise LoginError(f"{what} must be text of 1 to {limit} characters")
    return value


def _statuses(value, what: str) -> tuple:
    items = value if isinstance(value, list) else [value]
    if not 1 <= len(items) <= 20 or not all(type(s) is int and 200 <= s <= 599 for s in items):
        raise LoginError(f"{what} must be a status from 200 to 599 or a list of them")
    return tuple(items)


def _holes(text: str, what: str, known: set) -> list:
    """Names of the environment variables in ``text``, after checking every placeholder."""
    if "${" in _HOLE.sub("", text):
        raise LoginError(f"{what}: a placeholder is ${{env:NAME}} or ${{name}}")
    env = []
    for prefix, name in _HOLE.findall(text):
        if prefix:
            env.append(name)
        elif name not in known:
            raise LoginError(f"{what}: ${{{name}}} is not extracted by an earlier step")
    return env


def _url(value, what: str, known: set = frozenset()) -> str:
    url = _text(value, what)
    if not _ORIGIN.match(url):
        raise LoginError(f"{what} must start with http(s):// and a fixed host")
    if _holes(url, what, known):
        raise LoginError(f"{what}: no environment variable in a URL, URLs end up in logs")
    try:
        canonical_url(_HOLE.sub("x", url))
    except (ValueError, UnicodeError) as exc:
        raise LoginError(f"{what}: {exc}") from None
    return url


def _headers(value, what: str, known: set, env: list) -> tuple:
    for name, text in _object(value, what, limit=20).items():
        if not _TOKEN.fullmatch(name) or name.lower() in _OWN:
            raise LoginError(f"{what}: a header name is not allowed")
        found = _holes(_text(text, f"{what}: {name}"), f"{what}: {name}", known)
        if _BAD.search(text):
            raise LoginError(f"{what}: {name} has a control character")
        if name.lower() == "authorization" and not _HOLE.search(text):
            raise LoginError(f"{what}: keep the value of {name} in an environment variable: ${{env:NAME}}")
        env += found
    return tuple(value.items())


def _leaves(value, what: str, name: str = "", depth: int = 0):
    """``(field name, text)`` of every string in a JSON body."""
    if depth > 10:
        raise LoginError(f"{what} is nested too deeply")
    if isinstance(value, dict):
        for k, v in value.items():
            if "${" in k:
                raise LoginError(f"{what}: no placeholder in a field name")
            yield from _leaves(v, what, k, depth + 1)
    elif isinstance(value, list):
        for v in value:
            yield from _leaves(v, what, name, depth + 1)
    else:
        yield name, value


def _extractor(name: str, spec, what: str) -> Extractor:
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise LoginError(f"{what}: a name is made of letters, digits and _")
    spec = dict(_object(spec, f"{what} {name}", {"input", "meta", "json", "regex", "cookie", "header"}))
    regex = spec.pop("regex", None) if "header" in spec else None
    if len(spec) != 1:
        raise LoginError(f"{what} {name}: give one of input, meta, json, regex, cookie, header")
    (kind, where), = spec.items()
    _text(where, f"{what} {name}", 1000)
    pattern = regex if regex is not None else where if kind == "regex" else None
    if pattern is not None:
        try:
            groups = re.compile(_text(pattern, f"{what} {name}", 1000)).groups
        except (re.error, RecursionError, OverflowError):
            groups = 0
        if groups != 1:
            raise LoginError(f"{what} {name}: a regex needs exactly one group")
    steps = (f"regex:{regex}",) if regex is not None else ()
    if steps and where.lower() == "location":
        steps += ("url-decode",)
    source = {"input": "html-input", "meta": "html-meta", "json": "body-json", "regex": "body-regex"}.get(kind, kind)
    out = Extractor(name, source, _json_path(where) if kind == "json" else where, transforms=steps)
    if out.problems():
        raise LoginError(f"{what} {name}: {out.problems()[0]}")
    return out


def _json_path(path: str) -> str:
    return path if path.startswith(("$", "/", "#")) else "$." + path


def _step(raw, n: int, known: set, env: list, passwords: dict) -> Step:
    what = f"step {n}"
    _object(raw, what, {"method", "url", "headers", "form", "json", "expect", "extract"})
    if "form" in raw and "json" in raw:
        raise LoginError(f"{what}: form or json, not both")
    method = raw.get("method", "POST" if "form" in raw or "json" in raw else "GET")
    if method not in ("GET", "POST", "PUT", "PATCH"):
        raise LoginError(f"{what}: method must be GET, POST, PUT or PATCH")
    if method == "GET" and ("form" in raw or "json" in raw):
        raise LoginError(f"{what}: a GET has no body")
    url = _url(raw.get("url"), f"{what}: url", known)
    headers = _headers(raw.get("headers", {}), f"{what}: headers", known, env)
    form = None
    if "form" in raw:
        form = tuple((k, _text(v, f"{what}: form field {k[:40]}", empty=True))
                     for k, v in _object(raw["form"], f"{what}: form").items())
    for name, value in _leaves(raw.get("json") if form is None else dict(form), f"{what}: body"):
        used = _holes(value, f"{what}: {name[:40]}", known) if isinstance(value, str) else []
        env += used
        if _SECRET.search(name) and value not in ("", None, True, False):
            if not isinstance(value, str) or not _HOLE.search(value):
                raise LoginError(f"{what}: keep the value of {name[:40]} in an environment variable: ${{env:NAME}}")
            if _PASSWORD.search(name):
                passwords.setdefault(n, set()).update(used)
    extractors = tuple(_extractor(k, v, f"{what}: extract") for k, v in
                       _object(raw.get("extract", {}), f"{what}: extract", limit=10).items())
    known |= {e.name for e in extractors}
    return Step(method, url, headers, form, raw.get("json"), _statuses(raw["expect"], f"{what}: expect") if "expect" in raw else (),
                extractors)


def _check(raw, steps: tuple) -> Check:
    _object(raw, "check", {"url", "headers", "status", "text", "absent", "json", "equals", "dead"})
    dead = _object(raw.get("dead", {}), "check: dead", {"status", "redirect", "form"})
    none: list = []
    headers = _headers(raw.get("headers", {}), "check: headers", set(), none)
    if none or any(is_credential(k) for k, _ in headers):
        raise LoginError("check: credentials belong in session, not in the headers of the check")
    if "${" in _url(raw.get("url"), "check: url"):
        raise LoginError("check: url takes no placeholder")
    redirect = dead.get("redirect")
    if redirect is None:
        redirect = [p for p in dict.fromkeys(urlsplit(s.url).path for s in steps if "${" not in s.url) if p.strip("/")]
    elif not isinstance(redirect, list) or len(redirect) > 20:
        raise LoginError("check: dead.redirect must be a list of at most 20 paths or URLs")
    for item in redirect:
        if not _text(item, "check: dead.redirect").startswith(("/", "http://", "https://")) or item == "/":
            raise LoginError("check: dead.redirect takes paths like /login or whole URLs")
    form = dead.get("form", True)
    if not isinstance(form, bool):
        raise LoginError("check: dead.form must be true or false")
    equals = raw.get("equals")
    if equals is not None and ("json" not in raw or isinstance(equals, (dict, list))):
        raise LoginError("check: equals needs json and a plain value")
    return Check(
        _url(raw["url"], "check: url"), headers, _statuses(raw["status"], "check: status") if "status" in raw else (),
        *(_text(raw[k], f"check: {k}", 1000) if k in raw else "" for k in ("text", "absent")),
        json=_extractor("value", {"json": raw["json"]}, "check") if "json" in raw else None,
        equals=None if equals is None else equals if isinstance(equals, str) else json.dumps(equals),
        dead_status=_statuses(dead["status"], "check: dead.status") if "status" in dead else (401,),
        dead_redirect=tuple(redirect), dead_form=form)


def _unique(pairs) -> dict:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise LoginError("the recipe names a key twice")
    return out


def parse_recipe(source) -> Recipe:
    """Validate a recipe given as JSON text or as the decoded object."""
    try:
        text = source if isinstance(source, str) else json.dumps(source)
        if len(text) > MAX_RECIPE:
            raise LoginError(f"the recipe is larger than {MAX_RECIPE} characters")
        raw = json.loads(text, object_pairs_hook=_unique)
    except LoginError:
        raise
    except (TypeError, ValueError, RecursionError):
        raise LoginError("the recipe is not valid JSON") from None
    _object(raw, "the recipe", {"steps", "session", "check", "max_logins"})
    steps, known, env, passwords = raw.get("steps"), set(), [], {}
    if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_STEPS:
        raise LoginError(f"steps must be a list of 1 to {MAX_STEPS} requests")
    steps = tuple(_step(s, n, known, env, passwords) for n, s in enumerate(steps, 1))
    if len(passwords) > 1 or any(len(names) > 1 for names in passwords.values()):
        raise LoginError("only one step may send a password, and only one password")
    session = _object(raw.get("session"), "session", {"cookies", "headers"})
    cookies = session.get("cookies", [])
    if not isinstance(cookies, list) or len(cookies) > MAX_SESSION or not all(
            isinstance(c, str) and _TOKEN.fullmatch(c) for c in cookies):
        raise LoginError(f"session: cookies must be a list of at most {MAX_SESSION} names")
    headers = _headers(session.get("headers", {}), "session: headers", known, env)
    if not cookies and not headers or len(headers) > MAX_SESSION:
        raise LoginError(f"session: name the cookies or headers to send afterwards (at most {MAX_SESSION})")
    for name, _ in headers:
        # Only such names are kept to the hosts the operator named and masked in reports.
        if name.lower() == "cookie" or not is_credential(name):
            raise LoginError(f"session: {name} is not a header that holds a session or key"
                             " (use cookies for cookies; other headers belong on the command line)")
    limit = raw.get("max_logins", 3)
    if type(limit) is not int or not 1 <= limit <= MAX_LOGINS:
        raise LoginError(f"max_logins must be 1 to {MAX_LOGINS}")
    return Recipe(steps, _check(raw.get("check"), steps), tuple(dict.fromkeys(cookies)), headers, limit, tuple(dict.fromkeys(env)))


def load_recipe(path) -> Recipe:
    with Path(path).expanduser().open("rb") as f:
        data = f.read(MAX_RECIPE * 4 + 1)
    try:
        return parse_recipe(data.decode("utf-8-sig"))
    except UnicodeDecodeError:
        raise LoginError("the recipe is not UTF-8 text") from None


# ── one login ────────────────────────────────────────────────────────────────

def _pairs(cookie: str) -> dict:
    return {k.strip(): v.strip() for k, sep, v in (p.partition("=") for p in cookie.split(";")) if sep}


def _join(cookies: Mapping) -> str:
    return "; ".join(f"{k}={v}" for k, v in cookies.items())


class _Jar:
    """Cookies, each for the host or ``Domain`` that set it. A login ignores their paths (the operator names the
    cookies it needs); ``strict`` also honours ``Path``, ``Secure`` and the expiry, as a browser does."""

    def __init__(self):
        self._kept: dict = {}               # (name, domain, host only, path) -> (value, secure, expires or None)

    def store(self, url: str, resp: Resp) -> None:
        u = urlsplit(url)
        host = (u.hostname or "").lower()
        for line in resp.header_all("set-cookie")[:100]:
            first, *rest = line[:MAX_VALUE].split(";")
            name, sep, value = first.partition("=")
            attrs = {k.strip().lower(): v.strip() for k, _, v in (a.partition("=") for a in rest)}
            domain = attrs.get("domain", "").lstrip(".").lower()
            name, value = name.strip(), value.strip()
            if not sep or domain and domain != host and not (host.endswith("." + domain) and "." in domain):
                continue
            path = attrs.get("path", "")
            path = path if path.startswith("/") else u.path.rpartition("/")[0] or "/"
            if self._ended(attrs) or not value:
                self._kept.pop((name, domain or host, not domain, path), None)
            else:
                self.add(name, value, domain or host, not domain, path, "secure" in attrs)

    def add(self, name: str, value: str, domain: str, host_only: bool, path: str = "/", secure: bool = False,
            expires: Optional[float] = None) -> bool:
        key = (name, domain, host_only, path)
        if not _TOKEN.fullmatch(name) or _BAD.search(value) or ";" in value or len(value) > MAX_VALUE \
                or key not in self._kept and len(self._kept) >= 200:
            return False
        self._kept.pop(key, None)            # the newest one last: it wins where paths are ignored
        self._kept[key] = (value, secure, expires)
        return True

    @staticmethod
    def _ended(attrs: dict) -> bool:
        age = attrs.get("max-age", "")
        if re.fullmatch(r"-?\d{1,18}", age):
            return int(age) <= 0
        try:
            return "expires" in attrs and parsedate_to_datetime(attrs["expires"]).timestamp() < 86_400 * 366
        except (ValueError, TypeError, IndexError, OverflowError):
            return False

    def cookies(self, url: str, strict: bool = False) -> dict:
        u = urlsplit(url)
        host, at = (u.hostname or "").lower(), u.path or "/"
        rows = [(len(path), name, value) for (name, domain, only, path), (value, secure, expires) in self._kept.items()
                if (host == domain or not only and host.endswith("." + domain)) and (not strict or (
                    at == path or at.startswith(path.rstrip("/") + "/")) and (not secure or u.scheme == "https")
                    and (expires is None or expires > time.time()))]
        if strict:
            rows.sort(key=lambda r: r[0])    # the most specific path wins
        return {name: value for _, name, value in rows}

    def values(self) -> list:
        return [v for v, _, _ in self._kept.values()]


def _json_says(resp: Resp, rx) -> bool:
    """A true member or a short text in a JSON answer that matches ``rx``."""
    try:
        todo = [json.loads(resp.body[:_SCANNED])]
    except (ValueError, RecursionError):
        return False
    for _ in range(5000):
        if not todo:
            return False
        node = todo.pop()
        if isinstance(node, dict):
            if any(v and v not in ("false", "0") and rx.search(k[:100]) for k, v in node.items()):
                return True
            todo += node.values()
        elif isinstance(node, list):
            todo += node[:1000]
        elif isinstance(node, str) and len(node) <= 100 and rx.search(node):
            return True
    return False


def _password_form(resp: Resp) -> bool:
    return resp.is_html and any(_PASSWORD_INPUT.search(tag) for tag in _INPUT.findall(resp.body[:_SCANNED]))


def _wall(resp: Resp, sent_secret: bool) -> str:
    """What a person has to do here, or ''. This module never tries to."""
    page = resp.body[:_SCANNED] if resp.is_html else ""
    if _json_says(resp, _JSON_CAPTCHA) if resp.is_json else _CAPTCHA.search(page) and (
            not sent_secret or resp.status >= 400 or _password_form(resp)):
        return "the site asks for a CAPTCHA"
    if sent_secret and (resp.is_json and _json_says(resp, _JSON_MFA) or any(map(_CODE_INPUT.search, _INPUT.findall(page)))
                        or 300 <= resp.status < 400 and _MFA_PATH.search(resp.header("location")[:2000])):
        return "the site asks for a second factor"
    return ""


@dataclass(frozen=True)
class _Session:
    """What one login produced: the headers and, apart, the cookies."""

    headers: tuple = ()
    cookies: dict = field(default_factory=dict)

    def in_(self, req: Req) -> bool:
        """``req`` carries exactly this session, nothing missing and nothing changed."""
        sent = _pairs(req.header("cookie")) if self.cookies else {}
        return all(req.header(k) == v for k, v in self.headers) and all(sent.get(k) == v for k, v in self.cookies.items())


class LoginSession:
    """Runs a recipe and keeps its session alive in ``client``. See the module docstring."""

    def __init__(self, recipe, client: Client, env: Mapping = os.environ, base: Optional[tuple] = None):
        self.recipe = recipe if isinstance(recipe, Recipe) else parse_recipe(recipe)
        self.client, self._env = client, env
        self._base = client.headers if base is None else base       # the operator's other default headers
        self.logins = 0                         # logins started
        self.failed = ""                        # why no further login is tried
        self._past: list = []                   # sessions so far; the last one is current
        self._cv = threading.Condition()
        self._owner: Optional[int] = None       # thread that checks or logs in right now
        self._suspects, self._limit = 0, SUSPECTS
        self._log = lambda text: None

    # -- public -------------------------------------------------------------

    def login(self) -> dict:
        """Log in once and return the headers of the new session. Raises ``LoginError``."""
        self._enter(LoginError)
        try:
            self._login()
            return dict(self._with_session(()))
        finally:
            self._leave()

    def headers(self) -> tuple:
        """Headers of the current session alone, without any default header."""
        return self._with_session(()) if self._past else ()

    @property
    def epoch(self) -> int:
        """Grows with every login: what was learned from an older session (a CSRF token) is void."""
        return len(self._past)

    def alive(self) -> bool:
        """Ask the check URL with the current session (one request)."""
        return bool(self._past) and self._ask(self._past[-1]) is True

    def attach(self, session) -> "LoginSession":
        """Log in if that has not happened yet, then keep ``session`` (its client) logged in."""
        if session.client is not self.client:
            raise LoginError("the login belongs to another client")
        self._log = session.log
        hosts = dict.fromkeys(urlsplit(s.url).hostname for s in self.recipe.steps)
        self._log("login: " + (f"sends {', '.join(self.recipe.env)} to " if self.recipe.env else "uses ") + ", ".join(hosts))
        if not self._past:
            try:
                self.login()
            except StopScan as exc:
                raise LoginError(f"login not finished: {exc}") from None
        self.client.keeper = self
        self.client.headers = self._with_session(self._base)
        return self

    def strip(self, req: Req) -> Req:
        """An imported request without the recorded session this login replaces. A request's own
        header wins over a default one, so a recording would keep sending the old session."""
        names = {k.lower() for k, _ in self.recipe.headers}
        out = []
        for k, v in req.headers:
            if k.lower() == "cookie":
                v = "; ".join(p.strip() for p in v.split(";")
                              if p.strip() and p.partition("=")[0].strip() not in self.recipe.cookies)
            if v and k.lower() not in names:
                out.append((k, v))
        return req.with_(headers=tuple(out))

    # -- called by the client -------------------------------------------------

    def wait(self) -> None:
        """Hold a request back while another thread logs in. Raises ``StopScan`` after a failed login."""
        if self._owner == threading.get_ident():
            return
        with self._cv:
            while self._owner is not None:
                if self.client.stop.is_set():
                    raise StopScan("stopped")
                self._cv.wait(0.25)
            if self.failed:
                raise StopScan(self.failed)

    def fill(self, req: Req) -> Req:
        """Add the session cookies a request with its own ``Cookie`` header lacks."""
        cookies = self._past[-1].cookies if self._past else {}
        own = req.header("cookie")
        if not own or not cookies or not self.client.sends_credentials(req.url):
            return req
        have = _pairs(own)
        lacking = {k: v for k, v in cookies.items() if k not in have}
        return req.with_header("Cookie", f"{own.rstrip('; ')}; {_join(lacking)}") if lacking else req

    def renewed(self, sent: Req, resp: Resp, eager: bool = False) -> bool:
        """Look at one exchange. True when it met a dead session that has been replaced. ``eager``: ask the check
        URL at the first suspicious answer, where one false "denied" would be a wrong result."""
        mine = next((i for i in range(len(self._past) - 1, -1, -1) if self._past[i].in_(sent)), None)
        if mine is None or not self._suspicious(sent, resp):
            return False
        with self._cv:
            if mine < len(self._past) - 1:
                return True
            self._suspects += 1
            if not eager and self._suspects < self._limit and self._owner is None:     # a login that runs now is waited for
                return False
        self._enter(StopScan)
        try:
            if mine < len(self._past) - 1:          # another thread did it in the meantime
                return True
            if not eager and self._suspects < self._limit:
                return False
            self._suspects = 0
            if self._ask(self._past[-1]) is not False:
                self._limit = self._limit if eager else min(self._limit * 2, MAX_SUSPECTS)
                return False
            self._log("the test session has ended: logging in again")
            self._login()
            self._suspects, self._limit = 0, SUSPECTS
            self._log(f"logged in again ({self.logins} of {self.recipe.max_logins} logins used)")
            return True
        except LoginError as exc:
            self.failed = self.failed or str(exc)
            raise StopScan(self.failed) from None
        finally:
            self._leave()

    # -- inside ---------------------------------------------------------------

    def _enter(self, error) -> None:
        with self._cv:
            while self._owner is not None:
                if self.client.stop.is_set():
                    raise StopScan("stopped")
                self._cv.wait(0.25)
            if self.failed:
                raise error(self.failed)
            self._owner = threading.get_ident()

    def _leave(self) -> None:
        with self._cv:
            self._owner = None
            self._cv.notify_all()

    def _with_session(self, base) -> tuple:
        now = self._past[-1]
        names = {k.lower() for k, _ in now.headers}
        out = [(k, v) for k, v in base if k.lower() not in names and not (k.lower() == "cookie" and now.cookies)]
        out += now.headers
        if now.cookies:
            old = next((v for k, v in base if k.lower() == "cookie"), "")
            out.append(("Cookie", _join({**_pairs(old), **now.cookies})))
        return tuple(out)

    def _suspicious(self, sent: Req, resp: Resp) -> bool:
        check = self.recipe.check
        if not resp.ok:
            return False
        if resp.status in check.dead_status:
            return True
        if 300 <= resp.status < 400:
            try:
                target = urljoin(sent.url, resp.header("location")[:MAX_VALUE])
                path = urlsplit(target).path
            except ValueError:
                return False
            return any(target.startswith(d) if "://" in d else f"{path}/".startswith(d.rstrip("/") + "/")
                       for d in check.dead_redirect)
        return check.dead_form and _password_form(resp)

    def _request(self, url: str, method: str = "GET", headers=(), body: str = "", cookies: Mapping = {}) -> Resp:
        """One request of the login or the check: explicit headers, no observer, no renewal."""
        mine = self.client.sends_credentials(url)
        merged = {k.lower(): (k, v) for k, v in self._base if mine or not is_credential(k)}
        merged.update({k.lower(): (k, v) for k, v in headers})
        cookies = {**_pairs(merged.pop("cookie", ("", ""))[1]), **cookies}
        if cookies:
            merged["cookie"] = ("Cookie", _join(cookies))
        return self.client.exchange(Req(url, method, tuple(merged.values()), body), identity=False, observe=False)[1]

    def _ask(self, session: _Session) -> Optional[bool]:
        """True: alive. False: not. None: the check URL gave no usable answer."""
        check = self.recipe.check
        if not self.client.also_bind(check.url):
            raise LoginError("check: url is plain http, but its host was named as https")
        resp = self._request(check.url, headers=(*check.headers, *session.headers), cookies=session.cookies)
        if not resp.ok or resp.status not in check.status and (resp.status == 429 or resp.status >= 500):
            return None
        if resp.status not in check.status if check.status else not 200 <= resp.status < 300:
            return False
        if check.text and check.text not in resp.body or check.absent and check.absent in resp.body:
            return False
        if check.json:
            value = extract([check.json], status=resp.status, headers={}, body=resp.body).values.get("value")
            if value != check.equals if check.equals is not None else value in (None, "", "false", "0", "[]", "{}"):
                return False
        return True

    def _login(self) -> None:
        """Called by the owner thread only. Any failure is final for this run."""
        try:
            if self.logins >= self.recipe.max_logins:
                raise LoginError(f"the test session ended and all {self.logins} logins of this run are used"
                                 " (does the scan request a logout page?)")
            env = self._secrets()
            if not self._past and self._ask(_Session()) is True:
                raise LoginError("check: the URL passes without a login, so it cannot tell whether the session is alive")
            self.logins += 1
            new = self._run(env)
            state = self._ask(new)
            if state is None:
                state = self._ask(new)
            if not state:
                raise LoginError("login failed: " + ("the check URL gives no answer" if state is None else
                                                     "the check URL does not accept the new session"))
            self._past.append(new)
            if self.client.keeper is self:
                self.client.headers = self._with_session(self._base)
        except StopScan:
            raise
        except Exception as exc:
            self.failed = str(exc) if isinstance(exc, LoginError) else f"login failed: {type(exc).__name__}"
            raise LoginError(self.failed) from None

    def _secrets(self) -> dict:
        env = {}
        for name in self.recipe.env:
            value = self._env.get(name)
            if not isinstance(value, str) or not value or len(value) > MAX_VALUE:
                raise LoginError(f"environment variable {name} is " + ("too long" if value else "not set"))
            env[name] = value
            register_secret(value)
        return env

    def _run(self, env: dict) -> _Session:
        jar, values, sent_secret = _Jar(), {}, False

        def put(text: str, encode=lambda v: v) -> str:
            return _HOLE.sub(lambda m: encode(env[m[2]] if m[1] else values[m[2]]), text)

        def put_json(node):
            if isinstance(node, dict):
                return {k: put_json(v) for k, v in node.items()}
            return [put_json(v) for v in node] if isinstance(node, list) else put(node) if isinstance(node, str) else node

        def put_headers(headers, what) -> tuple:
            out = tuple((k, put(v)) for k, v in headers)
            for k, v in out:
                if _BAD.search(v) or not v.isascii():
                    raise LoginError(f"{what}: the value for {k} cannot be sent in a header")
            return out

        for n, step in enumerate(self.recipe.steps, 1):
            what = f"login step {n} ({step.label})"
            headers, body = put_headers(step.headers, what), ""
            if step.form is not None:
                body, kind = urlencode([(k, put(v)) for k, v in step.form]), "application/x-www-form-urlencoded"
            elif step.json is not None:
                body, kind = json.dumps(put_json(step.json)), "application/json"
            if body and not any(k.lower() == "content-type" for k, _ in headers):
                headers += (("Content-Type", kind),)
            sent_secret = sent_secret or "${env:" in repr((step.headers, step.form, step.json))
            url = put(step.url, lambda v: quote(v, safe=""))
            resp = self._request(url, step.method, headers, body, jar.cookies(url))
            if not resp.ok:
                raise LoginError(f"{what} failed: " + redact(resp.error or "no answer")[:200])
            jar.store(url, resp)
            wall = _wall(resp, sent_secret)
            if wall:
                raise LoginError(f"{what}: {wall}, which a recipe cannot answer; log in by hand and pass the session with -H")
            if resp.status not in step.expect if step.expect else resp.status >= 400:
                raise LoginError(f"{what} failed: status {resp.status}")
            found = extract([e for e in step.extract if e.source != "cookie"], status=resp.status,
                            headers=resp.header_pairs or resp.headers, body=resp.body)
            got = {**found.values, **{e.name: jar.cookies(url).get(e.expression, "") for e in step.extract if e.source == "cookie"}}
            for e in step.extract:
                value = got.get(e.name, "")
                if not value or len(value) > MAX_VALUE:
                    raise LoginError(f"{what}: {e.name} was not found in the answer"
                                     + (f" ({found.errors[e.name]})" if e.name in found.errors else ""))
                values[e.name] = value
        cookies = jar.cookies(self.recipe.check.url)
        lacking = [c for c in self.recipe.cookies if c not in cookies]
        if lacking:
            raise LoginError("login failed: the site did not set the cookie " + ", ".join(lacking))
        new = _Session(put_headers(self.recipe.headers, "session"), {c: cookies[c] for c in self.recipe.cookies})
        for value in (*(v for _, v in new.headers), *(v.rpartition(" ")[2] for _, v in new.headers), *new.cookies.values(),
                      *env.values()):               # env last: the list of known secrets is short and drops the oldest
            register_secret(value)
        return new


# ── the operator's other accounts ────────────────────────────────────────────

MAX_EAGER = 20                  # check requests spent on single refusals of one account


class Identity(dict):
    """Headers of one other test account. To every tool it is the plain header dict for the first host the operator
    named; ``headers_for`` is exact for any address, and ``renewed`` repeats the login of an account that has a recipe."""

    def __init__(self, headers: Mapping = {}, *, jar: Optional[_Jar] = None, by_host: Optional[Mapping] = None,
                 csrf: Optional[Mapping] = None, login: Optional[LoginSession] = None, first: str = ""):
        super().__init__(headers)
        self._fixed, self._jar, self._by_host = dict(headers), jar, dict(by_host or {})
        self.csrf = dict(csrf or {})            # anti-CSRF headers seen in its recording: a last resort
        self.login, self.first = login, first
        self.ended = ""                         # why it is not signed in any more
        self._asked = 0
        self._refresh()

    def _refresh(self) -> None:
        super().update(self.headers_for(self.first) if self.first else self._fixed)

    @property
    def epoch(self) -> int:
        return self.login.epoch if self.login else 0

    @property
    def names(self) -> set:
        """Lower-case names of every header it may send."""
        out = {k.lower() for k in self} | {k.lower() for hs in self._by_host.values() for k in hs}
        return out | ({"cookie"} if self._jar else set())

    def headers_for(self, url: str) -> dict:
        merged = {k.lower(): (k, v) for k, v in self._fixed.items()}
        host = (urlsplit(url).hostname or "").lower()
        merged.update({k.lower(): (k, v) for k, v in self._by_host.get(host, {}).items()})
        cookies = {**(self._jar.cookies(url, strict=True) if self._jar else {}), **_pairs(merged.pop("cookie", ("", ""))[1])}
        for k, v in self.login.headers() if self.login else ():
            if k.lower() == "cookie":
                cookies.update(_pairs(v))
            else:
                merged[k.lower()] = (k, v)
        if cookies:
            merged["cookie"] = ("Cookie", _join(cookies))
        return dict(merged.values())

    def send(self, client: Client, req: Req) -> Resp:
        """One read as this account: the client's harmless default headers, this account's own and no other credential."""
        for last in (False, True):
            merged = {k.lower(): (k, v) for k, v in (*client.headers, *req.headers) if not is_credential(k)}
            merged.update({k.lower(): (k, v) for k, v in self.headers_for(req.url).items()})
            sent = req.with_(headers=tuple(merged.values()))
            resp = client.send(sent, identity=False)
            if last or not self.renewed(sent, resp):
                return resp

    def renewed(self, sent: Req, resp: Resp) -> bool:
        """True when ``sent`` met this account's dead session and it has signed in again. A login that fails ends this
        account (``ended``), not the run; a stop or a spent budget still raises ``StopScan``."""
        if self.login is None or self.ended:
            return False
        try:
            eager = self._asked < MAX_EAGER and self.login._suspicious(sent, resp)
            self._asked += eager
            if not self.login.renewed(sent, resp, eager=eager):
                return False
        except StopScan:
            if not self.login.failed:
                raise
            self.ended = self.login.failed
            return False
        self._asked = 0
        self._refresh()
        self._guard()
        return True

    def _guard(self) -> None:
        """Every secret of this account is masked in reports and kept to the hosts the operator named."""
        values = {v for hs in (self._fixed, *self._by_host.values(), dict(self.login.headers()) if self.login else {})
                  for k, v in hs.items() if is_credential(k)}
        values |= {c for v in list(values) for c in _pairs(v).values()} | set(self._jar.values() if self._jar else ())
        if self.login:
            self.login.client.secrets |= {v for v in values if len(v) >= 8}
        for v in values:
            register_secret(v)
        self.secrets = {v for v in values if len(v) >= 8}


def read_state(text: str, wanted: Callable[[str], bool]) -> tuple:
    """``(jar, headers by host, csrf headers, notes)`` from a browser state or a HAR. ``wanted(host)``: the operator
    named it. A cookie for a parent domain is kept when it reaches such a host (asked with a leading dot)."""
    from .csrf_swap import is_token_name
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        raise LoginError("the file is not JSON: export a browser state or a HAR") from None
    jar, by_host, csrf, notes, left = _Jar(), {}, {}, [], 0
    if isinstance(doc, dict) and isinstance(doc.get("cookies"), list):
        for c in doc["cookies"][:5000]:
            if not isinstance(c, dict) or not isinstance(c.get("name"), str) or not isinstance(c.get("value"), str):
                continue
            domain = str(c.get("domain") or "").lower()
            if not wanted(domain):
                left += 1
                continue
            until = c.get("expires", c.get("expirationDate"))
            until = float(until) if isinstance(until, (int, float)) and not isinstance(until, bool) and until > 0 else None
            if until is not None and until <= time.time():
                notes.append(f"cookie {c['name'][:40]} has expired")
                continue
            path = c.get("path") if isinstance(c.get("path"), str) and c["path"].startswith("/") else "/"
            jar.add(c["name"], c["value"], domain.lstrip("."), not domain.startswith("."), path, c.get("secure") is True, until)
        for o in doc.get("origins") or () if isinstance(doc.get("origins"), list) else ():
            if isinstance(o, dict) and wanted((urlsplit(str(o.get("origin"))).hostname or "").lower()):
                names = [str(i.get("name"))[:40] for i in o.get("localStorage") or () if isinstance(i, dict)
                         and re.search(r"token|jwt|auth|session", str(i.get("name")), re.I)]
                if names:
                    notes.append(f"the page keeps {', '.join(names[:3])} in local storage: a state file does not show in which header "
                                 "it is sent. If requests are refused, give a HAR of this account or the header itself")
    elif isinstance(doc, dict) and isinstance(doc.get("log"), dict) and isinstance(doc["log"].get("entries"), list):
        for entry in doc["log"]["entries"][:20_000]:
            try:
                req, url = entry["request"], str(entry["request"]["url"])
                host = (urlsplit(url).hostname or "").lower()
                sent = [(str(h["name"]), str(h["value"])) for h in req.get("headers") or ()]
                got = tuple((str(h["name"]), str(h["value"])) for h in (entry.get("response") or {}).get("headers") or ())
            except (KeyError, TypeError, ValueError, AttributeError):
                continue
            if not wanted(host):
                left += 1
                continue
            for k, v in sent:
                if k.lower() == "cookie":
                    have = jar.cookies(url, strict=True)
                    for name, value in _pairs(v).items():
                        if have.get(name) != value:          # set before the recording began, or by a script
                            jar.add(name, value, host, True, "/", False)
                elif is_token_name(k):
                    csrf[k] = v
                elif is_credential(k) and not k.startswith(":") and not _BAD.search(v):
                    by_host.setdefault(host, {})[k] = v
            jar.store(url, Resp(True, 200, header_pairs=got))
    else:
        raise LoginError("neither a browser state (cookies) nor a HAR (log.entries)")
    if left:
        notes.append(f"{left} entries of hosts you did not name were left out")
    if not jar.values() and not any(by_host.values()):
        raise LoginError("no cookie or session header for a host you named" + ("; " + "; ".join(notes) if notes else "")
                         + " (some browsers leave them out of a HAR: export it with sensitive data)")
    return jar, by_host, csrf, notes


def open_identities(session, recipes: Iterable[tuple] = (), files: Iterable[tuple] = (), urls: Iterable[str] = (),
                    env: Mapping = os.environ) -> None:
    """Sign in or import the other accounts: ``recipes`` and ``files`` are ``(label, path)``. Headers already given for a
    label are kept and win over an imported file. Call it after ``bind_credentials``."""
    client = session.client
    first = next((u for u in urls if client.sends_credentials(u)), "")
    plain = tuple((k, v) for k, v in client.headers if not is_credential(k))

    def wanted(host: str) -> bool:
        name = host.lstrip(".")
        bound = client._bound
        if bound is None:
            return bool(name) and any(client.allows(f"{s}://{name}/") for s in ("https", "http"))
        return any(name == h or host.startswith(".") and h.endswith("." + name) for h in bound) if name else False

    given: dict = {}
    for label, path in files:
        with Path(path).expanduser().open("rb") as f:
            data = f.read(200 * 1024 * 1024 + 1)
        if len(data) > 200 * 1024 * 1024:
            raise LoginError(f"identity {label}: the file is larger than 200 MiB")
        try:
            jar, by_host, csrf, notes = read_state(data.decode("utf-8-sig", "replace"), wanted)
        except LoginError as exc:
            raise LoginError(f"identity {label}: {exc}") from None
        given.setdefault(label, {}).update(jar=jar, by_host=by_host, csrf=csrf)
        for note in notes:
            session.log(f"identity {label}: {note}")
    for label, path in recipes:
        recipe = load_recipe(path)
        login = LoginSession(recipe, client, env, plain)
        session.log(f"identity {label}: signs in" + (f" with {', '.join(recipe.env)}" if recipe.env else ""))
        try:
            login.login()
        except (LoginError, StopScan) as exc:
            raise LoginError(f"identity {label}: {exc}") from None
        given.setdefault(label, {})["login"] = login
    for label, parts in given.items():
        who = session.identities[label] = Identity(session.identities.get(label, {}), first=first, **parts)
        who._guard()
        client.secrets |= who.secrets
