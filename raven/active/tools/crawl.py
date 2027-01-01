"""Crawl an in-scope site and list the requests worth testing.

A best-first crawl over plain HTTP (no browser): links, forms, redirects, inline and external JavaScript,
JSON, OpenAPI documents, robots.txt, sitemaps, .well-known files and source maps. Every URL is checked
against the scope before it is queued, and only GET is ever sent.

* **Not trapped.** URLs are grouped by *shape* (ids, dates, hashes, slugs and values collapsed); each shape
  and each path is fetched a few times only (more often while the pages turn out to be built differently), and repeated
  path segments are refused. What was left out for that is counted in ``not_read``.
* **Same HTML, other address.** Such a page is not read twice but stays a request to test, unless a random address
  beside it gives the same answer (catch-all route, soft 404).
* **Scripts are resolved, not grepped** (``js_calls``): base URLs, methods, query and body names across all scripts read,
  the ones nobody links included (``.map`` files, build manifests, lazy chunks). Addresses completed with a guessed base
  are kept only when they answer differently from a random sibling.
* **Nothing is clicked that looks destructive.** URLs whose words say logout, delete, unsubscribe, revoke ...
  are never requested and never returned as requests; they are listed in ``skipped_dangerous``. So are links
  labelled "log out" in about twenty languages (text, title, aria-label, image alt). A link can still have a
  side effect that neither its URL nor its label reveals.
* **Session ids in URLs** (``PHPSESSID=``, ``;jsessionid=``, ``/(S(..))/``) are cut off: they only multiply pages
  and would put a session in the report.
* **Forms.** Fields get harmless typed values (example.com addresses). POST forms and non-GET calls seen in
  JavaScript or OpenAPI are returned as requests but never sent. GET forms are sent only with ``submit_forms``.
* **Placeholders.** ``/users/${id}`` becomes ``/users/1``, and is asked again with an id of that kind when a JSON answer
  of the target showed one; URLs with made-up values are listed in ``sampled``.
* **Large files.** A script, map or JSON document that the sender cut is continued with ``Range`` requests up to 8 MB;
  what stays incomplete is named in ``not_read``.
* robots.txt is read as a source of paths, not obeyed: the engagement scope decides what may be requested.

Requests, worst case: ``max_pages`` + 60 scripts + 20 source maps + 15 sitemaps + 6 known files for each of at
most 10 origins + 20 random addresses + 15 for unlinked maps and manifests + the pieces of cut files. Limits: no cookie jar (give the session as a header), no script execution, bodies as cut by the sender.
"""
from __future__ import annotations

import hashlib
import heapq
import json
import re
import secrets
from collections import Counter, deque
from dataclasses import dataclass, field, replace
from html.parser import HTMLParser
from itertools import takewhile
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit, urlunsplit

from ...analysis import clean, family, priority, robots_entries
from ...analyzers.html_forms import extract_page
from ...analyzers.robots_sitemap import parse_sitemap
from ...analyzers.sourcemap import SourceMapError, find_sourcemap_reference, parse_sourcemap
from ...scope import canonical_url
from ..engine import origin_of, request_key
from ..http import Req, Resp, StopScan
from ..jsfacts import (MANIFESTS, Ids, ScriptFacts, app_roots, fill_placeholders, is_cut, manifest_scripts, read_whole, sample_value,
                       to_request)
from ..model import encode_pairs
from ..session import Param, ToolResult
from .jsrecon import chunk_urls, map_sources

NAME = "crawl"
HELP = "crawl in-scope pages, scripts, sitemaps and source maps; list endpoints, forms and parameters"
PARAMS = (
    Param("url", "start URL; repeat for more", kind="list", required=True),
    Param("max_pages", "pages to fetch (default 200)", kind="int", default=200),
    Param("max_depth", "links to follow from a start URL (default 4)", kind="int", default=4),
    Param("js", "read JavaScript files and source maps (default on)", kind="bool", default=True),
    Param("known_files", "read robots.txt, sitemaps, .well-known files, build manifests and unlinked source maps (default on)", kind="bool", default=True),
)

MAX_SCRIPTS, MAX_MAPS, MAX_SITEMAPS, MAX_ORIGINS = 60, 20, 15, 10
MAX_TESTED_SCRIPTS = 10         # plain script files among the requests to test
SHAPE_CAP, SLUG_CAP, PATH_CAP = 3, 12, 20       # fetches per shape / per slug template / per path
MAX_KNOWN_URLS = 20_000                         # distinct URLs remembered
MAX_REQUESTS = 1000                             # requests returned
MAX_LINKS = 3000                                # candidates taken from one document
MAX_SOURCE_CHARS = 2_000_000                    # source map content analysed, per map
WELL_KNOWN = ("security.txt", "openid-configuration", "oauth-authorization-server", "assetlinks.json",
              "apple-app-site-association")

_SCRIPT_EXT = (".js", ".mjs")
_STATIC = re.compile(
    r"\.(?:css|less|scss|map|png|jpe?g|gif|svg|ico|webp|avif|bmp|tiff?|woff2?|ttf|otf|eot|mp[34]|m4[av]|webm|og[gv]|wav|"
    r"mov|avi|pdf|docx?|xlsx?|pptx?|zip|gz|tgz|rar|7z|tar|bz2|exe|dmg|apk|ipa|msi|iso|wasm)$", re.I)


# ── links that must not be followed ──────────────────────────────────────────

_BAD_PARTS = ("logout", "logoff", "signout", "signoff", "unsubscribe", "delete", "deactivate", "destroy",
              "endsession", "abmelden", "ausloggen", "deconnexion", "déconnexion", "uitloggen", "wyloguj", "cerrarsesion",
              "çıkış", "odhlasit", "odjava")
_BAD_WORDS = frozenset((
    "del", "remove", "erase", "purge", "wipe", "drop", "truncate", "disable", "cancel", "revoke", "revocation",
    "terminate", "uninstall", "reset", "unlink", "disconnect", "unregister", "deregister", "ban", "kill", "shutdown",
    "restart", "reboot", "flush", "rollback", "clear", "optout", "unsub", "cron", "loeschen", "löschen", "salir", "sair", "esci", "cikis",
    "خروج", "الخروج", "حذف", "התנתק", "התנתקות", "יציאה", "מחק", "מחיקה", "выход", "выйти"))
# Actions that some applications accept as a plain GET. Words in a value count only behind a parameter that names an action.
_ACTS = frozenset(("pay", "transfer", "withdraw", "buy", "purchase", "refund", "redeem", "approve", "reject", "decline", "accept",
                   "confirm", "close", "block", "unblock", "suspend", "activate", "enable", "publish", "unpublish", "subscribe",
                   "follow", "unfollow", "vote", "send", "resend", "submit", "rotate", "regenerate", "impersonate", "promote", "grant",
                   "add", "end", "stop", "save", "like", "unlike", "dislike", "upvote", "downvote", "favorite", "favourite", "unfavorite",
                   "unfavourite", "toggle", "retry", "rerun", "trigger", "generate", "deploy", "redeliver", "unarchive", "unpin", "unlock", "mute",
                   "unmute", "unpair", "unwatch", "reserve", "rebuild", "resync", "provision"))
# Words that also name a thing: they act only behind an object, /jobs/5/run, /groups/5/join.
_ACTS_ON = frozenset(("run", "start", "done", "finish", "complete", "test", "ping", "copy", "clone", "duplicate", "move", "merge", "flag", "join",
                      "leave", "build", "sync", "lock", "pin", "archive", "restore", "refresh", "apply", "helpful", "launch", "renew", "assign"))
_MARKS = re.compile(r"(?:re)?send-|mark-(?:as|all)-|(?:read|seen|accept|approve|clear)-all$|add-to-(?:cart|basket|bag|wish-?list|list|favou?rites)|request-(?:otp|code|sms|reset)")      # longer names, no titles
_TITLE = re.compile(r"send-(?:an?|your|the|us|me|free|money|flowers|gifts?)-")
_MAILS = frozenset("newsletter mailing forgot forgotten recover recovery reset subscribe subscription waitlist invite invitation otp sms notify".split())
_WRITES_TO = frozenset("contact feedback support comment comments ticket tickets enquiry inquiry".split())
_TEXT_ARG = re.compile(r"(?:\w*[_.-])?(?:message|msg|comment|subject|body|text|feedback|question)", re.I)
_ADDRESS_ARG = re.compile(r"(?:\w*[_.-])?(?:e-?mail(?:_?address)?|mail|phone(?:_?number)?|mobile|msisdn|recipient|to)", re.I)
_ACT_NAMES = frozenset("add addtocart buy vote toggle subscribe approve confirm send unpublish publish".split())
_OBJECT = re.compile(r"\d+|[0-9a-f-]{12,}|.{32,}|.{11,}(?<=\d).*|\{[^{}]*\}", re.I)
_ABOUT = frozenset("policy policies info information terms faq help guide guides options methods history status page pages list news rates".split())
_TOKEN_ARG = re.compile(r"(?:token|code|key|hash|sig|signature|otp|ticket)", re.I)
_ACTION_ARG = frozenset(("action", "act", "do", "cmd", "command", "op", "operation", "task", "event", "func", "function", "fn", "route"))
_METHOD_ARG = re.compile(r"_?(?:http_?)?method(?:_?override)?|x-http-method(?:-override)?", re.I)
_BAD_PAIRS = frozenset((("log", "out"), ("log", "off"), ("sign", "out"), ("sign", "off"), ("opt", "out"),
                        ("end", "session"), ("cerrar", "sesion"), ("cerrar", "sesión"), ("cerrar", "sessao"), ("logga", "ut"),
                        ("log", "ud"), ("logg", "ut")))
# Link labels that end a session or delete something. The URL behind them often says nothing ("/x?u=1").
_BAD_LABEL = re.compile(
    r"تسجيل (?:ال)?خروج|^(?:ال)?خروج$|^حذف|^مسح|(?:إلغاء|الغاء) (?:ال)?(?:اشتراك|حساب)|"                     # Arabic
    r"התנתק|ניתוק|^יציאה(?: מה\S{1,10})?$|^צא$|^מחק|^מחיקה|^הסר|ביטול (?:מנוי|חשבון)|"                                        # Hebrew
    r"cerrar sesi[oó]n|^salir$|^eliminar|^borrar|^sair$|terminar sess[aã]o|^excluir|"                       # Spanish, Portuguese
    r"d[eé]connexion|se d[eé]connecter|^supprimer|^esci$|disconnetti|^logout|"                              # French, Italian
    r"abmelden|ausloggen|^l[oö]schen|uitloggen|afmelden|^verwijder|\blogga ut|\blogg? u[dt]$|kirjaudu ulos|" # German, Dutch, Nordic
    r"wyloguj|odhl[aá]sit|odjav|deconectare|kijelentkez|αποσύνδεση|^выход$|^выйти|^удалить|^вийти|" # Slavic, Greek ...
    r"çıkış|oturumu kapat|خروج از|लॉग ?आउट|ออกจากระบบ|đăng xuất|^keluar$|"                                    # Turkish, Persian, Hindi, Thai ...
    r"ログアウト|サインアウト|退出|登出|注销|로그아웃|^exit$|^quit$", re.I)
_SESSION_ARG = re.compile(r"(?:PHPSESSID|JSESSIONID|ASPSESSIONID\w{0,20}|CFID|CFTOKEN|osCsid|zenid)", re.I)


def drop_session_id(url: str) -> str:
    """``url`` without a session id that the server wrote into it."""
    u = urlsplit(url)
    path = re.sub(r"/\((?:[A-Z]\([\w-]{8,80}\)){1,3}\)(?=/)", "", re.sub(r";(?:jsessionid|phpsessid|sid)=[^/?;]*", "", u.path, flags=re.I))
    query = "&".join(p for p in u.query.split("&") if not (
        _SESSION_ARG.fullmatch(p.partition("=")[0]) or re.fullmatch(r"sid=[0-9a-f]{32}", p, re.I)))     # a short sid is an object
    return urlunsplit((u.scheme, u.netloc, path, query, ""))
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def _words(text: str) -> list:
    return [w for w in re.split(r"[\W\d_]+", _CAMEL.sub(" ", text[:4096]).lower()) if w]


def _bad_words(words: list, strict: bool = True) -> bool:
    return any(p in w for w in words for p in _BAD_PARTS) or any(p in _BAD_PAIRS for p in zip(words, words[1:])) \
        or (strict and any(w in _BAD_WORDS for w in words))


def _plain(url: str) -> str:
    u = urlsplit(url)
    text = u.path + "?" + u.query
    for _ in range(3):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    return text


def acts(url: str) -> bool:
    """True when the address names an action (pay, accept, block ...) that some applications carry out on a plain GET."""
    path, _, query = _plain(url).partition("?")
    pairs = [(n.strip(), v.strip()) for n, _, v in (p.partition("=") for p in re.split(r"[&;?]", query))]
    for name, value in pairs:
        if _METHOD_ARG.fullmatch(name) and value.upper() not in ("", "GET", "HEAD") or \
                set(_words(name)) & _ACTION_ARG and set(_words(value)) & (_ACTS | _ACTS_ON | {"watch", "update", "create", "set", "edit", "verify"}):
            return True
        if value and ("".join(_words(name)) in _ACT_NAMES):      # /cart?add=5, /?add-to-cart=5
            return True
    everywhere = set(_words(path))
    if everywhere & _MAILS and any(_ADDRESS_ARG.fullmatch(n) for n, _ in pairs) or \
            everywhere & _WRITES_TO and any(_TEXT_ARG.fullmatch(n) for n, _ in pairs) or "token" in everywhere and "refresh" in everywhere:
        return True                              # the server writes to that address, or replaces the session
    # The last part of the path that is no id names the action: /users/5/block, /approve/17, but not /buy/phones.
    parts = [p for p in re.split(r"[/;]", path) if p and not (
        re.fullmatch(r"[\W\d_]+|[0-9a-f-]{12,}|.{32,}", p, re.I) or len(p) > 11 and re.search(r"\d", p))]
    if not parts or _STATIC.search(parts[-1]) or parts[-1].lower().endswith(_SCRIPT_EXT):
        return False
    last, whole = _words(parts[-1]), [p for p in re.split(r"[/;]", path) if p]
    at = len(whole) - 1 - whole[::-1].index(parts[-1])
    if last and last[0] in _ACTS_ON and last[-1] not in _ABOUT and len(last) <= 2 and at == len(whole) - 1 and at and _OBJECT.fullmatch(whole[at - 1]):
        return True
    name = "-".join(last)
    if _MARKS.match(name) and not _TITLE.match(name):
        return True
    if "verify" in last and at < len(whole) - 1 and len(whole[-1]) >= 12:
        return True                              # /email/verify/<token> uses the token up
    if last and len(last) <= 2 and last[0] in _ACTS and last[-1] not in _ABOUT:
        return True
    return "verify" in last and any(_TOKEN_ARG.fullmatch(name) for name, _ in pairs)


def dangerous(url: str, get: bool = True) -> bool:
    """True when the words of the address say that a request ends the session or destroys something, and, with ``get``,
    that a plain GET already acts."""
    text = _plain(url)
    everything = _words(text)
    if {"password", "passwd", "pwd", "forgot"} & set(everything):    # a "reset password" page is only a form
        text = re.sub("reset", "", text, flags=re.I)
    return any(_bad_words(_words(piece)) for piece in re.split(r"[/?&=;]", text)) or get and acts(url)


def destroys(body) -> bool:
    """``{"action": "delete"}``: the body of a request names a destructive action."""
    return isinstance(body, dict) and any(set(_words(str(k))) & _ACTION_ARG and _bad_words(_words(str(v))) for k, v in body.items())


# ── URL shapes and sample values ─────────────────────────────────────────────

_HEX = re.compile(r"(?=\D*\d)[0-9a-f-]{12,}", re.I)


def _segment(seg: str) -> str:
    if _HEX.fullmatch(seg):
        return "{hex}"
    seg = re.sub(r"\d+", "{n}", seg)
    return "{slug}" if seg.count("-") + seg.count("_") >= 2 and "{n}-{n}" not in seg else seg


def path_shape(url: str) -> str:
    u = urlsplit(url)
    return f"{u.scheme}://{u.netloc}" + "/".join(_segment(unquote(s)) for s in u.path.split("/"))


def shape(url: str) -> tuple:
    """Like ``analysis.family`` but stronger: dates, hashes and slugs in the path collapse too, while a
    word-like query value stays (``?page=about`` and ``?page=contact`` are different pages)."""
    pairs = {(k, v if re.fullmatch(r"[A-Za-z_./-]{1,32}", v) else "")
             for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True)}
    return path_shape(url), tuple(sorted(pairs))


# ── extraction (pure functions) ──────────────────────────────────────────────

_URL_ATTRS = frozenset(("href", "src", "action", "poster", "background", "cite", "longdesc", "manifest",
                        "xlink:href"))
_PATHLIKE = re.compile(r"(?:https?://|//|/|\.\.?/)[^\s<>\"'`\\]{0,2000}")
_RELATIVE = re.compile(r"[\w.~%-][^\s<>\"'`\\:]{0,500}")
_URL_KEY = re.compile(r"(?:^|[-_])(?:url|uri|href|src|action|endpoint|link|path|next|prev|self)$", re.I)
_HX = re.compile(r"(?:data-)?hx-(get|post|put|patch|delete)")


class _Markup(HTMLParser):
    """Raw references of one document, in order. Form fields are left to ``html_forms``."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list = []          # (raw URL, anchor text)
        self.calls: list = []          # (method, raw URL) from hx-* attributes
        self.scripts: list = []        # raw src
        self.code: list = []           # inline JavaScript
        self.data: list = []           # inline JSON
        self.nested: list = []         # markup in comments and srcdoc
        self._script = None
        self._anchor = None

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "")[:20_000] for k, v in attrs}
        if tag == "script":
            kind = a.get("type", "").split(";")[0].strip().lower()
            self._script = self.data if "json" in kind or kind in ("importmap", "speculationrules") else \
                self.code if kind in ("", "module") or "script" in kind else None
            if a.get("src"):
                self.scripts.append(a["src"])
            return
        if tag == "link" and (a.get("as") == "script" or a.get("rel", "").lower() == "modulepreload"):
            self.scripts.append(a.get("href", ""))
            return
        if tag == "img" and self._anchor is not None and a.get("alt"):
            self._anchor[1] += a["alt"][:200]
        for name, value in a.items():
            value = value.strip()
            call = _HX.fullmatch(name)
            if not value or len(self.links) >= MAX_LINKS:
                continue
            if name in ("href", "xlink:href") and tag == "a":
                # An icon link says what it does in an attribute only; "\0" keeps it apart from the text.
                self._anchor = [value, (a.get("aria-label") or a.get("title", ""))[:200] + "\0"]
                self.links.append(self._anchor)
            elif name in _URL_ATTRS and tag != "form" or (tag, name) == ("object", "data"):
                self.links.append([value, ""])
            elif name in ("srcset", "imagesrcset"):
                self.links += [[part.split()[0], ""] for part in value.split(",")[:50] if part.split()]
            elif call:
                self.calls.append((call.group(1).upper(), value))
            elif name == "srcdoc":
                self.nested.append(value)
            elif name.startswith("on"):
                self.code.append(value)
            elif name.startswith("data-"):
                if value[0] in "{[":
                    self.data.append(value)
                elif _PATHLIKE.fullmatch(value) or _URL_KEY.search(name) and _RELATIVE.fullmatch(value):
                    self.links.append([value, ""])

    def handle_endtag(self, tag):
        if tag == "script":
            self._script = None
        elif tag == "a":
            self._anchor = None

    def handle_data(self, data):
        if self._script is not None:
            self._script.append(data)
        elif self._anchor is not None and len(self._anchor[1]) < 200:
            self._anchor[1] += data[:200]

    def handle_comment(self, data):
        if "=" in data and len(self.nested) < 200:
            self.nested.append(data[:20_000])


def parse_markup(html: str) -> _Markup:
    """``_Markup`` of a page, plus the links found in its comments and ``srcdoc`` documents."""
    page = _Markup()
    try:
        page.feed(html)
        page.close()
    except Exception:       # hostile markup: keep what was read
        pass
    if page.nested:
        inner = _Markup()
        try:
            inner.feed("\n".join(page.nested)[:200_000])
        except Exception:
            pass
        page.links += inner.links[:MAX_LINKS]
        page.scripts += inner.scripts
    return page


def json_urls(text: str) -> list:
    """URL-looking strings in a JSON document (bounded walk)."""
    try:
        todo = deque([("", json.loads(text))])
    except (ValueError, RecursionError):
        return []
    out, steps = [], 0
    while todo and steps < 20_000 and len(out) < MAX_LINKS:
        key, node = todo.popleft()
        steps += 1
        if isinstance(node, dict):
            todo.extend((str(k), v) for k, v in list(node.items())[:2000])
        elif isinstance(node, list):
            todo.extend((key, v) for v in node[:2000])
        elif isinstance(node, str) and len(node) <= 2000 and (
                re.match(r"https?://[\w\[]|/[\w.~%{-]", node) and not re.search(r"\s", node)
                or _URL_KEY.search(key) and "/" in node and _RELATIVE.fullmatch(node)):
            out.append(node)
    return out


MAX_CONTROLS, MAX_MAP_GUESSES = 20, 5
_VENDOR = re.compile(r"polyfill|vendor|framework|react-dom|jquery|recaptcha|analytics|gtm|sentry", re.I)
_CHUNK = re.compile(r"[\"'`]((?:https?:/|\.{0,2}|assets)/[\w./@~%+-]{1,200}\.m?js)[\"'`]")


def structure(resp: Resp) -> str:
    """How a page is built, without its text: the tags with their field names, or the keys of a JSON document."""
    if resp.is_json:
        found = sorted(set(re.findall(r'"([A-Za-z_]\w{0,60})"\s{0,5}:', resp.body[:200_000])))
    else:
        found = [a or b for a, b in re.findall(r"<([a-z][a-z0-9-]{0,20})|\b(?:name|id)\s?=\s?[\"']?([\w.-]{1,60})", resp.body[:200_000], re.I)]
    return re.sub(r"\d+", "0", f"{resp.status} {resp.content_type} " + " ".join(found[:2000]))


def openapi_requests(text: str, url: str) -> list:
    """Requests of an OpenAPI/Swagger JSON document served at ``url``; [] when it is not one."""
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        return []
    if not isinstance(doc, dict) or not ("openapi" in doc or "swagger" in doc) or not isinstance(doc.get("paths"), dict):
        return []
    from ..seeds import parse
    servers = doc.get("servers")
    first = servers[0].get("url") if isinstance(servers, list) and servers and isinstance(servers[0], dict) else None
    if "swagger" in doc:
        base = f"{urlsplit(url).scheme}://{doc.get('host') or urlsplit(url).netloc}{doc.get('basePath') or ''}"
    else:
        base = urljoin(url, fill_placeholders(str(first or "/")))
    try:
        return parse(text, "openapi", base.rstrip("/"))
    except (ValueError, RecursionError):
        return []


def form_requests(form, page_url: str) -> list:
    """Requests a browser could send for ``form`` (one per submit button, five at most) with sample values.
    Returns ``(Req, dangerous)`` pairs."""
    pairs, risky, radios = [], False, set()
    for f in form.fields:
        if not f.name or f.disabled or f.is_submit or f.type in ("button", "reset", "file"):
            continue
        if f.type == "radio":
            if f.name in radios:
                continue
            radios.add(f.name)
        value = f.value
        if f.tag == "select":
            value = f.value or next((o for o in f.options if o), "")
        elif f.type == "checkbox" and _bad_words(_words(f"{f.name} {f.value}")):
            continue
        elif not value and not f.is_hidden:
            value = sample_value(f.name, f.type, "test")
        risky = risky or f.is_hidden and dangerous("/?" + encode_pairs([(f.name, value)]), form.method.upper() != "POST")
        pairs.append((f.name, value))
    out = []
    for button in form.submit_buttons[:5] or (None,):
        method = (button and button.formmethod) or form.method
        action = (button and button.formaction) or form.action or page_url
        named = [(button.name, button.value)] if button and button.name else []
        body = encode_pairs(pairs + named)
        if method == "GET":
            u = urlsplit(action)
            req = Req(urlunsplit((u.scheme, u.netloc, u.path, body, "")))
        elif method == "POST":
            # Multipart forms are returned url-encoded too: most frameworks read both.
            req = Req(action, "POST", (("Content-Type", "application/x-www-form-urlencoded"),), body)
        else:
            continue
        label = f"{button.name} {button.value}" if button else ""
        out.append((req, risky or dangerous(action, method.upper() != "POST") or _bad_words(_words(label))))
    return out


# ── the crawler ──────────────────────────────────────────────────────────────

@dataclass
class CrawlResult:
    requests: list = field(default_factory=list)        # distinct in-scope Req objects, ready for the scanner
    pages: list = field(default_factory=list)           # one dict per fetched page
    forms: list = field(default_factory=list)           # dicts, field names and types only
    params: list = field(default_factory=list)          # parameter names seen anywhere
    js_files: list = field(default_factory=list)
    sourcemaps: list = field(default_factory=list)      # dicts: script, url, sources, paths
    external_hosts: list = field(default_factory=list)
    skipped_dangerous: list = field(default_factory=list)
    sampled: list = field(default_factory=list)         # URLs completed with sample values
    urls: list = field(default_factory=list)            # in-scope URLs found
    calls: list = field(default_factory=list)           # dicts: requests read out of JavaScript (method, url, query, body ...)
    not_read: list = field(default_factory=list)        # sentences: what was left out or read in part, and why
    comments: int = 0
    stopped: str = ""

    def to_dict(self) -> dict:
        return {**{k: getattr(self, k) for k in (
            "pages", "forms", "params", "js_files", "sourcemaps", "external_hosts", "skipped_dangerous", "sampled",
            "urls", "calls", "not_read", "comments", "stopped")}, "requests": [r.to_dict() for r in self.requests]}


class _Crawler:
    def __init__(self, session, max_pages, max_depth, js, known_files, submit_forms):
        self.session, self.client = session, session.client
        self.max_pages, self.max_depth = max(1, int(max_pages)), max(0, int(max_depth))
        self.js, self.known_files, self.submit_forms = js, known_files, submit_forms
        self.res = CrawlResult()
        self.depth: dict = {}               # every accepted URL -> smallest depth seen
        self.boost: dict = {}               # URL -> priority offset
        self.heap: list = []
        self.visited: dict = {}             # URL -> usable as a seed
        self.queued, self.paths = Counter(), Counter()                   # by shape / by path shape
        self.done_shapes, self.siblings = Counter(), Counter()           # fetched so far
        self.params: set = set()
        self.tried_params: set = set()
        self.external: set = set()
        self.dangerous: dict = {}
        self.sampled: dict = {}
        self.unsent: list = []
        self.unread_scripts: list = []
        self.answered: list = []            # scripts that were read: no error page, no page for everything
        self.scripts: deque = deque()       # (URL, document URL, depth)
        self.seen_scripts: set = set()
        self.scripts_read = self.maps = self.sitemaps = 0
        self.seen_sitemaps: set = set()
        self.origins: set = set()
        self.failures = Counter()
        self.https_only: set = set()
        self.bodies: set = set()
        self.facts, self.ids = ScriptFacts(), Ids()
        self.templates: list = []           # GET calls whose path has a placeholder
        self.writes: list = []              # other calls; listed at the end, when ids are known
        self.probes: set = set()            # fetched for what the answer shows, not as requests to test
        self.js_from: dict = {}             # script -> (document, depth)
        self.unread_js = False              # scripts were added whose calls are not queued yet
        self.guessed: dict = {}             # URL with a guessed base -> that base
        self.controls: dict = {}            # directory -> answer to a random name in it
        self.catch_all: set = set()         # answers that an origin gives to unknown addresses
        self.parked: dict = {}              # shape -> {URL: how it was offered}: over the cap, not fetched
        self.looks: dict = {}               # shape -> how its pages are built
        self.extra = Counter()              # shape -> fetches allowed on top of the cap
        self.roots: set = set()             # where build manifests were looked for
        self.map_urls: dict = {}            # source map named by a manifest, by script
        self.map_misses = self.map_guesses = self.same_page = 0

    # -- queueing
    def resolve(self, raw: str, base: str) -> str:
        """Absolute in-scope URL or "". Notes external hosts and parameter names."""
        raw = re.sub(r"[\t\r\n]", "", raw.strip())
        if not raw or raw[0] == "#" or len(raw) > 4096:
            return ""
        try:
            url = re.sub(r"^ws(?=s?://)", "http", urljoin(base, raw), flags=re.I)
            url = canonical_url(url.replace(" ", "%20"))
        except (ValueError, UnicodeError):
            return ""
        u = urlsplit(url)
        if u.scheme == "http" and u.netloc in self.https_only:
            url = "https" + url[4:]
        if not self.client.allows(url):
            if len(self.external) < 1000:
                self.external.add(u.hostname or "")
            return ""
        url = drop_session_id(url)
        self.note_params(k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True))
        return url

    def note_params(self, names) -> None:
        for n in names:
            if len(self.params) < 5000 and re.fullmatch(r"[\w.$:\[\]-]{1,80}", n):
                self.params.add(n)

    def refuse(self, url: str, method: str = "") -> None:
        """List a refused request. Without ``method`` the URL itself is blocked from now on; with it only
        that call is (DELETE /items/1 says nothing against GET /items/1)."""
        if len(self.dangerous) < 2000:
            self.dangerous[f"{method} {url}".strip()] = True

    def offer(self, raw: str, base: str, depth: int, *, boost: int = 0, document: str = "", sampled: bool = False,
              seed: bool = False) -> None:
        """Queue one GET candidate after the scope, danger, type and trap filters."""
        url = self.resolve(raw, base)
        if not url:
            return
        if url in self.dangerous or dangerous(url):
            return self.refuse(url)
        path = urlsplit(url).path
        if path.lower().endswith(_SCRIPT_EXT) and not seed:
            return self.offer_script(url, url, document or base, depth)
        if _STATIC.search(path) and not seed:
            return
        known = url in self.depth
        if known and self.depth[url] <= depth:
            return
        if not known:
            if len(self.depth) >= MAX_KNOWN_URLS:
                return
            segments = [s for s in path.split("/") if s]
            if not seed and (len(segments) > 15 or segments and Counter(segments).most_common(1)[0][1] > 3):
                return
            sh = shape(url)
            if not seed and (self.queued[sh] >= self.cap(sh) or self.paths[sh[0]] >= PATH_CAP):
                parked = self.parked.setdefault(sh, {})
                if len(parked) < 500:
                    parked.setdefault(url, (base, depth, boost, document, sampled))
                return
            self.queued[sh] += 1
            self.paths[sh[0]] += 1
            if sampled:
                self.sampled[url] = True
        self.depth[url], self.boost[url] = depth, boost
        if url not in self.visited and depth <= self.max_depth:
            heapq.heappush(self.heap, (self.score(url), len(self.depth), url))

    def cap(self, sh: tuple) -> int:
        return (SLUG_CAP if "{slug}" in sh[0] else SHAPE_CAP) + self.extra[sh]

    def widen(self, sh: tuple, resp: Resp) -> None:
        """``/s1``, ``/s2``, ``/s3`` may be three different pages: while all pages of a shape are built differently, fetch more."""
        looks = self.looks.setdefault(sh, set())
        looks.add(structure(resp))
        parked = self.parked.get(sh)
        if parked and self.cap(sh) <= self.done_shapes[sh] == len(looks):
            self.extra[sh] += SHAPE_CAP
            for url in list(parked)[:SHAPE_CAP]:
                base, depth, boost, document, sampled = parked.pop(url)
                self.offer(url, base, depth, boost=boost, document=document, sampled=sampled)

    def like_random(self, url: str, resp: Resp, directory: str = "") -> bool:
        """True when a made-up name in the same directory gives this answer too: the address means nothing."""
        def marks(r, own) -> set:           # the body as it is, and without the address it may echo
            path, text = urlsplit(own).path, r.body
            for part in (own, path, unquote(path), path.rpartition("/")[2]):
                text = text.replace(part, "") if len(part) > 3 else text
            return {(origin_of(url), r.status, hashlib.sha256(t.encode("utf-8", "replace")).digest()) for t in (r.body, text)}
        mine = marks(resp, url)
        if mine & self.catch_all:
            return True
        # Above the first id: /catalog/3/view may ignore its last part, which says nothing about /catalog/.
        names = list(takewhile(lambda p: not re.search(r"\d", p), urlsplit(url).path.split("/")[:-1]))
        directory = directory or urljoin(url, "/".join([*names, ""]) or "/")
        if directory not in self.controls:
            if len(self.controls) >= MAX_CONTROLS:          # undecided: an id or a file name speaks for a page of its own
                return not re.search(r"\d|\.\w{1,5}$", urlsplit(url).path)
            name = directory + "rvn" + secrets.token_hex(5)
            self.controls[directory] = marks(self.get(name), name)
            self.catch_all |= self.controls[directory]
        return bool(self.controls[directory] & mine)

    def offer_script(self, raw: str, base: str, document: str, depth: int) -> None:
        url = self.resolve(raw, base)
        key = url.split("?", 1)[0]
        if not url or key in self.seen_scripts or len(self.seen_scripts) >= 2000 or not key.lower().endswith(_SCRIPT_EXT):
            return
        self.seen_scripts.add(key)
        self.res.js_files.append(url)
        if not dangerous(url):
            self.scripts.append((url, document, depth))

    def offer_call(self, method: str, url: str, sampled: bool = False, req: Req = None) -> None:
        """A non-GET request: returned, never sent."""
        if method == "DELETE" or dangerous(url, get=False):
            return self.refuse(url, method)
        if len(self.unsent) < MAX_REQUESTS:
            self.unsent.append(req or Req(url, method))
            if sampled:
                self.sampled[url] = True

    def score(self, url: str) -> float:
        """Lower is fetched earlier: shallow pages, new shapes and new parameters first."""
        sh = shape(url)
        names = {k for k, _ in sh[1]}
        return (self.boost[url] + 10 * self.depth[url] + 8 * min(self.done_shapes[sh], 5)
                + 2 * min(self.siblings[sh[0].rpartition("/")[0]], 15) - priority(url)[0] / 6
                - (8 if names - self.tried_params else 0) + (6 if url in self.sampled else 0))

    def next_page(self) -> str:
        while self.heap:
            old, n, url = heapq.heappop(self.heap)
            if url in self.visited or self.failures[origin_of(url)] >= 3:
                continue
            now = self.score(url)           # siblings fetched since then made it less interesting
            if now > old and self.heap and now > self.heap[0][0]:
                heapq.heappush(self.heap, (now, n, url))
                continue
            return url
        return ""

    # -- fetching
    def get(self, url: str) -> Resp:
        resp = self.client.send(Req(url))
        origin = origin_of(url)
        self.failures[origin] = 0 if resp.ok else self.failures[origin] + 1
        return resp

    def run(self, urls) -> CrawlResult:
        for u in urls:
            self.offer(str(u), str(u), 0, boost=-1000, seed=True)
        try:
            while True:
                if self.scripts:
                    self.visit_script(*self.scripts.popleft())
                    continue
                if self.unread_js:
                    self.read_calls()
                    continue
                url = self.next_page()
                if not url:
                    if self.fill_ids():
                        continue
                    break
                if len(self.res.pages) >= self.max_pages:
                    self.res.stopped = f"page limit reached ({self.max_pages})"
                    break
                self.visit(url)
        except StopScan as exc:             # keep what was found; the next send raises again
            self.res.stopped = str(exc) or "stopped"
        return self.finish()

    def visit(self, url: str) -> None:
        depth, sh = self.depth[url], shape(url)
        self.visited[url] = False
        self.done_shapes[sh] += 1
        self.siblings[sh[0].rpartition("/")[0]] += 1
        self.tried_params |= {k for k, _ in sh[1]}
        resp = self.get(url)
        row = {"url": url, "status": resp.status, "content_type": resp.content_type, "bytes": len(resp.body),
               "depth": depth, "title": ""}
        self.res.pages.append(row)
        if len(self.res.pages) % 25 == 0:
            self.session.log(f"crawl: {len(self.res.pages)} pages, {len(self.heap)} queued")
        if not resp.ok:
            row["error"] = clean(resp.error, 200)
            return
        if is_cut(resp):
            if resp.is_json or "yaml" in resp.content_type or "javascript" in resp.content_type:
                resp.body, whole = read_whole(self.client, url, resp)
                row["bytes"] = len(resp.body)
            else:
                whole = False
            if not whole:
                row["cut"] = True
                self.res.not_read.append(f"{url}: read only up to character {len(resp.body)}, the rest was cut")
        origin = origin_of(url)
        if self.known_files and origin not in self.origins and len(self.origins) < MAX_ORIGINS:
            self.origins.add(origin)
            self.read_known(origin)
        where = resp.header("location")
        if 300 <= resp.status < 400 and where:
            if url.startswith("http://") and urljoin(url, where).startswith("https://" + urlsplit(url).netloc + "/"):
                self.https_only.add(urlsplit(url).netloc)
            self.offer(where, url, depth, boost=-50)
        if resp.status in (404, 405, 410):
            return
        digest = hashlib.sha256((origin + resp.body).encode("utf-8", "replace")).digest()
        if url in self.guessed and self.like_random(url, resp, self.guessed[url]):
            row["like_unknown_address"] = True
            return
        if resp.is_html and resp.body and digest in self.bodies:
            row["duplicate"] = True         # no new links. Another code path, unless every address answers like this
            same = self.like_random(url, resp)
            self.same_page += same
            self.visited[url] = not same or bool(urlsplit(url).query)
            return
        self.bodies.add(digest)
        self.visited[url] = True
        for raw in re.findall(r"<([^<>]{1,2048})>\s*;", resp.header("link")[:20_000]):
            self.offer(raw, url, depth + 1)
        refresh = re.search(r"url\s*=\s*['\"]?([^'\"\s]{1,2048})", resp.header("refresh")[:4096], re.I)
        if refresh:
            self.offer(refresh.group(1), url, depth)
        if resp.is_html:
            row["title"] = self.read_html(resp.body, url, depth)
        elif "javascript" in resp.content_type:
            self.read_js(resp.body, url, url, depth)
        elif resp.is_json:
            self.read_json(resp.body, url, depth)
        elif "xml" in resp.content_type and re.search(r"<(?:urlset|sitemapindex)\b", resp.body[:2000]):
            for nested in self.read_sitemap(resp.body, url):
                self.fetch_sitemap(nested)
        self.widen(sh, resp)

    # -- reading documents
    def read_html(self, html: str, url: str, depth: int) -> str:
        surface, page = extract_page(html, base_url=url), parse_markup(html)
        base = surface.effective_base or url
        self.res.comments += len(surface.comments)
        for raw, text in page.links:        # first, so that the same URL without a label is refused too
            labels = [(" ".join(label.split()), _words(label)) for label in text.split("\0")]
            if any(len(words) <= 4 and (_bad_words(words, strict=False) or "remove" in words)
                   or len(label) <= 40 and _BAD_LABEL.search(label) for label, words in labels):
                target = self.resolve(raw, base) if not raw.lower().startswith("javascript:") else ""
                if target:
                    self.refuse(target)
        if surface.refresh and surface.refresh.url:
            self.offer(surface.refresh.url, base, depth)
        for raw in page.scripts:
            self.offer_script(raw, base, url, depth)
        for raw, _ in page.links:
            if raw.lower().startswith("javascript:"):
                page.code.append(unquote(raw[11:]))
            else:
                self.offer(raw, base, depth + 1, document=url)
        for method, raw in page.calls:
            target = self.resolve(raw, base)
            if target and method == "GET":
                self.offer(target, base, depth + 1)
            elif target:
                self.offer_call(method, target)
        for form in surface.forms:
            self.read_form(form, url, depth)
        self.note_params(f.name for f in surface.orphan_fields if f.name)
        for text in page.data[:200]:
            self.read_json(text, base, depth)
        if self.js and page.code:
            self.read_js(";\n".join(page.code), base, base, depth)
        return clean(surface.title, 200)

    def read_form(self, form, url: str, depth: int) -> None:
        self.note_params(f.name for f in form.fields if f.name)
        if len(self.res.forms) < 1000:
            self.res.forms.append({
                "page": url, "action": form.action, "method": form.method, "enctype": form.enctype,
                "fields": [{"name": f.name, "type": f.type} for f in form.fields if f.name]})
        for req, risky in form_requests(form, url):
            target = self.resolve(req.url, url)
            if not target:
                continue
            if risky:
                self.refuse(target, req.method)
            elif req.method == "POST":
                self.offer_call("POST", target, req=req.with_(url=target))
            elif self.submit_forms:
                self.offer(target, url, depth + 1)
            elif not dangerous(target) and len(self.unsent) < MAX_REQUESTS:
                self.unsent.append(Req(target))

    def fill_ids(self) -> bool:
        """Ask for ``/orders/{id}`` with an id seen in the answers. True when that queued something."""
        before, templates = len(self.heap), self.templates
        self.templates = []
        for call in templates:
            url = self.ids.fill(call.url)
            if url:
                self.offer_js(replace(call, url=url), again=True)
            else:
                self.templates.append(call)
        return len(self.heap) > before

    def read_json(self, text: str, url: str, depth: int) -> None:
        self.ids.learn(url, text)
        spec = openapi_requests(text, url)
        for req in spec[:MAX_REQUESTS]:
            target = self.resolve(req.url, url)
            if target and req.method == "GET":
                self.offer(target, url, depth + 1, sampled=True)
            elif target and req.method in ("POST", "PUT", "PATCH", "DELETE"):
                self.offer_call(req.method, target, True, req.with_(url=target))
        if spec:
            return
        for raw in json_urls(text):
            full = fill_placeholders(raw)
            if full:
                self.offer(full, url, depth + 1, sampled=full != raw)

    def read_js(self, text: str, script_url: str, document: str, depth: int, name: str = "") -> None:
        """Keep a script for ``read_calls`` and queue the scripts it names. ``name``: its path in a source map."""
        source = name or script_url
        if self.facts.add(text, source, document):
            self.js_from.setdefault(source, (document, depth))
            self.unread_js = True
        for raw in dict.fromkeys([*(m.group(1) for m in _CHUNK.finditer(text)), *([] if name else chunk_urls(text, script_url, document))]):
            self.offer_script("/" + raw if raw.startswith("assets/") else raw, script_url, document, depth)

    def read_calls(self) -> None:
        """Queue what all scripts read so far would send. Names are resolved across scripts, so this waits for them."""
        if self.known_files and self.js and self.read_manifests():
            return                          # more scripts first
        self.unread_js = False
        calls, other = self.facts.take()
        self.note_params(self.facts.params)
        for call in calls:
            self.offer_js(call)
        for e in other:
            document, depth = self.js_from.get(e.source, (e.resolved_url, 0))
            raw = e.resolved_url
            full = fill_placeholders(raw) if raw and "{" not in urlsplit(raw).netloc else ""
            if not full or e.confidence < 0.3:
                continue
            self.note_params(e.params)
            method = e.method or "GET"
            if method == "GET":
                have = {k for k, _ in parse_qsl(urlsplit(full).query, keep_blank_values=True)}
                extra = [n for n in e.params if n not in have][:20]
                if extra:
                    full += ("&" if "?" in full else "?") + encode_pairs((n, sample_value(n)) for n in extra)
                self.offer(full, document, depth + 1, sampled=full != raw)
            elif method in ("POST", "PUT", "PATCH", "DELETE"):
                target = self.resolve(full, document)
                if target:
                    self.offer_call(method, target, full != raw)
        for directory, call in self.facts.guesses(other):
            self.offer_js(call, directory)

    def offer_js(self, call, guessed: str = "", again: bool = False) -> None:
        """Queue (GET) or list (anything else) one request that a script sends. ``again``: it was reported before."""
        document, depth = self.js_from.get(call.source, (call.url, 0))
        req = to_request(call)
        if req is None:
            return
        self.note_params(n for n in call.names() if "." not in n)
        target = self.resolve(req.url, document)
        if len(self.res.calls) < MAX_REQUESTS and not again:
            self.res.calls.append({**call.to_dict(), "in_scope": bool(target), **({"base_guessed": True} if guessed else {})})
        if not target:
            return
        sampled = "{" in call.url or None in dict(call.query).values()
        if req.method in ("GET", "HEAD"):
            if guessed:
                self.guessed[target] = guessed
            if "{" in urlsplit(call.url).path and len(self.templates) < 100 and not guessed:
                self.templates.append(call)
            self.offer(target, document, depth + 1, sampled=sampled)
            bare = target.partition("?")[0]
            if call.query and all(v is None for _, v in call.query) and bare not in self.depth:
                self.probes.add(bare)       # ?status=1 is a guess that may filter everything away
                self.offer(bare, document, depth + 2)
        elif req.method in ("POST", "PUT", "PATCH", "DELETE") and not (guessed and len(self.facts.bases()) > 1):
            self.writes.append(call)
            if req.method != "POST" and "{" in urlsplit(call.url).path and not guessed:     # an object that is changed can often be read
                self.offer(target, document, depth + 1, sampled=True)

    def list_write(self, call) -> None:
        """A call that changes something: returned, never sent. Ids of this account are better than made-up ones."""
        document = self.js_from.get(call.source, (call.url, 0))[0]
        req = to_request(replace(call, url=self.ids.fill(call.url) or call.url, body=self.ids.fill_body(call.body)))
        target = self.resolve(req.url, document) if req else ""
        if not target:
            return
        if destroys(call.body):
            return self.refuse(target, req.method)
        self.offer_call(req.method, target, True, req.with_(url=target))

    def document(self, url: str) -> tuple:
        """``(response, text)`` of a script, map or manifest; text is "" when it is not there. Cut files are continued."""
        resp = self.get(url)
        if not resp.ok or resp.status != 200 or resp.is_html:
            return resp, ""
        text, whole = read_whole(self.client, url, resp)
        if not whole:
            self.res.not_read.append(f"{url}: read only up to character {len(text)}, the rest was cut")
        return resp, text

    def visit_script(self, url: str, document: str, depth: int) -> None:
        if not self.js or self.failures[origin_of(url)] >= 3:
            return
        if self.scripts_read >= MAX_SCRIPTS:
            self.unread_scripts.append(url)
            return
        self.scripts_read += 1
        resp, text = self.document(url)
        if text:
            self.answered.append(url)
            self.read_js(text, url, document, depth)
            self.read_sourcemap(text, resp.headers, url, document, depth)

    def read_manifests(self) -> bool:
        """Build manifests name every script, lazy ones included. True when they led to new scripts."""
        before = len(self.scripts)
        for root in app_roots(self.res.js_files):
            if root in self.roots or len(self.roots) >= 2:
                continue
            self.roots.add(root)
            for name in MANIFESTS:
                target = self.resolve(root + name, root)
                for raw in manifest_scripts(self.document(target)[1], target) if target else ():
                    if raw.endswith(".map"):
                        self.map_urls[raw[:-4]] = raw
                    else:
                        self.offer_script(raw, root, root, 0)
        return len(self.scripts) > before

    def read_sourcemap(self, text: str, headers, script: str, document: str, depth: int) -> None:
        ref = find_sourcemap_reference(text, script_url=script, headers=headers)
        inline, address = ref is not None and ref.inline, ref.resolved_url if ref else ""
        plain = script.split("?", 1)[0]
        guess = ref is None
        if guess:                           # nobody names it: the usual address, for the application's own files
            address = self.map_urls.get(plain, "")
            if not address and self.known_files and self.map_guesses < MAX_MAP_GUESSES and self.map_misses < 2 and not _VENDOR.search(plain):
                address, self.map_guesses = plain + ".map", self.map_guesses + 1
            if not address:
                return
        row = {"script": script, "url": "inline" if inline else address, "sources": 0, "paths": [], **({"unlinked": True} if guess else {})}
        text = ref.inline_json if ref else ""
        if not inline:
            target = self.resolve(address, script) if address else ""
            if not target or self.maps >= MAX_MAPS or dangerous(target):
                if target:
                    self.res.not_read.append(f"{target}: source map not read, {MAX_MAPS} were")
                return
            self.maps += 1
            text = self.document(target)[1]
            self.map_misses = 0 if text or not guess else self.map_misses + 1
            if not text:
                return
        try:
            sm = parse_sourcemap(text or "", max_sources=5000, max_content_chars=4 * MAX_SOURCE_CHARS)
            count, paths, contents = len(sm.sources), sm.source_paths, sm.sources_content or [None] * len(sm.sources)
        except SourceMapError as exc:       # cut, or not a map at all
            own = map_sources(text or "")[0]
            if guess and not own:
                self.map_misses += 1
                return
            row["error"] = clean(exc, 200)
            count, paths, contents = len(own), [p for p, _ in own], [c for _, c in own]
        self.res.sourcemaps.append(row)
        row["sources"], budget = count, MAX_SOURCE_CHARS
        own = [(p, c) for p, c in zip(paths, contents) if "node_modules/" not in p and "webpack/" not in p]
        row["paths"] = [clean(p, 300) for p, _ in own[:200]]
        left = 0
        for n, (path, content) in enumerate(own):
            if content and (budget <= 0 or n >= 500):
                left += 1
            elif content:
                self.read_js(content[:budget], script, document, depth, name=re.sub(r"^[\w+.-]+://+[^/]*/|^(?:\.\.?/)+", "", path) or path)
                budget -= len(content)
        if left:
            self.res.not_read.append(f"{row['url']}: {left} source files of this map were not analyzed (limit {MAX_SOURCE_CHARS} characters)")

    def read_known(self, origin: str) -> None:
        """robots.txt, sitemaps and the .well-known files that name endpoints."""
        def fetch(path):
            resp = self.get(origin + path)
            return resp.body if resp.ok and resp.status == 200 and not resp.is_html else ""
        paths, sitemaps = robots_entries(fetch("robots.txt"), origin, 500)
        for p in paths:
            self.offer(p, origin, 1, boost=4)
        for url in dict.fromkeys([*sitemaps, origin + "sitemap.xml"]):
            self.fetch_sitemap(url)
        for name in WELL_KNOWN:
            text = fetch(".well-known/" + name)
            for raw in json_urls(text) or re.findall(r"https?://[^\s<>\"']{1,2000}", text[:100_000])[:200]:
                self.offer(raw, origin, 1)

    def fetch_sitemap(self, raw: str) -> None:
        todo = deque([raw])
        while todo and self.sitemaps < MAX_SITEMAPS:
            url = self.resolve(todo.popleft(), raw)
            if not url or url in self.seen_sitemaps or dangerous(url):
                continue
            self.seen_sitemaps.add(url)
            self.sitemaps += 1
            resp = self.get(url)
            if resp.ok and resp.status == 200 and not resp.is_html:
                todo.extend(self.read_sitemap(resp.body, url))

    def read_sitemap(self, text: str, url: str) -> list:
        """Queue the pages of a sitemap; returns the nested sitemaps."""
        try:
            sm = parse_sitemap(text, base_url=url)
        except ValueError:                  # DOCTYPE or entity declaration
            return []
        for loc in sm.locs[:MAX_KNOWN_URLS]:
            self.offer(loc, url, 1, boost=2)
        return [s.loc for s in sm.sitemaps[:MAX_SITEMAPS]]

    def left_out(self) -> list:
        """What the limits kept out, in sentences."""
        out = []
        rest = [(len(urls), sh, urls) for sh, parked in self.parked.items() if (urls := [u for u in parked if u not in self.depth])]
        for n, sh, urls in sorted(rest, key=lambda r: -r[0])[:15]:
            out.append(f"{n}{'+' if n >= 500 else ''} more addresses like {urls[0]} were not fetched: {self.done_shapes[sh]} of this shape were"
                       + (", and they are built alike" if len(self.looks.get(sh, ())) < max(self.done_shapes[sh], 2) else ""))
        if len(rest) > 15:
            out.append(f"{sum(r[0] for r in rest)} addresses in {len(rest)} groups of look-alikes were not fetched")
        if self.same_page:
            out.append(f"{self.same_page} addresses gave the page that any made-up address gives: not kept as requests to test")
        left = list(dict.fromkeys([*self.unread_scripts, *(s[0] for s in self.scripts)])) if self.js else []
        if left:
            out.append(f"{len(left)} scripts were found but not read (limit {MAX_SCRIPTS}): " + ", ".join(left[:5]))
        if len(self.depth) >= MAX_KNOWN_URLS:
            out.append(f"more than {MAX_KNOWN_URLS} addresses were found, later ones were dropped")
        return out + self.facts.notes

    def finish(self) -> CrawlResult:
        if self.unread_js:                  # stopped early: what the scripts say needs no further request
            self.known_files = False
            self.read_calls()
        for call in self.writes:
            self.list_write(call)
        res = self.res
        # One request stands for all of its shape: rather one with a value of the site than one with a made-up value.
        good = sorted((u for u, ok in self.visited.items() if ok and u not in self.probes), key=self.sampled.__contains__)
        open_ = [u for u in self.depth if u not in self.visited and u not in self.dangerous
                 and self.failures[origin_of(u)] < 3]
        seen = set()
        # Scripts come last: one with a query is a program that answers (JSONP), the others may hold or name what is not for everybody.
        scripts = [u for u in self.answered if "?" in u] + [u for u in self.answered if "?" not in u][:MAX_TESTED_SCRIPTS]
        for req in [*map(Req, good), *self.unsent, *map(Req, open_), *map(Req, scripts)]:
            key = request_key(req)
            if key not in seen and len(res.requests) < MAX_REQUESTS:
                seen.add(key)
                res.requests.append(req)
        res.urls = list(dict.fromkeys([*good, *open_, *(r.url for r in self.unsent), *res.js_files]))
        res.not_read += self.left_out()
        res.params = sorted(self.params)
        res.external_hosts = sorted(h for h in self.external if h)
        res.skipped_dangerous, res.sampled = sorted(self.dangerous), sorted(self.sampled)
        return res


def crawl(session, urls, *, max_pages=200, max_depth=4, js=True, known_files=True, submit_forms=False) -> CrawlResult:
    """Crawl from ``urls``. Never raises ``StopScan``: an exhausted budget or an operator stop ends the
    crawl, is named in ``stopped``, and what was found so far is returned."""
    return _Crawler(session, max_pages, max_depth, js, known_files, submit_forms).run(urls)


def summary(res: CrawlResult) -> list:
    """Short readable tree: first path level per origin, then totals."""
    tree: dict = {}
    for url in res.urls:
        u = urlsplit(url)
        first = u.path.split("/")[1] if u.path.count("/") > 1 else ""
        tree.setdefault(f"{u.scheme}://{u.netloc}", {}).setdefault(f"/{first}/" if first else "/", []).append(url)
    lines = []
    for origin, groups in sorted(tree.items()):
        lines.append(origin)
        for name, urls in sorted(groups.items(), key=lambda g: (-len(g[1]), g[0]))[:25]:
            shown = list(dict.fromkeys(urlsplit(family(u))._replace(scheme="", netloc="").geturl() for u in urls))
            lines.append(f"  {name}  {len(urls)}: " + "  ".join(shown[:6]) + ("  ..." if len(shown) > 6 else ""))
    posts = sum(r.method != "GET" for r in res.requests)
    lines.append(f"{len(res.pages)} pages fetched, {len(res.requests)} requests to test ({posts} not GET, never sent), "
                 f"{len(res.forms)} forms, {len(res.js_files)} scripts, {len(res.sourcemaps)} source maps, "
                 f"{len(res.calls)} requests read out of scripts")
    for label, items in (("parameters", res.params), ("external hosts (not contacted)", res.external_hosts),
                         ("not requested, looks destructive", res.skipped_dangerous)):
        if items:
            lines.append(f"{label}: " + ", ".join(items[:20]) + (f" ... ({len(items)})" if len(items) > 20 else ""))
    lines += [f"left out: {clean(note, 300)}" for note in res.not_read[:8]]
    if len(res.not_read) > 8:
        lines.append(f"left out: {len(res.not_read) - 8} more notes in the JSON output (not_read)")
    if res.stopped:
        unread = len({*res.urls} - {p["url"] for p in res.pages} - {*res.js_files})
        lines.append(f"stopped early: {res.stopped}; {unread} URLs were found but not read")
    return lines


def run(session, params: dict) -> ToolResult:
    res = crawl(session, params["url"], max_pages=params["max_pages"], max_depth=params["max_depth"],
                js=params["js"], known_files=params["known_files"])
    return ToolResult(data=res.to_dict(), lines=summary(res), urls=res.urls)
