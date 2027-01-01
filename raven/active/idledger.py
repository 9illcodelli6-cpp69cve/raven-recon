"""Which account was *given* which object id, and by which answer.

Two-account tests need ids, and raven never guesses one. The ledger reads them from the answers each
identity got: id fields of JSON (``{"id": 7001}`` in ``/projects/2101/invoices`` is an invoice,
``tenant_id`` a tenant), links in JSON and HTML, and ``Location``. An id always has a noun, because
product 42 and order 42 are different things. An id that the request itself named was not *given* by its
answer: whoever asks for account 5001 is told "account 5001".

* ``owned_only("owner")``: ids that only account A was given: objects worth asking for as the other account.
* ``requests_for(...)``: reads of such objects that the capture does not hold: a list showed them, nobody
  opened them. Built from a link, from a captured request for the same kind of object, or from the address of
  the list (``/orders`` and id 1001: ``/orders/1001``). The owner asks first, so a wrong route ends there.

Pure bookkeeping: nothing here sends a request.
"""
from __future__ import annotations

import html
import json
import re
from dataclasses import dataclass
from typing import Iterable, Optional
from urllib.parse import parse_qsl, quote, unquote, urljoin, urlsplit, urlunsplit

from ..analyzers.authz_matrix import _UUID_RE, _is_object_id
from .http import Req, Resp

MAX_IDS = 20_000                # per ledger
MAX_NODES = 20_000              # values read from one answer
MAX_LINKS = 500
MAX_ROUTES = 12                 # routes built by one call
PER_ROUTE = 2

_ID_WORDS = frozenset({"id", "ids", "uuid", "uuids", "guid", "guids"})
_WRAPPERS = frozenset("""data datum result results response payload item items record records row rows list content entry entries node
nodes edge edges hit hits doc docs object objects page value values collection embedded attribute attributes current""".split())
# These name the software, one request or one device, never somebody's object.
_NOT_OBJECTS = frozenset({"client", "app", "application", "request", "trace", "correlation", "span", "device", "build", "idempotency",
                          "tracking", "measurement", "session", "message", "event", "csrf"})
_SELF = re.compile(r"/(?:me|self|whoami|userinfo|profile|current[-_]?user)/?$", re.I)
_VERSION = re.compile(r"v\d{1,3}$|api$", re.I)
_LINK = re.compile(r"""\b(?:href|action|data-url|data-href)\s{0,3}=\s{0,3}(?:"([^"]{1,2000})"|'([^']{1,2000})'|([^\s"'<>]{1,2000}))""", re.I)
_VALUE = re.compile(r"[\w.@:+-]{1,128}")
_EXTENSION = re.compile(r"\.(?:json|xml|pdf|csv|html?|php|aspx?|jsp|do)$", re.I)


def page_links(text: str) -> list:
    """The addresses an HTML page links to, as written."""
    return [html.unescape(a or b or c) for a, b, c in _LINK.findall(text[:1_000_000])[:MAX_LINKS]]


def _split(name: str) -> list:
    return [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", str(name)[:200])]


def _singular(word: str) -> str:
    if word.endswith("ies") and len(word) > 4:
        return word[:-3] + "y"
    if re.search(r"(?:ss|sh|ch|x|z)es$", word):
        return word[:-2]
    return word[:-1] if word.endswith("s") and not word.endswith(("ss", "us", "is")) else word


def noun(name: str) -> str:
    """The kind of object a field, a header or a path word names: ``orders``, ``orderId`` and
    ``X-Order-Id`` are all ``order``; a bare ``id`` is ''."""
    words = _split(name)
    if len(words) > 1 and words[0] == "x":
        words = words[1:]
    if words and words[-1] in _ID_WORDS:
        words = words[:-1]
    elif len(words) == 1 and len(words[0]) > 4 and words[0].endswith("id"):
        words = [words[0][:-2]]
    return "".join([*words[:-1], _singular(words[-1])]) if words else ""


def _is_id_field(key: str) -> bool:
    words = _split(key)
    return bool(words) and (words[-1] in _ID_WORDS or bool(re.search(r"(?:_id|ID|Id)s?$", str(key))))


@dataclass(frozen=True)
class Known:
    """One id an identity was given. ``parents``: the ids its address stood under."""

    noun: str
    value: str
    source: str = ""                # "GET /orders ($.items[].id)"
    parents: tuple = ()             # ((noun, value), ...)
    link: str = ""                  # the address, when the id came from a link
    listed_at: str = ""             # the list's address, when it is the id of a list entry


@dataclass(frozen=True)
class Built:
    """A request nobody captured, and the id that made it worth sending."""

    req: Req
    known: Known


def path_ids(path: str) -> list:
    """``[(noun, id), ...]`` of a path: each id with the word before it."""
    out, before = [], ""
    for seg in path.split("/"):
        value = _EXTENSION.sub("", unquote(seg))
        if not value:
            continue
        if _is_object_id(value):
            if noun(before) and not _VERSION.match(before):
                out.append((noun(before), value))
        else:
            before = value
    return out


def route(url: str) -> str:
    """Address with every id replaced: requests of one route differ only in the object."""
    u = urlsplit(url)
    return f"{u.scheme}://{u.netloc}" + "/".join("{}" if _is_object_id(_EXTENSION.sub("", unquote(s))) else s
                                                 for s in u.path.rstrip("/").split("/"))


class IdLedger:
    """Ids per identity. Labels are free text; the authorization tests use ``owner`` and ``anonymous``."""

    def __init__(self):
        self._given: dict = {}          # (noun, value) -> {identity: Known}

    # -- writing -------------------------------------------------------------

    def learn(self, identity: str, req: Req, resp: Resp) -> int:
        """Note the ids in ``identity``'s answer to ``req``. Returns how many were new for it."""
        if not resp.ok or not 200 <= resp.status < 400:
            return 0
        u = urlsplit(req.url)
        named = {v for _, v in path_ids(u.path)} | {v for _, v in parse_qsl(u.query)}
        named |= set(_VALUE.findall(req.body[:20_000])) | {v for k, v in req.headers if k.lower().startswith("x-")}
        before, where = len(self._given), f"{req.method} {u.path}"
        found = self._links(req.url, [resp.header("location")], where + " (Location)") if resp.header("location") else []
        if resp.status < 300:
            if resp.is_html:
                found += self._links(req.url, page_links(resp.body), where + " (link)")
            else:
                try:
                    found += self._json(req, json.loads(resp.body), where)
                except (ValueError, RecursionError):
                    pass
        new = 0
        for k in found:
            if k.value in named or k.noun in _NOT_OBJECTS or len(self._given) >= MAX_IDS:
                continue
            holders = self._given.setdefault((k.noun, k.value), {})
            old = holders.get(identity)
            new += old is None
            if old is None or not (old.link or old.listed_at) and (k.link or k.listed_at):
                holders[identity] = k
        return new

    def _links(self, base: str, links: Iterable[str], source: str) -> list:
        out, here = [], urlsplit(base)
        for link in links:
            try:
                u = urlsplit(urljoin(base, link))
            except ValueError:
                continue
            if (u.scheme, u.netloc) != (here.scheme, here.netloc):
                continue
            url = urlunsplit((u.scheme, u.netloc, u.path, u.query, ""))
            ids = path_ids(u.path)
            last = [s for s in u.path.split("/") if s][-1:]
            page = _EXTENSION.sub("", last[0]) if last else ""
            ids += [(noun(k) or noun(page), v) for k, v in parse_qsl(u.query) if _is_id_field(k) and _is_object_id(v)]
            whole = bool(ids) and (page == ids[-1][1] or bool(u.query))      # not /orders/55/delete
            out += [Known(n, v, source, tuple(ids[:i]), url if whole and i == len(ids) - 1 else "") for i, (n, v) in enumerate(ids) if n]
        return out

    def _json(self, req: Req, doc, where: str) -> list:
        u = urlsplit(req.url)
        above = tuple(path_ids(u.path))
        words = [s for s in (_EXTENSION.sub("", unquote(s)) for s in u.path.split("/")) if s and not _is_object_id(s)]
        about = "user" if _SELF.search(u.path) else noun(words[-1]) if words and not _VERSION.match(words[-1]) else ""
        ends_with_id = bool(above) and unquote(u.path.rstrip("/")).endswith(above[-1][1])
        out, links, seen = [], [], 0
        stack = [(doc, about, "$", True, False)]
        while stack and seen < MAX_NODES:
            node, kind, path, top, in_list = stack.pop()
            seen += 1
            inner = []                           # kept in document order: the first id of a list is the one that is tried
            if isinstance(node, dict):
                for key, value in node.items():
                    at, same = f"{path}.{key}", _singular("".join(_split(key))) in _WRAPPERS or noun(key) == about
                    if isinstance(value, (dict, list)):
                        ids = _is_id_field(key) and noun(key)
                        inner.append((value, ids or (kind if same else noun(key)), at, top and same and not ids, False))
                    elif isinstance(value, str) and "/" in value:
                        links.append(value)
                    elif _is_id_field(key) or key == "_id":
                        self._add(out, noun(key) or kind, value, where, at, above,
                                  req if in_list and top and not noun(key) and not ends_with_id and req.method == "GET" else None)
            elif isinstance(node, list):
                for item in node:
                    if isinstance(item, (dict, list)):
                        inner.append((item, kind, path + "[]", top, True))
                    elif top or path.lower().endswith(("ids", "uuids")):       # {"items": [7001, 7002]}
                        self._add(out, kind, item, where, path + "[]", above,
                                  req if top and not ends_with_id and req.method == "GET" else None)
            stack.extend(reversed(inner))
        return out + self._links(req.url, [v for v in links if re.match(r"(?:https?:/)?/[^\s]{1,2000}$", v)][:MAX_LINKS], where + " (link)")

    @staticmethod
    def _add(out: list, kind: str, value, where: str, path: str, above: tuple, listed: Optional[Req]) -> None:
        if isinstance(value, bool) or not isinstance(value, (str, int)) or not kind:
            return
        text = str(value)
        if not _VALUE.fullmatch(text) or not (_is_object_id(text) or re.search(r"\d", text)) or text in ("0", "-1"):
            return
        out.append(Known(kind, text, f"{where} ({path})", above, "", listed.url if listed else ""))

    # -- reading -------------------------------------------------------------

    def given(self, identity: str, kind: str, value: str) -> Optional[Known]:
        return self._given.get((kind, value), {}).get(identity)

    def owned_only(self, identity: str, kind: str = "") -> list:
        """Ids given to ``identity`` and to no other identity (an anonymous caller counts as one)."""
        return [who[identity] for (n, _), who in self._given.items() if set(who) == {identity} and kind in ("", n)]

    def is_only(self, identity: str, kind: str, value: str) -> bool:
        return set(self._given.get((kind, value), ())) == {identity}

    def requests_for(self, identity: str, worked: Iterable[Req], failed: Iterable[Req] = ()) -> list:
        """Reads of ids only ``identity`` was given, on routes that no request in ``worked`` covers: at most
        two ids for a route and twelve routes. ``failed``: captured requests whose object is gone; their
        address and headers serve as templates. Every id comes from an answer; none is varied or counted up."""
        from .tools.authz import id_kind, object_ids, substitute      # authz imports this module
        worked, failed = list(worked), [r for r in failed if r.method == "GET"]
        routes: dict = {}
        covered = {route(r.url) for r in worked}
        headers = {urlsplit(r.url).netloc: tuple(h for h in r.headers if h[0].lower() in ("accept", "x-requested-with"))
                   for r in reversed(worked)}
        for k in self.owned_only(identity):
            made = []
            for r in failed:
                slots = object_ids(r)
                if slots and noun(slots[-1].name) == k.noun and id_kind(slots[-1].value) == id_kind(k.value):
                    above = dict(k.parents)
                    made.append(substitute(r, {**{s.value: above[noun(s.name)] for s in slots if noun(s.name) in above},
                                               slots[-1].value: k.value}))
            for url in (k.link, f"{_bare(k.listed_at)}/{quote(k.value, safe='-._~@')}" if k.listed_at else ""):
                if url and not made:
                    made.append(Req(url, headers=headers.get(urlsplit(url).netloc, ())))
            for req in made:
                at = route(req.url) + ("?" + "&".join(n for n, _ in parse_qsl(urlsplit(req.url).query)) if urlsplit(req.url).query else "")
                if route(req.url) in covered or at not in routes and len(routes) >= MAX_ROUTES:
                    continue
                group = routes.setdefault(at, [])
                if len(group) < PER_ROUTE and all(b.req.url != req.url for b in group):
                    group.append(Built(req, k))
        return [b for group in routes.values() for b in group]


def _bare(url: str) -> str:
    u = urlsplit(url)
    return urlunsplit((u.scheme, u.netloc, _EXTENSION.sub("", u.path.rstrip("/")), "", ""))
