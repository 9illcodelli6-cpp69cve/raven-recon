"""Anti-CSRF tokens in a captured request: where they stand, and another account's own token in their place.

A replay as account B that lacks B's token is refused for that reason, which says nothing about the
ownership check behind it. ``find`` names the places of A's token: a header or a query, form, JSON or multipart field
that is called like one, or that repeats a cookie (double submit; also URL-encoded, or as one part of a signed
cookie such as ``token.signature``). ``derive`` makes B's value from B's own cookie, ``pick`` reads it from a page that B was
shown, ``put`` writes it. A's token is never sent with B's session: mixing them proves nothing.

Nothing here sends a request.
"""
from __future__ import annotations

import html
import json
import re
from dataclasses import dataclass
from itertools import islice
from typing import Callable, Optional
from urllib.parse import quote, unquote, unquote_plus, urlsplit, urlunsplit

from ..analyzers.csrf_review import _is_csrf_name
from .http import Req, Resp

_ALSO = frozenset({"wpnonce", "nonce", "formkey", "formtoken", "formtokenfield", "securitytoken", "sesskey", "crumb", "jenkinscrumb",
                   "ctoken", "requesttoken"})
_NEVER_TOKEN = frozenset({"authorization", "cookie", "proxy-authorization", "host", "content-type", "content-length", "user-agent",
                          "accept", "accept-language", "accept-encoding", "origin", "referer"})
_SAYS = re.compile(r"csrf|xsrf|cross[- ]?site request|request forgery|authenticity[ _]?token|anti-?forgery|verification ?token|"
                   r"(?:security|form|page) ?(?:token )?(?:has |is )?(?:expired|invalid|mismatch)|token mismatch|"
                   r"(?:invalid|missing|bad|wrong) (?:security |form )token|invalid nonce|nonce (?:verification|is invalid)", re.I)
_TAG = re.compile(r"<(?:input|meta)\b[^<>]{0,2000}>", re.I)
_ATTR = re.compile(r"""([\w:-]{1,40})\s{0,3}=\s{0,3}(?:"([^"]{0,4096})"|'([^']{0,4096})'|([^\s"'<>]{1,4096}))""")
_WORD = re.compile(r"csrf|xsrf|nonce", re.I)
_ASSIGNED = re.compile(r"""([\w$-]{0,40})["']?\s{0,3}[:=]\s{0,3}["']([^"'\s<>]{8,512})["']""")      # csrfToken: "...", after the word
MAX_WORDS = 500
_PART = re.compile(r'(Content-Disposition:\s{0,3}form-data;\s{0,3}name="([^"\r\n]{1,200})"[ \t]{0,3}(?:\r?\n[^\r\n]{1,500}){0,5}\r?\n\r?\n)'
                   r"(.*?)(?=\r?\n--)", re.I | re.S)
MAX_PAGE = 1_000_000


@dataclass(frozen=True)
class Slot:
    """One place of a token. ``place``: header | query | form | json | multipart. ``name``: the field, for
    JSON the keys that lead to it joined with a NUL. ``cookie``: the cookie it repeats; ``how``: in which form."""

    place: str
    name: str
    value: str
    cookie: str = ""
    how: str = ""

    @property
    def label(self) -> str:
        return self.name.split("\0")[-1]


def is_token_name(name: str) -> bool:
    return _is_csrf_name(name) or re.sub(r"[^a-z0-9]", "", name.lower()) in _ALSO


def says_so(resp: Resp) -> bool:
    """The refusal itself names the anti-CSRF token as its reason."""
    return resp.status == 419 or 400 <= resp.status < 500 and bool(_SAYS.search(resp.body[:20_000]))


# ── double submit ────────────────────────────────────────────────────────────

def _relation(cookie: str, value: str) -> str:
    if len(value) < 8:
        return ""
    for how in ("same", "unquoted", "quoted"):
        if derive(cookie, how) == value:
            return how
    for base in ("same", "unquoted"):
        for sep in ".|:":
            parts = derive(cookie, base).split(sep)
            if 1 < len(parts) <= 4 and value in parts:
                return f"{base} {sep} {parts.index(value)}"
    return ""


def derive(cookie: str, how: str) -> str:
    """The value a request repeats, made from a cookie's value."""
    base, _, rest = how.partition(" ")
    out = {"unquoted": unquote, "quoted": lambda v: quote(v, safe="")}.get(base, str)(cookie)
    if rest:
        sep, at = rest.split(" ")
        parts = out.split(sep)
        return parts[int(at)] if int(at) < len(parts) else ""
    return out


# ── places in a request ──────────────────────────────────────────────────────

def multipart(body: str, fn: Callable[[str, str], Optional[str]]) -> str:
    """``body`` with the value of each plain field (no file) replaced by ``fn(name, value)`` unless that is None."""
    def one(m):
        new = fn(m[2], m[3])
        return m[0] if new is None else m[1] + new
    return _PART.sub(one, body)


def _json_leaves(node, path=()):
    if isinstance(node, dict) and len(path) < 8:
        for k, v in node.items():
            yield from _json_leaves(v, (*path, k))
    elif isinstance(node, str) and path:
        yield path, node


def _document(req: Req):
    if req.body.lstrip()[:1] != "{":
        return None
    try:
        return json.loads(req.body)
    except (ValueError, RecursionError):
        return None


def _is_form(req: Req) -> bool:
    return req.content_type == "application/x-www-form-urlencoded"


def find(req: Req, cookies: dict, secret: Callable[[str, str], bool] = lambda name, value: False) -> list:
    """Slots of ``req``. ``cookies``: those of the account that sent it. ``secret(name, value)``: reads like a
    credential; only such a field may count as a repeated cookie when its name does not say CSRF."""
    places = [("header", k, v) for k, v in req.headers if k.lower() not in _NEVER_TOKEN]
    pairs = [("query", urlsplit(req.url).query)] + ([("form", req.body)] if _is_form(req) else [])
    places += [(place, unquote_plus(p.partition("=")[0]), unquote_plus(p.partition("=")[2])) for place, text in pairs
               for p in text.split("&") if "=" in p]
    places += [("json", "\0".join(path), v) for path, v in _json_leaves(_document(req))]
    if req.content_type == "multipart/form-data":
        multipart(req.body, lambda k, v: places.append(("multipart", k, v)))
    out = []
    for place, name, value in places:
        named = is_token_name(name.split("\0")[-1])
        if not value or not named and not secret(name.split("\0")[-1], value):
            continue
        cookie, how = next(((c, how) for c, v in cookies.items() if (how := _relation(v, value))), ("", ""))
        if named or cookie:
            out.append(Slot(place, name, value, cookie, how))
    return out


def put(req: Req, slot: Slot, value: Optional[str]) -> Req:
    """``req`` with ``value`` in the slot, also when the field is not there any more; None takes it out."""
    if slot.place == "header":
        return req.with_header(slot.name, value)
    if slot.place == "json":
        doc = _document(req)
        keys = slot.name.split("\0")
        node = doc
        for k in keys[:-1]:
            node = node.setdefault(k, {}) if isinstance(node, dict) else None
        if not isinstance(node, dict):
            return req
        if value is None:
            node.pop(keys[-1], None)
        else:
            node[keys[-1]] = value
        return req.with_(body=json.dumps(doc, ensure_ascii=False))
    if slot.place == "multipart":
        return req.with_(body=multipart(req.body, lambda k, v: (value or "") if k == slot.name else None))
    u = urlsplit(req.url)
    text, out, done = u.query if slot.place == "query" else req.body, [], value is None
    for p in text.split("&") if text else ():
        name = p.partition("=")[0]
        if unquote_plus(name) != slot.name:
            out.append(p)
        elif not done:
            out.append(f"{name}={quote(value, safe='-._~')}")
            done = True
    if not done:
        out.append(f"{quote(slot.name, safe='-._~[]')}={quote(value, safe='-._~')}")
    text = "&".join(out)
    return req.with_(url=urlunsplit((u.scheme, u.netloc, u.path, text, ""))) if slot.place == "query" else req.with_(body=text)


# ── tokens a page shows ──────────────────────────────────────────────────────

def offers(resp: Resp) -> list:
    """``[(name, value), ...]`` of the anti-CSRF tokens in a page or a JSON answer, or in a response header."""
    body, out = resp.body[:MAX_PAGE], [(k, v) for k, v in resp.headers.items() if _is_csrf_name(k) and len(v) >= 8]
    if resp.is_json:
        try:
            out += [(path[-1], v) for path, v in _json_leaves(json.loads(resp.body))
                    if is_token_name(path[-1]) or path[-1].lower() == "token" and any(map(is_token_name, path))]
        except (ValueError, RecursionError):
            pass
    else:
        for tag in _TAG.findall(body) if _WORD.search(body) or "token" in body.lower() or "key" in body.lower() else ():
            at = {k.lower(): html.unescape(a or b or c) for k, a, b, c in _ATTR.findall(tag)}
            name, value = at.get("name") or at.get("id") or at.get("property", ""), at.get("value") or at.get("content", "")
            if value and is_token_name(name):
                out.append((name, value))
        for m in islice(_WORD.finditer(body), MAX_WORDS):
            value = _ASSIGNED.match(body, m.end())
            if value:
                out.append((re.search(r"[\w$-]*$", body[max(0, m.start() - 40):m.start()])[0] + m[0] + value[1], value[2]))
    return [(k, v) for k, v in out if 4 <= len(v) <= 4096 and not re.search(r"[\r\n\x00]", v)]


def pick(resp: Resp, slot: Slot) -> str:
    """The token of ``resp`` that belongs in ``slot``: the same field name first, then the same shape."""
    plain = lambda s: re.sub(r"^x(?!srf)|[^a-z0-9]|token$", "", s.lower()).replace("xsrf", "csrf")
    shape = lambda v: (len(v), v.isalnum())
    got = sorted(offers(resp), key=lambda nv: (nv[0] != slot.label, plain(nv[0]) != plain(slot.label), shape(nv[1]) != shape(slot.value)))
    return got[0][1] if got else ""
