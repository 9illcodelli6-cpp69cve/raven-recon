"""Reads that the answers so far call for, before the hunt compares accounts and spends its budget on checks.

Scripts and API descriptions name routes, not objects: ``/projects/{p}/invoices/{i}`` is asked for as ``/projects/1/invoices/1``,
is refused, and nothing behind it is ever tested. ``further`` completes such addresses with ids that account A itself was given
(``IdLedger``), asks for the list that an object stands in, leaves out query values that somebody made up, and adds a header
such as ``X-Tenant-Id`` that a script sends with the call. Each address is a plain read of account A. No id is guessed.
"""
from __future__ import annotations

import json
import re
from typing import Dict, Iterable, Iterator, List, Optional
from urllib.parse import parse_qsl, quote, unquote, unquote_plus, urlsplit, urlunsplit

from ..active.http import Req, is_credential
from ..active.idledger import _EXTENSION, _VERSION, IdLedger, _is_id_field, noun
from ..analyzers.authz_matrix import _is_object_id

MINE = "owner"
SAMPLES = frozenset({"", "0", "1", "test", "string", "undefined", "null"})      # what stands in for a value nobody knew
_PLACE = re.compile(r"\{[^{}/]{1,80}\}")


class _Ids:
    """Ids account A was given, by kind, those of a list first."""

    def __init__(self, ledger: IdLedger):
        self.by: Dict[str, list] = {}
        for (kind, _), who in list(ledger._given.items()):
            if MINE in who:
                self.by.setdefault(kind, []).append(who[MINE])
        for known in self.by.values():
            known.sort(key=lambda k: not (k.listed_at or k.link))

    def has(self, kind: str, value: str) -> bool:
        return any(k.value == value for k in self.by.get(kind, ()))

    def pick(self, kind: str, above: dict) -> str:
        """An id of this kind, one that was seen below the same parents where there is one."""
        known = self.by.get(kind, ())
        best = next((k for k in known if k.parents and all(above.get(n, v) == v for n, v in k.parents)), None) \
            or next((k for k in known if all(above.get(n, v) == v for n, v in k.parents)), None)
        return best.value if best else ""


def _complete(url: str, ids: _Ids, sample: bool) -> tuple:
    """``(address with A's own ids, address of the list where an id is not known)``, '' where there is none. ``sample``: only
    values that look made up are replaced; else the request failed, and every id that A was not given is in doubt."""
    u = urlsplit(url)
    out, before, above, missing = [], "", {}, ""
    for raw in u.path.split("/"):
        value = _EXTENSION.sub("", unquote(raw))
        slot = bool(value) and (_is_object_id(value) or bool(_PLACE.fullmatch(value))) and bool(noun(before)) and not _VERSION.match(before)
        if slot:
            kind = noun(before)
            if not ids.has(kind, value) and (not sample or value in SAMPLES or _PLACE.fullmatch(value)):
                own = ids.pick(kind, above)
                if not own:
                    missing = "/".join(out)
                    break
                raw = raw.replace(quote(value, safe="-._~@"), quote(own, safe="-._~@")) if quote(value, safe="-._~@") in raw else quote(own, safe="-._~@")
                value = own
            above[kind] = value
        elif value:
            before = value
        out.append(raw)
    if missing:
        return "", urlunsplit((u.scheme, u.netloc, missing, "", ""))
    pairs = []
    for piece in u.query.split("&") if u.query else ():
        name, eq, value = piece.partition("=")
        plain = unquote_plus(value)
        if eq and _is_id_field(unquote_plus(name)) and noun(unquote_plus(name)) and not ids.has(noun(unquote_plus(name)), plain) \
                and (not sample or plain in SAMPLES):
            own = ids.pick(noun(unquote_plus(name)), above)
            piece = f"{name}={quote(own, safe='-._~@')}" if own else piece
        pairs.append(piece)
    return urlunsplit((u.scheme, u.netloc, "/".join(out), "&".join(pairs), "")), ""


def _list_above(url: str) -> str:
    """``/projects/7/invoices`` for ``/projects/7/invoices/9``; '' when the address does not end with an object."""
    u = urlsplit(url)
    parts = u.path.rstrip("/").split("/")
    if len(parts) < 3 or not _is_object_id(_EXTENSION.sub("", unquote(parts[-1]))) or not noun(parts[-2]) or _VERSION.match(parts[-2]) \
            or _is_object_id(unquote(parts[-2])):
        return ""
    return urlunsplit((u.scheme, u.netloc, "/".join(parts[:-1]), "", ""))


def further(requests: Iterable[Req], status: Dict[str, int], thin: Iterable[str], headers: Dict[str, list], ledger: IdLedger) -> Iterator[Req]:
    """Reads worth asking for now, the likeliest first. ``status``: first answer by address; ``thin``: addresses that were answered
    without any data; ``headers``: names that scripts send, by address without query. The caller drops what it has asked already."""
    ids, thin = _Ids(ledger), set(thin)
    reads = [r for r in requests if r.method == "GET"]
    later: List[Req] = []
    for req in reads:
        got = status.get(req.url)
        good = got is not None and 200 <= got < 300 and req.url not in thin
        if not good:
            whole, above = _complete(req.url, ids, sample=got is None)
            if whole and whole != req.url:
                yield req.with_(url=whole)
            if above:
                yield Req(above)
            req = req.with_(url=whole) if whole else req
            bare = req.url.partition("?")[0]
            if bare != req.url and (req.url in thin or got in (400, 404, 422) or _made_up(req.url)):
                yield Req(bare, headers=req.headers)
        above = _list_above(req.url)
        if above and (good or ids.has(*_last(req.url))):
            later.append(Req(above))
    for url, names in headers.items():
        url = _complete(url, ids, sample=True)[0]
        for name in names if url and not _PLACE.search(url) else ():
            own = ids.pick(noun(name), {}) if noun(name) and not is_credential(name) and (_is_id_field(name) or name.lower().startswith("x-")) else ""
            if own:
                yield Req(url, headers={name: own})
    yield from later


def _last(url: str) -> tuple:
    parts = urlsplit(url).path.rstrip("/").split("/")
    return (noun(parts[-2]) if len(parts) > 1 else "", _EXTENSION.sub("", unquote(parts[-1])))


def _made_up(url: str) -> bool:
    pairs = parse_qsl(urlsplit(url).query, keep_blank_values=True)
    return bool(pairs) and all(v.lower() in SAMPLES or _PLACE.fullmatch(v) for _, v in pairs)


def sampled(req: Req) -> bool:
    """Does a write name its object by a value that only stands in for one (``{"account_id": 1}`` out of a script)?"""
    from ..active.tools.authz import object_ids
    return any(s.value.lower() in SAMPLES for s in object_ids(req) if s.kind != "header")


def empty(text: str) -> Optional[bool]:
    """Does a JSON answer hold no data at all (``{"items": []}``)? None when it is no JSON."""
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        return None
    stack, seen = [("", doc)], 0
    while stack and seen < 5000:
        name, node = stack.pop()
        seen += 1
        if isinstance(node, dict):
            stack.extend((str(k), v) for k, v in node.items())
        elif isinstance(node, list):
            stack.extend((name, v) for v in node)
        elif not (node is None or isinstance(node, bool) or node in ("", 0)) and not re.fullmatch(r"(?i)total\w*|count|page\w*|per_?page|limit|offset|status|ok|success|message", name):
            return False
    return True
