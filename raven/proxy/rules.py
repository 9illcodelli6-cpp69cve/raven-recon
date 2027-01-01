"""Which connections are recorded, and the operator's match-and-replace rules.

The decision is taken once, from the scope and the operator's choices, before any name is resolved.
Nothing a target does can move a host from "record" to "pass": a site must not be able to hide itself.

Replacement rules are a JSON list; each names one in-scope host (or ``*.`` wildcard) and is literal,
there are no regular expressions:

    [{"host": "app.example.com", "in": "request", "part": "header", "name": "X-Role", "replace": "admin"},
     {"host": "app.example.com", "in": "request", "part": "url", "find": "debug=0", "replace": "debug=1"},
     {"host": "app.example.com", "in": "response", "part": "body", "find": "\\"isPro\\":false", "replace": "\\"isPro\\":true"}]

A header rule without "find" sets the header ("replace": null removes it). A rule can not touch
framing or ``Host``. It never carries a credential to another host: a credential-named header needs an
exact host and https, and a replacement holding a credential seen only on other hosts is left out.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Optional

from ..active.http import is_credential
from ..scope import matches, rule
from .wire import TOKEN, _HOP

RECORD, PASS, BLOCK = "record", "pass", "block"
MAX_RULES, MAX_TEXT = 50, 64 * 1024
MAX_REWRITE = 1024 * 1024                # bodies larger than this pass unchanged
_FIXED = _HOP | {"host", "content-length", "content-encoding", "expect", "cookie2"}


class Decision:
    def __init__(self, scope, outside: str = BLOCK, pass_hosts=()):
        if outside not in (BLOCK, PASS):
            raise ValueError("outside must be block or pass")
        self.scope, self.outside = scope, outside
        self.passed = tuple(rule(h) for h in pass_hosts)

    def __call__(self, host: str, port: int) -> tuple:
        """``(verdict, reason)`` for a connection to ``host:port``."""
        scope = self.scope
        authority = f"[{host}]" if ":" in host else host
        if scope.allows_url(f"https://{authority}:{port}/"):
            return RECORD, ""
        if any(matches(host, r) for r in scope.exclude):
            return BLOCK, "excluded by you"
        if scope.allows_host(host):
            return BLOCK, f"port {port} is not in scope"
        if (self.outside == PASS or any(matches(host, r) for r in self.passed)) and port in {80, 443, *scope.ports}:
            return PASS, ""
        return BLOCK, "not in scope"


@dataclass(frozen=True)
class Rule:
    number: int
    host: str
    direction: str                      # request | response
    part: str                           # header | url | body
    name: str
    find: Optional[str]
    replace: Optional[str]


def load(text: str, scope) -> tuple:
    """Rules of a JSON file, checked against the scope. ``ValueError`` names the rule that is wrong."""
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"the rules file is not JSON: {exc}") from None
    if not isinstance(doc, list) or len(doc) > MAX_RULES:
        raise ValueError(f"the rules file must hold a list of at most {MAX_RULES} rules")
    return tuple(_one(i, item, scope) for i, item in enumerate(doc, 1))


def _one(number: int, item, scope) -> Rule:
    where = f"rule {number}"
    if not isinstance(item, dict) or set(item) - {"host", "in", "part", "name", "find", "replace"}:
        raise ValueError(f"{where}: allowed keys are host, in, part, name, find, replace")
    texts = {k: item.get(k) for k in ("host", "in", "part", "name", "find", "replace")}
    if any(v is not None and (not isinstance(v, str) or len(v) > MAX_TEXT) for v in texts.values()):
        raise ValueError(f"{where}: every value is a text of at most {MAX_TEXT} characters")
    try:
        host = rule(texts["host"] or "")
    except ValueError as exc:
        raise ValueError(f"{where}: host: {exc}") from None
    sample = "x" + host[1:] if host.startswith("*.") else host
    if not scope.allows_host(sample):
        raise ValueError(f"{where}: {host} is not in scope")
    direction, part, name = texts["in"], texts["part"], texts["name"] or ""
    find, replace = texts["find"], texts["replace"]
    if direction not in ("request", "response") or part not in ("header", "url", "body") or part == "url" and direction == "response":
        raise ValueError(f"{where}: in is request or response, part is header, body or (in a request) url")
    if part == "header":
        if not TOKEN.fullmatch(name) or name.lower() in _FIXED or name.lower().startswith(("proxy-", "sec-websocket-")):
            raise ValueError(f"{where}: this header cannot be changed")
        if is_credential(name) and host.startswith("*."):
            raise ValueError(f"{where}: a credential header needs one exact host, not a wildcard")
        if replace is not None and (any(ord(c) < 32 or ord(c) == 127 for c in replace) or not _latin(replace)):
            raise ValueError(f"{where}: control or non-Latin characters in a header value")
        if find is not None and replace is None:
            raise ValueError(f"{where}: find needs replace")
    elif not find or replace is None or name:
        raise ValueError(f"{where}: a {part} rule needs find and replace, and no name")
    elif part == "url" and any(not 33 <= ord(c) < 127 or c == "#" for c in replace):
        raise ValueError(f"{where}: characters that cannot stand in a URL")
    return Rule(number, host, direction, part, name, find, replace)


def _latin(text: str) -> bool:
    try:
        text.encode("latin-1")
    except UnicodeEncodeError:
        return False
    return True


class Rewriter:
    """Applies the rules of one host. ``edits`` collects what was changed, for the record."""

    def __init__(self, rules, vault):
        self.rules, self._vault = tuple(rules), vault

    def _for(self, host: str, secure: bool, direction: str, part: str, edits: list):
        for r in self.rules:
            if r.direction != direction or r.part != part or not matches(host, r.host):
                continue
            if part == "header" and r.replace is not None and is_credential(r.name) and not secure:
                edits.append(f"rule {r.number} left out: no credential over plain http")
            elif direction == "request" and r.replace and self._vault.foreign(r.replace, host):
                edits.append(f"rule {r.number} left out: it holds a credential of another host")
            else:
                yield r

    def headers(self, pairs: list, host: str, secure: bool, direction: str, edits: list) -> list:
        for r in self._for(host, secure, direction, "header", edits):
            low, old = r.name.lower(), pairs
            if r.find is not None:
                pairs = [(k, v.replace(r.find, r.replace) if k.lower() == low else v) for k, v in pairs]
            else:
                pairs = [(k, v) for k, v in pairs if k.lower() != low] + ([] if r.replace is None else [(r.name, r.replace)])
            if pairs != old:
                edits.append(f"rule {r.number} changed header {r.name}")
        return pairs

    def url(self, target: str, host: str, secure: bool, edits: list) -> str:
        for r in self._for(host, secure, "request", "url", edits):
            new = target.replace(r.find, r.replace)
            if new != target and new.startswith("/"):
                target = new
                edits.append(f"rule {r.number} changed the URL")
        return target

    def wants_body(self, host: str, direction: str) -> bool:
        return any(r.part == "body" and r.direction == direction and matches(host, r.host) for r in self.rules)

    def body(self, data: bytes, host: str, secure: bool, direction: str, edits: list) -> bytes:
        for r in self._for(host, secure, direction, "body", edits):
            new = data.replace(r.find.encode("utf-8", "replace"), r.replace.encode("utf-8", "replace"))
            if new != data and len(new) <= 4 * MAX_REWRITE:
                data = new
                edits.append(f"rule {r.number} changed the body")
        return data
