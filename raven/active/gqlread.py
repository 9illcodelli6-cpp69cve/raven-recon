"""Is this request one GraphQL query, and nothing that any server could take for more?

GraphQL reads travel by POST. Auto sends one only when the operator allowed it (``graphql-read``) and ``not_a_read``
finds nothing to object to. The document is parsed with RAVEN's own parser (``analyzers.graphql_intel``), never judged by
a search for words alone. A document that two parsers could read differently is refused, harmless or not: comments (where
does the line end?), block strings, characters outside ASCII, keys given twice, several operations of which a name picks
one, fragments that are unused, unknown or repeated. What is refused costs a line in the report; what is let through
wrongly is a write.

A server can still attach an effect to a query field. Names that say so (``deleteUser``, ``orderCancel``) are refused,
other names cannot be told from a read.
"""
from __future__ import annotations

import json
import re
from typing import Optional
from urllib.parse import parse_qsl, unquote, urlsplit

from ..analyzers.graphql_intel import GraphqlError, _lex, _Parser
from .http import Req

MAX_CHARS, MAX_TOKENS = 20_000, 4000            # of one document
MAX_DEPTH, MAX_FIELDS, MAX_PAGE = 16, 400, 100  # with fragments put in; MAX_PAGE: first, limit ...
MAX_LOOKUPS = 10                                # __typename and __type in one selection
_OVERRIDE = re.compile(r"(?:x-)?(?:(?:http|original|forwarded|rewrite|real)-)?method(?:-override)?", re.I)

_PATH = re.compile(r"(?:^|/)(?:graphql|gql)(?:/(?:v\d{1,2}|query|public|api))?/?$", re.I)
_JSON = re.compile(r"application/json(?:\s*;\s*charset\s*=\s*\"?utf-8\"?)?\s*", re.I)
_KEYS = frozenset({"query", "variables", "operationName"})
_ROOTS = re.compile(r"mutation|subscription", re.I)
_WRITES = re.compile(r"\b(?:mutation|subscription)\b[^{}]{0,500}\{", re.I)
_OPENS = re.compile(r"[\s\ufeff,]*(?:query\b[^{]{0,500})?\{\s*[A-Za-z_]", re.I)
_CALLED = re.compile(r"([A-Za-z_]\w{0,100})\s*(?=[({}]|$)")        # fields with arguments, a selection, or at the end of one
_PAGE = re.compile(r"^(?:first|last|limit|take|top|size|count|page_?size|per_?page|max\w*)$", re.I)
_LOOKUPS = ("__typename", "__type")
# The first word of a name acts; of these, the last word does too (``orderCancel``).
_LAST = frozenset("""delete remove destroy create update cancel send approve reject revoke reset purge upload publish archive
activate deactivate enable disable login logout register unregister signup signout subscribe unsubscribe redeem checkout refund withdraw
transfer impersonate logoff""".split())
_FIRST = _LAST | frozenset("""add insert upsert set edit save write put patch make submit post invite accept decline import
generate regenerate rotate run trigger execute exec start stop restart sync pay charge buy purchase deposit apply claim vote like unlike
follow unfollow block unblock ban unban mark move merge assign unassign attach detach link unlink lock unlock grant refresh request
confirm verify clear flush drop rename restore notify sign authenticate authorize export mutation resend wipe erase kill terminate
suspend unsuspend increment decrement toggle kick mute unmute join leave change replace close reopen pause resume dismiss acknowledge ack expire
invalidate provision deprovision deploy undo redo upvote downvote favorite unfavorite finalize complete finish process renew extend convert""".split())
# Below the root a name is a stored value far more often (``cancelReason``): only these, and not before such a noun.
_BELOW = frozenset("delete remove destroy erase wipe purge reset revoke deactivate disable logout send resend terminate kill".split())
_NOUNS = frozenset("""reason url uri date at on time count status state link policy allowed enabled by id ids text message token label title icon
type code note notes flag permission permissions""".split())


def overrides(name: str) -> bool:
    """A header by which some frameworks and proxies take another method than the one of the request line."""
    return bool(_OVERRIDE.fullmatch(name.strip().replace("_", "-")))


def graphql_path(url: str) -> bool:
    """The address says that it is a GraphQL endpoint: ``/graphql``, ``/api/gql/v1``, ``/index.php?graphql``."""
    u = urlsplit(url)
    return bool(_PATH.search(unquote(u.path))) and not u.query or u.query.lower() == "graphql"


def acts(name: str) -> bool:
    """The name of a query field says that it does something."""
    words = [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", name)]
    if not words:
        return False
    pairs = {"".join(words[:2]), "".join(words[-2:])}                     # logOut, sign_up
    return words[0] in _FIRST or words[-1] in _LAST or bool(pairs & _LAST)


def _acts_below(name: str) -> bool:
    words = [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", name)]
    return len(words) > 1 and words[0] in _BELOW and words[-1] not in _NOUNS


def _once(pairs: list) -> dict:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("a key is given twice")
    return out


def _constant(name: str):
    raise ValueError(f"{name} is no JSON")


def not_a_read(req: Req) -> str:
    """``""`` when ``req`` is one bounded GraphQL query to a GraphQL address, else why it may not count as a read."""
    if req.method != "POST":
        return f"{req.method} is not the POST of a GraphQL query"
    if not graphql_path(req.url):
        return "the address is not recognised as a GraphQL endpoint"
    names = [k.lower() for k, _ in req.headers]
    if any(map(overrides, names)) or {"content-encoding", "transfer-encoding"} & set(names):
        return "a header changes what the request means"
    kinds = [v for k, v in req.headers if k.lower() == "content-type"]
    if len(kinds) != 1 or not _JSON.fullmatch(kinds[0]):
        return "the body is not declared as one JSON document"
    if len(req.body) > 2 * MAX_CHARS:
        return "the body is too large"
    try:
        doc = json.loads(req.body, object_pairs_hook=_once, parse_constant=_constant)
    except (ValueError, RecursionError) as exc:
        return f"the JSON cannot be read in one way only ({str(exc)[:80]})"
    if not isinstance(doc, dict):
        return "a list of operations, not one"
    if set(doc) - _KEYS or not isinstance(doc.get("query"), str):
        return "more than a query with its variables" if set(doc) - _KEYS else "no query in it"
    variables, name = doc.get("variables"), doc.get("operationName")
    if not isinstance(variables, (dict, type(None))) or not isinstance(name, (str, type(None))):
        return "the variables or the operation name have the wrong type"
    return not_one_query(doc["query"], variables or {}, name)


def not_one_query(text: str, variables: Optional[dict] = None, operation: Optional[str] = None) -> str:
    """``""`` when ``text`` is one query operation within the limits, else why it is not."""
    if len(text) > MAX_CHARS:
        return "the document is too large"
    if re.search(r"[^\x20-\x7e\t\n\r]", text):
        return "characters that parsers treat differently"
    if '"""' in text:
        return "a block string, which parsers end differently"
    bare = re.sub(r'"(?:[^"\\\n\r]|\\.)*"', '""', text)
    if "#" in bare:
        return "a comment, which parsers end differently"
    try:
        tokens = _lex(text)
        if len(tokens) > MAX_TOKENS:
            return "the document is too large"
        defined = _Parser(tokens).parse_document()
    except (GraphqlError, RecursionError) as exc:
        return f"not a GraphQL document that RAVEN can read ({str(exc)[:80]})"
    for at, token in enumerate(tokens):
        if token[:2] == ("punct", "@") and (at + 1 >= len(tokens) or tokens[at + 1][1] not in ("include", "skip")):
            return "a directive whose effect is not known"
    operations = [d for d in defined if d.type != "fragment"]
    if any(d.type != "query" for d in operations):
        return f"it holds a {next(d.type for d in operations if d.type != 'query')}"
    if len(operations) != 1:
        return f"{len(operations)} operations, not one"
    if operation is not None and operation != operations[0].name:
        return "the operation name is not the one in the document"
    fragments = {d.name: d for d in defined if d.type == "fragment"}
    if len(fragments) != len(defined) - 1:
        return "a fragment is defined twice"
    try:
        return _Walk(fragments, variables or {}, {n: d for n, _, d in operations[0].variables}).check(operations[0])
    except _Refused as exc:
        return str(exc)
    except RecursionError:
        return "nested too deeply"


class _Refused(Exception):
    pass


class _Walk:
    """Looks at every field with the fragments put in, as the server does."""

    def __init__(self, fragments: dict, variables: dict, defaults: dict):
        self.fragments, self.variables, self.defaults = fragments, variables, defaults
        self.used: set = set()
        self.fields = 0

    def check(self, operation) -> str:
        for d in (operation, *self.fragments.values()):
            self._condition(d.type_condition)
        self._set(operation.selections, 1, ())
        return "" if self.used == set(self.fragments) else "a fragment is not used"

    @staticmethod
    def _condition(name: str) -> None:
        if _ROOTS.search(name):
            raise _Refused(f"a fragment on {name[:60]}")

    def _flat(self, selections, active: tuple):
        """The fields of one selection set, those of its fragments included."""
        for s in selections:
            if s.kind == "field":
                yield s, active
                continue
            inner, here = s.selections, active
            if s.kind == "inline":
                self._condition(s.name)
            elif s.name not in self.fragments or s.name in active:
                raise _Refused("a fragment is missing, or holds itself")
            elif len(active) >= MAX_DEPTH:
                raise _Refused("nested too deeply")
            else:
                self.used.add(s.name)
                inner, here = self.fragments[s.name].selections, (*active, s.name)
            if not inner:
                raise _Refused("an empty selection")
            yield from self._flat(inner, here)

    def _set(self, selections, depth: int, active: tuple) -> None:
        if depth > MAX_DEPTH:
            raise _Refused("nested too deeply")
        if not selections:
            raise _Refused("an empty selection")
        seen: dict = {}
        for field, here in self._flat(selections, active):
            self.fields += 1
            if self.fields > MAX_FIELDS:
                raise _Refused("too many fields")
            seen[field.name] = seen.get(field.name, 0) + 1
            if seen[field.name] > (MAX_LOOKUPS if field.name in _LOOKUPS else 1):
                raise _Refused(f"{field.name[:60]} is asked for more than once in one request")
            if (depth == 1 or field.args) and acts(field.name) or _acts_below(field.name):
                raise _Refused(f"the field {field.name[:60]} reads like an action")
            for name, value in field.args:
                self._page(name, value)
            if field.has_selection:
                self._set(field.selections, depth + 1, here)

    def _page(self, name: str, value: tuple) -> None:
        kind, held = value
        if kind == "variable":
            default = self.defaults.get(held)
            self._size(name, self.variables[held] if held in self.variables else default[1] if default else None)
        elif kind == "object":
            for key, inner in held:
                self._page(key, inner)
        elif kind == "list":
            for inner in held:
                self._page(name, inner)
        elif kind in ("int", "float"):
            self._size(name, held)

    @staticmethod
    def _size(name: str, value, level: int = 0) -> None:
        if isinstance(value, dict) and level < 20:
            for key, inner in value.items():
                _Walk._size(str(key), inner, level + 1)
        elif isinstance(value, list) and level < 20:
            for inner in value:
                _Walk._size(name, inner, level + 1)
        elif _PAGE.match(name) and re.fullmatch(r"-?[\d.eE+]{1,40}", str(value)) and abs(float(value)) > MAX_PAGE:
            raise _Refused(f"{name[:40]} asks for more than {MAX_PAGE}")


def writes_by_get(req: Req) -> bool:
    """A GET whose address carries a GraphQL mutation or subscription, or a query field that reads like an action. The path need not
    look like GraphQL: ``/index.php?graphql&query=...`` and ``/api?query=...`` are endpoints too."""
    u = urlsplit(req.url)
    named = bool(_PATH.search(unquote(u.path)))
    for name, value in parse_qsl(u.query, keep_blank_values=True, separator="&"):
        value = unquote(value) if "%7b" in value.lower() else value
        if named and name.lower() in ("query", "mutation") and _ROOTS.search(value) or _WRITES.search(value):
            return True
        if "{" in value and (named or _OPENS.match(value)) and any(acts(f) for f in _CALLED.findall(re.sub(r'"(?:[^"\\]|\\.)*"', '""', value))):
            return True
    return False


def asked_for(req: Req) -> str:
    """The fields of a query that ``not_a_read`` let through, for the log: names, no values."""
    doc = json.loads(req.body)
    defined = _Parser(_lex(doc["query"])).parse_document()
    return ", ".join(dict.fromkeys(s.name or "fragment" for d in defined if d.type == "query" for s in d.selections))[:300]
