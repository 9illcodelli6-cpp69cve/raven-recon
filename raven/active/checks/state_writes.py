"""Checks that replay the operator's own write: mass assignment and server-side prototype pollution.

Both are ``risk="state_changing"``: they run only when the operator opted in and only on a
POST/PUT/PATCH with a JSON object body (mass assignment: or a URL-encoded form) that the operator supplied. They
repeat that write with the operator's own values plus the additions described here. DELETE is never replayed.

massassign.reflected (model: Param Miner, Arjun)
------------------------------------------------
Reads the object back with GET (the ``Location`` of the write, else ``<URL>/<id>`` when a POST answers
201 with an ``id``, else the page a form was sent from, else the same URL) and looks for
privileged-looking fields (role, owner, status, plan ...) that the write request does not offer. In a page these are the
form controls and texts like "Role: customer". None: nothing is sent. Then, in this order:

* *Stored.* An unknown property with a random name and value goes into the write. If a later GET
  returns it, the server binds whatever it is given. The GET does not carry the value, so this is
  not a reflection; a second random property repeats it. Reported as ``firm``.
* *Accepted by a strict schema.* If the unknown property is refused (400/422), up to three of the
  privileged fields are sent one by one with the value they ALREADY have. A field that is accepted
  where an unknown one is refused is part of the write schema. The server may still ignore it, so
  this alone is ``tentative``.
* *Takes effect.* Most servers drop unknown names and bind known ones. So a field of the operator's own object is
  changed for a moment, at most ``MAX_CHANGES`` fields one after the other: a role or group gets its own value with a random
  ending (``user-rv3f9c``, which exists nowhere), a flag the same value written differently (``false`` as ``0``), a number
  as text. Proof is a later GET that shows that value, twice, or an object that reacts (changes otherwise, or can no
  longer be read) until the old value is written back.

Never sent: a more privileged value, another owner, money, and a new text for a status, which could lock the
account. A value that already reads as administrator is left alone too. The old value is written back and read
again; the finding says what was changed and whether it is back, also when it is not or when the scan was stopped in
between. Two writes may reach the same object, so this check works on one request at a time.
Cleanup of unknown names: PUT is replayed as the operator wrote it, otherwise the added properties are set to null
(not when each POST creates a new object, where that would only add one more);
names that are still there are listed in the finding. At most 12 requests, 6 of them writes.

sspp.json (model: PortSwigger, server-side prototype pollution)
---------------------------------------------------------------
The published non-destructive techniques (an inherited property that shows up in the response, a
changed ``json spaces`` or error status) all work by really writing to ``Object.prototype``. On a
vulnerable server even a harmless random property then stays there for every user until the process
restarts, shows up in every ``for..in`` loop, and cannot be removed with a request. That is a
lasting effect on other people, so none of them is used. ``__proto__`` is not touched at all:
there is no value that is visible and that every merge routine leaves without a trace.

Instead one property that *cannot* be changed is aimed at: ``Object.prototype`` itself (the slot
``prototype`` of the function ``Object``) is read-only by specification. A recursive merge that
follows ``{"constructor": {"prototype": "x"}}`` from a plain object into ``Object`` therefore
fails with a TypeError in strict-mode code, and nothing is modified. Controls that must behave
normally: the same two keys with an empty object as value (so it is not a filter on the names) and
the same value below a random key (so it is not a type or unknown-key rule). Reported when the
probe gives a server error twice; ``confirmed`` if the response also shows that TypeError, else
``firm``. At most 7 requests (4 for a flat body).

Limits: finds only merges that run in strict mode, walk into ``constructor`` and let the error
reach the response. A miss does not mean the server is safe. Like any input that raises an
exception, the probe can end a Node process that has no error handling, so the check stops at once
when the server no longer answers or a gateway answers in its place.
"""
from __future__ import annotations

import json
import re
import secrets
import threading
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Optional
from urllib.parse import parse_qsl, urljoin, urlsplit

from ...analyzers.mass_assignment import classify_field
from ..http import Req, Resp, StopScan
from ..model import Check, CheckInfo, encode_pairs
from ..registry import register
from .csrf import _NEVER

MAX_BODY = 50_000
MAX_HTML = 300_000
MAX_FIELDS = 3
MAX_CHANGES = 2
RESERVE = 12                # requests that must be left before a value is changed, so that it can be put back
_PRIVILEGED = ("privilege", "ownership", "state", "money")      # also the order of interest


# ── JSON helpers ─────────────────────────────────────────────────────────────

def _load(text: str):
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def writable(ctx, req: Req, baseline: Resp) -> Optional[dict]:
    """The JSON object of a write that may be replayed, else None."""
    if req.method not in ("POST", "PUT", "PATCH") or not ctx.allows_risk("state_changing"):
        return None
    if not 200 <= baseline.status < 300 or len(req.body) > MAX_BODY:
        return None
    doc = _load(req.body)
    return doc if isinstance(doc, dict) and doc else None


def envelope(doc: dict) -> Optional[str]:
    """Key of a wrapper such as ``{"user": {...}}``."""
    key, value = next(iter(doc.items()))
    return key if len(doc) == 1 and isinstance(value, dict) and value else None


def add(doc: dict, extra: dict, wrapper: Optional[str]) -> str:
    """Body text of ``doc`` with ``extra`` appended, inside ``wrapper`` when given."""
    new = {wrapper: {**doc[wrapper], **extra}} if wrapper else {**doc, **extra}
    return json.dumps(new, ensure_ascii=False)


def matching_object(doc, names: set) -> dict:
    """The object in a response (itself or up to two wrappers down) that shares most names."""
    best, todo = {}, [(doc, 0)]
    while todo:
        node, depth = todo.pop(0)
        if isinstance(node, dict):
            if len(names & set(node)) > len(names & set(best)):
                best = node
            if depth < 2:
                todo += [(v, depth + 1) for v in list(node.values())[:50]]
    return best


# ── mass assignment ──────────────────────────────────────────────────────────

def privileged_fields(view: dict, sent: dict) -> dict:
    """``name -> class`` of fields the server returns but the write does not offer."""
    found = {}
    for name in list(view)[:500]:
        kind = classify_field(name)
        if name not in sent and kind.review_class in _PRIVILEGED and not kind.sensitive_name:
            found[name] = kind.review_class
    return dict(sorted(found.items(), key=lambda kv: _PRIVILEGED.index(kv[1])))


# Words a page uses for such a field; the property then has the same name with underscores.
_LABEL = r"(?:user |account |member )?(?:role|type|group|plan|tier)|access level|membership"
_LABELLED = re.compile(rf"(?:^|[\s,;(|])({_LABEL})\s?:\s?([\w.-]{{1,40}})(?=$|[\s,;)|])", re.I)


class _Shown(HTMLParser):
    """Form controls and labelled values of a page."""

    def __init__(self):
        super().__init__()
        self.controls, self.texts, self._select, self._skip = [], [], "", False

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in reversed(attrs)}
        self._skip = tag in ("script", "style")
        if tag == "select":
            self._select = a.get("name", "")
        elif tag == "option" and self._select and "selected" in a and "value" in a:
            self.controls.append((self._select, a["value"]))
        elif tag == "input" and a.get("name") and a.get("type", "text").lower() in ("text", "hidden"):
            self.controls.append((a["name"], a.get("value", "")))

    def handle_endtag(self, tag):
        self._skip = False
        if tag == "select":
            self._select = ""

    def handle_data(self, data):
        text = " ".join(data.split())
        if text and not self._skip:
            self.texts.append(text)


def shown_fields(body: str) -> dict:
    """``name -> value`` a page shows. A name with two different values says nothing about *this* object and is left out."""
    page = _Shown()
    page.feed(body[:MAX_HTML])
    page.close()
    pairs = [*page.controls, *(m.groups() for t in page.texts for m in _LABELLED.finditer(t[:2000]))]
    pairs += [(name.rstrip(" :"), value) for name, value in zip(page.texts, page.texts[1:])
              if re.fullmatch(rf"(?:{_LABEL})\s?:?", name, re.I) and re.fullmatch(r"[\w.-]{1,40}", value)]
    seen: dict = {}
    for name, value in pairs:
        seen.setdefault(name if (name, value) in page.controls else name.lower().replace(" ", "_"), set()).add(value)
    return {name: next(iter(values)) for name, values in seen.items() if len(values) == 1}


@dataclass
class _Object:
    """The operator's write and the object behind it."""

    ctx: Any
    req: Req
    sent: dict                          # names and values the write offers
    doc: Optional[dict] = None          # JSON body; None for a form
    wrapper: Optional[str] = None
    place: str = ""                     # Location of the operator's own write

    @classmethod
    def of(cls, ctx, req: Req, baseline: Resp) -> Optional["_Object"]:
        doc = writable(ctx, req, baseline)
        if doc is not None:
            wrapper = envelope(doc)
            return cls(ctx, req, doc[wrapper] if wrapper else doc, doc, wrapper, baseline.header("location"))
        if req.method not in ("POST", "PUT", "PATCH") or not ctx.allows_risk("state_changing") or len(req.body) > MAX_BODY \
                or req.content_type != "application/x-www-form-urlencoded" or not 200 <= baseline.status < 400 \
                or _NEVER.search(urlsplit(req.url).path):
            return None
        fields = dict(parse_qsl(req.body, keep_blank_values=True))
        return cls(ctx, req, fields, place=baseline.header("location")) if fields else None

    def with_(self, extra: dict) -> Req:
        if self.doc is not None:
            return self.req.with_(body=add(self.doc, extra, self.wrapper))
        return self.req.with_(body=f"{self.req.body}&{encode_pairs((k, str(v)) for k, v in extra.items())}")

    def write(self, extra: dict) -> Resp:
        return self.ctx.send(self.with_(extra))

    def created(self, written: Resp) -> str:
        """Address of the object a POST created, or "" when the answer does not tell."""
        if written.header("location") or self.req.method != "POST" or written.status != 201:
            return written.header("location")
        u, ident = urlsplit(self.req.url), matching_object(_load(written.body), {"id"}).get("id")
        if u.query or isinstance(ident, bool) or not re.fullmatch(r"[\w-]{1,64}", str(ident)) or ident is None:
            return ""
        return f"{u.path.rstrip('/')}/{ident}"

    def makes_new(self, written: Resp) -> bool:
        """Each write adds an object, so there is nothing to put back."""
        where = self.created(written)
        return self.req.method == "POST" and bool(where) and (written.status == 201 or where != self.place)

    def page(self, written: Resp) -> Resp:
        where = self.created(written) or (self.req.header("referer") if self.doc is None else "")
        url = urljoin(self.req.url, where)
        if urlsplit(url)[:2] != urlsplit(self.req.url)[:2]:     # another origin, or the same host without TLS
            url = self.req.url
        headers = [h for h in self.req.headers if h[0].lower() not in ("content-type", "content-length")]
        return self.ctx.send(self.req.with_(method="GET", url=url, body="", headers=headers))

    def view(self, page: Resp) -> dict:
        if page.status != 200:
            return {}
        return shown_fields(page.body) if page.is_html else matching_object(_load(page.body), set(self.sent))

    def read(self, written: Resp) -> dict:
        return self.view(self.page(written))


def _same(a, b) -> bool:
    """Equal as JSON: ``0`` is not ``false`` here."""
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


_LOCKS = re.compile(r"stat(?:us|e)|active|enabled|lock|bann|suspend|delet|archiv|block|frozen|publish|approv|verif|confirm|kyc", re.I)
_HIGH = re.compile(r"admin|owner|root|super|staff|manager|all|\*", re.I)


def other_value(name: str, kind: str, old):
    """A value for ``name`` that is not ``old``, gives nobody more rights and can be taken back; None when there is none."""
    if kind not in ("privilege", "state"):
        return None
    if isinstance(old, (bool, int)):
        return int(old) if isinstance(old, bool) else str(old)
    if isinstance(old, str) and re.fullmatch(r"[A-Za-z][\w.-]{0,30}(?<!-rv[0-9a-f]{6})", old) and not _HIGH.search(old) and not _LOCKS.search(name):
        return f"{old}-rv{secrets.token_hex(3)}"
    return None


@register
class MassAssignment(Check):
    info = CheckInfo(
        id="massassign.reflected", title="Write request binds properties it should not accept (mass assignment)",
        scope="request", severity="medium", risk="state_changing", cwe="CWE-915", tags=("api", "access-control"),
        model="Param Miner, Arjun",
        remediation="Bind requests to an explicit list of writable fields per operation and role, and reject or drop "
                    "everything else; set privileged fields only in code.",
        references=("https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html"))

    _one = threading.Lock()

    def run_request(self, ctx, req, baseline):
        obj = _Object.of(ctx, req, baseline)
        if obj is None:
            return
        found, stop = [], None
        with self._one:                     # another request on the same object would take our value for the original
            try:
                for finding in self._test(ctx, req, baseline, obj):
                    found.append(finding)
            except StopScan as exc:
                stop = exc
        yield from found                    # a stop must not hide what was changed
        if stop:
            raise stop

    def _test(self, ctx, req, baseline, obj):
        before = obj.read(baseline)
        fields = privileged_fields(before, obj.sent)
        if not fields:
            return
        names = ", ".join(list(fields)[:8])
        marks = {"raven_" + secrets.token_hex(4): secrets.token_hex(6) for _ in range(2)}
        (first, value), (second, value2) = marks.items()

        answer = obj.write({first: value})
        if answer.status == baseline.status:
            page = obj.page(answer)
            unchanged = obj.view(page)
            if unchanged.get(first) != value:
                if value not in page.body:          # a page that shows whatever was sent proves nothing
                    steady = [f for f in fields if f in unchanged and _same(unchanged[f], before[f])]
                    yield from self._changes(obj, before, fields, baseline, steady)
                return
            answer = obj.write({second: value2})
            after = obj.read(answer)
            repeated = after.get(second) == value2
            if req.method == "POST" and obj.created(answer):
                final, left = after, list(marks)
            else:
                final = obj.read(ctx.send(req) if req.method == "PUT" else obj.write(dict.fromkeys(marks)))
                left = [m for m in marks if m in final]
            if not repeated:
                return
            yield self.finding(
                url=req.url, request=obj.with_({first: value}), response=answer, confidence="firm",
                evidence=f"Two unknown properties ({first}, {second}) added to the write were stored and came back in a "
                         f"later GET. The same object has privileged-looking fields that the write does not offer: "
                         f"{names}. They were not changed by this test.",
                description="The server stores properties it does not know, so it most likely also takes the privileged "
                            "ones. Confirm by hand on your own test object." + (
                                f" Left on your object after cleanup: {', '.join(left)}." if left else ""),
                detail={"privileged_fields": fields, "left_on_object": left,
                        "changed_fields": [f for f in fields if final.get(f) != before.get(f)]})
            return

        if answer.status not in (400, 422):
            return
        for name in [f for f, kind in fields.items() if kind != "money"][:MAX_FIELDS]:
            same = {name: before[name]}
            accepted = obj.write(same)
            if accepted.status != baseline.status:
                continue
            if obj.write({second: value2}).status == answer.status and obj.write(same).status == baseline.status:
                shown = False
                for finding in self._changes(obj, before, fields, baseline, [name]):
                    shown = True
                    yield finding
                if shown:
                    return
                yield self.finding(
                    url=req.url, request=obj.with_(same), response=accepted,
                    confidence="tentative", title="Write schema accepts a privileged-looking field",
                    evidence=f"An unknown property is refused with {answer.status}, but \"{name}\" with the value it "
                             f"already has is accepted ({baseline.status}), twice. The normal write does not offer it.",
                    description="The field is part of the write schema. That another value is stored was not "
                                "shown; check it by hand on your own test object.",
                    detail={"accepted_field": name, "privileged_fields": fields})
            return

    def _changes(self, obj, before, fields, baseline, names):
        """Give one field after the other a harmless other value and look whether it arrives."""
        values = {n: other_value(n, fields[n], before[n]) for n in names}
        # Text first: a typed model may turn 0 back into false.
        todo = sorted((n for n in names if values[n] is not None), key=lambda n: not isinstance(before[n], str))
        if todo and obj.ctx.client.remaining < RESERVE:
            obj.ctx.note(f"{self.info.id}: {obj.req.method} {obj.req.url}: no field was changed, because too few requests are left "
                         "to put it back"[:300])
            return
        for name in todo[:MAX_CHANGES]:
            old, new = before[name], values[name]
            answer = obj.write({name: new})
            if answer.ok and answer.status != baseline.status and answer.status < 500:
                continue
            try:
                after = obj.read(answer)
                if name not in after:            # a reading error, or an account that lost its access
                    after = obj.read(answer)
                if _same(after.get(name), old):
                    continue
                yield self._changed(obj, name, old, new, after.get(name), answer, fields)
            except StopScan:
                yield self.finding(
                    url=obj.req.url, request=obj.with_({name: new}), response=answer, confidence="tentative", param=name,
                    point_kind="form" if obj.doc is None else "json", title="Test stopped while a field was changed: check your object",
                    evidence=f"\"{name}\" was sent as {json.dumps(new)} and the scan was stopped before the old value {json.dumps(old)} was "
                             "written back and read again.",
                    description=f"Look at \"{name}\" of your own test object and set it back to {json.dumps(old)} by hand if needed.",
                    detail={"privileged_fields": fields, "changed": {"field": name, "from": old, "sent": [new]}, "restored": False})
                raise
            return

    def _changed(self, obj, name, old, new, now, answer, fields):
        """The field left its old value: repeat, put it back, read again, and tell all of it."""
        def shows(got, wanted):
            return _same(got, wanted) or isinstance(got, str) and got.lower() == str(wanted).lower()

        text, fresh, proven, repeated = isinstance(old, str), obj.makes_new(answer), shows(now, new), False
        sent = [new]
        if proven:
            # For a flag or number the old value is the second try: it has to come back as it was.
            again = other_value(name, fields[name], old) if text else old
            sent += [again] if text else []
            repeated = shows(obj.read(obj.write({name: again})).get(name), again)
        # A page that shows another letter case than it was sent probably does the same with the old value.
        original = old.lower() if text and proven and now != new else old
        final = now if fresh else obj.read(obj.write({name: original})).get(name)
        back = not fresh and _same(final, old)
        if proven:
            second = "a second random value arrived the same way" if text else "the old value came back the same way"
            told = f"\"{name}\", which the write does not offer, was sent as {json.dumps(new)} and a later GET showed it; " \
                   f"{second if repeated else 'a repeat did not show it'}."
            confidence = "confirmed" if repeated else "firm"
        else:
            told = f"\"{name}\", which the write does not offer, was sent as {json.dumps(new)}. After that a GET " + (
                "no longer returned the object" if now is None else f"showed {json.dumps(now)}") + (
                "; with the old value written back it was as before." if back else ".")
            confidence = "firm" if back else "tentative"
        state = ("Each write made a new object; these are left." if fresh else
                 f"It was {json.dumps(old)} before and was written back: a GET shows it again." if back else
                 f"NOT RESTORED: it was {json.dumps(old)} before, and after writing that back a GET shows "
                 f"{json.dumps(final) if final is not None else 'nothing'}. Repair your test object by hand.")
        rest = [f for f in fields if f != name]
        return self.finding(
            url=obj.req.url, request=obj.with_({name: new}), response=answer, confidence=confidence, param=name,
            point_kind="form" if obj.doc is None else "json",
            title="Write request changes a privileged-looking field (mass assignment)",
            evidence=f"{told} An unknown property had no such effect. {state}",
            description=f"Changed by this test on your own object: {name}. {state}",
            detail={"privileged_fields": fields, "changed": {"field": name, "from": old, "sent": sent, "now": final},
                    "restored": back, "not_tested": [
                        "Whether a more privileged value is accepted and gives more rights: RAVEN never sends one.",
                        *([f"Other privileged-looking fields, left as they are: {', '.join(rest[:8])}."] if rest else [])]})


# ── server-side prototype pollution ──────────────────────────────────────────

_READ_ONLY = re.compile(r"read.only property[^a-z]{1,12}prototype", re.I)


@register
class JsonPrototypePollution(Check):
    info = CheckInfo(
        id="sspp.json", title="JSON body is merged into shared prototypes (server-side prototype pollution)",
        scope="request", severity="high", risk="state_changing", cwe="CWE-1321", tags=("injection", "nodejs"),
        model="PortSwigger server-side prototype pollution",
        remediation="Update the merge library, or merge into Object.create(null) / Map and skip the keys __proto__, "
                    "constructor and prototype; validate the body against a strict schema first.",
        references=("https://portswigger.net/web-security/prototype-pollution/server-side",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.html"))

    def run_request(self, ctx, req, baseline):
        doc = writable(ctx, req, baseline)
        if doc is None:
            return
        value, other = "rv" + secrets.token_hex(4), "raven_" + secrets.token_hex(4)
        for wrapper in dict.fromkeys((None, envelope(doc))):
            def send(extra):
                request = req.with_(body=add(doc, extra, wrapper))
                return request, ctx.send(request)

            def failed(resp):
                return resp.status >= 500 or bool(_READ_ONLY.search(resp.body[:50_000]))

            probe = {"constructor": {"prototype": value}}
            request, resp = send(probe)
            if not resp.ok or resp.status in (502, 503, 504):
                return                              # the service may be down: send nothing more
            if not failed(resp):
                continue
            controls = ({"constructor": {"prototype": {}}}, {other: {"prototype": value}})
            if any(r.status != baseline.status or failed(r) for r in (send(c)[1] for c in controls)):
                continue
            again = send(probe)[1]
            if again.status != resp.status or not failed(again):
                return
            named = bool(_READ_ONLY.search(again.body[:50_000]))
            yield self.finding(
                url=req.url, request=request, response=again, confidence="confirmed" if named else "firm",
                param=f"{wrapper}.constructor.prototype" if wrapper else "constructor.prototype", point_kind="json",
                evidence=f"constructor.prototype set to a string gives {again.status} twice"
                         + (", with the JavaScript error for writing the read-only Object.prototype" if named else "")
                         + f"; the same keys with an empty object, and the same value under a random key, give "
                         f"{baseline.status}.",
                description="The body is merged recursively into the shared Object constructor, so a property name "
                            "under constructor.prototype would be added to every object in the process. This test only "
                            "aimed at a slot that cannot be changed, so nothing was polluted.")
            return
