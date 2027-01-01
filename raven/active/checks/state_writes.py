"""Checks that replay the operator's own JSON write: mass assignment and server-side prototype pollution.

Both are ``risk="state_changing"``: they run only when the operator opted in and only on a
POST/PUT/PATCH with a JSON object body that the operator supplied. They repeat that write with the
operator's own values plus the additions described here. DELETE is never replayed.

massassign.reflected (model: Param Miner, Arjun)
------------------------------------------------
Reads the object back with GET (the ``Location`` of the write, else ``<URL>/<id>`` when a POST answers
201 with an ``id``, else the same URL) and looks for
privileged-looking fields (role, owner, status, plan ...) that the write request does not offer.
None: nothing is sent. Then, in this order:

* *Stored.* An unknown property with a random name and value goes into the write. If a later GET
  returns it, the server binds whatever it is given. The GET does not carry the value, so this is
  not a reflection; a second random property repeats it. Reported as ``firm``.
* *Accepted by a strict schema.* If the unknown property is refused (400/422), up to three of the
  privileged fields are sent one by one with the value they ALREADY have. A field that is accepted
  where an unknown one is refused is part of the write schema. The server may still ignore it, so
  this is ``tentative``.

A privileged field is never given a new value. So a server that silently drops unknown properties
but binds known ones cannot be told from a safe one, and is not reported: that last step is the
operator's. Money fields are listed but not written, since the old value could undo a real change.
Cleanup: PUT is replayed as the operator wrote it, otherwise the added properties are set to null
(not when each POST creates a new object, where that would only add one more);
names that are still there are listed in the finding. At most 7 requests, 5 of them writes.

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
from typing import Optional
from urllib.parse import urljoin, urlsplit

from ...analyzers.mass_assignment import classify_field
from ..http import Req, Resp
from ..model import Check, CheckInfo
from ..registry import register

MAX_BODY = 50_000
MAX_FIELDS = 3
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

    def run_request(self, ctx, req, baseline):
        doc = writable(ctx, req, baseline)
        if doc is None:
            return
        wrapper = envelope(doc)
        sent = doc[wrapper] if wrapper else doc
        plain = req.with_(headers=[h for h in req.headers if h[0].lower() not in ("content-type", "content-length")])

        def created(written: Resp) -> str:
            """Address of the object a POST created, or "" when the answer does not tell."""
            if written.header("location") or req.method != "POST" or written.status != 201:
                return written.header("location")
            u, ident = urlsplit(req.url), matching_object(_load(written.body), {"id"}).get("id")
            if u.query or isinstance(ident, bool) or not re.fullmatch(r"[\w-]{1,64}", str(ident)) or ident is None:
                return ""
            return f"{u.path.rstrip('/')}/{ident}"

        def read(written: Resp) -> dict:
            url = urljoin(req.url, created(written))
            if urlsplit(url)[:2] != urlsplit(req.url)[:2]:      # another origin, or the same host without TLS
                url = req.url
            resp = ctx.send(plain.with_(method="GET", url=url, body=""))
            return matching_object(_load(resp.body), set(sent)) if resp.status == 200 else {}

        def write(extra: dict) -> Resp:
            return ctx.send(req.with_(body=add(doc, extra, wrapper)))

        before = read(baseline)
        fields = privileged_fields(before, sent)
        if not fields:
            return
        names = ", ".join(list(fields)[:8])
        marks = {"raven_" + secrets.token_hex(4): secrets.token_hex(6) for _ in range(2)}
        (first, value), (second, value2) = marks.items()

        answer = write({first: value})
        if answer.status == baseline.status:
            if read(answer).get(first) != value:
                return                              # dropped, or only echoed by the write itself
            answer = write({second: value2})
            after = read(answer)
            repeated = after.get(second) == value2
            if req.method == "POST" and created(answer):
                final, left = after, list(marks)
            else:
                final = read(ctx.send(req) if req.method == "PUT" else write(dict.fromkeys(marks)))
                left = [m for m in marks if m in final]
            if not repeated:
                return
            yield self.finding(
                url=req.url, request=req.with_(body=add(doc, {first: value}, wrapper)), response=answer,
                confidence="firm",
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
            accepted = write(same)
            if accepted.status != baseline.status:
                continue
            if write({second: value2}).status == answer.status and write(same).status == baseline.status:
                yield self.finding(
                    url=req.url, request=req.with_(body=add(doc, same, wrapper)), response=accepted,
                    confidence="tentative", title="Write schema accepts a privileged-looking field",
                    evidence=f"An unknown property is refused with {answer.status}, but \"{name}\" with the value it "
                             f"already has is accepted ({baseline.status}), twice. The normal write does not offer it. "
                             "No value was changed.",
                    description="The field is part of the write schema. Whether a different value is stored was not "
                                "tested; check it by hand on your own test object.",
                    detail={"accepted_field": name, "privileged_fields": fields})
            return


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
