"""API versions: does an older, newer or internal version answer what the current one refuses?

``apiver.weaker_sibling`` replaces the version in the path of a GET (``/v2/``, ``/api/v3/``) with its neighbours, ``v1``,
``v0``, ``beta`` and ``internal``, and compares who gets an answer. Two starting points:

* *Refused.* The current version answers 401 or 403 to this session. A sibling that gives the same session JSON data is a
  finding.
* *Needs a session.* The current version answers the session with JSON and refuses an anonymous visitor with 401 or
  403. A sibling that gives the anonymous visitor JSON of the same shape is a finding. The operator's session is never sent
  to a sibling here.

A public endpoint, or one that redirects to a login, is not examined. "Data" means a JSON document with content that is not
an error or notice object. Controls: a nonsense version (``v`` and three random digits) and a random name in place
of the last path segment on the sibling must not give that shape; the answer must repeat, and the current version must
still refuse. Values are never shown, only field names.

Requests without a finding: 0 for other paths and for an answer to a scan without a session, 1 on a public endpoint, else at most 7.
A hit adds 4; at most 11.
Limits: GET only, versions in the path only (not in a header, host or query), a session token inside the query is not
removed, and an old version whose route has another name is missed.
"""
from __future__ import annotations

import json
import re
import secrets
from typing import Optional
from urllib.parse import urlsplit, urlunsplit

from ..http import Req, Resp, is_credential
from ..model import Check, CheckInfo
from ..registry import register

MAX_SIBLINGS = 5
SAME_SHAPE = 0.6
_VERSION = re.compile(r"v(\d{1,2})(?:\.\d{1,2})?", re.I)
_REFUSED = (401, 403)
# A JSON object made of these alone says something about the request, not about the resource.
_NOTICE = frozenset("""error errors message messages msg status statuscode status_code code detail details title type instance
success ok timestamp path reason description error_description requestid request_id traceid trace_id deprecated deprecation
documentation documentation_url docs links link version apiversion api_version hint help method total count page pages
per_page perpage limit offset size next previous prev has_more hasmore""".split() + [""])


def version_at(path: str) -> Optional[int]:
    """Index of the version segment: among the first four, with something after it."""
    parts = path.split("/")
    return next((i for i, s in enumerate(parts[:5]) if _VERSION.fullmatch(s) and any(parts[i + 1:])), None)


def siblings(segment: str) -> list:
    n = int(_VERSION.fullmatch(segment)[1])
    v = segment[0]
    names = [f"{v}{n - 1}" if n > 0 else "", f"{v}{n + 1}", f"{v}1", "beta", "internal", f"{v}0"]
    return [s for s in dict.fromkeys(names) if s and s != segment][:MAX_SIBLINGS]


def shape(resp: Resp) -> frozenset:
    """Paths (three levels) of the fields that hold something in a JSON answer; empty when there is no data."""
    if not resp.ok or not 200 <= resp.status < 300 or not resp.is_json:
        return frozenset()
    try:
        doc = json.loads(resp.body[:1_000_000])
    except (ValueError, RecursionError):
        return frozenset()
    found: set = set()

    def walk(node, prefix, depth):
        if isinstance(node, list):
            for item in node[:3]:
                walk(item, prefix + "[]", depth)
        elif isinstance(node, dict):
            for key, value in list(node.items())[:200]:
                name = f"{prefix}.{re.sub(r'[^A-Za-z0-9_-]', '', str(key))[:60]}"
                if depth < 2:
                    walk(value, name, depth + 1)
                elif value:
                    found.add(name)
        elif node is not None and node != "":
            found.add(prefix or ".")

    try:
        walk(doc, "", 0)
    except RecursionError:
        return frozenset()
    top = {p.split(".")[1].partition("[")[0].lower() for p in found if p.startswith(".")}
    return frozenset() if top and top <= _NOTICE else frozenset(found)


def alike(a: frozenset, b: frozenset) -> float:
    """Share of the smaller set of fields that both have: an old version may return fewer or more."""
    return len(a & b) / min(len(a), len(b)) if a and b else 0.0


@register
class WeakerVersion(Check):
    info = CheckInfo(
        id="apiver.weaker_sibling", title="Another API version answers what this one refuses", scope="request", severity="high",
        cwe="CWE-285", tags=("api", "access-control"), model="Autorize-style comparison, kiterunner",
        remediation="Retire old versions at the gateway, or route every version through the same authentication and "
                    "authorization code. Do not expose internal and beta versions on public hosts.",
        references=("https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/",
                    "https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/"))

    def run_request(self, ctx, req, baseline):
        u = urlsplit(req.url)
        at = version_at(u.path) if req.method == "GET" else None
        if at is None:
            return
        parts = u.path.split("/")
        own, anonymous = shape(baseline), False

        def send(target: Req) -> Resp:
            if not anonymous:
                return ctx.send(target)
            kept = {k.lower(): (k, v) for k, v in (*ctx.client.headers, *target.headers) if not is_credential(k)}
            return ctx.send(target.with_(headers=tuple(kept.values())), identity=False)

        def version(name: str, last: str = "") -> Req:
            path = parts[:at] + [name] + parts[at + 1:]
            if last:
                path[max(i for i, s in enumerate(path) if s)] = last
            return req.with_(url=urlunsplit((u.scheme, u.netloc, "/".join(path), u.query, "")))

        if baseline.status not in _REFUSED:
            if not own or not any(is_credential(k) for k, _ in ctx.client.prepare(req).headers):
                return
            anonymous = True
            if send(req).status not in _REFUSED:
                return
        nobody = version(f"{parts[at][0]}{secrets.randbelow(900) + 100}")
        nonsense = send(nobody)
        if not nonsense.ok or shape(nonsense):
            return                                             # the version in the path means nothing here

        def same(found: frozenset, resp: Resp) -> bool:
            return alike(found, shape(resp)) >= SAME_SHAPE

        for name in siblings(parts[at]):
            target = version(name)
            resp = send(target)
            found = shape(resp)
            if not found or (anonymous and alike(own, found) < SAME_SHAPE):
                continue
            control = version(name, "rvn" + secrets.token_hex(5))
            # Not in turns, so that servers taking turns behind a balancer cannot imitate it.
            if not same(found, send(target)) or same(found, send(control)) or shape(send(nobody)) \
                    or send(req).status not in _REFUSED:
                return
            shown = target.with_(headers=tuple(h for h in req.headers if not is_credential(h[0]))) if anonymous else target
            fields = ", ".join(sorted({p.replace("[]", "").strip(".") for p in found} - {""})[:8])
            who = "an anonymous visitor" if anonymous else "this request"
            yield self.finding(
                url=target.url, request=shown, response=resp, steps=[req, control], confidence="confirmed" if anonymous else "firm",
                title=f"API version {name} answers what {parts[at]} refuses", param=name, point_kind="path",
                evidence=f"{parts[at]} refuses {who} ({baseline.status if not anonymous else '401/403'}), {name} answers the same operation "
                         f"with JSON data, twice" + (", in the shape the signed-in user gets" if anonymous else "")
                         + (f" (fields: {fields})" if fields else "") + f". A nonsense version ({nonsense.status}) and a random resource "
                         f"name on {name} do not.",
                description="The version has fewer checks than the current one. See whether the data is yours or public by design "
                            "before you report it: only the shape of the answer was compared, and no other id was tried.",
                detail={"current": parts[at], "sibling": name, "caller": "anonymous" if anonymous else "session",
                        "fields": sorted(found)[:40]})
            return
