"""Hidden ``user_id``-like names, tried with an id of the operator's other account."""
import json

import pytest

from raven.active.http import Req
from raven.active.session import coerce_params
from raven.active.tools import params as tool

from .lab import Lab

J = {"Content-Type": "application/json"}
WHO = {"Bearer aaaa-token-1": 71, "Bearer bbbb-token-2": 72}
ROWS = {71: [{"id": 30101, "user_id": 71, "item": "Team seat", "email": "alice@mail-lab.io"}],
        72: [{"id": 30303, "user_id": 72, "item": "Trial", "email": "bob@mail-lab.io"}]}


def site(name="user_id", check=False, rows=ROWS, public=False, strict=False, header=""):
    def orders(r):
        uid = WHO.get(r.headers.get("authorization")) or (71 if public else None)
        if uid is None:
            return 401, J, '{"error":"login"}'
        if strict and set(r.query) - {name, "status"}:
            return 400, J, '{"error":"unknown parameter"}'
        asked = r.headers.get(header) if header else r.query.get(name)
        if asked and asked.isdigit() and int(asked) in rows:
            if check and int(asked) != uid:
                return 403, J, '{"error":"forbidden"}'
            uid = int(asked)
        elif asked and asked.isdigit():
            return 200, J, '{"items": []}'
        return 200, J, json.dumps({"items": rows[uid]})
    return Lab({"/orders": orders})


def run(lab, identity=True, where="query", path="/orders?status=all", **kw):
    ids = {"bob": {"Authorization": "Bearer bbbb-token-2"}} if identity else {}
    with lab.session(headers={"Authorization": "Bearer aaaa-token-1"}, identities=ids) as s:
        return tool.run(s, coerce_params(tool, {"url": lab.url(path), "body_format": where, "wordlist": "alpha\nbeta", **kw}))


@pytest.mark.parametrize("kw", [{}, {"name": "ownerId"}, {"strict": True}])
def test_the_session_is_overridden(kw):
    lab = site(**kw)
    res = run(lab, other_ids=["72"] if kw.get("name") else [])
    f = next(f for f in res.findings if f.check_id == "params.identity_override")
    assert (f.severity, f.confidence, f.param) == ("high", "confirmed", kw.get("name", "user_id")) and f.cwe == "CWE-639"
    assert "email address" in f.evidence and "bob@mail-lab.io" not in json.dumps(res.to_dict())
    asked = {v for h in lab.hits for k, v in h.query.items() if k.lower().replace("_", "") in ("userid", "ownerid", "uid", "accountid")}
    assert {v for v in asked if v.isdigit() and int(v) < 2_000_000_000} <= {"72", "1", "2"}         # nobody else's id
    assert len([h for h in lab.hits if "72" in h.query.values()]) <= tool.OVERRIDE_REQUESTS and {h.method for h in lab.hits} == {"GET"}
    assert not any("=72" in u for u in res.urls)     # the address holds the other account's id: not for the crawler


def test_header_name():
    res = run(site(header="x-user-id"), where="header")
    assert [f.param for f in res.findings if f.check_id == "params.identity_override"] == ["X-User-Id"]


def overrides(res):
    return [f for f in res.findings if f.check_id == "params.identity_override"]


def test_correct_and_public_endpoints_are_no_finding():
    assert not overrides(run(site(check=True)))
    assert not overrides(run(site(name="unrelated")))
    res = run(site(public=True))                   # an open list with a filter: anonymous callers may use it as well
    assert not overrides(res) and any("looks public" in n for n in res.data["notes"])


def test_a_page_that_echoes_the_parameter_is_no_finding():
    def echo(r):
        uid = WHO.get(r.headers.get("authorization"))
        return 200, {"Content-Type": "text/html"}, f"<p>Orders of user {r.query.get('user_id', uid)}</p><p>nothing here yet</p>"
    assert not overrides(run(Lab({"/orders": echo}), other_ids=["72"]))


def test_what_was_not_tried_is_said():
    assert any("give one with --identity" in n for n in run(site(), identity=False).data["notes"])
    same = {71: [{"id": 1, "item": "x"}], 72: [{"id": 1, "item": "x"}]}
    assert any("were not tried" in n for n in run(site(rows=same)).data["notes"])


def test_override_never_writes():
    lab = site()
    with lab.session(headers={"Authorization": "Bearer aaaa-token-1"}, identities={"bob": {"Authorization": "Bearer bbbb-token-2"}},
                     allow=("safe", "state_changing")) as s:
        assert tool.override(s, Req(lab.url("/orders"), "POST"), "form", (), ["72"])["requests"] == 0 == len(lab.hits)
