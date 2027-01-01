"""API version check: an old version with fewer checks, and its safe twins."""
import itertools
import json
import secrets

import pytest

from raven.active.checks import apiver
from raven.active.http import Req

from .lab import Lab, run_check

J = {"Content-Type": "application/json"}
H = {"Content-Type": "text/html"}
USERS = {"7": {"id": 7, "name": "Ann", "mail": "ann@x.test", "plan": {"name": "pro"}}}
AUTH = {"Authorization": "Bearer operator-token"}
WORST = 2 + 11


def answer(status, doc):
    return status, J, json.dumps(doc)


def user(r, open_=False, role=True):
    if not open_ and "authorization" not in r.headers:
        return answer(401, {"error": "sign in"})
    if not open_ and not role:
        return answer(403, {"error": "forbidden"})
    row = USERS.get(r.path.rpartition("/")[2])
    return answer(200, row) if row else answer(404, {"error": "no such user"})


def scan(routes, path="/api/v2/users/7", headers=AUTH, method="GET"):
    lab = Lab(routes, fallback=lambda r: answer(404, {"message": "no route"}))
    with lab.session(headers=headers, allow=("safe", "state_changing")) as s:
        s.client.back_off = lambda *a: None
        found = run_check(s, apiver.WeakerVersion(), Req(lab.url(path), method))
    assert len(lab.hits) <= WORST
    return found, lab.hits


@pytest.mark.parametrize("name", ["v1", "v3", "v0", "beta", "internal"])
def test_sibling_without_authentication(name):
    found, hits = scan({"/api/v2/*": user, f"/api/{name}/*": lambda r: user(r, open_=True)})
    assert len(found) == 1 and found[0].detail["sibling"] == name and found[0].confidence == "confirmed"
    assert not any("authorization" in h.headers for h in hits if "/v2/" not in h.path)     # the session stays on v2
    shown = str(found[0].to_dict())
    assert "ann@x.test" not in shown and "operator-token" not in shown and "mail" in shown


def test_sibling_without_the_role_check():
    found, _ = scan({"/api/v2/*": lambda r: user(r, role=False), "/api/v1/*": user})
    assert [(f.confidence, f.detail["caller"]) for f in found] == [("firm", "session")]


def test_list_and_changed_fields():
    rows = [{"id": 1, "name": "a", "mail": "m"}, {"id": 2, "name": "b", "mail": None}]
    old = lambda r: answer(200, [{"id": 1, "name": "a", "password_hash": "x"}]) if r.path == "/v1/users" else answer(404, {})
    new = lambda r: answer(200, rows) if "authorization" in r.headers else answer(401, {})
    assert len(scan({"/v2/*": new, "/v1/*": old}, "/v2/users?page=1")[0]) == 1


def test_public_or_sessionless_endpoints_cost_little():
    _, hits = scan({"/api/*": lambda r: user(r, open_=True)})
    assert len(hits) == 2 + 1
    _, hits = scan({"/api/*": lambda r: user(r, open_=True)}, headers=None)
    assert len(hits) == 2
    for path, method in (("/api/users/7", "GET"), ("/api/v2/", "GET"), ("/v2", "GET"), ("/api/v2/users/7", "POST")):
        assert len(scan({"/*": user}, path, method=method)[1]) == 2


def v2(r):
    return user(r, role=False)


count = itertools.count()
SAFE = {
    "same checks": lambda r: user(r),
    "echo": lambda r: answer(200, {"requested": r.path, "id": 7, "name": r.path, "mail": "x", "plan": {"name": 1}}),
    "constant error": lambda r: answer(500, {"error": "x"}),
    "error with status 200": lambda r: answer(200, {"success": False, "error": {"code": 401, "text": "sign in"}}),
    "retired": lambda r: answer(200, {"message": "v1 is retired", "docs": "https://x.test/docs", "version": "v1"}),
    "empty": lambda r: answer(200, {"data": [], "total": 0}),
    "null": lambda r: answer(200, {"data": None}),
    "random": lambda r: answer(200, {secrets.token_hex(3): secrets.token_hex(3)}),
    "waf": lambda r: (403, H, "<h1>Blocked</h1>"),
    "waf json": lambda r: answer(403, {"id": 7, "name": "blocked"}),
    "soft 404": lambda r: (200, H, "<div id=app></div>"),
    "soft 404 json": lambda r: answer(200, {"id": None, "name": "", "found": False, "hint": "x"}),
    "once": lambda r: answer(200, USERS["7"]) if next(count) % 2 else answer(401, {}),
    "deep": lambda r: (200, J, "[" * 100_000),
}


@pytest.mark.parametrize("current", [user, v2])
@pytest.mark.parametrize("name", SAFE)
def test_safe_twins(name, current):
    """Every version but the current one behaves like the twin, the nonsense one included."""
    assert scan({"/api/*": SAFE[name], "/api/v2/*": current})[0] == []


@pytest.mark.parametrize("name", [n for n in SAFE if n != "once"])
def test_safe_twin_only_on_v1(name):
    """The nonsense version is a plain 404 here, so the other controls have to do."""
    assert scan({"/api/v1/*": SAFE[name], "/api/v2/*": user})[0] == []
    assert scan({"/api/v1/*": SAFE[name], "/api/v2/*": v2})[0] == [] or name in ("same checks",)


def test_names():
    assert apiver.siblings("v2") == ["v1", "v3", "beta", "internal", "v0"] and apiver.siblings("v1")[:2] == ["v0", "v2"]
    assert apiver.version_at("/api/v2/users") == 2 and apiver.version_at("/a/v2") is None
