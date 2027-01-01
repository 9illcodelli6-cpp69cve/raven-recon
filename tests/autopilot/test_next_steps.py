"""What Auto held, handed over: each command is one the real parser takes, each file one it reads, and no session value is in any."""
import json
import re
import shlex
from types import SimpleNamespace

import pytest

from raven.active import registry
from raven.active.cli import parser
from raven.active.gqlread import not_a_read
from raven.active.http import Req, Resp
from raven.active.idledger import IdLedger
from raven.active.seeds import parse
from raven.autopilot import nextsteps
from raven.autopilot.report import to_markdown
from raven.autopilot.rules import Rules
from tests.active.lab import Lab

from .helpers import hunt, page, rules
from .test_cli import AUTO, auto, lab  # noqa: F401  (``lab`` is a fixture)
from .test_handover import BOB, two_accounts
from .test_hunt import SMALL, only, skill  # noqa: F401  (``only`` is a fixture)

H = "https://app.example.com"
FORM, JSONS = {"Content-Type": "application/x-www-form-urlencoded"}, {"Content-Type": "application/json"}
SECRET = "s3cret-session-value-1234"


def session(headers=(("Cookie", f"sid={SECRET}"), ("X-CSRF-Token", f"csrf-{SECRET}")), **kw):
    return SimpleNamespace(client=SimpleNamespace(headers=headers), identities={"bob": {"Cookie": f"sid=b-{SECRET}"}}, login=None, allow_private=False, **kw)


def built(*writes, held=(), reads=(H + "/search?q=a",), ledger=None, pages=None, headers=(("X-Bug-Bounty", "me"),)):
    the_rules = Rules(include=("app.example.com",), rate=3.0, headers=headers)
    return nextsteps.build(list(held), list(writes), list(reads), session(), the_rules, ledger, pages)


def post(path, body="a=1", headers=FORM, method="POST"):
    return Req(H + path, method, headers, body)


def check(steps, host="app.example.com"):
    """Every command parsed by the real parser, every file read by the real importer."""
    assert SECRET not in json.dumps(steps)
    known = registry.load()
    tags = {t for c in known.values() for t in c.info.tags}
    for s in steps:
        assert s["reason"] and (s["commands"] or s["by_hand"]) and len(s["could_show"]) >= len(s["commands"])
        if s.get("request"):
            req, = parse(s["request"], "curl")
            assert req.method == s["method"] and req.url == s["url"] and re.fullmatch(r"next/\d\d-[a-z0-9-]+\.txt", s["file"])
        for c in s["commands"]:
            program, *argv = shlex.split(c)
            args = parser().parse_args(argv)                        # a wrong flag ends the test
            assert program == "raven-active" and args.scope == [host] and args.rate > 0 and args.active_command not in ("auto", "hunt")
            if args.active_command == "scan":
                assert set(args.check or ()) <= set(known) and set(args.tag or ()) <= tags and (args.check or args.tag or len(s["could_show"]) == 1)
    return steps


def commands(steps):
    return [c for s in steps for c in s["commands"]]


@pytest.mark.parametrize("req, tool, shows", [
    (post("/cart/coupon", "code=test"), "race", "several times at once"),
    (post("/api/projects/7", '{"name": "x"}', JSONS, "PATCH"), "authz", "changes an object of account A"),
    (post("/api/admin/export", "a=1"), "authz", "administrative"),
    (post("/account/profile", "name=a&phone=1"), "scan", "mass assignment"),
    (post("/product/review", "text=hello"), "stored", "comes back as markup"),
    (post("/forgot", "email=a%40b.example"), "scan", "reset link"),
    (post("/api/avatar", ""), "upload", "a file that the server runs"),
    (post("/graphql", '{"query": "mutation { x }"}', JSONS), "graphql", "objects of other accounts"),
    (post("/api/hooks", '{"callback": "https://a.example"}', JSONS), "scan", "fetches an address"),
    (post("/api/v1/soap", "<a/>", {"Content-Type": "text/xml"}), "scan", "XXE"),
    (post("/api/chat", '{"message": "hi"}', JSONS), "llm", "assistant"),
    (post("/login", "user=a&password=b"), "scan", "login itself"),
])
def test_each_kind_of_write_has_its_command(req, tool, shows):
    step, = check(built(req))
    hit = [c for c, text in zip(step["commands"], step["could_show"]) if shows in text]
    assert hit and hit[0].split()[1] == tool, step


def test_writes_are_allowed_by_name_and_only_where_they_are_sent():
    for c in commands(check(built(post("/account/profile", "name=a"), held=[{"title": "Check sqli.time: x", "reason": "r", "risk": "intrusive"}]))):
        args = parser().parse_args(shlex.split(c)[1:])
        assert args.allow == (["intrusive"] if "sqli.time" in c else ["state-changing"])
        assert ("X-Bug-Bounty", "me") in args.header                # what the program asks for stays


def test_the_likely_ones_come_first():
    steps = check(built(post("/api/log", "level=1"), post("/login", "user=a&password=b"), post("/api/invoices/7", '{"note": "x"}', JSONS, "PUT"), post("/cart/voucher", "code=1")))
    assert [s["title"] for s in steps][:2] == ["PUT /api/invoices/7", "POST /cart/voucher"] and steps[-1]["title"] == "POST /login"
    assert [s["value"] for s in steps] == sorted((s["value"] for s in steps), reverse=True)
    assert [s["file"][:7] for s in steps] == ["next/01", "next/02", "next/03", "next/04"]


def test_no_value_of_a_session_gets_in():
    req = post("/api/orders/7?access_token=" + SECRET, json.dumps({"id": 7, "password": SECRET, "csrf_token": SECRET, "api_key": SECRET}),
               {**JSONS, "Cookie": "sid=" + SECRET, "Authorization": "Bearer " + SECRET, "X-CSRF-Token": SECRET, "X-Tenant-Id": "12"})
    step, = check(built(req, reads=[H + "/a?token=" + SECRET, H + "/b?q=1"], pages={H + "/api/orders/7": H + "/x?token=" + SECRET}))
    assert "X-Tenant-Id: 12" in step["request"] and "PUT-YOUR-PASSWORD-HERE" in step["request"] and any("PUT-YOUR" in b for b in step["before"])
    text = " ".join(step["commands"])
    assert "Cookie: <session of account A>" in text and "bob=Cookie: <session of account B>" in text and "X-CSRF-Token: <anti-CSRF token of account A>" in text


def test_odd_names_stay_one_argument_each():
    evil = post("/api/x/7;touch%20$(id)/it's", "a'b=$(id)&c=`id`\n-o x")
    step, = check(built(evil))
    for c in step["commands"]:
        assert shlex.split(c)[0] == "raven-active" and ";" not in re.sub(r"'[^']*'", "", c)
    assert parse(step["request"], "curl")[0].body == evil.body


def test_ids_of_account_a_stand_where_a_script_had_a_sample():
    ledger = IdLedger()
    ledger.learn("owner", Req(H + "/api/projects"), Resp(ok=True, status=200, headers=JSONS, body='{"items": [{"id": 2101}]}'))
    step, = check(built(post("/api/projects/1", '{"name": "x", "project_id": 1}', JSONS, "PATCH"), ledger=ledger))
    assert step["url"] == H + "/api/projects/2101" and '"project_id": 2101' in step["request"].replace('"2101"', "2101")
    assert "--owner-ids 2101" in step["commands"][0]


def test_checks_and_tools_that_were_held():
    held = [{"title": "Check sqli.time: Blind SQL injection", "reason": "r", "risk": "intrusive"}, {"title": "Check cmdi.time: Blind", "reason": "r", "risk": "intrusive"},
            {"title": "Check smuggling.timing: S", "reason": "r", "risk": "intrusive"}, {"title": "Review the mcp endpoint", "reason": "by POST", "urls": [H + "/mcp"]},
            {"title": "Review the grpc endpoint", "reason": "by POST", "urls": [H + "/rpc"]}, {"title": "Tool oob-listen", "reason": "no server"},
            {"title": "Browser tests", "reason": "no browser"}, {"title": "Checks on GET /item/delete", "reason": "reads as an action", "urls": [H + "/item/delete?id=1"]},
            {"title": "Names of POST /api/x", "reason": "it does not answer GET", "urls": [H + "/api/x"]}]
    steps = check(built(held=held))
    assert len(steps) == 8 and sum("sqli.time" in c and "cmdi.time" in c for c in commands(steps)) == 1
    assert built() == [] and built(held=[{"title": "x", "reason": "y"}]) == []


def test_it_is_bounded():
    steps = check(built(*(post(f"/api/thing{i}", "a=1") for i in range(200))))
    assert len(steps) == nextsteps.MAX_STEPS
    step, = check(built(post("/api/big", "a=" + "x" * 30_000)))
    assert step["commands"] == [] and "request" not in step and any("too large" in h for h in step["by_hand"])


# ── in a hunt ────────────────────────────────────────────────────────────────

def shop():
    return Lab({"/": lambda r: page('<form method="post" action="/review"><input name="text"><input type="hidden" name="csrf" value="tok-of-alice-98765"></form>'
                                    '<form method="post" action="/cart/coupon"><input name="code"></form><a href="/search?q=a">s</a>'),
                "/search": lambda r: page("nothing")})


def test_the_hunt_hands_over_what_it_held(only):  # noqa: F811
    only(skill("x", "has:html", checks="xss.reflected, sqli.time"))
    lab = shop()
    out, guard, _ = two_accounts(lab, options=SMALL)
    steps = check(out["next_steps"], f"127.0.0.1:{lab.port}")
    assert {"POST /review", "POST /cart/coupon"} <= {s["title"] for s in steps} and steps[0]["title"] == "POST /cart/coupon"
    text = to_markdown(out, guard.snapshot())
    part = text.partition("## Next steps for you")[2].partition("\n## ")[0]
    assert all(c in part for c in steps[0]["commands"]) and "not a finding" in part.lower() or "guess" in part.lower()
    for secret in ("session=alice", "session=bob", "tok-of-alice"):
        assert secret not in json.dumps(steps) and secret not in part
    assert {h.method for h in lab.hits} <= {"GET", "HEAD", "OPTIONS"}


def test_a_denied_address_is_not_handed_over(only):  # noqa: F811
    only(skill("x", "has:html", checks="xss.reflected"))
    lab = shop()
    out, _, _ = hunt(lab, rules(lab, deny_paths=("/cart",)), identities=BOB, options=SMALL)
    assert out["next_steps"] and not [s for s in out["next_steps"] if "/cart" in json.dumps(s)]


def test_files_are_written_for_the_owner_only_and_the_commands_name_them(lab, tmp_path, capsys):  # noqa: F811
    folder = tmp_path / "my run"
    auto(lab, *AUTO, "--out", str(folder))
    steps = json.loads((folder / "result.json").read_text())["next_steps"]
    filed = [s for s in steps if s.get("file")]
    assert filed and check(steps, f"127.0.0.1:{lab.port}")
    for s in filed:
        file = folder / s["file"]
        assert file.read_text() == s["request"] and oct(file.stat().st_mode)[-3:] == "600" and oct(file.parent.stat().st_mode)[-3:] == "700"
        named = [a for c in s["commands"] for a in shlex.split(c) if a.endswith(".txt")]
        assert named and set(named) == {str(file)}
    assert "NEXT " in capsys.readouterr().out


def test_a_query_that_auto_may_send_is_not_offered_as_one_it_may_not():
    step, = check(built(post("/graphql", '{"query": "{ me { id } }"}', JSONS)))
    assert not_a_read(post("/graphql", '{"query": "{ me { id } }"}', JSONS)) == "" and "--allow graphql-read" in step["by_hand"][0]


def test_one_endpoint_is_one_entry_for_graphql():
    ops = [post("/graphql", json.dumps({"query": "{ a%d { id } }" % i}), JSONS) for i in range(9)]
    step, = check(built(*ops))
    assert any(h.startswith("9 different operations") for h in step["by_hand"]) and len(step["commands"]) == 1


# ── what the held requests say by themselves ─────────────────────────────────

def test_a_held_request_with_a_price_or_a_code_is_named():
    """The writes are not sent, their shape is a lead: in the signals, by hand in the entry, in the report."""
    forms = ('<form method="post" action="/shop/order"><input name="sku" value="scarf"><input name="price" value="24.00"></form>'
             '<form method="post" action="/otp/verify"><input name="otp" value="1234"></form><form method="post" action="/note"><input name="text"></form>')
    site = Lab({"/": lambda r: page(forms)})
    out, _, _ = hunt(site, rules(site), options=SMALL)
    assert {h.method for h in site.hits} <= {"GET", "HEAD"}
    kinds = {(s["kind"], s["url"].rpartition(str(site.port))[2]) for s in out["signals"] if s["kind"].startswith("logic.")}
    assert kinds == {("logic.client-price", "/shop/order"), ("logic.code-attempts", "/otp/verify")}
    by = {s["title"]: s for s in out["next_steps"]}
    order, code = by["POST /shop/order"], by["POST /otp/verify"]
    assert any(h.startswith("The price comes from the browser (price): send a lower price") for h in order["by_hand"]) and nextsteps.PAY not in order["by_hand"]
    assert any("is the number of attempts limited" in h for h in code["by_hand"]) and min(order["value"], code["value"]) > by["POST /note"]["value"]
    text = to_markdown(out, {"mode": "auto", "rules": rules(site).to_dict(), "paused": {}})
    part = text.partition("## Business logic to try by hand")[2].partition("##")[0]
    assert "no finding" in part and "/shop/order" in part.replace("\\", "") and "24.00" not in part
    assert "logic" not in text.partition("## Signals worth a look")[2].partition("##")[0]


def test_the_price_line_stays_where_no_lead_says_it():
    step, = check(built(post("/api/cart", "qty=two")))
    assert nextsteps.PAY in step["by_hand"]
