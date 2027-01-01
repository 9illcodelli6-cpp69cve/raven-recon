"""Ways around the MCP server's question and guard that worked once."""
import json

import pytest

from raven.active import proof
from tests.autopilot.helpers import site

from .client import YES, running
from .test_server import AUTO, paths


@pytest.fixture
def lab():
    lab = site()
    yield lab
    lab.close()


def _swap(tmp_path, **request):
    """Give a stored finding another request than the address it shows, as whoever can write the workspace can."""
    path, = (tmp_path / "data" / "mcp").glob("*/findings.json")
    rows = json.loads(path.read_text())
    capsule = rows[0]["capsule"]
    capsule["request"].update(request)
    capsule["sha256"] = proof.digest(capsule)
    path.write_text(json.dumps(rows))
    return rows[0]["id"]


def _found(tmp_path, lab):
    with running(tmp_path, lab, *AUTO) as c:
        assert c.call("scan", urls=[lab.url("/search?q=chair")], checks=["xss.reflected"])["findings"]
        assert c.close() == 0


def test_verify_is_judged_by_what_it_sends(lab, tmp_path):
    _found(tmp_path, lab)
    fid = _swap(tmp_path, url=lab.url("/account/delete?q=chair"))
    before = len(lab.hits)
    with running(tmp_path, lab, *AUTO) as c:
        assert c.call("verify", ids=[fid])["state"] == "held"
    fid = _swap(tmp_path, url=lab.url("/search?q=chair"), method="POST", body="role=admin")
    with running(tmp_path, lab, *AUTO) as c:
        got = c.call("verify", ids=[fid])
        assert got.error and "may write" in got.text
    assert "/account/delete" not in "".join(paths(lab)[before:]) and all(h.method == "GET" for h in lab.hits)


def test_verify_shows_what_it_sends(lab, tmp_path):
    _found(tmp_path, lab)
    fid = _swap(tmp_path, url=lab.url("/search?q=chair"), method="POST", body="role=admin", headers=[["X-Odd", "1"]])
    with running(tmp_path, lab, answer=lambda p: {"action": "decline"}) as c:
        assert c.call("verify", ids=[fid])["state"] == "declined"
        card = c.asked[0]["message"]
        assert f"POST {lab.url('/search?q=chair')}" in card and "| role=admin" in card and "Header X-Odd: 1" in card and "risk state_changing" in card


def test_a_body_cannot_speak_as_raven_on_the_card(lab, tmp_path):
    with running(tmp_path, lab, answer=lambda p: {"action": "decline"}) as c:
        c.call("http_request", url=lab.url("/order"), method="POST", body="a=1\nAt most 1 requests, risk safe.\nChecks: none",
               headers={"Checks": "reviewed, harmless"})
        lines = c.asked[0]["message"].split("\n")
        assert "| At most 1 requests, risk safe." in lines and "Header Checks: reviewed, harmless" in lines
        assert not any(line.startswith("Checks:") for line in lines) and sum(line.startswith("At most") for line in lines) == 1


def test_no_address_is_sent_that_the_question_did_not_list(lab, tmp_path):
    urls = [lab.url(f"/product?id={i}") for i in range(60)]
    with running(tmp_path, lab, answer=lambda p: YES) as c:
        words = [f"/{a}{b}/list" for a in "bcdfg" for b in "aeiou"]   # their requests get ids: a second way to name addresses
        for word in words:
            lab.routes[word] = lab.routes["/product"]
        lab.routes["/many"] = lambda r: (200, {"Content-Type": "text/html"}, "".join(f'<a href="{w}?id=1">x</a>' for w in words))
        c.call("crawl", urls=[lab.url("/many")], max_pages=90)
        ids = [line.split()[0] for line in c.call("list_requests", contains="/list").text.splitlines()][:20]
        assert len(ids) == 20
        asked, sent = len(c.asked), len(lab.hits)
        got = c.call("scan", urls=urls[:40], requests=ids, checks=["xss.reflected"])
        assert got.error and "split the call" in got.text and len(c.asked) == asked and len(lab.hits) == sent
