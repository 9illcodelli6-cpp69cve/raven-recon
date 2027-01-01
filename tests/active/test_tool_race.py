import contextlib
import itertools
import json
import sqlite3
import threading
import time

import pytest

from raven.active.http import Req, Resp
from raven.active.raw import make_raw_sender
from raven.active.session import coerce_params
from raven.active.tools import race

from .lab import Lab

JSON = {"Content-Type": "application/json"}


class Shop:
    """Coupon endpoint on a real database. ``safe`` takes a lock around check and use."""

    def __init__(self, safe=False, limit=1, same_status=False):
        self.db = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
        self.db.execute("create table used (code text, n integer)")
        self.db_lock, self.lock = threading.Lock(), threading.Lock() if safe else contextlib.nullcontext()
        self.limit, self.refuse = limit, 200 if same_status else 409
        self.order = itertools.count(1000)

    def sql(self, *a):
        with self.db_lock:
            return self.db.execute(*a).fetchall()

    def uses(self, code):
        return self.sql("select count(*) from used where code = ?", (code,))[0][0]

    def __call__(self, r):
        code = r.form["code"]
        with self.lock:
            if self.uses(code) >= self.limit:
                return self.refuse, JSON, json.dumps({"ok": False, "error": f"coupon {code} already used"})
            time.sleep(0.05)
            self.sql("insert into used values (?, 1)", (code,))
        return 200, JSON, json.dumps({"ok": True, "coupon": code, "order": next(self.order)})


def request(lab, *codes):
    return "\n###\n".join(
        f"POST {lab.base}/apply HTTP/1.1\nHost: 127.0.0.1:{lab.port}\nContent-Type: application/x-www-form-urlencoded\n"
        f"Content-Length: 99\n\ncode={c}\n" for c in codes)


def go(handler, text=None, codes=("AAAA-first", "BBBB-second", "CCCC-third"), allow=("safe", "state_changing"), raw=True, **params):
    lab = Lab({"/apply": handler})
    with lab.session(allow=allow) as s:
        if raw:
            s.raw_send = make_raw_sender(s.scope, True, 10, s.client)
        raw_params = {"request": text(lab) if text else request(lab, *codes), "count": 5, **params}
        return race.run(s, coerce_params(race, raw_params)), lab


@pytest.mark.parametrize("same_status", [False, True])
def test_toctou_coupon_is_found_and_confirmed(same_status):
    shop = Shop(same_status=same_status)
    result, lab = go(shop)
    (f,) = result.findings
    assert f.check_id == "race.limit_overrun" and f.confidence == "confirmed" and f.cwe == "CWE-362"
    assert shop.uses("AAAA-first") == 1 and shop.uses("BBBB-second") > 1 and shop.uses("CCCC-third") > 1
    assert f.detail["parallel_successes"] == [shop.uses("BBBB-second"), shop.uses("CCCC-third")]
    assert result.data["control"]["allowed"] == 1 and "real state" in f.description
    assert len(lab.hits) <= 4 + 2 * 6
    json.dumps(result.to_dict())


def test_one_fresh_request_gives_firm_only():
    result, _ = go(Shop(), codes=("AAAA-first", "BBBB-second"))
    assert [f.confidence for f in result.findings] == ["firm"]
    assert any("inconclusive" in ln for ln in result.lines)


def test_limit_above_one_is_learned_from_the_control():
    shop = Shop(limit=3)
    result, _ = go(shop, count=8)
    assert result.data["control"]["allowed"] == 3
    assert result.findings and min(result.findings[0].detail["parallel_successes"]) > 3


@pytest.mark.parametrize("limit", [1, 3])
def test_locked_version_is_not_reported(limit):
    shop = Shop(safe=True, limit=limit)
    result, _ = go(shop)
    assert not result.findings
    assert [r["successes"] for r in result.data["rounds"]] == [limit, limit]


def test_single_request_is_inconclusive_when_the_control_used_the_limit():
    result, lab = go(Shop(), codes=("AAAA-only",))
    assert not result.findings and "inconclusive" in result.lines[-1]
    assert len(result.data["rounds"]) == 1 and len(lab.hits) <= 4 + 6


@pytest.mark.parametrize("handler", [
    lambda r: (200, JSON, '{"ok": true}'),                              # no limit at all
    lambda r: (409, JSON, '{"error": "used"}'),                         # already used up
    lambda r: (500, JSON, "boom"),
    lambda r, n=itertools.count(): (200, JSON, '{"id": "%s"}' % "abcdefghijklmnopqrstuvwxyz"[next(n) % 26]),
])
def test_no_visible_limit_means_no_group(handler):
    result, lab = go(handler, count=6)
    assert not result.findings and not result.data["rounds"] and len(lab.hits) == 6


def test_unknown_answers_in_the_group_are_not_successes():
    seen = {}

    def busy(r):
        code = r.form["code"]
        n = seen[code] = seen.get(code, 0) + 1
        if code.startswith("AAAA"):
            return (200, JSON, '{"ok": true}') if n == 1 else (409, JSON, "used")
        return 200, JSON, '{"queued": true}'
    result, _ = go(busy)
    assert not result.findings and result.data["rounds"][0]["groups"][0]["count"] == 5


def test_refuses_without_permission_raw_sender_or_scope():
    for kw, word in (({"allow": ("safe",)}, "state_changing"), ({"raw": False}, "not available here"),
                     ({"text": lambda lab: "curl -X POST -d a=1 http://127.0.0.2/"}, "scope")):
        result, lab = go(Shop(), **kw)
        assert word in result.lines[0] and not lab.hits and not result.data["ran"]


def test_without_control_only_groups_are_shown():
    result, lab = go(Shop(), codes=("AAAA-first",), baseline=False, rounds=1)
    assert not result.findings and result.data["control"] is None and sum(g["count"] for g in result.data["rounds"][0]["groups"]) == 5


def test_limits_of_the_parameters():
    for bad in ({"count": 31}, {"count": 2}, {"rounds": 6}, {"rounds": 0}):
        with pytest.raises(ValueError):
            go(Shop(), **bad)


def test_request_formats():
    raw = "POST /a HTTP/1.1\r\nHost: in.test\r\nCookie: s=1\r\nContent-Length: 3\r\n\r\na=1"
    assert race.parse_requests(raw) == [Req("https://in.test/a", "POST", (("Cookie", "s=1"),), "a=1")]
    curl = race.parse_requests("curl https://in.test/a -H 'Cookie: s=1' -d a=1\n### next\n" + raw)
    assert [(r.method, r.url, r.body) for r in curl] == [("POST", "https://in.test/a", "a=1")] * 2
    assert [r.url for r in race.parse_requests("https://in.test/1\nhttps://in.test/2")] == ["https://in.test/1", "https://in.test/2"]
    for bad in ("", "hello", "###\n###"):
        with pytest.raises(ValueError):
            race.parse_requests(bad)


def test_outcome_ignores_numbers_and_own_values_but_not_words():
    a, b = (Req("https://in.test/", "POST", {"Content-Type": "application/x-www-form-urlencoded"}, f"code={c}") for c in ("AAAA", "BBBB"))
    page = '{"msg": "%s applied", "left": %d}'
    assert race.outcome(a, Resp(True, 200, {}, page % ("AAAA", 5))) == race.outcome(b, Resp(True, 200, {}, page % ("BBBB", 77)))
    assert race.outcome(a, Resp(True, 200, {}, "applied")) != race.outcome(a, Resp(True, 200, {}, "refused"))
