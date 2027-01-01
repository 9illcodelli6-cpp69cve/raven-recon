"""The shared delay oracle: virtual time for the statistics, a loopback server that serialises a session for the engine."""
import contextlib
import itertools
import random
import re
import sqlite3
import threading
import time
from urllib.parse import parse_qs, urlsplit

import pytest

from raven.active import proof, timing
from raven.active.checks import cmdi, sqli
from raven.active.engine import Scanner, ScanOptions
from raven.active.http import Client, Req, StopScan
from raven.active.model import insertion_points
from raven.active.session import Session

from .lab import Lab

ASKS = (sqli.SHORT, sqli.LONG)


def nap_sql(value):
    m = re.fullmatch(r"7 AND \(SELECT 5 FROM \(SELECT SLEEP\(([\d.]+)\)\)q\)=5", value)
    return float(m[1]) if m else 0


def nap_shell(value):
    m = re.match(r"7; ?sleep ([\d.]+) ", value)
    return float(m[1]) if m else 0


def noise(name, rng):
    n = itertools.count(1)
    return {
        "quiet": lambda: .08 + rng.random() * .04,
        "wide": lambda: .2 + rng.random(),
        "spikes": lambda: .1 + (rng.uniform(1, 4) if rng.random() < .1 else 0),
        "long tail": lambda: .15 * rng.lognormvariate(0, .8),
        "slower and slower": lambda: .1 + .25 * next(n),
        "waking up": lambda: max(.1, 3 - .5 * next(n)),
        "one step": lambda: .1 if next(n) < 8 else 1.2,
        "always slow": lambda: 3 + rng.random() * .1,
        "stalls of 2 and 5 s": lambda: rng.choice((0, 0, 2.05, 2.05, 5.05)),
    }[name]


def virtual(latency, nap=lambda value: 0, check=sqli.SqlTime, timeout=15):
    """(findings, notes, requests, seconds of delay asked) of one check run on ``v=7``, without waiting."""
    sent, asked = [], []

    def send(d):
        value = parse_qs(urlsplit(d["url"]).query, keep_blank_values=True)["v"][0]
        m = re.search(r"(?i)sleep[ (]([\d.]+)|MESSAGE\('q',([\d.]+)|0:0:([\d.]+)", value)
        sent.append(value), asked.append(float(next(filter(None, m.groups())))) if m else None
        seconds = latency() + nap(value)
        return {"ok": seconds < timeout, "status": 200, "headers": {}, "body": "x", "elapsed_ms": int(seconds * 1000),
                "error": "" if seconds < timeout else "timed out"}
    ses = Session(Client(send, allows_url=lambda u: True, rate=1e9, max_requests=10 ** 6), None, allow_risk=("safe", "intrusive"))
    point, = insertion_points(Req("http://lab.test/p?v=7"))
    return list(check().run_point(ses, point, None)), ses.notes, sent, sum(asked)


@pytest.fixture(autouse=True)
def same_order_every_run(monkeypatch):
    monkeypatch.setattr(timing, "_rng", random.Random(7))


@pytest.mark.parametrize("check,nap", [(sqli.SqlTime, nap_sql), (cmdi.CmdiTime, nap_shell)])
@pytest.mark.parametrize("name,least", [
    ("quiet", 1), ("wide", .97), ("spikes", .9), ("long tail", .97), ("slower and slower", .97), ("waking up", .97),
    ("one step", .97), ("always slow", 1)])
def test_found_in_noise_and_nothing_found_in_noise_alone(check, nap, name, least):
    runs = 60
    hits = [virtual(noise(name, random.Random(seed)), nap, check) for seed in range(runs)]
    assert sum(bool(found) for found, *_ in hits) >= least * runs
    assert all(found or notes for found, notes, *_ in hits), "a miss must not read as 'tested'"
    assert not any(virtual(noise(name, random.Random(seed)), check=check)[0] for seed in range(runs))


def test_stalls_of_exactly_the_seconds_asked():
    false = sum(bool(virtual(noise("stalls of 2 and 5 s", random.Random(seed)))[0]) for seed in range(800))
    assert false <= 2


@pytest.mark.parametrize("runs", [1, 2, 3, 4])
def test_statement_that_runs_several_times(runs):
    found, *_ = virtual(noise("quiet", random.Random(1)), lambda v: runs * nap_sql(v))
    assert found[0].detail["runs"] == runs and found[0].confidence == "confirmed"


@pytest.mark.parametrize("name,nap", [
    ("fixed time for a word", lambda v: 2.5 if "SLEEP" in v else 0),
    ("longer than any delay", lambda v: 6 if "SLEEP" in v else 0),
    ("by length", lambda v: len(v) / 12),
    ("grows, but not with the seconds", lambda v: nap_sql(v) and 2.1 + .2 * nap_sql(v)),
    ("by text", lambda v: random.Random(v).choice((0, 2.1, 5.1)) if "SLEEP" in v else 0)])
def test_delays_that_are_not_executed(name, nap):
    assert not any(virtual(noise("quiet", random.Random(seed)), nap)[0] for seed in range(40))


def test_a_cache_in_front_does_not_hide_the_delay():
    seen = set()

    def cached(value):
        new = value not in seen
        seen.add(value)
        return nap_sql(value) if new else 0
    found, _, sent, _ = virtual(noise("quiet", random.Random(1)), cached)
    assert found and len(set(sent)) == len(sent)


def test_undecided_is_said_with_the_smallest_delay_that_would_show():
    rng = random.Random(2)
    found, notes, sent, _ = virtual(lambda: rng.uniform(3, 9), nap_sql)
    assert not found and len(notes) == 1 and len(sent) <= 1 + 4 * timing.BLOCKS[1]
    m = re.search(r"sqli.time query:v .* undecided: .* varies by up to (\d+) ms, so a delay below (\d+) ms would not show", notes[0])
    assert int(m[2]) == 2 * int(m[1]) > 2000


def test_server_slower_than_the_delays_and_server_that_stops_answering():
    found, notes, sent, _ = virtual(lambda: 6)
    assert not found and "already take 6000 ms" in notes[0] and len(sent) == 1 + 4 * timing.BLOCKS[0]
    found, notes, sent, _ = virtual(lambda: 20)
    assert not found and "no answer to a delay of 2 s (timed out)" in notes[0] and len(sent) == 1


def test_caps_hold_whatever_the_server_does(monkeypatch):
    assert timing.MAX_REQUESTS <= 45 and timing.MAX_ASKED <= 60 and max(ASKS) <= 5
    for seed in range(100):
        rng = random.Random(seed)
        _, notes, sent, asked = virtual(lambda: rng.choice((0, 2.1, 5.1, 9)))
        assert len(sent) <= timing.MAX_REQUESTS and asked <= timing.MAX_ASKED + .1 * len(sent)     # thousandths
    monkeypatch.setattr(timing, "MAX_REQUESTS", 6)
    found, notes, sent, _ = virtual(noise("quiet", random.Random(1)), nap_sql)
    assert not found and len(sent) == 6 and "the limit for one input" in notes[0]


def test_chance_is_an_exact_permutation_count():
    real = [timing.Block(2, 5, [100, 2100, 120, 5100], (1, 3)) for _ in range(3)]
    assert timing.chance(real) == pytest.approx(1 / 12 ** 3)
    swapped = [timing.Block(2, 5, b.ms, (3, 1)) for b in real]
    assert timing.chance(swapped) > .01 and timing.judge(swapped).verdict != "yes"
    # Noise only, without the help of "never early": the test alone keeps its promise.
    rng, false = random.Random(5), 0
    for _ in range(1000):
        blocks = [timing.Block(2, 5, [rng.choice((0, 2000, 5000)) for _ in range(4)], rng.choice(timing._ORDERS)) for _ in range(3)]
        false += timing.judge(blocks).verdict == "yes"
    assert false <= 1000 * timing.ALPHA * 2


def test_both_checks_are_exclusive_and_opt_in():
    for check in (sqli.SqlTime, cmdi.CmdiTime):
        assert check.info.exclusive and check.info.risk == "intrusive"
    assert not sqli.SqlBoolean.info.exclusive


# ── one at a time ────────────────────────────────────────────────────────────

def test_measurements_of_one_session_do_not_overlap_and_a_stop_ends_the_wait():
    client = Client(lambda d: {}, allows_url=lambda u: True)
    ses, other = (Session(c, None) for c in (client, Client(lambda d: {}, allows_url=lambda u: True)))
    wrapped, inside, most, ended = Session(proof._Fresh(client), None), [], [], []

    def work(ctx):
        with timing.alone(ctx):
            inside.append(1)
            most.append(len(inside))
            time.sleep(.01)
            inside.pop()
    threads = [threading.Thread(target=work, args=(ctx,)) for ctx in (ses, wrapped) * 5]
    [t.start() for t in threads], [t.join() for t in threads]
    assert max(most) == 1 and len(most) == 10

    def wait():
        try:
            work(ses)
        except StopScan:
            ended.append(1)
    with timing.alone(ses):
        with timing.alone(other):                 # another session does not wait
            pass
        waiting = threading.Thread(target=wait)
        waiting.start()
        client.stop.set()
        waiting.join(5)
    assert ended == [1]


def serialised(vulnerable):
    """Requests of one login are served one after the other, as PHP does with file sessions."""
    mutex = threading.Lock()

    def route(r):
        with mutex:
            time.sleep(.01 + sum(nap_sql(r.query.get(name, "")) for name in vulnerable))
        return "<p>item</p>"
    return route


def scan_serialised(monkeypatch, vulnerable, params):
    monkeypatch.setattr(sqli, "SHORT", .25)
    monkeypatch.setattr(sqli, "LONG", .625)
    monkeypatch.setattr(cmdi.CmdiTime, "delays", (.25, .625))
    lab = Lab({"/item": serialised(vulnerable)})
    with lab.session(allow=("safe", "intrusive")) as s:
        options = ScanOptions(checks=("sqli.time", "cmdi.time"), passive=False, workers=4)
        report = Scanner(s, options).run([Req(lab.url("/item?" + "&".join(f"{p}=7" for p in params)))])
    assert report.errors == []
    return {(f.check_id, f.param, f.confidence) for f in report.findings}


def test_a_neighbours_delay_is_not_taken_for_ours(monkeypatch):
    """With parallel checks in step and a fixed order of delays, harmless inputs were reported as confirmed here."""
    assert scan_serialised(monkeypatch, ("id",), ("id", "p1", "p2")) == {("sqli.time", "id", "confirmed")}


def test_both_of_two_vulnerable_inputs_are_found(monkeypatch):
    assert scan_serialised(monkeypatch, ("a", "b"), ("a", "b")) == {("sqli.time", x, "confirmed") for x in "ab"}


def test_random_order_alone_already_tells_neighbours_apart(monkeypatch):
    monkeypatch.setattr(timing, "alone", lambda ctx: contextlib.nullcontext())
    found = scan_serialised(monkeypatch, ("id",), ("id", "p1", "p2"))
    assert not {p for _, p, _ in found} - {"id"}


def test_undecided_reaches_the_report_and_the_proof(monkeypatch):
    rng = random.Random(3)
    send = lambda d: {"ok": True, "status": 200, "headers": {}, "body": "x", "elapsed_ms": int(rng.uniform(3000, 9000))}
    ses = Session(Client(send, allows_url=lambda u: True, rate=1e9), None, allow_risk=("safe", "intrusive"))
    report = Scanner(ses, ScanOptions(checks=("sqli.time",), passive=False)).run([Req("http://lab.test/p?v=7")])
    assert not report.findings and [n for n in report.skipped if "undecided" in n]
    hit, *_ = virtual(noise("quiet", random.Random(1)), nap_sql)
    verdict = proof.verify(ses, proof.capsule(hit[0]), rounds=1)
    assert verdict.verdict == "cannot_confirm" and "undecided" in verdict.reason


# ── pages that change by themselves ──────────────────────────────────────────

ROWS = [(7, "alice"), (8, "bob")]


def noisy_page(kind, rng, rows):
    extra = {"banner": f"<div>{rng.choice(('ad one', 'ad two', 'ad three'))}</div>", "counter": f"<div>{rng.randrange(900)} visitors</div>",
             "notice": "<div>Sale today!</div>" if rng.random() < .1 else ""}.get(kind, "")
    failed = {"gateway": .04, "often down": .5}.get(kind, 0)
    if rng.random() < failed:
        return 502, "bad gateway"
    if kind == "random rows" and rng.random() < .5:
        rows = []
    return 200, "<h1>Shop</h1>\n" + "\n".join(f"<li>{r}</li>" for r in rows) + "\n" + extra


def boolean(kind, vulnerable, seed):
    rng, con, sent = random.Random(seed), sqlite3.connect(":memory:"), []
    con.execute("create table t(id, name)"), con.executemany("insert into t values(?,?)", ROWS)

    def send(d):
        sent.append(d)
        value = parse_qs(urlsplit(d["url"]).query, keep_blank_values=True)["v"][0]
        try:
            rows = con.execute("select name from t where id=" + (value if vulnerable else "?"), () if vulnerable else (value,)).fetchall()
        except sqlite3.Error:
            rows = []
        status, body = noisy_page(kind, rng, rows)
        return {"ok": True, "status": status, "headers": {"content-type": "text/html"}, "body": body, "elapsed_ms": 5}
    ses = Session(Client(send, allows_url=lambda u: True, rate=1e9, max_requests=10 ** 6), None)
    point, = insertion_points(Req("http://lab.test/p?v=7"))
    return bool(list(sqli.SqlBoolean().run_point(ses, point, None))), len(sent)


@pytest.mark.parametrize("kind,least", [("none", 1), ("banner", .97), ("counter", .97), ("notice", .93), ("gateway", .95)])
def test_boolean_sees_through_noise(kind, least):
    runs = [boolean(kind, True, seed) for seed in range(80)]
    assert sum(found for found, _ in runs) >= least * len(runs) and max(n for _, n in runs) <= 50


@pytest.mark.parametrize("kind", ["none", "banner", "counter", "notice", "gateway", "often down", "random rows"])
def test_noise_is_never_a_boolean_finding(kind):
    runs = [boolean(kind, False, seed) for seed in range(150)]
    assert not any(found for found, _ in runs) and max(n for _, n in runs) <= 50


def test_the_noise_of_an_address_is_learned_once_for_all_its_inputs():
    """Ten inputs of a page that takes three to nine seconds by itself: two are measured, the rest is said to be left out."""
    rng, sent = random.Random(2), []

    def send(d):
        sent.append(urlsplit(d["url"]).path)
        return {"ok": True, "status": 200, "headers": {}, "body": "x", "elapsed_ms": int(rng.uniform(3000, 9000)) if "slow" in d["url"] else 5}
    ses = Session(Client(send, allows_url=lambda u: True, rate=1e9, max_requests=10 ** 6), None, allow_risk=("safe", "intrusive"))
    names = "&".join(f"p{i}=7" for i in range(5))
    for path in ("slow", "fast"):
        for check in (sqli.SqlTime, cmdi.CmdiTime):
            for point in insertion_points(Req(f"http://lab.test/{path}?{names}")):
                assert list(check().run_point(ses, point, None)) == []
    assert sent.count("/slow") <= timing.MAX_NOISY * timing.MAX_REQUESTS and sent.count("/fast") > 30
    assert len(ses.notes) == 10 and sum("not measured: 2 other inputs" in n for n in ses.notes) == 8
