"""The benchmark itself, and a quick regression run of raven-active against labs 1 and 2 (loopback only)."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

import pytest

from benchmarks import judge, run, scenarios
from benchmarks.callback import aes256_ctr
from benchmarks.lab2 import answers as two
from benchmarks.lab3 import answers as three
from benchmarks.loopback import only
from benchmarks.tool import same_place

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the labs need /bin/sh and POSIX signals")
ROOT = run.HERE.parent


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.4", "localhost", "", "lab.example"])
def test_a_lab_never_listens_on_another_address(host):
    with pytest.raises(SystemExit, match="refusing to listen"):
        only(host)


def test_the_labs_refuse_it_on_the_command_line_too():
    for lab in ("lab2", "lab3"):
        p = subprocess.run([sys.executable, "-m", f"benchmarks.{lab}", "--host", "0.0.0.0"], cwd=ROOT, capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
        assert p.returncode == 1 and "refusing to listen" in p.stderr


@pytest.mark.parametrize("lab", ["lab2", "lab3"])
def test_every_planted_weakness_works_and_its_sister_page_is_sound(lab):
    p = subprocess.run([sys.executable, "-m", f"benchmarks.{lab}", "--selftest", "--seed", "31"], cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert p.returncode == 0 and " 0 of " in p.stdout, p.stdout


def test_the_held_out_lab_is_as_large_as_promised():
    assert sum(map(len, three.KEY.values())) >= 40 and all(w.good for key in three.KEY.values() for w in key)
    assert sum(map(len, three.SAFE.values())) >= 60


def test_values_differ_per_run_and_repeat_with_the_same_seed():
    from benchmarks.lab3.drive import App
    worlds = []
    for seed in (1, 1, 2):
        with App("lessons", seed) as app: worlds.append({k: v for k, v in app.facts.items() if k not in ("base", "a", "b")})
    assert worlds[0] == worlds[1] and not set(map(str, worlds[0].values())) & set(map(str, worlds[2].values())) - {"lessons"}


def test_aes_of_the_callback_simulator_against_nist_vector():                  # SP 800-38A, F.5.5
    key = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"); iv = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
    assert aes256_ctr(key, iv, bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")).hex() == "601ec313775789a5b7a7f504bbf3d228"


def test_judge_tells_hit_wrong_class_hint_and_false_alarm():
    def f(check, path, method="GET", **kw): return {"check_id": check, "url": "http://127.0.0.1:1" + path, "method": method, "evidence": "", **kw}
    key, safe = three.KEY["parcels"], three.SAFE["parcels"]
    out = judge.judge([f("sqli.boolean", "/depots?city=x"), f("sqli.time", "/track?nr=1"), f("xss.reflected", "/couriers?city=x"), f("sqli.error", "/help/returns"), f("authz.bola", "/parcels/77"), f("graphql.ide", "/help")],
                      [{"kind": "error_leak.python.traceback", "severity": "low", "url": "http://127.0.0.1:1/parcels/export?year=a"}], key, safe)
    verdict = {k: v["verdict"] for k, v in out["weaknesses"].items()}
    assert verdict["depots-sqli"] == verdict["parcel-idor"] == "found" and verdict["track-xss"] == "wrong class" and verdict["export-trace"] == "signal" and verdict["go-redirect"] == "missed"
    assert [(x["check_id"], x["place"]) for x in out["false"]] == [("xss.reflected", "sister page"), ("sqli.error", "safe page")]


def test_graphql_fields_are_told_apart_by_name():
    hit = {"check_id": "authz.bola", "url": "http://h/graphql", "method": "POST", "request": {"body": "query($id:ID!){order(id:$id){id}}"}}
    out = judge.judge([hit], [], two.KEY["graphql"], two.SAFE["graphql"])["weaknesses"]
    assert out["order-idor"]["verdict"] == "found" and out["customers-open"]["verdict"] == "missed"
    assert same_place("/a/{id}/b", "/a/9/b/") and not same_place("/a/{id}", "/a/9/b")


def test_compare_names_what_was_lost_and_gained():
    def result(commit, **verdicts):
        runs = [{"lab": "lab3", "app": "parcels", "mode": "full", "requests": 5, "seconds": 1.0, "false": [], "parts": [], "weaknesses": {k: {"verdict": v} for k, v in verdicts.items()}}]
        return {"about": {"raven_commit": commit, "raven_changed_files": 0, "machine": "m", "python": "3", "date": "d", "jobs": 1, "seed": 1}, "runs": runs, "totals": run.totals(runs)}
    text = run.table(result("new", a="found", b="missed"), result("old", a="missed", b="found"))
    assert "Lost since old\n\n- lab3/parcels/b (full)" in text and "Gained since old\n\n- lab3/parcels/a (full)" in text


def test_quick_run_finds_what_it_found_before(tmp_path):
    """Thresholds are a little below the measured values (11 of 11, 8 of 8, no false alarm). Uses no time-based check."""
    options = argparse.Namespace(keep=str(tmp_path), raven=str(ROOT), lab=["lab1", "lab2"], mode=None, quick=True, only="", seed=5, jobs=(os.cpu_count() or 2) + 2, verbose=False)
    result = run.measure(options); totals = result["totals"]
    assert totals["lab1/default"]["planted"] == 11 and totals["lab1/default"].get("found", 0) >= 10, json.dumps(result["runs"])[:3000]
    assert totals["lab2/tools"]["planted"] == 8 and totals["lab2/tools"].get("found", 0) >= 7, [r["weaknesses"] for r in result["runs"] if r["lab"] == "lab2"]
    assert sum(t["false"] for t in totals.values()) == 0 and sum(t["problems"] for t in totals.values()) == 0
    assert set(scenarios.ABOUT) == set(run.MODES)
