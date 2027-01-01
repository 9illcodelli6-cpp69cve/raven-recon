"""Findings over several runs: new, seen before, gone, back, dismissed; and the migration of older databases."""
import json
import sqlite3
from types import SimpleNamespace

import pytest

from raven.active import cli, ledger, proof
from raven.active.engine import Scanner, ScanOptions
from raven.canonical_service import CanonicalService, endpoint_template, finding_key
from raven.store import Store

from .test_tool_verify import Switch, fixed, vulnerable


@pytest.fixture
def book(tmp_path):
    store = Store(tmp_path / "ws")
    yield SimpleNamespace(store=store, service=CanonicalService(store, "w1"), folder=tmp_path / "ws",
                          rows=lambda: store.get_findings("w1", limit=1000))
    store.close()


def made(url="http://h.test/item/1?q=%3Crv1%3E", check="xss.reflected", param="q", point="query", confidence="firm", **kw):
    return {"check_id": check, "title": "Reflected", "severity": "high", "confidence": confidence, "url": url, "param": param, "point": point,
            "evidence": "e", "detail": {}, **kw}


# ── what is the same finding ─────────────────────────────────────────────────

@pytest.mark.parametrize("a, b, same", [
    ({}, {"url": "http://h.test/item/2?q=other"}, True),
    ({"url": "https://H.test:443/a"}, {"url": "https://h.test/a"}, True),
    ({"url": "http://h.test/u/3f2504e0-4f89-41d3-9a0c-0305e82c3301"}, {"url": "http://h.test/u/507f1f77bcf86cd799439011"}, True),
    ({"url": "http://h.test/p/1'x/z", "point": "path", "param": "segment2"}, {"url": "http://h.test/p/%3Ca%3E/z", "point": "path", "param": "segment2"}, True),
    ({"param": "items[0].id"}, {"param": "items[3].id"}, True),
    ({"check": "tls.certificate", "url": "https://h.test/a"}, {"check": "tls.certificate", "url": "https://h.test/b"}, True),
    ({}, {"param": "page"}, False), ({}, {"point": "form"}, False), ({}, {"check": "xss.path_echo"}, False),
    ({}, {"url": "http://h.test/items/1?q=x"}, False), ({}, {"url": "http://other.test/item/1?q=x"}, False),
    ({"url": "http://h.test/v1/a"}, {"url": "http://h.test/v2/a"}, False),
    ({"url": "http://h.test/backup2024.zip"}, {"url": "http://h.test/backup2025.zip"}, False),
    ({"url": "http://h.test/oauth2-callback"}, {"url": "http://h.test/oauth2-authorize"}, False),
])
def test_finding_key(a, b, same):
    assert (finding_key(made(**a)) == finding_key(made(**b))) is same


def test_template_is_readable():
    assert endpoint_template("http://h.test:8080/a/12/b?x=1#f") == "http://h.test:8080/a/{id}/b"
    assert endpoint_template("http://h.test") == endpoint_template("http://h.test/") == "http://h.test/"


# ── the five states ──────────────────────────────────────────────────────────

def test_new_then_seen_before_on_another_object(book):
    first = book.service.record_active_finding(made())
    again = book.service.record_active_finding(made(url="http://h.test/item/2?q=%3Crv2%3E"))
    assert first["ledger"] == "new" and again["ledger"] == "seen before" and again["id"] == first["id"]
    row, = book.rows()
    assert row["seen_count"] == 2 and row["presence"] == "present" and row["verification_status"] == "unverified"
    assert len(book.store.get_evidence(row["id"], "w1")) == 1                       # an equal proof is not stored twice
    better = book.service.record_active_finding(made(confidence="confirmed", detail={"exchange": {"v": 1}}))
    assert better["ledger"] == "seen before" and book.rows()[0]["confidence"] == 0.9
    assert "exchange" in book.store.get_evidence(row["id"], "w1")[-1]["raw"]


def test_dismissed_stays_dismissed(book):
    first = book.service.record_active_finding(made())["id"]
    book.service.submit_review(first, "dismissed")
    for n in range(3):
        assert book.service.record_active_finding(made(url=f"http://h.test/item/{n}?q=z", confidence="confirmed")) | {"last_seen": 0} == \
            {"id": first, "ledger": "dismissed", "last_seen": 0}
    row, = book.rows()
    assert row["review_status"] == "dismissed" and row["verification_status"] == "not_applicable"
    book.service.record_verdict({**made(), "verdict": "reproduced"})
    assert book.rows()[0]["review_status"] == "dismissed"


def test_three_runs_against_an_application_that_is_repaired_and_breaks_again(book):
    sw, seen = Switch(), []
    with sw.lab.session() as s:
        def scan():
            found = Scanner(s, ScanOptions(checks=("xss.reflected",), passive=False, workers=1)).run([sw.url]).findings
            return [book.service.record_active_finding(f.to_dict())["ledger"] for f in found]
        cap = proof.capsule(sw.scan(s).findings[0])
        seen.append(scan())
        sw.page = fixed
        seen.append(scan())
        assert book.rows()[0]["presence"] == "present"              # a run that says nothing proves nothing
        fid = book.service.record_verdict(proof.verify(s, cap).to_dict())
        assert book.rows()[0]["presence"] == "gone"
        sw.page = lambda r: (403, {}, "no")
        assert book.service.record_verdict(proof.verify(s, cap).to_dict()) == fid and book.rows()[0]["presence"] == "gone"
        sw.page = vulnerable
        seen.append(scan())
    assert seen == [["new"], [], ["back"]]
    row, = book.rows()
    history = book.store.get_verifications(fid, "w1")
    assert [v["status"] for v in history] == ["not_reproduced", "cannot_confirm", "back"] and row["presence"] == "present"
    assert history[0]["evidence_ref"] == cap["sha256"] and history[0]["method"] == "check run again"
    assert row["review_status"] == "new" and row["verification_status"] == "unverified"      # only a person changes these
    assert book.store.get_verifications(fid, "other") == []


def test_gone_needs_a_clean_test_of_the_same_input(book):
    book.service.record_active_finding(made())
    book.service.record_active_finding(made(check="exposure.files", url="http://h.test/.git/config", param="", point=""))
    quiet = book.service.record_quiet
    assert quiet([]) == 0
    assert quiet([("xss.reflected", "http://h.test/item/{id}?q", "query:page"), ("sqli.error", "http://h.test/item/{id}?q", "query:q"),
                  ("xss.reflected", "http://h.test/other?q", "query:q"), ("exposure.files", "http://x.test/", "(host)")]) == 0
    assert quiet([("xss.reflected", "http://h.test/item/{id}?q", "query:q"), ("exposure.files", "http://h.test/", "(host)")]) == 2
    assert {r["presence"] for r in book.rows()} == {"gone"} and quiet([("exposure.files", "http://h.test/", "(host)")]) == 0
    assert book.service.record_active_finding(made())["ledger"] == "back"


def test_places_come_from_coverage_only_when_all_tests_were_clean():
    place = lambda point, who: SimpleNamespace(endpoint="http://h.test/a", point=point, identity=who)
    mark = lambda o: SimpleNamespace(outcome=o)
    rows = [("a.b", place("query:q", "A"), mark("clean")), ("a.b", place("query:q", "B"), mark("refused")),
            ("a.b", place("query:z", "A"), mark("clean"))]
    assert ledger.quiet_places(SimpleNamespace(coverage=SimpleNamespace(rows=lambda: rows))) == {("a.b", "http://h.test/a", "query:z")}
    assert ledger.quiet_places(SimpleNamespace()) == set()


def test_a_broken_finding_or_verdict_is_not_stored(book):
    assert book.service.record_active_finding({})["id"] is None and book.service.record_verdict({"check_id": "x"}) is None
    assert book.service.record_verdict({**made(), "verdict": "reproduced"}) is None and book.rows() == []
    book.service.record_active_finding(made())
    assert book.service.record_verdict({**made(), "verdict": "fixed"}) is None


# ── older databases ──────────────────────────────────────────────────────────

def old_database(folder, titles):
    """A workspace as the version before the ledger wrote it."""
    folder.mkdir()
    db = sqlite3.connect(folder / "recon.db")
    db.execute("""CREATE TABLE findings(id TEXT PRIMARY KEY, workspace_id TEXT NOT NULL, asset_id TEXT, run_id TEXT, source_engine TEXT,
        source_version TEXT, title TEXT NOT NULL, url TEXT NOT NULL, severity TEXT NOT NULL DEFAULT 'info', confidence REAL DEFAULT 0.5,
        heuristic_score REAL, ml_probability REAL, ml_model_id TEXT, verification_status TEXT DEFAULT 'unverified',
        review_status TEXT DEFAULT 'new', evidence_json TEXT, reproduction TEXT, remediation TEXT, cwe_id TEXT, cvss_score REAL,
        created_at TEXT, updated_at TEXT, normalization_ver TEXT, observation_id TEXT, description TEXT)""")
    for i, (title, url, review) in enumerate(titles):
        db.execute("INSERT INTO findings(id,workspace_id,title,url,severity,confidence,review_status,created_at) VALUES(?,?,?,?,?,?,?,?)",
                   (f"old{i}", "w1", title, url, "high", 0.6, review, f"2026-12-0{i + 1}T00:00:00+00:00"))
    db.commit()
    db.close()


def test_migration_keeps_rows_and_finds_them_again(tmp_path):
    name = "[Active] Reflected in query q"
    old_database(tmp_path / "ws", [(name, "http://h.test/item/7?q=a", "dismissed"), ("[Active] Other in query q", "http://h.test/b", "new"),
                                   ("by hand", "http://h.test/c", "confirmed")])
    for _ in range(3):                                  # opening again and again changes nothing
        store = Store(tmp_path / "ws")
        rows = {r["id"]: r for r in store.get_findings("w1")}
        assert len(rows) == 3 and rows["old0"]["dedupe_key"] is None and rows["old2"]["review_status"] == "confirmed"
        assert store.integrity_check() == "ok"
        store.close()
    store = Store(tmp_path / "ws")
    service = CanonicalService(store, "w1")
    entry = service.record_active_finding(made())
    assert entry["id"] == "old0" and entry["ledger"] == "dismissed" and entry["last_seen"].startswith("2026-12-01")
    assert service.record_active_finding(made())["ledger"] == "dismissed" and len(store.get_findings("w1")) == 3
    assert service.record_active_finding(made(url="http://h.test/elsewhere?q=1"))["ledger"] == "new"
    store.close()


def test_double_rows_of_old_versions_an_open_one_wins(tmp_path):
    name = "[Active] Reflected in query q"
    old_database(tmp_path / "ws", [(name, "http://h.test/item/1?q=a", "dismissed"), (name, "http://h.test/item/2?q=b", "new")])
    store = Store(tmp_path / "ws")
    service = CanonicalService(store, "w1")
    assert [service.record_active_finding(made())["id"] for _ in range(2)] == ["old1", "old1"]
    store.close()


def test_two_processes_may_migrate_at_once(tmp_path, monkeypatch):
    old_database(tmp_path / "ws", [])
    real = sqlite3.connect

    class Late(sqlite3.Connection):
        """Another process adds the columns between the look and the change."""
        def execute(self, sql, *args):
            out = super().execute(sql, *args)
            if "table_info(findings)" in sql:
                rows = out.fetchall()
                other = real(tmp_path / "ws" / "recon.db", timeout=5)
                other.execute("ALTER TABLE findings ADD COLUMN dedupe_key TEXT")
                other.commit()
                other.close()
                return SimpleNamespace(fetchall=lambda: rows)
            return out
    monkeypatch.setattr(sqlite3, "connect", lambda path, **kw: real(path, factory=Late, **kw))
    store = Store(tmp_path / "ws")
    monkeypatch.undo()
    store.close()
    db = real(tmp_path / "ws" / "recon.db")
    assert {"dedupe_key", "last_seen", "seen_count", "presence"} <= {r[1] for r in db.execute("PRAGMA table_info(findings)")}
    db.close()


# ── command line ─────────────────────────────────────────────────────────────

def test_command_line_ledger(tmp_path, capsys):
    sw, folder = Switch(), str(tmp_path / "book")
    with sw.lab.session():
        args = ["--scope", f"127.0.0.1:{sw.lab.port}", "--allow-private", "--rate", "1000", "-q", "--ledger", folder]
        scan = ["scan", sw.url, "--check", "xss.reflected", *args, "--json", str(tmp_path / "out.json")]
        assert cli.main(scan) == 1
        out = capsys.readouterr()
        assert "(new)" in out.out and "ledger: 1 new" in out.err
        saved = (tmp_path / "out.json").read_text()
        assert json.loads(saved)["findings"][0]["detail"]["ledger"]["ledger"] == "new"
        assert cli.main(scan) == 1 and "(seen before)" in capsys.readouterr().out
        sw.page = fixed
        (tmp_path / "old.json").write_text(saved)
        assert cli.main(["verify", "--content", str(tmp_path / "old.json"), *args]) == 0
        capsys.readouterr()
        assert cli.main(["ledger", folder]) == 0
        out = capsys.readouterr().out
        assert " gone " in out and "not_reproduced: " in out and "1 finding(s)" in out
        sw.page = vulnerable
        assert cli.main(scan) == 1 and "(back)" in capsys.readouterr().out
        assert cli.main(["ledger", folder, "--dismiss", "zzzzzz"]) == 2
        assert cli.main(["ledger", folder, "--dismiss", out.split()[0], "--note", "accepted risk"]) == 0
        capsys.readouterr()
        assert cli.main(scan) == 0                                       # nothing left to look at
        out = capsys.readouterr()
        assert "0 findings" in out.out and "1 dismissed by you" in out.err
    assert cli.main(["ledger", str(tmp_path / "none")]) == 2 and not (tmp_path / "none").exists()


def test_a_damaged_ledger_does_not_cost_the_results(tmp_path, capsys):
    (tmp_path / "book").mkdir()
    (tmp_path / "book" / "recon.db").write_bytes(b"not a database" * 100)
    sw = Switch()
    with sw.lab.session():
        assert cli.main(["scan", sw.url, "--check", "xss.reflected", "--scope", f"127.0.0.1:{sw.lab.port}", "--allow-private",
                         "--rate", "1000", "-q", "--ledger", str(tmp_path / "book")]) == 1
    out = capsys.readouterr()
    assert "was not updated" in out.err and "HIGH" in out.out
