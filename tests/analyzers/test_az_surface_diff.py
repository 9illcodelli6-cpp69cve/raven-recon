"""Attack-surface snapshots and diffs: building, diffing, ranking, rendering, bounds."""
import json
import random
import time

import pytest

from raven.analysis import family
from raven.analyzers import surface_diff as sd
from raven.analyzers.base import SEVERITIES, Signal
from raven.analyzers.surface_diff import (
    ANALYZER,
    SECURITY_HEADERS,
    Change,
    DiffOptions,
    Snapshot,
    SurfaceDiff,
    build_snapshot,
    diff_snapshots,
    merge_snapshots,
    rank_changes,
    render_markdown,
    snapshot_stats,
    to_signals,
)
from raven.scope import canonical_url

# Credential-shaped test values are assembled from pieces on purpose.
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "abcDEF123456_xyz"
AWS_ID = "AK" + "IA" + "1234567890ABCDEF"
STRIPE = "sk_" "live_" + "a1B2" * 6
QUERY_SECRET = "s3cr3t" + "Value" + "9876543210"
PASSWORD = "hunter2" + "Secret" + "XYZ"
SECRETS = (JWT, AWS_ID, STRIPE, QUERY_SECRET, PASSWORD)

H = "app.example.com"
BASE = f"https://{H}"


def _snap(*rows, **kw):
    return build_snapshot(list(rows), **kw)


def _url(path="/", **fields):
    return {"url": BASE + path, **fields}


def _everything(diff):
    """All text a caller could display or store for a diff."""
    return "\n".join((
        json.dumps(diff.to_dict(), ensure_ascii=False),
        json.dumps([c.to_dict() for c in rank_changes(diff)], ensure_ascii=False),
        json.dumps([s.to_dict() for s in to_signals(diff)], ensure_ascii=False),
        render_markdown(diff),
    ))


# ---------------------------------------------------------------------------
# build_snapshot
# ---------------------------------------------------------------------------

def test_url_row_fills_url_host_endpoint_and_params():
    snap = _snap(_url("/search?q=x&page=2", status=200, title="Search", content_length=512,
                      content_type="text/html; charset=utf-8", body_hash="ab" * 32),
                 label="run-1", taken_at="2026-03-01T10:00:00Z")
    record = snap.urls[BASE + "/search?q=x&page=2"]
    assert record == {"status": 200, "content_type": "text/html", "content_length": 512,
                      "title": "Search", "body_hash": "ab" * 32, "tech": []}
    assert snap.hosts[H]["ports"] == [443]
    assert snap.endpoints == {f"GET {BASE}/search"}
    assert snap.params == {f"{BASE}/search": {"q", "page"}}
    assert (snap.label, snap.taken_at, snap.skipped) == ("run-1", "2026-03-01T10:00:00Z", 0)


def test_urls_are_canonicalised():
    snap = _snap({"url": "HTTPS://App.Example.COM:443/a#frag"},
                 {"url": "http://app.example.com:8080/b"})
    assert set(snap.urls) == {BASE + "/a", "http://app.example.com:8080/b"}
    assert snap.hosts[H]["ports"] == [443, 8080]


@pytest.mark.parametrize("url", [
    "https://a.example.com/",
    "https://a.example.com/x/y.js?v=1&b[]=2",
    "https://a.example.com:8443/p%20q/;x=1",
    "https://a.example.com:443/default-port",
    "https://a.example.com:08443/padded-port",
    "https://a.example.com./trailing-dot",
    "https://A.example.com/Upper",
    "http://10.0.0.1/ip",
    "http://[2001:db8::1]:8080/v6",
    "https://a.example.com",
    "https://a.example.com/?",
    "https://a.example.com/a b",
])
def test_canonical_fast_path_matches_canonical_url(url):
    # Each URL is offered twice so the second pass can use the authority cache.
    snap = _snap({"url": "https://a.example.com/warm"}, {"url": url}, {"url": url})
    try:
        expected = {canonical_url(url)}
    except ValueError:
        expected = set()
    assert set(snap.urls) - {"https://a.example.com/warm"} == expected
    assert snap.skipped == (0 if expected else 2)


def test_invalid_rows_are_skipped_and_counted():
    snap = _snap(None, 42, "https://x.example.com/", [], {}, {"url": "ftp://x.example.com/"},
                 {"url": "https://user:pw@x.example.com/"}, {"url": "not a url"},
                 {"url": "https://x.example.com/\x00"}, {"host": "bad host!"},
                 {"url": 12345}, {"kind": "endpoint", "family": "nope"},
                 {"kind": "finding"}, _url("/ok"))
    assert set(snap.urls) == {BASE + "/ok"}
    assert snap.skipped == 13


@pytest.mark.parametrize("items", [None, 7, "text", b"bytes", object()])
def test_non_iterable_or_scalar_input_gives_empty_snapshot(items):
    snap = build_snapshot(items)
    assert snap.urls == {} and snap.hosts == {}


def test_single_mapping_is_treated_as_one_row():
    assert set(build_snapshot(_url("/one")).urls) == {BASE + "/one"}


def test_host_row_normalises_dns_and_ports():
    snap = _snap({"host": "App.Example.com.", "ips": ["10.0.0.2", "10.0.0.1", "nope", "::0001"],
                  "cname": "Edge.CDN.example.net.", "ports": [443, "8443", {"port": 22}, 0, 70000],
                  "status": "200", "title": "  Home \n page "})
    assert snap.hosts[H] == {
        "ips": ["10.0.0.1", "10.0.0.2", "::1"], "cnames": ["edge.cdn.example.net"],
        "ports": [22, 443, 8443], "tech": [], "status": 200, "title": "Home page",
    }


def test_repeated_rows_merge_last_scalar_wins():
    snap = _snap(_url("/a", status=403, title="Denied", tech=["nginx"]),
                 _url("/a", status=200, tech=["php/8.1"]),
                 {"host": H, "ips": ["10.0.0.1"]}, {"host": H, "ips": ["10.0.0.2"], "title": "T"})
    assert snap.urls[BASE + "/a"]["status"] == 200
    assert snap.urls[BASE + "/a"]["title"] == "Denied"
    assert snap.urls[BASE + "/a"]["tech"] == ["nginx", "php/8.1"]
    assert snap.hosts[H]["ips"] == ["10.0.0.1", "10.0.0.2"]
    assert snap.hosts[H]["title"] == "T"


def test_numeric_and_uuid_segments_collapse_into_one_family():
    snap = _snap(_url("/items/1"), _url("/items/22?expand=1"),
                 _url("/u/123e4567-e89b-12d3-a456-426614174000/edit"))
    assert snap.endpoints == {f"GET {BASE}/items/{{id}}", f"GET {BASE}/u/{{uuid}}/edit"}
    assert snap.params == {f"{BASE}/items/{{id}}": {"expand"}}
    # Same normalisation as the store's family(), minus the query keys.
    assert f"{BASE}/items/{{id}}" == family(BASE + "/items/22")


def test_methods_and_invalid_method():
    snap = _snap(_url("/api/users", method="post"), _url("/api/users", method="GET"),
                 _url("/api/odd", method="GE T\r\nX"))
    assert snap.endpoints == {f"POST {BASE}/api/users", f"GET {BASE}/api/users"}
    assert BASE + "/api/odd" in snap.urls


def test_declared_params_keep_names_never_values():
    snap = _snap(_url("/login", method="POST", params={"user": "alice", "pin": "4711-secret-pin"}),
                 _url("/login?next=/home", params=["remember", "has space", ""]))
    assert snap.params == {f"{BASE}/login": {"user", "pin", "next", "remember"}}
    assert "4711-secret-pin" not in json.dumps(snap.to_dict())
    assert "alice" not in json.dumps(snap.to_dict())


def test_javascript_files_are_detected():
    snap = _snap(_url("/static/app.js", body_hash="aa11"),
                 _url("/bundle", content_type="application/javascript", body_hash="bb22"),
                 {"kind": "js", "url": BASE + "/vendor.mjs", "hash": "cc33"},
                 _url("/", evidence={"scripts": [BASE + "/lazy.js", "javascript:void(0)"]}))
    assert snap.js_files == {BASE + "/static/app.js": "aa11", BASE + "/bundle": "bb22",
                             BASE + "/vendor.mjs": "cc33", BASE + "/lazy.js": ""}
    assert BASE + "/vendor.mjs" not in snap.urls


def test_only_security_headers_are_kept():
    snap = _snap(_url("/", headers={"Strict-Transport-Security": "max-age=31536000",
                                    "X-Frame-Options": ["DENY"], "Set-Cookie": "sid=abcdefgh1234",
                                    "X-Request-Id": "r-1", "Server": "nginx/1.18.0"}))
    assert snap.headers == {H: {"strict-transport-security": "max-age=31536000",
                                "x-frame-options": "DENY"}}
    assert set(snap.headers[H]) <= set(SECURITY_HEADERS)
    assert snap.hosts[H]["tech"] == ["nginx/1.18.0"]


def test_header_source_is_independent_of_row_order():
    rows = [_url("/deep/page", headers={"X-Frame-Options": "SAMEORIGIN"}),
            _url("/", headers={"X-Frame-Options": "DENY"}),
            {"url": f"http://{H}/", "headers": {}}]
    first = _snap(*rows).headers
    second = _snap(*reversed(rows)).headers
    assert first == second == {H: {"x-frame-options": "DENY"}}


def test_host_row_headers_override_url_rows():
    snap = _snap(_url("/", headers={"X-Frame-Options": "DENY"}),
                 {"host": H, "headers": [["Referrer-Policy", "no-referrer"]]})
    assert snap.headers == {H: {"referrer-policy": "no-referrer"}}


def test_csp_nonce_does_not_make_the_header_differ():
    def run(nonce):
        return _snap(_url("/", headers={
            "Content-Security-Policy": f"script-src 'nonce-{nonce}' 'self'"}))
    old, new = run("r4nd0mAAA="), run("zzYY8812+/")
    assert old.headers == new.headers
    assert diff_snapshots(old, new).is_empty


def test_technology_names_and_versions_are_normalised():
    snap = _snap({"host": H, "tech": ["nginx/1.18.0 (Ubuntu)", {"name": "PHP", "version": "v8.1.2"},
                                      "Next.js 13.4.1", "jQuery", {"name": "React"}, {"x": 1}, 5,
                                      "Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f"]})
    assert snap.hosts[H]["tech"] == ["apache/2.4.41", "jquery", "next.js/13.4.1", "nginx/1.18.0",
                                     "php/8.1.2", "react"]


def test_store_shaped_rows_are_understood():
    observation = {"url": BASE + "/api/v1/me", "method": "GET", "response_status": 200,
                   "response_headers": json.dumps({"Content-Type": "application/json",
                                                   "X-Content-Type-Options": "nosniff"}),
                   "response_body_len": 321, "response_body_hash": "0f" * 32}
    url_row = {"url": BASE + "/home", "host": H, "family": BASE + "/home", "score": 10,
               "evidence": json.dumps({"status": 200, "title": "Home", "body_hash": "1e" * 32,
                                       "scripts": [BASE + "/s.js"]})}
    asset = {"host": H, "score": 5, "probe": {"status": 200, "title": "Root", "server": "nginx"}}
    snap = _snap(observation, url_row, asset)
    assert snap.urls[BASE + "/api/v1/me"] == {
        "status": 200, "content_type": "application/json", "content_length": 321, "title": "",
        "body_hash": "0f" * 32, "tech": []}
    assert snap.urls[BASE + "/home"]["title"] == "Home"
    assert snap.js_files == {BASE + "/s.js": ""}
    assert (snap.hosts[H]["status"], snap.hosts[H]["title"]) == (200, "Root")
    assert snap.hosts[H]["tech"] == ["nginx"]
    assert snap.headers[H] == {"x-content-type-options": "nosniff"}
    assert snap.skipped == 0


def test_finding_rows_and_derived_fingerprints():
    row = {"title": "Reflected input", "url": BASE + "/q?x=1", "severity": "low", "cwe_id": "CWE-79"}
    snap = _snap({"fingerprint": "xss:app:/q"}, row, dict(row), {"fingerprint": "has space <b>"})
    assert "xss:app:/q" in snap.findings and len(snap.findings) == 3
    derived = sorted(f for f in snap.findings if f.startswith("h:"))
    assert len(derived) == 2 and all(len(f) == 34 for f in derived)
    assert snap.urls == {}          # a finding row with a url is not a URL row
    assert _snap(row).findings == _snap(dict(row)).findings


def test_endpoint_row_with_store_family_splits_query_keys():
    snap = _snap({"method": "PUT", "family": f"{BASE}/api/items/{{id}}?fields&sort"},
                 {"kind": "param", "family": f"{BASE}/api/items/{{id}}", "name": "debug"})
    assert snap.endpoints == {f"PUT {BASE}/api/items/{{id}}"}
    assert snap.params == {f"{BASE}/api/items/{{id}}": {"fields", "sort", "debug"}}


def test_secrets_never_reach_the_snapshot():
    snap = _snap(
        _url(f"/cb?access_token={QUERY_SECRET}&page=2&api_key={QUERY_SECRET}",
             title=f"password: {PASSWORD} / Authorization: Bearer {JWT}"),
        _url(f"/reset/{JWT}"),
        _url(f"/k/{AWS_ID}", tech=[f"gateway {STRIPE}"]),
        _url("/", headers={"Content-Security-Policy":
                           f"default-src 'self'; report-uri https://r.example.net/?token={QUERY_SECRET}"}),
        {"host": H, "title": f"key {STRIPE}"},
        {"fingerprint": AWS_ID}, label=f"run {JWT}")
    dump = json.dumps(snap.to_dict(), ensure_ascii=False)
    for secret in SECRETS:
        assert secret not in dump
    assert BASE + "/cb?access_token=REDACTED&page=2&api_key=REDACTED" in snap.urls
    assert BASE + "/reset/REDACTED" in snap.urls
    assert "page" in snap.params[BASE + "/cb"]


def test_rotating_session_token_is_not_a_new_url():
    old = _snap(_url("/dash?session=" + "a" * 32, status=200))
    new = _snap(_url("/dash?session=" + "b" * 32, status=200))
    assert diff_snapshots(old, new).is_empty


def test_credential_shaped_host_label_is_not_rewritten():
    host = "xox" "b-" + "abcdefgh12.example.com"
    snap = _snap({"url": f"https://{host}/"})
    assert list(snap.hosts) == [host] and list(snap.urls) == [f"https://{host}/"]


def test_label_and_taken_at_are_cleaned():
    snap = _snap(label="  run\x1b[31m \u202e evil\n\nname  ", taken_at="yesterday; rm -rf")
    assert snap.label == "run [31m evil name"
    assert snap.taken_at == ""
    assert _snap(taken_at="2026-12-01").taken_at == "2026-12-01"
    assert _snap(taken_at=20261201).taken_at == ""


def test_hostile_field_types_do_not_crash():
    snap = _snap(_url("/t", status=True, content_length=-5, title={"a": 1}, body_hash="<script>",
                      content_type="text/html\r\nX: y", tech="\x00\x01", headers="{not json",
                      params=object(), method=None),
                 _url("/u", status=10 ** 400, content_length=float("nan"), title=b"\xff\xfe bytes",
                      headers={"X-Frame-Options": None, 5: "x"}),
                 {"host": H, "ips": {"a": 1}, "ports": "443", "cnames": 7, "tech": [[1]]})
    assert snap.urls[BASE + "/t"] == {"status": None, "content_type": "", "content_length": None,
                                      "title": "", "body_hash": "", "tech": []}
    assert snap.urls[BASE + "/u"]["title"] == "\ufffd\ufffd bytes"
    assert snap.hosts[H]["ports"] == [443]
    json.dumps(snap.to_dict())


def test_size_caps_are_enforced_and_counted(monkeypatch):
    monkeypatch.setattr(sd, "MAX_URLS", 3)
    monkeypatch.setattr(sd, "MAX_HOSTS", 2)
    monkeypatch.setattr(sd, "MAX_PARAMS_PER_FAMILY", 4)
    rows = [{"url": f"https://h{i}.example.com/"} for i in range(4)]
    rows += [_url(f"/p{i}") for i in range(5)]
    rows.append({"url": "https://h0.example.com/?" + "&".join(f"p{i}=1" for i in range(10))})
    snap = build_snapshot(rows)
    assert len(snap.urls) == 3 and len(snap.hosts) == 2
    assert snap.truncated["urls"] == 7 and snap.truncated["hosts"] >= 2
    assert snap.skipped == 0


def test_row_cap_is_reported(monkeypatch):
    monkeypatch.setattr(sd, "MAX_ROWS", 5)
    snap = build_snapshot(_url(f"/r{i}") for i in range(9))
    assert len(snap.urls) == 5 and snap.truncated == {"rows": 1}


# ---------------------------------------------------------------------------
# Snapshot (de)serialisation
# ---------------------------------------------------------------------------

def _rich_rows():
    return [
        {"host": H, "ips": ["10.0.0.1"], "cnames": ["edge.cdn.example.net"], "ports": [443, 22],
         "tech": ["nginx/1.18.0"], "status": 200, "title": "Home"},
        _url("/", status=200, title="Home", body_hash="aa" * 32, content_length=1000,
             headers={"Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                      "Content-Security-Policy": "default-src 'self'",
                      "X-Frame-Options": "DENY"}),
        _url("/admin/users", status=403, content_length=120),
        _url("/api/items/7?fields=a", method="POST", status=200, content_length=300),
        _url("/static/app.js", status=200, body_hash="11" * 32),
        {"fingerprint": "f-1"},
    ]


def test_to_dict_is_sorted_and_json_safe():
    data = _snap(*_rich_rows(), label="a", taken_at="2026-01-01").to_dict()
    text = json.dumps(data)
    assert json.loads(text) == data
    assert list(data["urls"]) == sorted(data["urls"])
    assert data["endpoints"] == sorted(data["endpoints"])
    assert data["hosts"][H]["ports"] == [22, 443]
    assert isinstance(data["params"][f"{BASE}/api/items/{{id}}"], list)


def test_round_trip_is_lossless_and_idempotent():
    snap = _snap(*_rich_rows(), _url("/t", title=f"token={QUERY_SECRET} Bearer {JWT}",
                                     tech=[{"name": "php 8"}, "a 1 b/2"]),
                 label="a", taken_at="2026-01-01T00:00:00+00:00")
    data = snap.to_dict()
    again = Snapshot.from_dict(json.loads(json.dumps(data)))
    assert again == snap
    assert again.to_dict() == data
    assert diff_snapshots(snap, again).is_empty


def test_build_is_deterministic_for_shuffled_rows():
    rows = _rich_rows() + [_url(f"/page/{i}", status=200) for i in range(50)]
    expected = json.dumps(build_snapshot(rows).to_dict(), sort_keys=True)
    rng = random.Random(7)
    for _ in range(3):
        shuffled = list(rows)
        rng.shuffle(shuffled)
        assert json.dumps(build_snapshot(shuffled).to_dict(), sort_keys=True) == expected


@pytest.mark.parametrize("data", [None, [], "x", 3, {"a"}])
def test_from_dict_rejects_non_mappings(data):
    with pytest.raises(ValueError):
        Snapshot.from_dict(data)


def test_from_dict_skips_hostile_entries():
    snap = Snapshot.from_dict({
        "label": ["x"], "taken_at": {"a": 1},
        "hosts": {"ok.example.com": "not a dict", "bad host": {}, "x.example.com": {"ips": "1.2.3.4"}},
        "urls": {"javascript:alert(1)": {}, "https://ok.example.com/": {"status": "404", "tech": 9}},
        "endpoints": ["GET https://ok.example.com/a", "get https://ok.example.com/b", "nope", 5,
                      "GET javascript:x"],
        "params": {"https://ok.example.com/a": ["q", 7, "has space"], "bad": ["x"]},
        "js_files": {"https://ok.example.com/a.js": "<img>", "//": "aa"},
        "headers": {"ok.example.com": {"X-Frame-Options": "DENY", "Cookie": "a=b"}, "ok2": 5},
        "findings": ["f1", "", None, "f1"], "skipped": "2", "truncated": {"urls": 4, "<x>": 1},
    })
    assert sorted(snap.hosts) == ["ok.example.com", "x.example.com"]
    assert snap.hosts["x.example.com"]["ips"] == ["1.2.3.4"]
    assert snap.urls == {"https://ok.example.com/": {
        "status": 404, "content_type": "", "content_length": None, "title": "", "body_hash": "",
        "tech": []}}
    assert snap.endpoints == {"GET https://ok.example.com/a"}
    assert snap.params == {"https://ok.example.com/a": {"q", "7"}}
    assert snap.js_files == {"https://ok.example.com/a.js": ""}
    assert snap.headers == {"ok.example.com": {"x-frame-options": "DENY"}}
    assert snap.findings == {"f1"}
    assert snap.truncated == {"urls": 4}
    assert snap.skipped >= 2 + 9
    assert (snap.label, snap.taken_at) == ("", "")


def test_hand_built_snapshot_is_validated_on_use():
    raw = Snapshot(label="x\ny", hosts={"A.Example.com": {"ports": ["443", "x"]}, "bad host": {}},
                   urls={"HTTPS://A.example.com/p": {"status": 200}, "nope": {}},
                   endpoints={"GET https://a.example.com/p", "bogus"},
                   params={"https://a.example.com/p": {"q"}}, findings={"f"})
    data = raw.to_dict()
    assert list(data["hosts"]) == ["a.example.com"] and data["hosts"]["a.example.com"]["ports"] == [443]
    assert list(data["urls"]) == ["https://a.example.com/p"]
    assert data["endpoints"] == ["GET https://a.example.com/p"]
    assert data["label"] == "x y" and data["skipped"] == 3
    assert diff_snapshots(raw, Snapshot()).counts["removed_urls"] == 1


# ---------------------------------------------------------------------------
# diff_snapshots
# ---------------------------------------------------------------------------

def test_identical_snapshots_give_an_empty_diff():
    snap = _snap(*_rich_rows())
    diff = diff_snapshots(snap, _snap(*_rich_rows()))
    assert diff.is_empty and diff.total == 0
    assert rank_changes(diff) == [] and to_signals(diff) == []
    assert "No changes between the two snapshots." in render_markdown(diff)


def test_new_and_removed_hosts_and_urls():
    old = _snap(_url("/a"), {"url": "https://old.example.com/x"})
    new = _snap(_url("/a"), _url("/b", status=200), {"host": "api.example.com"})
    diff = diff_snapshots(old, new, options=None)
    assert diff.new_hosts == ["api.example.com"]
    assert diff.removed_hosts == ["old.example.com"]
    assert diff.new_urls == [{"url": BASE + "/b", "status": 200}]
    assert diff.removed_urls == ["https://old.example.com/x"]
    assert (diff.old_label, diff.new_label) == ("", "")


def test_ip_change_is_reported_only_when_both_sides_have_dns_data():
    old = _snap({"host": H, "ips": ["10.0.0.1", "10.0.0.2"]}, {"host": "b.example.com"})
    new = _snap({"host": H, "ips": ["10.0.0.2", "10.0.0.9"]},
                {"host": "b.example.com", "ips": ["10.1.1.1"], "cnames": ["x.example.net"]})
    diff = diff_snapshots(old, new)
    assert diff.ip_changes == [{"host": H, "added": ["10.0.0.9"], "removed": ["10.0.0.1"]}]
    assert diff.cname_changes == []


def test_changed_cname_target_is_flagged_for_dangling_review():
    old = _snap({"host": H, "cnames": ["old-bucket.s3.example.net"]},
                {"host": "gone.example.com", "cnames": ["x.example.net"], "ips": ["10.0.0.1"]})
    new = _snap({"host": H, "cnames": ["new-app.pages.example.org"]},
                {"host": "gone.example.com", "ips": ["10.0.0.1"]})
    diff = diff_snapshots(old, new)
    changed = {c["host"]: c for c in diff.cname_changes}
    assert changed[H]["dangling_review"] is True
    assert changed[H]["added"] == ["new-app.pages.example.org"]
    assert changed[H]["removed"] == ["old-bucket.s3.example.net"]
    assert changed["gone.example.com"]["dangling_review"] is False
    assert diff.counts["dangling_review"] == 1
    top = rank_changes(diff)[0]
    assert (top.kind, top.target) == ("dns.cname-changed", H)
    assert "dangling record" in top.reason


def test_new_and_closed_ports():
    old = _snap({"host": H, "ports": [22, 443]}, {"host": "n.example.com"})
    new = _snap({"host": H, "ports": [443, 8443, 9200]}, {"host": "n.example.com", "ports": [80]})
    diff = diff_snapshots(old, new)
    assert diff.new_ports == [{"host": H, "ports": [8443, 9200]}]
    assert diff.closed_ports == [{"host": H, "ports": [22]}]
    assert (diff.counts["new_ports"], diff.counts["closed_ports"]) == (2, 1)


def test_status_changes_are_grouped_by_transition():
    old = _snap(_url("/a", status=403), _url("/b", status=404), _url("/c", status=200),
                _url("/d", status=200), _url("/e", status=418), _url("/f", status=200),
                _url("/g"), {"host": H, "status": 401})
    new = _snap(_url("/a", status=200), _url("/b", status=200), _url("/c", status=500),
                _url("/d", status=503), _url("/e", status=200), _url("/f", status=200),
                _url("/g", status=200), {"host": H, "status": 200})
    diff = diff_snapshots(old, new)
    assert sorted(diff.status_changes) == ["200 -> 5xx", "401 -> 200", "403 -> 200",
                                           "404 -> 200", "4xx -> 200"]
    assert diff.status_changes["403 -> 200"] == [
        {"target": BASE + "/a", "scope": "url", "old": 403, "new": 200}]
    assert [e["new"] for e in diff.status_changes["200 -> 5xx"]] == [500, 503]
    assert diff.status_changes["401 -> 200"][0]["scope"] == "host"
    assert diff.transition_counts["200 -> 5xx"] == 2
    assert diff.counts["status_changes"] == 6


def test_content_change_by_hash_and_by_length_tolerance():
    old = _snap(_url("/h", body_hash="aa", content_length=1000),
                _url("/big", content_length=1000), _url("/small", content_length=1000),
                _url("/tiny", content_length=10), _url("/same", body_hash="cc", content_length=5))
    new = _snap(_url("/h", body_hash="bb", content_length=1001),
                _url("/big", content_length=1500), _url("/small", content_length=1090),
                _url("/tiny", content_length=60), _url("/same", body_hash="cc", content_length=5000))
    diff = diff_snapshots(old, new)
    assert [(c["url"], c["reason"]) for c in diff.content_changes] == [
        (BASE + "/big", "content_length"), (BASE + "/h", "body_hash")]
    assert diff.content_changes[1]["length_beyond_tolerance"] is False
    strict = diff_snapshots(old, new, options=DiffOptions(length_tolerance=0.01, length_min_delta=0))
    assert {c["url"] for c in strict.content_changes} == {
        BASE + "/big", BASE + "/h", BASE + "/small", BASE + "/tiny"}
    quiet = diff_snapshots(old, new, options=DiffOptions(hash_only_changes=False))
    assert [c["url"] for c in quiet.content_changes] == [BASE + "/big"]


def test_title_changes_need_both_titles():
    old = _snap(_url("/a", title="Login"), _url("/b", title="Home"), _url("/c"),
                {"host": H, "title": "Welcome"})
    new = _snap(_url("/a", title="Dashboard"), _url("/b"), _url("/c", title="New"),
                {"host": H, "title": "Maintenance"})
    diff = diff_snapshots(old, new)
    assert diff.title_changes == [
        {"target": H, "scope": "host", "old": "Welcome", "new": "Maintenance"},
        {"target": BASE + "/a", "scope": "url", "old": "Login", "new": "Dashboard"}]
    assert diff_snapshots(old, new, options=DiffOptions(compare_titles=False)).title_changes == []


def test_technology_changes_per_host():
    old = _snap({"host": H, "tech": ["nginx/1.18.0", "php/7.4", "jquery", "react"]})
    new = _snap({"host": H, "tech": ["nginx/1.24.0", "php/7.4", "jquery/3.6.0", "vue/3.2"]})
    diff = diff_snapshots(old, new)
    assert diff.tech_version_changes == [
        {"host": H, "name": "nginx", "old": "1.18.0", "new": "1.24.0"}]
    assert diff.new_tech == [{"host": H, "tech": "vue/3.2"}]
    assert diff.removed_tech == [{"host": H, "tech": "react"}]
    change = [c for c in rank_changes(diff) if c.kind == "tech.version-changed"][0]
    assert change.reason == "technology version changed: nginx"


def test_new_endpoint_families_and_new_methods():
    old = _snap(_url("/api/items/1"), _url("/legacy"))
    new = _snap(_url("/api/items/2"), _url("/api/items/3", method="DELETE"),
                _url("/api/orders/9", method="POST"))
    diff = diff_snapshots(old, new)
    assert diff.new_endpoints == [
        {"endpoint": f"DELETE {BASE}/api/items/{{id}}", "method": "DELETE",
         "family": f"{BASE}/api/items/{{id}}", "new_family": False},
        {"endpoint": f"POST {BASE}/api/orders/{{id}}", "method": "POST",
         "family": f"{BASE}/api/orders/{{id}}", "new_family": True}]
    assert diff.removed_endpoints == [f"GET {BASE}/legacy"]
    assert diff.counts["new_endpoint_families"] == 1


def test_new_parameters_on_existing_families():
    old = _snap(_url("/api/users?id=1", method="POST"), _url("/search?q=a"), _url("/plain"),
                _url("/gone?a=1&b=2"))
    new = _snap(_url("/api/users?id=2&role=admin", method="POST"), _url("/search?q=b&debug=1"),
                _url("/plain?x=1"), _url("/brand/new?y=1"), _url("/gone?a=1"))
    diff = diff_snapshots(old, new)
    assert diff.new_params == [
        {"family": f"{BASE}/api/users", "params": ["role"], "methods": ["POST"],
         "state_changing": True},
        {"family": f"{BASE}/plain", "params": ["x"], "methods": ["GET"], "state_changing": False},
        {"family": f"{BASE}/search", "params": ["debug"], "methods": ["GET"],
         "state_changing": False}]
    assert diff.removed_params == [{"family": f"{BASE}/gone", "params": ["b"]}]
    assert (diff.counts["new_params"], diff.counts["params_on_new_families"]) == (3, 1)
    ranked = {c.target: c for c in rank_changes(diff) if c.kind.startswith("param.new")}
    assert ranked[f"{BASE}/api/users"].score > ranked[f"{BASE}/search"].score
    assert ranked[f"{BASE}/api/users"].reason == "new parameter on a state-changing family (POST)"


def test_javascript_changes():
    old = _snap(_url("/a.js", body_hash="h1"), _url("/b.js", body_hash="h2"), _url("/c.js"),
                _url("/d.js", body_hash="h4"))
    new = _snap(_url("/a.js", body_hash="h1"), _url("/b.js", body_hash="h2x"),
                _url("/c.js", body_hash="h3"), _url("/e.js", body_hash="h5"))
    diff = diff_snapshots(old, new)
    assert diff.new_js == [BASE + "/e.js"]
    assert diff.changed_js == [{"url": BASE + "/b.js", "old": "h2", "new": "h2x"}]
    assert diff.removed_js == [BASE + "/d.js"]


def _headers(**headers):
    return _snap(_url("/", headers={k.replace("_", "-"): v for k, v in headers.items()}))


def test_dropped_and_weakened_security_headers():
    old = _headers(strict_transport_security="max-age=31536000; includeSubDomains",
                   content_security_policy="default-src 'self'; frame-ancestors 'none'",
                   x_frame_options="DENY", x_content_type_options="nosniff",
                   referrer_policy="no-referrer", access_control_allow_origin="https://a.example.com")
    new = _headers(strict_transport_security="max-age=300",
                   content_security_policy="default-src 'self' 'unsafe-inline'",
                   referrer_policy="unsafe-url", access_control_allow_origin="*",
                   access_control_allow_credentials="true", permissions_policy="camera=()")
    diff = diff_snapshots(old, new)
    by_header = {h["header"]: h["change"] for h in diff.header_changes}
    assert by_header == {
        "strict-transport-security": "weakened", "content-security-policy": "weakened",
        "x-frame-options": "dropped", "x-content-type-options": "dropped",
        "referrer-policy": "weakened", "access-control-allow-origin": "weakened",
        "access-control-allow-credentials": "weakened", "permissions-policy": "added"}
    assert (diff.counts["header_dropped"], diff.counts["header_weakened"]) == (2, 5)
    kinds = [c.kind for c in rank_changes(diff)]
    assert kinds.index("header.dropped") < kinds.index("header.added")


def test_header_changes_that_are_not_weaker():
    old = _headers(strict_transport_security="max-age=300", x_frame_options="SAMEORIGIN",
                   access_control_allow_origin="*")
    new = _headers(strict_transport_security="max-age=31536000", x_frame_options="DENY")
    diff = diff_snapshots(old, new)
    assert {h["header"]: h["change"] for h in diff.header_changes} == {
        "strict-transport-security": "changed", "x-frame-options": "changed",
        "access-control-allow-origin": "removed"}


def test_headers_are_not_compared_without_old_data():
    old = _snap(_url("/"))
    new = _headers(x_frame_options="DENY")
    assert diff_snapshots(old, new).header_changes == []
    assert diff_snapshots(new, old).header_changes == []


def test_new_and_resolved_findings():
    diff = diff_snapshots(_snap({"fingerprint": "a"}, {"fingerprint": "b"}),
                          _snap({"fingerprint": "b"}, {"fingerprint": "c"}))
    assert (diff.new_findings, diff.resolved_findings) == (["c"], ["a"])


def test_counts_stay_exact_when_lists_are_capped():
    old = _snap(_url("/keep"))
    new = _snap(_url("/keep"), *[_url(f"/p/{i:03d}/x{i}", status=404) for i in range(30)],
                _url("/zz/admin/panel", status=200))
    diff = diff_snapshots(old, new, options=DiffOptions(max_items=5))
    assert diff.counts["new_urls"] == 31 and len(diff.new_urls) == 5
    assert diff.truncated["new_urls"] == 26
    # The cap keeps the most review-worthy entry even though it sorts last.
    assert diff.new_urls[-1]["url"] == BASE + "/zz/admin/panel"
    assert "... and 26 more" in render_markdown(diff)
    assert rank_changes(diff)[0].kind == "url.new-admin"


def test_options_are_validated_and_clamped():
    with pytest.raises(TypeError):
        diff_snapshots(Snapshot(), Snapshot(), options={"max_items": 1})
    options = DiffOptions(length_tolerance=float("nan"), length_min_delta=-3, max_items="x")
    assert (options.length_tolerance, options.length_min_delta, options.max_items) == (0.1, 64, 2000)
    assert DiffOptions(length_tolerance=-1).length_tolerance == 0.0
    assert DiffOptions(max_items=0).max_items == 0


def test_diff_accepts_mappings_and_rejects_other_types():
    old = _snap(_url("/a")).to_dict()
    new = _snap(_url("/a"), _url("/b")).to_dict()
    assert [e["url"] for e in diff_snapshots(old, new).new_urls] == [BASE + "/b"]
    for bad in (None, 5, "snapshot", [old]):
        with pytest.raises(TypeError):
            diff_snapshots(bad, new)


def _old_new():
    old = _snap(*_rich_rows(), _url("/api/items/7?fields=a", method="POST"),
                label="monday", taken_at="2026-11-30T08:00:00Z")
    new = _snap(
        {"host": H, "ips": ["10.0.0.5"], "cnames": ["other.cdn.example.org"], "ports": [443, 8443],
         "tech": ["nginx/1.24.0"], "status": 200, "title": "Home v2"},
        _url("/", status=200, title="Home v2", body_hash="bb" * 32, content_length=4000,
             headers={"Strict-Transport-Security": "max-age=60",
                      "Content-Security-Policy": "default-src 'self'"}),
        _url("/admin/users", status=200, content_length=9000),
        _url("/api/items/7?fields=a&as_user=2", method="POST", status=200, content_length=300),
        _url("/static/app.js", status=200, body_hash="22" * 32),
        _url("/static/new-chunk.js", status=200, body_hash="33" * 32),
        {"host": "staging-admin.example.com", "ips": ["10.9.9.9"]},
        {"fingerprint": "f-1"}, {"fingerprint": "f-2"},
        label="tuesday", taken_at="2026-12-01T08:00:00Z")
    return old, new


def test_diff_to_dict_is_json_safe_and_deterministic():
    old, new = _old_new()
    first = diff_snapshots(old, new).to_dict()
    second = diff_snapshots(Snapshot.from_dict(old.to_dict()), Snapshot.from_dict(new.to_dict())).to_dict()
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    assert first["old"] == {"label": "monday", "taken_at": "2026-11-30T08:00:00Z"}
    assert first["total"] == first["counts"]["total"] > 0
    assert first["status_changes"]["403 -> 200"][0]["target"] == BASE + "/admin/users"


# ---------------------------------------------------------------------------
# rank_changes / to_signals / render_markdown
# ---------------------------------------------------------------------------

def test_ranking_orders_by_review_interest_with_reasons():
    old, new = _old_new()
    ranked = rank_changes(diff_snapshots(old, new))
    assert all(isinstance(c, Change) and c.reason for c in ranked)
    assert [c.score for c in ranked] == sorted((c.score for c in ranked), reverse=True)
    first = ranked[0]
    assert (first.kind, first.target, first.severity) == (
        "status.access-opened", BASE + "/admin/users", "high")
    assert first.reason == "admin-looking path answered 403 before and answers 200 now"
    position = {c.kind: i for i, c in reversed(list(enumerate(ranked)))}
    assert position["host.new"] < position["param.new-state-changing"] < position["js.new"]
    assert position["js.new"] < position["tech.version-changed"] < position["content.changed"]
    assert position["header.dropped"] < position["dns.ip-changed"]
    new_host = [c for c in ranked if c.kind == "host.new"][0]
    assert new_host.reason == "new host with a management-looking name"
    assert ranked[0].to_dict()["severity"] == "high"


def test_auth_looking_transitions_outrank_plain_status_changes():
    old = _snap(_url("/reports", status=401), _url("/blog", status=404), _url("/x", status=200),
                _url("/console/", status=302), _url("/y", status=200))
    new = _snap(_url("/reports", status=200), _url("/blog", status=200), _url("/x", status=502),
                _url("/console/", status=200), _url("/y", status=403))
    order = [(c.kind, c.target[len(BASE):]) for c in rank_changes(diff_snapshots(old, new))]
    assert order == [("status.access-opened", "/reports"), ("status.access-opened", "/console/"),
                     ("status.appeared", "/blog"), ("status.server-error", "/x"),
                     ("status.access-closed", "/y")]


def test_rank_limit_determinism_and_type_check():
    old, new = _old_new()
    diff = diff_snapshots(old, new)
    full = rank_changes(diff)
    assert rank_changes(diff, limit=3) == full[:3]
    assert rank_changes(diff, limit=-1) == []
    assert [c.to_dict() for c in rank_changes(diff)] == [c.to_dict() for c in full]
    with pytest.raises(TypeError):
        rank_changes({"new_hosts": []})


def test_signals_are_factual_review_priorities():
    old, new = _old_new()
    diff = diff_snapshots(old, new)
    signals = to_signals(diff, top=5)
    assert len(signals) == 5 and all(isinstance(s, Signal) for s in signals)
    assert all(s.analyzer == ANALYZER and s.kind.startswith("surface_diff.") for s in signals)
    assert all(s.severity in SEVERITIES for s in signals)
    assert [s.detail["score"] for s in signals] == sorted(
        (s.detail["score"] for s in signals), reverse=True)
    assert signals[0].title == f"Access boundary no longer observed: {BASE}/admin/users"
    assert signals[0].location == BASE + "/admin/users"
    for signal in to_signals(diff, top=1000):
        assert "vulnerab" not in signal.title.lower()
        json.dumps(signal.to_dict())
    assert to_signals(diff, top=0) == [] and to_signals(diff, top=-4) == []
    assert len(to_signals(diff, top="many")) == min(len(rank_changes(diff)), 100)


def test_secrets_never_reach_diff_output():
    old = _snap(_url("/"), {"host": H, "title": "old"}, _url("/p", title="before"))
    new = _snap(
        _url("/", headers={"Content-Security-Policy":
                           f"default-src *; report-uri /r?token={QUERY_SECRET}"}),
        {"host": H, "title": f"secret={PASSWORD}", "tech": [f"proxy {STRIPE}"]},
        _url("/p", title=f"Authorization: Bearer {JWT}"),
        _url(f"/login?password={PASSWORD}&next=/"),
        _url(f"/files/{AWS_ID}/download"),
        {"kind": "js", "url": f"{BASE}/app.js?sig={QUERY_SECRET}"},
        {"fingerprint": STRIPE}, label=AWS_ID)
    old = merge_snapshots(old, _snap(_url("/", headers={})))
    text = _everything(diff_snapshots(old, new))
    for secret in SECRETS:
        assert secret not in text
    assert "REDACTED" in text and "redacted" in text


def test_markdown_digest_lists_changes():
    old, new = _old_new()
    text = render_markdown(diff_snapshots(old, new))
    assert text.startswith("# Attack surface changes\n")
    assert "- Old snapshot: monday (2026\\-11\\-30T08\\:00\\:00Z)" in text
    assert "| New hosts | 1 |" in text
    assert "## Review first" in text and "## Status 403 -> 200 (1)" in text
    assert "`staging-admin.example.com`" in text
    assert "(review for a dangling record)" in text
    assert text.endswith("\n") and "\n\n\n" not in text
    assert render_markdown(diff_snapshots(old, new)) == text


def test_markdown_escapes_untrusted_values():
    hostile = "[click](http://evil.example) <script>alert(1)</script> **b** `x` | # h"
    old = _snap(_url("/a", title="plain"), {"host": H, "tech": ["nginx"]})
    new = _snap(_url("/a", title=hostile + "\n\n# Injected heading\n- item"),
                {"host": H, "tech": ["nginx", "evil ``` ] ( <b> `` tick"]},
                _url("/b`c|d"), label="**bold** <img src=x>")
    text = render_markdown(diff_snapshots(old, new))
    assert "<script>" not in text and "<img" not in text
    assert "[click](http" not in text and "**b**" not in text and "**bold**" not in text
    assert "\n# Injected heading" not in text and "\n- item" not in text
    assert "\\[click\\]\\(http\\:" in text and "&lt;script&gt;" in text
    assert "- New snapshot: \\*\\*bold\\*\\* &lt;img src\\=x&gt;" in text
    # Identifiers sit in a code span whose fence is longer than any backtick run
    # in the value, so the value cannot close it; that is the only raw "<".
    fenced = "- `app.example.com`: ```` evil ``` ] ( <b> `` tick ````"
    assert fenced in text.splitlines()
    assert [ln for ln in text.splitlines() if "<" in ln] == [fenced]
    assert "`https://app.example.com/b%60c%7Cd`" in text
    headings = [ln for ln in text.splitlines() if ln.startswith("#")]
    assert headings[0] == "# Attack surface changes" and all(h.startswith("## ") for h in headings[1:])


def test_markdown_item_limit_and_type_check():
    old = _snap(_url("/keep"))
    new = _snap(_url("/keep"), *[_url(f"/n{i:02d}") for i in range(12)])
    text = render_markdown(diff_snapshots(old, new), max_items=4)
    assert "## New URLs (12)" in text and "- ... and 8 more" in text
    review = text.split("## Review first")[1].split("## ")[0].strip().splitlines()
    assert len(review) == 4 and review[0].startswith("1. **50** `")
    assert "## New URLs (12)" in render_markdown(diff_snapshots(old, new), max_items=None)
    with pytest.raises(TypeError):
        render_markdown({"counts": {}})


# ---------------------------------------------------------------------------
# merge_snapshots / snapshot_stats
# ---------------------------------------------------------------------------

def test_merge_is_a_union_where_the_second_wins_scalars():
    a = _snap({"host": H, "ips": ["10.0.0.1"], "title": "A"}, _url("/x", status=403, title="X"),
              _url("/only-a"), _url("/", headers={"X-Frame-Options": "DENY"}),
              {"fingerprint": "fa"}, None, label="a", taken_at="2026-01-01")
    b = _snap({"host": H, "ips": ["10.0.0.2"], "ports": [8443]}, _url("/x", status=200),
              _url("/only-b", method="POST"),
              _url("/", headers={"X-Frame-Options": "SAMEORIGIN"}), {"fingerprint": "fb"})
    merged = merge_snapshots(a, b)
    assert merged.hosts[H]["ips"] == ["10.0.0.1", "10.0.0.2"]
    assert merged.hosts[H]["ports"] == [443, 8443] and merged.hosts[H]["title"] == "A"
    assert merged.urls[BASE + "/x"]["status"] == 200 and merged.urls[BASE + "/x"]["title"] == "X"
    assert {BASE + "/only-a", BASE + "/only-b"} <= set(merged.urls)
    assert f"POST {BASE}/only-b" in merged.endpoints
    assert merged.headers[H] == {"x-frame-options": "SAMEORIGIN"}
    assert merged.findings == {"fa", "fb"}
    assert (merged.label, merged.taken_at, merged.skipped) == ("a", "2026-01-01", 1)
    assert diff_snapshots(merge_snapshots(a, a), a).is_empty
    assert merge_snapshots(a.to_dict(), b.to_dict()) == merged


def test_snapshot_stats():
    stats = snapshot_stats(_snap(*_rich_rows(), {"url": "http://b.example.com/x", "status": 500},
                                 "junk", label="s"))
    assert stats["label"] == "s"
    assert (stats["hosts"], stats["urls"], stats["js_files"], stats["findings"]) == (2, 5, 1, 1)
    assert stats["status_classes"] == {"2xx": 3, "4xx": 1, "5xx": 1}
    assert stats["methods"] == {"GET": 4, "POST": 1}
    assert stats["state_changing_endpoints"] == 1
    assert stats["technologies"] == {"nginx": 1}
    assert stats["ports"] == {"443": 1, "22": 1, "80": 1}
    assert (stats["hosts_with_dns"], stats["hosts_with_cname"], stats["hosts_with_headers"]) == (1, 1, 1)
    assert (stats["param_families"], stats["param_names"], stats["skipped"]) == (1, 1, 1)
    json.dumps(stats)
    assert snapshot_stats(Snapshot())["urls"] == 0


# ---------------------------------------------------------------------------
# Bounds
# ---------------------------------------------------------------------------

def test_zero_max_items_keeps_counts_only():
    old, new = _old_new()
    diff = diff_snapshots(old, new, options=DiffOptions(max_items=0))
    assert diff.total > 0 and diff.new_hosts == [] and diff.new_js == []
    assert all(entries == [] for entries in diff.status_changes.values())
    assert diff.truncated["new_hosts"] == diff.counts["new_hosts"] == 1
    assert rank_changes(diff) == [] and to_signals(diff) == []
    assert "| New hosts | 1 |" in render_markdown(diff)


def test_random_junk_never_raises_and_round_trips():
    rng = random.Random(20261211)
    junk = [None, True, 0, -1, 443, 10 ** 30, 1.5, float("inf"), "", "x", "200", "\x00\x1b[31m",
            "a" * 9000, BASE + "/x?token=abc&y=1", "HTTP://B.example.com:80/p/1/2?a=1#f",
            "b.example.com", "10.0.0.1", "::1", "nginx/1.2", "PHP 8", "a/b/c", "post", b"\xff",
            [], {}, [1, "a", None, {"port": 80}, ["X-Frame-Options", "DENY"]],
            {"name": "n", "version": "1"}, {"X-Frame-Options": "DENY"}, '{"status": 200}',
            "[1,2", "{" * 3000, ("a", "b"), {"a", "b"}, object(), BASE + "/{id}?x&y", "max-age=10"]
    keys = ["kind", "type", "url", "host", "family", "method", "status", "title", "content_type",
            "content_length", "body_hash", "hash", "tech", "server", "params", "name", "headers",
            "response_headers", "ips", "cnames", "ports", "fingerprint", "severity", "evidence",
            "probe", "scripts"]
    kinds = ["host", "url", "endpoint", "param", "js", "finding", "URL", "zzz"]

    def row():
        if rng.random() < 0.05:
            return rng.choice(junk)
        return {k: rng.choice(kinds) if k in ("kind", "type") and rng.random() < 0.7
                else rng.choice(junk) for k in rng.sample(keys, rng.randint(0, 8))}

    for _ in range(150):
        rows = [row() for _ in range(rng.randint(0, 20))]
        first = build_snapshot(rows, label=rng.choice(junk), taken_at=rng.choice(junk))
        second = build_snapshot([row() for _ in range(rng.randint(0, 20))] + rows[::2])
        data = first.to_dict()
        assert Snapshot.from_dict(json.loads(json.dumps(data))).to_dict() == data
        assert diff_snapshots(first, first).is_empty
        diff = diff_snapshots(first, second)
        _everything(diff)
        json.dumps(snapshot_stats(merge_snapshots(first, second)))
        Snapshot.from_dict({k: rng.choice(junk) for k in data})

def test_hostile_rows_are_processed_in_bounded_time():
    long_token = "https://a.example.com/" + "eyJ" * 2700
    long_digits = "https://a.example.com/" + "1" * 8000 + "x"
    many_params = "https://a.example.com/?" + "&".join(f"token{i}=a" for i in range(700))
    rows = []
    for i in range(60):
        rows.append({"url": f"{long_token}{i}", "title": "A" * 1_000_000,
                     "headers": {"Content-Security-Policy": "token=" * 200_000}})
        rows.append({"url": f"{long_digits}{i}", "tech": ["x " * 100_000] * 50})
        rows.append({"url": f"{many_params}{i}", "params": ["p"] * 100_000})
        rows.append({"url": "https://a.example.com/" + "a" * 20_000})
        rows.append({"host": "a.example.com", "ips": ["1.2.3.4"] * 100_000,
                     "title": "\x1b]0;" * 100_000})
    started = time.perf_counter()
    snap = build_snapshot(rows)
    diff = diff_snapshots(Snapshot(), snap)
    render_markdown(diff)
    assert time.perf_counter() - started < 2.0
    assert snap.skipped == 60 and len(snap.urls) == 121
    assert all(len(r["title"]) <= sd.MAX_TITLE_CHARS for r in snap.urls.values())


def test_performance_guard_50k_urls():
    def rows(shift):
        out = []
        for i in range(50_000):
            out.append({
                "url": f"https://app{i % 40}.example.com/api/v1/items/{i}/detail?page={i % 7}",
                "status": 200 if (i + shift) % 11 else 403,
                "content_length": 1000 + (i % 13) * (1 + shift),
                "body_hash": f"{(i * (1 + shift)) % 99991:064x}",
                "title": f"Item {i % 100}",
            })
        return out
    old = build_snapshot(rows(0), label="old")
    new = build_snapshot(rows(1)[500:] + [
        {"url": f"https://new.example.com/admin/{i}", "status": 200} for i in range(500)], label="new")
    assert len(old.urls) == 50_000 and len(new.urls) == 50_000
    started = time.perf_counter()
    diff = diff_snapshots(old, new)
    ranked = rank_changes(diff)
    signals = to_signals(diff)
    text = render_markdown(diff)
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0
    assert diff.counts["new_urls"] == 500 and diff.counts["removed_urls"] == 500
    assert diff.counts["status_changes"] > 5000 and diff.counts["content_changes"] > 5000
    assert len(diff.content_changes) == 2000 and diff.truncated["content_changes"] > 0
    assert ranked[0].score >= 85 and len(signals) == 100 and len(text) < 200_000
    assert isinstance(diff, SurfaceDiff)
