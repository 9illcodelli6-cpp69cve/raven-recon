"""exposure.files and exposure.backup_of_page against realistic exposed and harmless hosts."""
import contextlib
import json
import random

import pytest

from raven.active.checks import exposure
from raven.active.checks.exposure import MAX_REQUESTS, TABLE, BackupOfPage, ExposedFiles, sibling
from raven.active.http import Client, Req
from raven.active.session import Session

from .lab import Lab, LabRequest, run_check

HTML, TEXT, JSON = ({"Content-Type": t} for t in ("text/html", "text/plain", "application/json"))
BIN = {"Content-Type": "application/octet-stream"}


def text(body, ct=TEXT):
    return lambda r: (200, ct, body)


def ranged(data, ct=BIN, ranges=True):
    """A static file the way nginx/Apache serve it."""
    def handle(r):
        head = dict(ct, **({"Accept-Ranges": "bytes"} if ranges else {}))
        want = r.headers.get("range", "")
        if ranges and want.startswith("bytes=0-"):
            return 206, head, data[:int(want[8:]) + 1]
        return 200, head, data
    return handle


class Direct:
    """The Lab's routing without sockets: the large tables below need thousands of requests."""

    def __init__(self, routes, fallback=None):
        self.routes, self.hits, self.base = dict(routes), [], "http://127.0.0.1:8099"
        self.fallback = fallback or (lambda r: (404, HTML, "<h1>Not Found</h1>"))

    def url(self, path):
        return self.base + path

    def _send(self, d):
        raw = d["url"][len(self.base):]
        r = LabRequest(d["method"], raw.split("?")[0], raw, {}, {}, {k.lower(): v for k, v in d["headers"].items()}, d["body"])
        self.hits.append(r)
        status, head, body = Lab.handler(self, r.path)(r)
        data = body if isinstance(body, bytes) else body.encode()
        return {"ok": True, "status": status, "headers": {**head, "Content-Length": str(len(data))},
                "body": "" if r.method == "HEAD" else data.decode("utf-8", "replace")}

    @contextlib.contextmanager
    def session(self, *, allow, headers):
        yield Session(Client(self._send, allows_url=lambda u: u.startswith(self.base), rate=1e6, headers=headers), None, allow_risk=allow)


def scan(lab, *, allow=("safe",), headers=None):
    with lab.session(allow=allow, headers=headers) as s:
        return run_check(s, ExposedFiles(), Req(lab.url("/")))


ENV = "# settings\nAPP_NAME=shop\nAPP_DEBUG=false\nDB_PASSWORD=hunter2-very-secret\nSTRIPE_SECRET=sk_live_abcdef123456\n"
ACTUATOR = json.dumps({"_links": {"self": {"href": "/actuator"}, "health": {"href": "h"}, "heapdump": {"href": "x"}, "env": {"href": "e"}}})

EXPOSED = {
    "/.git/config": (text("[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://bob:ghp_tokenvalue@git.example/x.git\n"), "high"),
    "/.git/HEAD": (text("ref: refs/heads/main\n"), "high"),
    "/.svn/wc.db": (ranged(b"SQLite format 3\x00" + b"\x01" * 9000), "high"),
    "/.hg/requires": (text("dotencode\nfncache\nrevlogv1\nstore\n"), "high"),
    "/.env": (text(ENV, BIN), "high"),
    "/.aws/credentials": (text("[default]\naws_access_key_id = AKIAABCDEFGHIJKLMNOP\naws_secret_access_key = abcd\n"), "critical"),
    "/.ssh/id_rsa": (ranged(b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + b"b3BlbnNzaC1rZXk" * 300), "critical"),
    "/wp-config.php.bak": (text("<?php\ndefine('DB_NAME', 'wp');\ndefine('DB_PASSWORD', 'pa55word-x');\n"), "high"),
    "/.htpasswd": (text("admin:$apr1$abcdefgh$0123456789abcdefghijkl\n"), "high"),
    "/backup.zip": (ranged(b"PK\x03\x04" + b"z" * 50_000), "high"),
    "/backup.tar.gz": (ranged(b"\x1f\x8b\x08\x00\x01\x02\xff\xfe" * 9000), "high"),
    "/dump.sql": (ranged(b"-- MySQL dump 10.13  Distrib 8.0\n" + b"INSERT" * 5000, TEXT), "high"),
    "/storage/logs/laravel.log": (ranged(b"[2026-10-01 10:00:00] production.ERROR: boom " + b"x" * 9000, TEXT), "medium"),
    "/script": (text("<html><h1>Script Console</h1><pre>println(Jenkins.instance.pluginManager.plugins)</pre></html>", HTML), "critical"),
    "/_cluster/health": (text('{"cluster_name":"prod","status":"green","number_of_nodes":3}', JSON), "high"),
    "/v2/_catalog": (text('{"repositories":["app"]}', JSON), "high"),
    "/actuator": (text(ACTUATOR, JSON), "medium"),
    "/actuator/env": (text('{"activeProfiles":["prod"],"propertySources":[{"name":"systemEnvironment","properties":{}}]}', JSON), "medium"),
    "/jolokia/version": (text('{"request":{"type":"version"},"value":{"agent":"1.7","protocol":"7.2"},"status":200}', JSON), "high"),
    "/metrics": (text("# HELP up x\n# TYPE up gauge\nup 1\n# TYPE http_total counter\nhttp_total 4\n"), "low"),
    "/debug/pprof/": (text("<html><title>/debug/pprof/</title>Types of profiles available:<a>goroutine</a></html>", HTML), "medium"),
    "/phpinfo.php": (text("<html><title>PHP 8.2.1 - phpinfo()</title><h1>PHP Version 8.2.1</h1></html>", HTML), "low"),
    "/server-status": (text("<html><h1>Apache Server Status for x</h1><dt>Server uptime: 3 days</dt></html>", HTML), "medium"),
    "/uploads/": (text('<html><title>Index of /uploads</title><h1>Index of /uploads</h1><pre><a href="../">../</a>\n<a href="a.pdf">a.pdf</a>\n<a href="b.pdf">b.pdf</a></pre></html>', HTML), "medium"),
    "/docker-compose.yml": (text("version: '3'\nservices:\n  db:\n    image: postgres\n"), "medium"),
    "/.DS_Store": (ranged(b"\x00\x00\x00\x01Bud1" + b"\x00" * 6000), "low"),
    "/package.json": (text('{"name":"app","dependencies":{"x":"1"}}', JSON), "low"),
    "/graphiql": (text("<html><title>GraphiQL</title><div id='graphiql'></div></html>", HTML), "low"),
    "/crossdomain.xml": (text('<cross-domain-policy><allow-access-from domain="*" /></cross-domain-policy>', {"Content-Type": "text/xml"}), "low"),
    "/v3/api-docs": (text('{"openapi":"3.0.1","info":{},"paths":{"/a":{}}}', JSON), "info"),
    "/.well-known/openid-configuration": (text('{"issuer":"x","jwks_uri":"y"}', JSON), "info"),
}


@pytest.mark.parametrize("path", EXPOSED)
def test_each_exposure_is_found_and_confirmed(path):
    handler, severity = EXPOSED[path]
    lab = Direct({path: handler, "/": text("<html><h1>Home</h1></html>", HTML)})
    found = scan(lab)
    assert [(f.url, f.severity, f.confidence) for f in found] == [(lab.url(path), severity, "confirmed")]
    assert len(lab.hits) <= MAX_REQUESTS + 2
    assert {h.method for h in lab.hits} <= {"GET", "HEAD"}


def test_secrets_never_reach_the_finding():
    lab = Direct({p: EXPOSED[p][0] for p in ("/.env", "/.git/config", "/wp-config.php.bak", "/.htpasswd", "/.aws/credentials")})
    found = scan(lab)
    assert len(found) == 5
    blob = json.dumps([f.to_dict() for f in found]) + repr([f.response for f in found])
    for secret in ("hunter2", "sk_live", "ghp_tokenvalue", "pa55word", "$apr1$", "AKIAABC"):
        assert secret not in blob
    env = next(f for f in found if f.url.endswith("/.env"))
    assert "DB_PASSWORD" in env.evidence and "4 KEY=VALUE" in env.evidence
    assert "embeds credentials" in next(f for f in found if "/.git/" in f.url).evidence


def test_large_files_are_never_downloaded():
    big = ("/backup.zip", "/dump.sql", "/.ssh/id_rsa")
    lab = Lab({p: EXPOSED[p][0] for p in big})
    assert len(scan(lab)) == 3
    for h in lab.hits:
        if h.path in big:
            assert h.method == "HEAD" or h.headers["range"] in ("bytes=0-15", "bytes=0-39")
    # No Range support: a GET would fetch it all, so there is no GET and no claim.
    lab = Lab({"/backup.zip": ranged(b"PK\x03\x04" + b"z" * 50_000, ranges=False)})
    assert scan(lab) == [] and [h.method for h in lab.hits if h.path == "/backup.zip"] == ["HEAD"]


def test_family_stops_after_a_hit():
    lab = Lab({"/.git/config": EXPOSED["/.git/config"][0], "/.git/HEAD": EXPOSED["/.git/HEAD"][0]})
    assert len(scan(lab)) == 1
    assert "/.git/HEAD" not in [h.path for h in lab.hits]


def test_heapdump_is_only_requested_when_intrusive_is_allowed():
    routes = {"/actuator": EXPOSED["/actuator"][0], "/actuator/heapdump": lambda r: (200, BIN, b"JAVA PROFILE" + b"\0" * 200_000)}
    lab = Direct(routes)
    found = scan(lab)
    assert len(found) == 1 and "heapdump" in found[0].evidence
    assert "/actuator/heapdump" not in [h.path for h in lab.hits]
    lab = Direct(routes)
    found = scan(lab, allow=("safe", "intrusive"))
    assert [(f.severity, f.confidence) for f in found if f.url.endswith("heapdump")] == [("high", "firm")]
    assert [h.method for h in lab.hits if h.path == "/actuator/heapdump"] == ["HEAD"]


def test_default_actuator_is_informational():
    lab = Direct({"/actuator": text('{"_links":{"self":{"href":"x"},"health":{"href":"y"}}}', JSON)})
    assert [f.severity for f in scan(lab)] == ["info"]


def test_source_map_of_a_home_page_bundle():
    smap = json.dumps({"version": 3, "sources": ["src/app.ts"], "sourcesContent": ["let a = 1"], "names": [], "mappings": "AAAA"})
    home = '<html><script src="/static/app.js"></script><script src="https://cdn.example/x.js"></script></html>'
    lab = Direct({"/": text(home, HTML), "/static/app.js.map": text(smap, JSON)})
    found = scan(lab)
    assert len(found) == 1 and "1 sources, 1 with original" in found[0].evidence and found[0].confidence == "confirmed"
    lab = Direct({"/": text(home, HTML), "/static/app.js.map": text('{"version": 3, "note": "build info"}', JSON)})
    assert scan(lab) == []


@pytest.mark.parametrize("title,page", [
    ("Django", "<html><title>Page not found</title><p>You're seeing this error because you have <code>DEBUG = True</code></p></html>"),
    ("Rails", "<html><h1>Routing Error</h1><p>No route matches</p><p>Rails.root: /app</p></html>"),
])
def test_debug_error_pages(title, page):
    lab = Direct({"/": text("<html>home</html>", HTML)}, fallback=lambda r: (404, HTML, page))
    found = scan(lab)
    assert len(found) == 1 and title in found[0].title and found[0].confidence == "confirmed"


def test_public_bucket_and_elasticsearch_root():
    lab = Direct({"/": text("<?xml version='1.0'?><ListBucketResult><Contents><Key>a</Key></Contents></ListBucketResult>", {"Content-Type": "application/xml"})})
    assert [f.title for f in scan(lab)] == ["Storage bucket listing is public"]
    lab = Direct({"/": text('{"cluster_name":"c","tagline":"You Know, for Search"}', JSON)})
    assert [f.severity for f in scan(lab)] == ["high"]


def test_firebase_is_asked_only_on_firebase_hosts():
    sent = []

    def send(d):
        sent.append(d["url"])
        if "/.json?shallow" in d["url"]:
            return {"ok": True, "status": 200, "headers": {"Content-Type": "application/json"}, "body": '{"users":true}'}
        return {"ok": True, "status": 404, "headers": {"Content-Type": "application/json"}, "body": '{"error":"404 Not Found"}'}
    client = Client(send, allows_url=lambda u: True, rate=1e6)
    found = list(ExposedFiles().run_host(Session(client, None), "https://demo.firebaseio.com/"))
    assert [f.title for f in found] == ["Firebase database readable without sign-in"]
    assert len(sent) <= 6                     # such a host serves nothing but the database
    sent.clear()
    list(ExposedFiles().run_host(Session(client, None), "https://app.example.com/"))
    assert not any("shallow" in u for u in sent) and any("/app.example.com.zip" in u for u in sent)


def test_probes_are_anonymous_but_keep_programme_headers():
    lab = Lab({})
    scan(lab, headers={"Cookie": "session=abc", "Authorization": "Bearer x", "X-Session-Token": "t", "X-Bug-Bounty": "me"})
    for h in lab.hits:
        assert h.headers["x-bug-bounty"] == "me"
        assert not {"cookie", "authorization", "x-session-token"} & set(h.headers)


# ── hosts that must stay silent ──────────────────────────────────────────────

SPA = "<!doctype html><html><head><title>App</title></head><body><div id=root></div></body></html>"
ARTICLE = ("<html><h1>How to secure a server</h1><pre>ref: refs/heads/main\n[core]\nrepositoryformatversion = 0\nDB_PASSWORD=x\nAPP_KEY=y\n"
           "&lt;?php define('DB_NAME', 'x');\n# TYPE a counter\n# TYPE b gauge\n-----BEGIN RSA PRIVATE KEY-----</pre></html>")
SILENT = {
    "plain 404": lambda r: (404, HTML, "<h1>Not Found</h1>"),
    "single-page app": lambda r: (200, HTML, SPA),
    "article text for every path": lambda r: (200, HTML, ARTICLE),
    "article as plain text": lambda r: (200, TEXT, ARTICLE),
    "echo": lambda r: (200, HTML, f"<html><h1>No results for {r.raw_path}</h1></html>"),
    "200 JSON error": lambda r: (200, JSON, '{"status":"error","message":"unknown route","name":"api"}'),
    "always 500": lambda r: (500, TEXT, "boom"),
    "always 403": lambda r: (403, HTML, "<h1>Forbidden</h1>"),
    "redirect to https": lambda r: (301, {"Location": "https://127.0.0.1" + r.raw_path}, ""),
    "redirect to login": lambda r: (302, {"Location": "/login"}, ""),
    "honeypot": lambda r: (200, TEXT, ENV + "ref: refs/heads/main\n[core]\nrepositoryformatversion = 0\n"),
    "empty 200": lambda r: (200, TEXT, ""),
}


@pytest.mark.parametrize("name", SILENT)
def test_no_false_positive(name):
    lab = Direct({}, fallback=SILENT[name])
    assert scan(lab) == []
    assert len(lab.hits) <= MAX_REQUESTS


def test_host_that_refuses_everything_is_skipped_early():
    lab = Direct({}, fallback=SILENT["always 403"])
    assert scan(lab) == [] and len(lab.hits) == 3


def test_random_pages_are_skipped_early():
    lab = Direct({}, fallback=lambda r: (200, HTML, "".join(f"<p>{random.random()}</p>" for _ in range(20))))
    assert scan(lab) == [] and len(lab.hits) == 3


def test_prefix_handler_that_serves_any_name_is_rejected():
    """Every /.env* name gives the same file: a catch-all, not a leaked file."""
    lab = Direct({"/.env*": text(ENV)})
    assert scan(lab) == []


def test_near_misses():
    lab = Direct({
        "/.env": text("<html>DB_PASSWORD=x\nAPP_KEY=y</html>", HTML), "/.git/HEAD": text("see refs/heads"),
        "/backup.zip": ranged(b"<html>soft 404</html>" * 50), "/metrics": text("visits 3\n"),
        "/package.json": text("[]", JSON), "/openapi.json": text('{"openapi":"soon"}', JSON), "/v2/_catalog": text('{"errors":[]}', JSON),
        "/crossdomain.xml": text('<cross-domain-policy><allow-access-from domain="*.example.com" /></cross-domain-policy>'),
        "/phpinfo.php": text("<html><title>phpinfo() explained</title></html>", HTML), "/uploads/": text("<html><a href='x'>x</a></html>", HTML),
    })
    assert scan(lab) == []


def test_exposed_file_on_a_single_page_app_is_still_found():
    lab = Direct({"/.env": text(ENV, BIN)}, fallback=lambda r: (200, HTML, SPA))
    assert [f.severity for f in scan(lab)] == ["high"]
    assert len(lab.hits) < 70


def test_dotfile_deny_rule_saves_requests():
    lab = Direct({}, fallback=lambda r: (403 if r.path.startswith("/.") else 404, HTML, "no"))
    assert scan(lab) == []
    assert [h.path for h in lab.hits if h.path.startswith("/.")][1:] == ["/.well-known/openid-configuration"]


def test_rate_limited_or_dead_host_is_left_alone():
    lab = Direct({}, fallback=lambda r: (503, TEXT, "busy"))
    assert scan(lab) == [] and len(lab.hits) == 3


def test_request_cap_and_honeypot():
    """A host that has everything is a decoy: one remark instead of a page of critical findings."""
    lab = Direct({p: h for p, (h, _) in EXPOSED.items()})
    f, = scan(lab)
    assert len(lab.hits) <= MAX_REQUESTS + 3          # a verification in progress may finish
    assert (f.severity, f.confidence) == ("info", "firm") and "honeypot" in f.title and len(f.detail["decoy"]) > 15


def test_one_neglected_host_is_not_a_honeypot():
    paths = ("/.git/config", "/.env", "/backup.zip", "/wp-config.php.bak", "/phpinfo.php", "/server-status", "/metrics", "/actuator/env", "/_cluster/health")
    assert len(scan(Direct({p: EXPOSED[p][0] for p in paths}))) == len(paths)


def test_proven_findings_survive_a_stop():
    from raven.active.http import StopScan
    lab = Direct({"/.env": EXPOSED["/.env"][0]})
    with lab.session(allow=("safe",), headers=None) as s:
        s.client.max_requests = 40
        found = []
        with pytest.raises(StopScan):
            for f in ExposedFiles().run_host(s, lab.url("/")):
                found.append(f.title)
    assert found == ["Environment file exposed"]


def test_file_labelled_html_by_the_server_is_still_found():
    lab = Direct({p: text(EXPOSED[p][0](None)[2], HTML) for p in ("/.env", "/.git/config", "/wp-config.php.bak")})
    assert len(scan(lab)) == 3


def test_login_redirect_for_unknown_paths_does_not_hide_a_file():
    lab = Direct({"/.env": text(ENV)}, fallback=lambda r: (302, {"Location": "/login?next=" + r.raw_path}, ""))
    assert [f.severity for f in scan(lab)] == ["high"]
    lab = Direct({"/.env": text(ENV)}, fallback=lambda r: (301, {"Location": "https://127.0.0.1" + r.raw_path}, ""))
    assert scan(lab) == [] and len(lab.hits) == 3


def test_table_is_sane():
    paths = [e.path for e in TABLE]
    assert len(paths) == len(set(paths)) and 60 <= len(paths) <= 85
    assert all(p.startswith("/") for p in paths)
    assert sibling("/a/b.tar", "X") == "/a/bX.tar" and sibling("/.env", "X") == "/.envX" and sibling("/a/", "X") == "/aX/"


@pytest.mark.parametrize("hostile", [" " * 200_000, "\n" * 200_000, "{" * 200_000, "services:\n" * 20_000, "<allow-access-from " * 10_000,
                                     "define('" * 25_000, "A" * 200_000, "[" * 200_000, "<!--" * 50_000, "\t[core" * 30_000], ids=lambda s: repr(s[:6]))
def test_validators_are_bounded(hostile):
    import time
    from raven.active.http import Resp
    resp = Resp(ok=True, status=200, headers={"content-type": "text/plain"}, body=hostile)
    t = time.perf_counter()
    for e in TABLE + list(exposure.HOME_TESTS):
        assert not e.test(resp), e.path
    assert time.perf_counter() - t < 2


# ── backup of a script ───────────────────────────────────────────────────────

PHP = "<?php\n$db = new PDO('mysql:host=db', 'app', 'sup3rsecret');\n"


def backup(lab, url="/shop/item.php?id=3"):
    with lab.session() as s:
        return run_check(s, BackupOfPage(), Req(lab.url(url)))


@pytest.mark.parametrize("name,body", [
    ("item.php~", PHP), ("item.php.bak", PHP), (".item.php.swp", "b0VIM 9.0\0\0\0"), ("item.php.old", "<?= $x ?>"), ("item.php.save", PHP)])
def test_backup_of_page(name, body):
    lab = Lab({"/shop/item.php": text("<html>Item 3</html>", HTML), "/shop/" + name: ranged(body.encode())})
    found = backup(lab)
    assert len(found) == 1 and found[0].confidence == "confirmed" and found[0].url.endswith(name)
    assert "sup3rsecret" not in json.dumps(found[0].to_dict()) and not found[0].response.body
    assert len(lab.hits) <= 10


def test_backup_of_jsp():
    lab = Lab({"/a.jsp": text("<html>x</html>", HTML), "/a.jsp.bak": text('<%@ page language="java" %><html></html>')})
    assert len(backup(lab, "/a.jsp")) == 1


@pytest.mark.parametrize("routes,fallback", [
    ({}, None),                                                                                          # nothing there
    ({"/shop/item.php*": text("<html>Item 3</html>", HTML)}, None),                                      # suffix ignored, page executed
    ({"/shop/item.php*": text("<html><pre><?php echo 1; ?></pre></html>", HTML)}, None),                 # tutorial shows the tag itself
    ({}, lambda r: (200, TEXT, "<?php // served for every name")),                                       # catch-all
    ({}, lambda r: (200, HTML, f"<html>{r.raw_path} not found &lt;?php</html>")),                        # echo
])
def test_backup_safe(routes, fallback):
    lab = Lab({"/shop/item.php": text("<html>Item 3</html>", HTML), **routes}, fallback=fallback)
    if "/shop/item.php*" in routes:
        lab.routes["/shop/item.php"] = routes["/shop/item.php*"]
    assert backup(lab) == [] and len(lab.hits) <= 9


def test_backup_only_for_script_urls():
    lab = Lab({"/about": text("<html></html>", HTML)})
    assert backup(lab, "/about") == [] and len(lab.hits) == 2


def test_env_file_with_a_single_secret():
    assert len(scan(Direct({"/.env": text("DB_PASSWORD=x\n")}))) == 1 and scan(Direct({"/.env": text("STATUS=ok\n")})) == []
