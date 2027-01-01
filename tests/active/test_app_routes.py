"""Active engine routes over the real request handler on a loopback socket."""
import http.client
import json
import threading
from http.server import ThreadingHTTPServer

import pytest

from raven.active import app
from raven.api import server

from .app_env import OWNER, TERMINAL, running_app, wait

ROUTES = [("GET", "/api/v7/active/catalog"), ("GET", "/api/v7/active/jobs/abcdef123456"),
          ("POST", "/api/v7/active/scan"), ("POST", "/api/v7/active/tool")]


@pytest.fixture
def live(tmp_path, monkeypatch):
    with running_app(tmp_path, monkeypatch) as env:
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        env.port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        try:
            yield env
        finally:
            httpd.shutdown()
            httpd.server_close()


def call(live, method, path, body=None, token=True, **headers):
    conn = http.client.HTTPConnection("127.0.0.1", live.port, timeout=5)
    if token:
        headers["X-RAVEN-Token"] = server.SESSION_TOKEN
    try:
        conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read() or b"null")
    finally:
        conn.close()


@pytest.mark.parametrize("method,path", ROUTES)
def test_gates(live, method, path):
    body = {} if method == "POST" else None
    assert call(live, method, path, body, token=False)[0] == 403
    assert call(live, method, path, body, Host="evil.example")[0] == 403
    if method == "POST":
        assert call(live, method, path, body, Origin="http://evil.example")[0] == 403
    assert live.scheduler.jobs == {} and live.lab.hits == []


def test_wrong_method_or_path_is_not_found(live):
    for method, path in (("GET", "/api/v7/active/scan"), ("POST", "/api/v7/active/catalog"), ("PUT", "/api/v7/active/scan"),
                         ("GET", "/api/v7/active/jobs/../../x"), ("GET", "/api/v7/active/jobs/abcdef123456"),
                         ("POST", "/api/v7/active")):
        assert call(live, method, path, {} if method != "GET" else None)[0] == 404


def test_scan_from_catalog_to_result(live):
    status, cat = call(live, "GET", "/api/v7/active/catalog")
    assert status == 200 and {"checks", "tools", "limits", "risks", "formats", "errors", "scope"} == set(cat)
    status, job = call(live, "POST", "/api/v7/active/scan", {"urls": [live.url], "checks": ["t.echo"], "headers": {"X-Session": OWNER}})
    assert status == 200 and OWNER not in json.dumps(job)
    path = "/api/v7/active/jobs/" + job["job_id"]
    wait(lambda: call(live, "GET", path)[1]["state"] in TERMINAL)
    status, done = call(live, "GET", path)
    assert status == 200 and done["state"] == "DONE" and done["result"]["findings"][0]["check_id"] == "t.echo"
    assert done["progress"] and OWNER not in json.dumps(done)
    found = call(live, "GET", "/api/findings")[1]["findings"]
    assert [f["title"] for f in found] == ["[Active] Echoed <input> in query q"]


def test_tool_route(live):
    status, job = call(live, "POST", "/api/v7/active/tool", {"tool": "faketool", "params": {"url": live.lab.url("/")}})
    assert status == 200 and job["kind"] == "faketool"
    wait(lambda: app.get_job(job["job_id"])["state"] == "DONE")
    assert call(live, "POST", "/api/v7/active/tool", {"tool": "nope"}) == (400, {"error": "unknown tool"})
    assert call(live, "POST", "/api/v7/active/tool", {"tool": ["x"]})[0] == 400


def test_cancel_uses_the_existing_job_route(live):
    job = call(live, "POST", "/api/v7/active/scan", {"urls": [live.url], "checks": ["t.slow"]})[1]["job_id"]
    wait(lambda: len(live.lab.hits) > 3)
    assert call(live, "POST", f"/api/jobs/{job}/cancel", {})[0] == 200
    wait(lambda: call(live, "GET", f"/api/v7/active/jobs/{job}")[1]["state"] == "CANCELLED")
    assert call(live, "GET", f"/api/v7/active/jobs/{job}")[1]["result"]["findings"]


def test_refusals_are_json_errors(live):
    for body, text in (({}, "at least one URL"), ({"urls": ["http://elsewhere.test/"]}, "scope"),
                       ({"urls": [live.url], "allow": ["state_changing"]}, "confirm_state_changing"),
                       ({"urls": [live.url], "scope": {"include": ["*"]}}, "unknown parameter: scope")):
        status, data = call(live, "POST", "/api/v7/active/scan", body)
        assert status == 400 and text in data["error"]
    call(live, "POST", "/api/emergency-stop", {})
    try:
        status, data = call(live, "POST", "/api/v7/active/scan", {"urls": [live.url]})
        assert status == 409 and "Emergency Stop" in data["error"]
    finally:
        call(live, "POST", "/api/clear-stop", {})
    assert live.lab.hits == []
