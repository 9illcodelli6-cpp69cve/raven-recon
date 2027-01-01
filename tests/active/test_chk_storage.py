"""Cloud storage check against simulated providers (an injected sender, no network) and a bucket behind a local host."""
import base64
import json
from urllib.parse import parse_qs, urlsplit

import pytest

from raven.active.checks import storage
from raven.active.http import Client, Req
from raven.active.session import Session
from raven.scope import Scope

from .lab import Lab, run_check

X = {"Content-Type": "application/xml"}
J = {"Content-Type": "application/json"}
H = {"Content-Type": "text/html"}
SECRET = "payroll-2026-ann.pdf"
REF = "abcdefghijklmnopqrst"


def jwt(role):
    part = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part({'iss': 'supabase', 'ref': REF, 'role': role})}.{'s' * 43}"


def listing(name, keys=(SECRET,)):
    return 200, X, (f'<?xml version="1.0"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>{name}</Name>'
                    + "".join(f"<Contents><Key>{k}</Key><Size>1</Size></Contents>" for k in keys) + "</ListBucketResult>")


DENIED = (403, X, "<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>")
MISSING = (404, X, "<Error><Code>NoSuchBucket</Code></Error>")


def scan(page, cloud, *, scope=("app.x.test", "*.amazonaws.com", "*.googleapis.com", "*.digitaloceanspaces.com", "*.core.windows.net",
                               "*.firebaseio.com", "*.supabase.co"), url="https://app.x.test/", times=1):
    """``cloud(host, path, query)`` answers for every host but the application's."""
    sent = []

    def send(req):
        u = urlsplit(req["url"])
        sent.append(req)
        status, headers, body = (200, H, page) if u.hostname == "app.x.test" else cloud(
            u.hostname, u.path, {k: v[0] for k, v in parse_qs(u.query).items()})
        return {"ok": True, "status": status, "headers": headers, "body": body}

    rules = Scope(include=list(scope), exclude=[], ports=[443])
    client = Client(send, allows_url=rules.allows_url, rate=10_000, headers={"Cookie": "sid=operator", "X-Program": "me"})
    session, found = Session(client, rules), []
    for _ in range(times):
        found += run_check(session, storage.PublicStorage(), Req(url))
    asked = [r for r in sent if urlsplit(r["url"]).hostname != "app.x.test"]
    for r in asked:
        assert r["method"] == "GET" and not r["body"] and "operator" not in str(r["headers"]) and r["headers"]["X-Program"] == "me"
    return found, asked


def s3(host, path, q):
    if host == "x-files.s3.amazonaws.com":
        return (listing("x-files") if q.get("list-type") else DENIED) if path == "/" else DENIED
    if host == "s3.eu-west-1.amazonaws.com":
        return listing("x-path") if path == "/x-path" else MISSING
    return MISSING


@pytest.mark.parametrize("link", ["https://x-files.s3.amazonaws.com/logo.png", "https://s3.eu-west-1.amazonaws.com/x-path/a/b.js"])
def test_s3_listing(link):
    found, asked = scan(f'<img src="{link}">', s3)
    assert len(found) == 1 and found[0].severity == "medium" and found[0].confidence == "confirmed" and len(asked) == 3
    assert SECRET not in str(found[0].to_dict()) and found[0].response.body == "" and "intended" in found[0].description
    assert all("max-keys=1" in r["url"] for r in asked)


def test_other_listings():
    def cloud(host, path, q):
        if host == "storage.googleapis.com":
            return listing("x-gcs") if path == "/x-gcs" else MISSING
        if host == "x-do.fra1.digitaloceanspaces.com":
            return listing("x-do", ()) if path == "/" else DENIED
        if host == "xacct.blob.core.windows.net" and path == "/docs" and q["comp"] == "list":
            return 200, X, ('<EnumerationResults ServiceEndpoint="https://xacct.blob.core.windows.net/" ContainerName="docs">'
                            f"<Blobs><Blob><Name>{SECRET}</Name></Blob></Blobs></EnumerationResults>")
        if host == "firebasestorage.googleapis.com" and path == "/v0/b/x-proj.appspot.com/o":
            return 200, J, json.dumps({"prefixes": [], "items": [{"name": SECRET, "bucket": "x"}]})
        return MISSING
    page = ('"https://storage.googleapis.com/x-gcs/a.js" "https://x-do.fra1.digitaloceanspaces.com/b.css" '
            '"https://xacct.blob.core.windows.net/docs/c.pdf" "https://firebasestorage.googleapis.com/v0/b/x-proj.appspot.com/o/d.png?alt=media"')
    found, _ = scan(page, cloud)
    assert sorted((f.param, f.severity) for f in found) == [
        ("x-do", "low"), ("x-gcs", "medium"), ("x-proj.appspot.com", "medium"), ("xacct/docs", "medium")]
    assert all(SECRET not in str(f.to_dict()) for f in found)


def firebase(root, other="null"):
    return lambda host, path, q: (200, J, root if path == "/.json" else other) if q == {"shallow": "true"} else (400, J, '{"error":"x"}')


def test_firebase_database():
    page = 'databaseURL:"https://x-app.firebaseio.com"'
    found, asked = scan(page, firebase('{"users":true,"orders":true}'))
    assert [f.severity for f in found] == ["medium"] and len(asked) == 3 and "users" not in found[0].evidence
    assert [f.severity for f in scan(page, firebase("null"))[0]] == ["low"]
    assert scan(page, lambda *a: (401, J, '{"error":"Permission denied"}'))[0] == []
    assert scan(page, firebase('{"ok":1}', '{"ok":1}'))[0] == []                     # the same answer for any name


def test_firestore_collection():
    base = "https://firestore.googleapis.com/v1/projects/x-proj/databases/(default)/documents/"

    def cloud(host, path, q):
        name = path.rpartition("/")[2]
        return 200, J, json.dumps({"documents": [{"name": "n", "fields": {"a": {"stringValue": SECRET}}}]} if name == "users" else {})
    found, _ = scan(f"fetch('{base}users')", cloud)
    assert [f.param for f in found] == ["x-proj/users"] and SECRET not in str(found[0].to_dict())
    assert scan(f"fetch('{base}orders')", cloud)[0] == []


def supabase(host, path, q):
    table = path.rpartition("/")[2]
    return (200, J, json.dumps([{"id": 1, "mail": SECRET}])) if table == "profiles" and q["limit"] == "1" else (
        (200, J, "[]") if table == "orders" else (404, J, '{"code":"PGRST205","message":"not found"}'))


@pytest.mark.parametrize("key,hits", [(jwt("anon"), 1), ("sb_publishable_abcdef0123456789", 1), (jwt("service_role"), 0), ("", 0)])
def test_supabase_uses_only_the_public_key(key, hits):
    page = f"createClient('https://{REF}.supabase.co','{key}'); c.from('profiles').select(); c.from(\"orders\").select()"
    found, asked = scan(page, supabase)
    assert [f.param for f in found] == ["profiles"] * hits
    assert len(asked) == (4 if hits else 0) and (not hits or SECRET not in str(found[0].to_dict()) and key not in str(found[0].to_dict()))


def test_only_hosts_in_scope_and_once_per_scan():
    page = "https://x-files.s3.amazonaws.com/a https://x-app.firebaseio.com/"
    assert scan(page, s3, scope=("app.x.test",)) == ([], [])
    found, asked = scan(page, s3, scope=("app.x.test", "x-files.s3.amazonaws.com"), times=3)
    assert len(found) == 1 and len(asked) == 3
    _, asked = scan(" ".join(f"https://b{i}-files.s3.amazonaws.com/a" for i in range(50)), s3)
    assert len(asked) == storage.MAX_LINKS


SAFE = {
    "denied": lambda *a: DENIED,
    "missing": lambda *a: MISSING,
    "any name lists": lambda *a: listing("x"),
    "constant error": lambda *a: (500, H, "error"),
    "waf": lambda *a: (403, H, "<h1>Blocked</h1>"),
    "soft 404": lambda *a: (200, H, "<h1>Not found</h1>"),
    "echo": lambda host, path, q: (200, J, json.dumps({"path": path, "q": q})),
    "doctype": lambda *a: (200, X, '<!DOCTYPE a [<!ENTITY b "c">]><ListBucketResult/>'),
    "deep": lambda *a: (200, J, "[" * 100_000),
}


@pytest.mark.parametrize("name", SAFE)
def test_safe_twins(name):
    page = (f"https://x-files.s3.amazonaws.com/a https://x-app.firebaseio.com/ https://firestore.googleapis.com/v1/projects/x-proj/"
            f"databases/(default)/documents/users https://{REF}.supabase.co {jwt('anon')} /rest/v1/profiles")
    found, asked = scan(page, SAFE[name])
    assert found == [] and len(asked) <= 2 * 4


def bucket_host(root):
    def route(r):
        return listing("assets") if r.path == "/" and "list-type" in r.query else root if r.path == "/" else (
            200, {**H, "x-amz-request-id": "1"}, "<h1>Asset</h1>") if r.path == "/a.html" else DENIED
    return route


@pytest.mark.parametrize("root,hits", [((200, H, "<h1>Welcome</h1>"), 1), (listing("assets"), 0)])
def test_bucket_behind_a_custom_host(root, hits):
    """With a plain listing at the root, exposure.files is the one to report it."""
    lab = Lab({"/*": bucket_host(root)})
    with lab.session() as s:
        found = run_check(s, storage.PublicStorage(), Req(lab.url("/a.html")))
    assert len(found) == hits
