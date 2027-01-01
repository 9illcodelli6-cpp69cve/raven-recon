"""API routes, strings, seeds, test plan, App Links, backup and network rules of a package. Everything is offline."""
from __future__ import annotations

import json
import re

import pytest

from raven.active.mobile import common, policy, routes
from raven.active.seeds import parse
from raven.active.tools import mobile
from raven.scope import Scope

from .lab import Lab
from .test_tool_mobile import (S, apk, certificate, compile_arsc, compile_xml, el, elf, hermes, ids, ipa, INFO, link, macho, manifest, one, scan,
                               scan_code, with_v2_block, zipped, DexBuilder)

HTTP = "retrofit2.http."
CALL = ")Lretrofit2/Call;"


def api(b, prefix=HTTP, name="com.app.Api", base="https://api.corp.io/v2/"):
    """An interface as Retrofit apps have it, and the class that names the address."""
    m = {("get", f"({S}{S}I{CALL}"): ([("GET", "users/{id}/orders")], [[("Path", "id")], [("Header", "X-Tenant")], [("Query", "page")]]),
         ("list", f"({S}{CALL}"): ([("GET", "items?sort=new")], [[("Query", "q")]]),
         ("login", f"(Lcom/app/LoginBody;{CALL}"): ([("POST", "auth/login")], [[("Body", None)]]),
         ("form", f"({S}{CALL}"): ([("PUT", "/profile/name"), ("FormUrlEncoded", None)], [[("Field", "display_name")]]),
         ("leave", f"({CALL}"): ([("GET", "session/logout")], []),
         ("any", f"({S}{CALL}"): ([("GET", None)], [[("Url", None)]])}
    kinds = {}
    mark = lambda kind, value: (prefix + kind if prefix == HTTP else kinds.setdefault(kind, f"a.{'abcdefghij'[len(kinds)]}"),
                                {} if value is None else {"value": value})
    methods = {ref: [mark(*x) for x in on] for ref, (on, _) in m.items()}
    methods[("login", f"(Lcom/app/LoginBody;{CALL}")].append((prefix + "Headers", {"value": ["X-Client: android", "Accept: */*"]}))
    b.add(name, [(n, d, None, 0x401) for n, d in m], marks={
        "methods": methods, "parameters": {ref: [[mark(*x) for x in group] for group in per] for ref, (_, per) in m.items() if per}})
    b.add("com.app.LoginBody", fields=["user", "code"], marks={"fields": {"code": [("com.google.gson.annotations.SerializedName", {"value": "otp_code"})]}})
    b.add("com.app.Net", [("make", "()V", [b.text(1, base), b.invoke(f"retrofit2.Retrofit$Builder->baseUrl({S})Lretrofit2/Retrofit$Builder;", 0, 1), [0x0E]])])


def test_retrofit_annotations_become_typed_routes_and_seeds(tmp_path):
    b = DexBuilder()
    api(b)
    data = apk(extra={"classes.dex": b.build()})
    r = scan(data, ["api.corp.io"])
    by = {row["handler"]: row for row in r.data["routes"]}
    assert len(by) == 6 and {row["confidence"] for row in by.values()} == {"firm"}
    assert (by["get"]["method"], by["get"]["url"]) == ("GET", "https://api.corp.io/v2/users/{id}/orders")
    assert (by["get"]["path_params"], by["get"]["headers"], by["get"]["query"]) == (["id"], ["X-Tenant"], ["page"])
    assert by["login"]["body"] == ["user", "otp_code"] and by["login"]["encoding"] == "json" and by["login"]["headers"] == ["X-Client", "Accept"]
    assert by["form"]["url"] == "https://api.corp.io/profile/name" and (by["form"]["body"], by["form"]["encoding"]) == (["display_name"], "form")
    assert by["any"]["dynamic"] and by["any"]["url"] == ""
    assert r.data["seeds"] == ["https://api.corp.io/v2/items?sort=new&q=", "https://api.corp.io/v2/"]
    left = {row["route"]: row["why"] for row in r.data["seeds_left_out"]}
    assert left["GET https://api.corp.io/v2/users/{id}/orders"] == "needs a value for id"
    assert "action" in left["GET https://api.corp.io/v2/session/logout"] and "GET" in left["POST https://api.corp.io/v2/auth/login"]
    assert r.data["paths"] == [] or all(p["where"] for p in r.data["paths"])

    out = tmp_path / "seeds.txt"
    result = mobile.run(None, {"file": data, "scope_hosts": ["api.corp.io"], "seeds_out": str(out)})
    assert [q.url for q in parse(out.read_text())] == r.data["seeds"] and "seeds written" in result.lines[-1]
    assert [q.url for q in mobile.app_requests(data, Scope(["*.corp.io"], [], [443]))] == r.data["seeds"]


def test_seeds_never_leave_the_scope():
    b = DexBuilder()
    api(b)
    b.add("com.app.Ads", [("x", "()V", [b.text(1, "https://ads.other.net/v1/show"), b.text(2, "https://api.corp.io:8443/v1/x"), [0x0E]])])
    data = apk(extra={"classes.dex": b.build()})
    assert scan(data).data["seeds"] == []                                 # no scope given, nothing is a seed
    assert scan(data, ["ads.corp.io"]).data["seeds"] == []
    assert not any("other.net" in u for u in scan(data, ["api.corp.io"]).data["seeds"])
    assert mobile.app_requests(data, Scope(["other.corp.io"], [], [443])) == []
    urls = [q.url for q in mobile.app_requests(data, Scope(["api.corp.io"], [], [443]))]
    assert urls and not any(":8443" in u for u in urls)


def test_scan_sends_exactly_the_seeds(tmp_path):
    """From package to requests: reading sends nothing, and the scan of the seeds goes to the in-scope host alone."""
    from raven.active import cli
    page = lambda r: (200, {"Content-Type": "application/json"}, "{}")
    lab = Lab({}, fallback=page)
    with lab.session():
        base = lab.url("/v2/")
        scope = base.split("/")[2]
        b = DexBuilder()
        api(b, base=base)
        b.add("com.app.Ads", [("x", "()V", [b.text(1, "http://127.0.0.2:9/ads/show"), [0x0E]])])
        (tmp_path / "a.apk").write_bytes(apk(extra={"classes.dex": b.build()}))
        out = tmp_path / "seeds.txt"
        cli.main(["mobile", "--file", str(tmp_path / "a.apk"), "--scope-hosts", scope, "--seeds-out", str(out), "-q"])
        assert lab.hits == []
        cli.main(["scan", "--scope", scope, "--allow-private", "--import", str(out), "--check", "cors.misconfig", "-q", "--rate", "200"])
        sent = {(h.method, re.sub(r"[?&]rvncb=\w+", "", h.raw_path)) for h in lab.hits}       # without the check's cache buster
    assert sent == {("GET", "/v2/items?sort=new&q="), ("GET", "/v2/")}
    assert "127.0.0.2" not in out.read_text()


def test_renamed_annotations_give_paths_without_a_verb():
    r = scan_code(lambda b: api(b, prefix="a."), scope=["api.corp.io"])
    rows = {row["handler"]: row for row in r.data["routes"]}
    assert set(rows) == {"get", "form"} and {row["method"] for row in rows.values()} == {""}
    assert {row["confidence"] for row in rows.values()} == {"tentative"} and rows["get"]["path_params"] == ["id"]
    assert r.data["seeds"] == ["https://api.corp.io/v2/"]                # a verb is not guessed

    def unrelated(b):                                                    # one annotation with a slash is no API
        b.add("com.app.Screen", [("m", "()V", None, 0x401)], marks={"methods": {("m", "()V"): [("com.app.Nav", {"value": "/home/main"})]}})
    assert scan_code(unrelated).data["routes"] == []


def test_two_base_addresses_are_not_guessed():
    def build(b):
        api(b)
        api(b, name="com.app.Api2", base="https://files.corp.io/")
    rows = scan_code(build, scope=["*.corp.io"]).data["routes"]
    assert all(not row["url"] for row in rows) and rows[0]["base_candidates"] == ["https://api.corp.io/v2/", "https://files.corp.io/"]


# ── strings ──────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("text,strength", [
    ("/reports/export", 2), ("reports/{id}/pdf", 2), ("reports/%s/pdf", 2), ("billing/v3/invoices", 2), ("/files/:name/raw", 2), ("reports/export", 1),
    ("image/png", 0), ("application/json", 0), ("/system/bin/su", 0), ("/data/local/tmp", 0), ("com/app/Main", 0), ("America/New_York", 0),
    ("dd/mm/yyyy", 0), ("/proc/self/maps", 0), ("packages/app/a.dart", 0), ("okhttp/4.9.0", 0), ("icons/home.png", 0), ("%s/%s", 0), ("a b/c", 0),
    ("/", 0), ("//", 0), ("/x", 0), ("HTTP/1.1", 0), ("1/2", 0), ("*/*", 0), ("assets/fonts/x", 0)])
def test_path_structure(text, strength):
    assert common.route_strength(text) == strength


def test_paths_need_own_code_and_weak_ones_an_address_nearby():
    def build(b):
        b.add("com.app.Api", [("x", "()V", [b.text(0, "reports/export"), b.text(1, "https://api.corp.io/v1/"), b.text(2, "content://com.app.files/export"),
                                            b.text(3, "acmepay://callback"), b.text(4, "query GetMe($id: ID!) { me(id: $id) { id email } }"),
                                            b.text(5, "intent://x#Intent;scheme=acme;end"), [0x0E]])])
        b.add("com.app.Words", [("x", "()V", [b.text(0, "read/write"), b.text(1, "market://details?id=x"), b.text(2, "query {"), [0x0E]])])
        b.add("com.google.x.Lib", [("x", "()V", [b.text(0, "/library/internal/path"), b.text(1, "libscheme://x"), [0x0E]])])
        b.add("com.app.BuildConfig", constants={"BASE": "https://stage.corp.io/api/", "EXPORT": "/exports/daily"})

    d = scan_code(build).data
    assert d["paths"] == [{"path": "/exports/daily", "where": ["com.app.BuildConfig"]}, {"path": "reports/export", "where": ["com.app.Api"]}]
    assert {e["url"]: e["where"] for e in d["endpoints"]}["https://stage.corp.io/api/"] == ["com.app.BuildConfig"]
    assert [u["uri"] for u in d["content_uris"]] == ["content://com.app.files/export"]
    assert [u["uri"] for u in d["app_links"]] == ["acmepay://callback", "intent://x#Intent;scheme=acme;end"]
    assert [(q["type"], q["name"], q["where"]) for q in d["graphql"]] == [("query", "GetMe", ["com.app.Api"])]


def test_an_address_with_a_password_is_an_endpoint_and_a_secret():
    r = scan_code(lambda b: b.add("com.app.Api", [("x", "()V", [b.text(0, "https://admin:Vq7rTz2LmK9@pay.corp.io/v1/charge"), [0x0E]])]))
    assert [e["url"] for e in r.data["endpoints"]] == ["https://pay.corp.io/v1/charge"] and "mobile.secret" in ids(r)
    assert "Vq7rTz2LmK9" not in json.dumps(r.to_dict())


def test_flutter_and_react_native_paths():
    app = elf(6, extra=b"\0/users/me/export\0https://fl.corp.io/graphql\0teams/{id}/members\0package:app/src/x.dart\0image/png\0/system/bin/su\0acme://pay\0")
    r = scan(apk(extra={"lib/arm64-v8a/libapp.so": app, "lib/arm64-v8a/libflutter.so": elf(6, extra=b"\0/engine/only/path\0"),
                        "assets/index.android.bundle": hermes(["/wallet2/cards/list", "text/plain", "https://rn.corp.io/"])}))
    assert [p["path"] for p in r.data["paths"]] == ["/users/me/export", "/wallet2/cards/list", "teams/{id}/members"]
    assert [u["uri"] for u in r.data["app_links"]] == ["acme://pay"]
    d = scan(ipa(INFO, macho(["https://api.corp.io/ios?a=1", "/reports/export/all", "/usr/lib/x"])), ["api.corp.io"]).data
    assert d["seeds"] == ["https://api.corp.io/ios?a=1"] and [p["path"] for p in d["paths"]] == ["/reports/export/all"]


# ── test plan ────────────────────────────────────────────────────────────────

def test_plan_names_inputs_and_keeps_plain_exports_out_of_the_findings():
    tree = manifest(
        el("activity", {"_name": ".Web", "_exported": True}, link("acme", "open")),
        el("activity", {"_name": ".Plain", "_exported": True}),
        el("receiver", {"_name": ".Set", "_exported": True}, el("intent-filter", {}, el("action", {"_name": "com.app.SET"}))),
        el("service", {"_name": ".Job", "_exported": True, "_permission": "android.permission.BIND_JOB_SERVICE"}),
        el("service", {"_name": ".Own", "_exported": True, "_permission": "com.app.NORMAL"}),
        el("activity", {"_name": ".Inner", "_exported": False}))
    tree[2].insert(0, el("permission", {"_name": "com.app.NORMAL", "_protectionLevel": 0}))

    def build(b):
        get = "android.content.Intent->"
        b.add("com.app.Web", [("onCreate", "()V", [
            b.invoke("com.app.Web->getIntent()Landroid/content/Intent;", 15, result=1),
            b.text(2, "url"), b.invoke(get + f"getStringExtra({S}){S}", 1, 2, result=3), b.text(2, "debug"), b.num(4, 0),
            b.invoke(get + f"getBooleanExtra({S}Z)Z", 1, 2, 4), b.text(2, "bad key'; x"), b.invoke(get + f"getStringExtra({S}){S}", 1, 2),
            b.text(2, "next"), b.invoke(get + f"getParcelableExtra({S})Landroid/os/Parcelable;", 1, 2),
            b.invoke(get + "getData()Landroid/net/Uri;", 1, result=5), b.text(2, "ref"),
            b.invoke(f"android.net.Uri->getQueryParameter({S}){S}", 5, 2), [0x0E]])], parent="android.app.Activity")

    r = scan_code(build, tree)
    assert not {i for i in ids(r) if "exported" in i and "weak" not in i}
    assert {x["kind"] for x in r.data["review"]} >= {"android.exported-activity", "android.exported-receiver"}
    cards = {c["component"]: c for c in r.data["test_plan"]}
    assert set(cards) == {"com.app.Web", "com.app.Plain", "com.app.Set", "com.app.Job", "com.app.Own"}
    web = cards["com.app.Web"]
    assert web["reached_by"] == "a web page or any app" and web["extras"] == {"bad key'; x": "string", "debug": "boolean", "next": "parcelable", "url": "string"}
    assert web["commands"][0] == "adb shell 'am start -W -n com.app/com.app.Web --ez debug true --es url raven-test'"
    assert web["commands"][1].endswith("-d \"acme://open/raven-test?ref=raven-test\" -n com.app/com.app.Web'")
    assert web["not_possible_with_am"] == ["bad key'; x (string)", "next (parcelable)"] and web["query_names"] == ["ref"]
    assert cards["com.app.Set"]["commands"] == ["adb shell 'am broadcast -n com.app/com.app.Set -a com.app.SET'"] and cards["com.app.Set"]["may_change_state"]
    assert cards["com.app.Job"]["result"] == "closed by the permission" and not cards["com.app.Job"]["commands"]
    assert cards["com.app.Own"]["guard_is_weak"] and cards["com.app.Own"]["commands"]
    assert {c["result"] for c in cards.values()} == {"not tested", "closed by the permission"}


# ── App Links ────────────────────────────────────────────────────────────────

def statement(package, *digests, relation="delegate_permission/common.handle_all_urls"):
    return json.dumps([{"relation": [relation], "target": {"namespace": "android_app", "package_name": package, "sha256_cert_fingerprints": list(digests)}}])


def colons(digest):
    return ":".join(re.findall("..", digest.upper()))


def test_app_links_are_compared_with_a_given_file():
    der, _ = certificate("Corp")
    tree = manifest(el("activity", {"_name": ".Web", "_exported": True}, link("https", "app.corp.io", verify=True)))
    data = with_v2_block(apk(tree), der)
    own = scan(data).data["signing"]["certificates"][0]["sha256"]

    def check(text, **more):
        r = mobile.run(None, {"file": data, "assetlinks": text, **more})
        row, = [x for x in r.data["deep_links"] if x["host"] == "app.corp.io"]
        return r.data["app_links_check"]["state"], row["verified"], "mobile.applink.not-verified" in ids(r), r

    assert check("")[:3] == ("not checked", None, False)
    assert check(statement("com.app", colons(own)))[:3] == ("verified", True, False)
    state, verified, found, r = check(statement("com.app", "AA" * 32))
    assert (state, verified, found) == ("not verified", False, True)
    finding = one(r, "mobile.applink.not-verified")
    assert finding.severity == "low" and "cert_sha256" in finding.detail["note"]
    assert check(statement("com.app", "AA" * 32), cert_sha256=colons("aa" * 32))[:3] == ("verified", True, False)
    assert check(statement("com.evil", colons(own)))[0] == "not verified"
    assert check(statement("com.app", colons(own), relation="delegate_permission/common.get_login_creds"))[0] == "not verified"
    assert check('[{"include": "https://corp.io/more.json"}]')[:3] == ("unknown", None, False)
    assert check("<html>")[0] == "not verified"
    assert check(statement("com.app"), assetlinks_host="other.io")[:3] == ("not checked", None, False)
    with pytest.raises(ValueError, match="64 hex"):
        check("[]", cert_sha256="12:34")


# ── backup and network ───────────────────────────────────────────────────────

def backup_app(*rules, attribute="_fullBackupContent", allow=True, key="auth_token", target=30):
    b = DexBuilder()
    b.add("com.app.Store", [("save", "()V", [b.text(1, key), b.invoke(
        f"android.content.SharedPreferences$Editor->putString({S}{S})Landroid/content/SharedPreferences$Editor;", 0, 1, 2), [0x0E]])])
    extra = {"classes.dex": b.build()}
    app = {"_allowBackup": allow}
    if rules:
        extra |= {"resources.arsc": compile_arsc({("xml", "backup"): "res/q.xml"}), "res/q.xml": compile_xml(rules[0])}
        app[attribute] = ("ref", 0x7F010000)
    return scan(apk(manifest(app=app, target=target), extra=extra))


def test_backup_rules_decide_about_the_lead():
    full = lambda *rows: el("full-backup-content", {}, *rows)
    row = lambda tag, domain, path=".": el(tag, {"domain": domain, "path": path})
    lead = one(backup_app(), "mobile.storage.backup-secret")
    assert lead.severity == "low" and "'auth_token'" in lead.evidence and lead.url == "apk://com.app/com.app.Store"
    assert "mobile.storage.backup-secret" in ids(backup_app(full(row("include", "sharedpref"))))
    for quiet in (backup_app(full(row("exclude", "sharedpref"))), backup_app(full(row("include", "database"))), backup_app(allow=False),
                  backup_app(key="theme"), backup_app(full(row("exclude", "sharedpref", "session.xml")))):
        assert quiet.findings == []
    new = el("data-extraction-rules", {}, el("cloud-backup", {}, row("exclude", "sharedpref")), el("device-transfer", {}, row("include", "file")))
    d = backup_app(new, attribute="_dataExtractionRules", target=34).data["backup"]["kinds"]
    assert d["Android 12 and newer, cloud-backup"]["sharedpref"] == "none" and d["Android 12 and newer, device-transfer"]["file"] == "all"
    assert d["Android 11 and older"]["sharedpref"] == "all"                      # the new file does not count there
    assert policy.backup_state([(True, "file", "a/"), (False, "file", "a/b")], "file") == "some"


def test_cleartext_is_judged_per_host():
    def build(b):
        b.add("com.app.Api", [("x", "()V", [b.text(0, "http://old.corp.io/login"), b.text(1, "http://cdn.media.io/a"), [0x0E]])])

    b = DexBuilder()
    build(b)
    domain = lambda name, sub: ("domain", {"includeSubdomains": sub}, [])
    tree = manifest(app={"_networkSecurityConfig": ("ref", 0x7F010000)})
    files = {"classes.dex": b.build(), "resources.arsc": compile_arsc({("xml", "net"): "res/n.xml"})}
    assert scan(apk(tree, extra={**files, "res/n.xml": compile_xml(el("network-security-config", {}))})).findings == []
    config = ('<network-security-config><base-config cleartextTrafficPermitted="false"/><domain-config cleartextTrafficPermitted="true">'
              '<domain includeSubdomains="true">media.io</domain><domain>old.corp.io.evil</domain><domain-config><domain>in.media.io</domain>'
              '<pin-set expiration="2020-01-01"><pin digest="SHA-256">AAAA</pin></pin-set></domain-config></domain-config></network-security-config>')
    from raven.analyzers import mobile_manifest as mm
    net = policy.network(mm.parse_network_security_config(config), mm.AndroidManifest(target_sdk=33))
    assert not policy.rules_for(net, "old.corp.io")["cleartext"] and policy.rules_for(net, "cdn.media.io")["cleartext"]
    assert policy.rules_for(net, "in.media.io") == {"domain": "in.media.io", "subdomains": False, "cleartext": True, "user_ca": False, "pins": 1,
                                                    "pins_until": "2020-01-01"}


def test_expired_pins_are_reported_and_valid_ones_are_not():
    pins = lambda until: el("network-security-config", {}, el("domain-config", {}, el("pin-set", {"expiration": until}, el("pin", {"digest": "SHA-256"}))))
    tree = manifest(app={"_networkSecurityConfig": ("ref", 0x7F010000)})
    found = {}
    for until in ("2020-01-01", "2999-01-01"):
        r = scan(apk(tree, extra={"resources.arsc": compile_arsc({("xml", "net"): "res/n.xml"}), "res/n.xml": compile_xml(pins(until))}))
        found[until] = "expired" in " ".join(ids(r))
    assert found == {"2020-01-01": True, "2999-01-01": False}


def test_seed_lists_hold_no_secret_and_no_line_break():
    endpoints = [{"url": "https://a.io/x?key=abcd…[redacted 30 chars]", "in_scope": True, "where": []}, {"url": "https://a.io/%s/x", "in_scope": True, "where": []},
                 {"url": "https://a.io/account/delete", "in_scope": True, "where": []}, {"url": "wss://a.io/s", "in_scope": True, "where": []}]
    urls, left = routes.seeds([], endpoints)
    assert urls == [] and len(left) == 3
    text = routes.seed_text({"package": "a\nhttps://evil.io/", "version_name": "1", "seeds": [], "seeds_left_out": []})
    assert parse(text) == []
