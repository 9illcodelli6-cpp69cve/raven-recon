"""Data flow through the code of an Android package: each way from a source to a sink, and its harmless twin."""
from __future__ import annotations

import struct

import pytest

from raven.active.mobile import dex, flow

from .test_tool_mobile import DexBuilder, S, el, ids, manifest, one, scan_code, web_class

INTENT, URI = "android.content.Intent->", "android.net.Uri->"
GET = INTENT + f"getStringExtra({S}){S}"
LOAD = f"android.webkit.WebView->loadUrl({S})V"
START = "startActivity(Landroid/content/Intent;)V"
RET, RET_OBJ = [0x0E], lambda r: [0x11 | r << 8]
IF = [0x38, 5]                                         # if-eqz v0


def par(desc, index, static=False):
    """Register of a parameter (0 is ``this``) in a method with 16 registers."""
    words = [2 if t in "JD" else 1 for t in flow.parameters(desc)]
    words = words if static else [1, *words]
    return 16 - sum(words[index:])


def extra(b, key, out, this=15):
    """out = getIntent().getStringExtra(key), for a method without parameters."""
    return [b.invoke("com.app.Main->getIntent()Landroid/content/Intent;", this, result=8), b.text(9, key), b.invoke(GET, 8, 9, result=out)]


def tree(**more):
    return manifest(el("activity", {"_name": ".Main", "_exported": True}), el("activity", {"_name": ".Inner", "_exported": False}),
                    *more.pop("components", ()), **more)


def load_findings(r):
    return [f for f in r.findings if f.check_id == "mobile.webview.intent-url"]


# ── between methods, fields and screens ──────────────────────────────────────

def test_value_goes_through_helper_field_and_return_value():
    arg = f"({S})V"

    def build(b):
        b.add("com.app.Main", [
            ("onCreate", "()V", [*extra(b, "url", 2), b.invoke("com.app.Router->open" + arg, 3, 2), RET]),
            ("keep", "()V", [*extra(b, "next", 2), [0x5B | 2 << 8 | 15 << 12, b.field("com.app.Main", "target")], RET]),
            ("onResume", "()V", [[0x54 | 2 << 8 | 15 << 12, b.field("com.app.Main", "target")], b.invoke(LOAD, 3, 2), RET]),
            ("address", "()" + S, [*extra(b, "home", 2), RET_OBJ(2)]),
            ("show", "()V", [b.invoke("com.app.Main->address()" + S, 15, result=4), b.invoke(LOAD, 3, 4), RET])],
            parent="android.app.Activity")
        b.add("com.app.Router", [("open", arg, [b.invoke("com.app.Router->really" + arg, 15, par(arg, 1)), RET]),
                                 ("really", arg, [b.invoke(LOAD, 3, par(arg, 1)), RET])])

    found = {f.param: f for f in load_findings(scan_code(build, tree()))}
    assert set(found) == {"really", "onResume", "show"}
    assert found["really"].detail["path"] == ["com.app.Main.onCreate", "com.app.Router.open", "com.app.Router.really"]
    assert found["really"].url == "apk://com.app/com.app.Router" and "'url'" in found["really"].evidence
    assert found["onResume"].detail["path"] == ["com.app.Main.keep", "com.app.Main.onResume"]
    assert found["show"].detail["path"] == ["com.app.Main.address", "com.app.Main.show"]
    assert {f.severity for f in found.values()} == {"medium"} and {f.confidence for f in found.values()} == {"tentative"}


def test_a_value_does_not_leave_a_helper_into_another_caller():
    """clean(x) gets an Intent value in one place and a constant in the other; only the first result is foreign."""
    arg = f"({S}){S}"

    def build(b):
        b.add("com.app.Text", [("clean", arg, [b.invoke(f"java.lang.String->trim(){S}", par(arg, 0, True), result=1), RET_OBJ(1)], 9)])
        call = "com.app.Text->clean" + arg
        b.add("com.app.Main", [
            ("bad", "()V", [*extra(b, "url", 2), b.invoke(call, 2, static=True, result=4), b.invoke(LOAD, 3, 4), RET]),
            ("good", "()V", [b.text(2, "https://app.corp.io/"), b.invoke(call, 2, static=True, result=4), b.invoke(LOAD, 3, 4), RET])])

    found, = load_findings(scan_code(build, tree()))
    assert found.param == "bad" and found.detail["path"] == ["com.app.Main.bad"]


def test_exported_screen_hands_the_address_to_an_inner_one():
    def build(b, target="com.app.Inner", key="page"):
        put = INTENT + f"putExtra({S}{S})Landroid/content/Intent;"
        b.add("com.app.Main", [("onCreate", "()V", [
            *extra(b, "link", 2), b.new(4, "android.content.Intent"), [0x1C | 5 << 8, b.type(target)],
            b.invoke(INTENT + "<init>(Landroid/content/Context;Ljava/lang/Class;)V", 4, 15, 5), b.text(6, key), b.invoke(put, 4, 6, 2),
            b.invoke("com.app.Main->" + START, 15, 4), RET])], parent="android.app.Activity")
        b.add("com.app.Inner", [("onCreate", "()V", [*extra(b, "page", 2), b.invoke(LOAD, 3, 2), RET])], parent="android.app.Activity")

    r = scan_code(build, tree())
    found, = load_findings(r)
    assert found.severity == "medium" and found.detail["path"] == ["com.app.Main.onCreate", "com.app.Inner.onCreate"]
    assert "mobile.intent.redirection" not in ids(r)            # the target is named by the app
    for change in ({"target": "com.app.Other"}, {"key": "title"}):
        found, = load_findings(scan_code(lambda b: build(b, **change), tree()))
        assert found.severity == "low" and len(found.detail["path"]) == 1


def test_overridden_and_inherited_methods_are_found():
    arg = f"({S})V"

    def build(b):
        b.add("com.app.Base", [("open", arg, None, 0x401), ("shown", arg, [b.invoke(LOAD, 3, par(arg, 1)), RET])], parent="android.app.Activity")
        b.add("com.app.Impl", [("open", arg, [b.invoke(LOAD, 3, par(arg, 1)), RET])], parent="com.app.Base")
        b.add("com.app.Main", [("a", "()V", [*extra(b, "u", 2), b.invoke("com.app.Base->open" + arg, 4, 2), RET]),
                               ("b", "()V", [*extra(b, "u", 2), b.invoke("com.app.Main->shown" + arg, 15, 2), RET])], parent="com.app.Base")

    assert {f.url.rsplit("/", 1)[1] + "." + f.param for f in load_findings(scan_code(build, tree()))} == {"com.app.Impl.open", "com.app.Base.shown"}


def test_a_signature_permission_closes_the_way_in():
    def build(b):
        b.add("com.app.Main", [("onCreate", "()V", [*extra(b, "u", 2), b.invoke(LOAD, 3, 2), RET])], parent="android.app.Activity")

    guarded = manifest(el("activity", {"_name": ".Main", "_exported": True, "_permission": "com.app.SIGNED"}))
    for level, severity in ((2, "low"), (0, "medium")):
        guarded[2].insert(0, el("permission", {"_name": "com.app.SIGNED", "_protectionLevel": level}))
        assert one(scan_code(build, guarded), "mobile.webview.intent-url").severity == severity
        del guarded[2][0]


# ── checks on the way ────────────────────────────────────────────────────────

@pytest.mark.parametrize("compare,state", [
    ("equals", "silent"), ("set", "silent"), ("helper", "silent"), (".corp.io", "silent"), ("corp.io", "low"), ("contains", "low"), ("", "medium")])
def test_host_check(compare, state):
    def build(b):
        host = [b.invoke(f"{URI}parse({S})Landroid/net/Uri;", 2, static=True, result=3), b.invoke(URI + "getHost()" + S, 3, result=4)]
        text = "java.lang.String->"
        test = {"equals": [b.text(5, "app.corp.io"), b.invoke(text + "equals(Ljava/lang/Object;)Z", 5, 4, result=0)],
                "set": [b.invoke("java.util.Set->contains(Ljava/lang/Object;)Z", 6, 4, result=0)],
                "contains": [b.text(5, "corp.io"), b.invoke(text + "contains(Ljava/lang/CharSequence;)Z", 4, 5, result=0)], "": []}.get(
            compare, [b.text(5, compare), b.invoke(text + f"endsWith({S})Z", 4, 5, result=0)])
        arg = f"({S})Z"
        if compare == "helper":
            p = par(arg, 1)
            b.add("com.app.Rules", [("ok", arg, [b.invoke(f"{URI}parse({S})Landroid/net/Uri;", p, static=True, result=3),
                                                 b.invoke(URI + "getHost()" + S, 3, result=4), b.text(5, "app.corp.io"),
                                                 b.invoke(text + "equals(Ljava/lang/Object;)Z", 5, 4, result=0), [0x0F]])])
            host, test = [], [b.invoke("com.app.Rules->ok" + arg, 7, 2, result=0)]
        b.add("com.app.Main", [("onCreate", "()V", [*extra(b, "url", 2), *(host + test if compare else []), IF, b.invoke(LOAD, 3, 2), RET])])

    r = scan_code(build, tree())
    if state == "silent":
        assert r.findings == [] and [x["kind"] for x in r.data["review"] if "webview" in x["kind"]] == ["mobile.webview.intent-url"]
    else:
        assert one(r, "mobile.webview.intent-url").severity == state


def parse_uri(b, stripped=(), desc=f"(Landroid/webkit/WebView;{S})Z"):
    code = [b.num(0, 1), b.invoke(f"{INTENT}parseUri({S}I)Landroid/content/Intent;", par(desc, 2), 0, static=True, result=1), b.num(2, 0)]
    for name, kind in stripped:
        code.append(b.invoke(f"{INTENT}{name}(Landroid/content/{kind};)V", 1, 2))
    b.add("com.app.Web", [("shouldOverrideUrlLoading", desc, [*code, b.invoke("com.app.Main->" + START, 4, 1), [0x0F]])],
          parent="android.webkit.WebViewClient")


def test_page_decides_which_intent_is_started():
    lead = one(scan_code(parse_uri, tree()), "mobile.intent.redirection")
    assert (lead.severity, lead.confidence, lead.detail["source"]) == ("medium", "tentative", "page")
    half = scan_code(lambda b: parse_uri(b, [("setComponent", "ComponentName")]), tree())
    assert "mobile.intent.redirection" in ids(half)                # the selector still names any component
    full = scan_code(lambda b: parse_uri(b, [("setComponent", "ComponentName"), ("setSelector", "Intent")]), tree())
    assert full.findings == []


def test_page_address_in_the_same_webview_is_normal():
    desc = f"(Landroid/webkit/WebView;{S})Z"
    r = scan_code(lambda b: b.add("com.app.Web", [("shouldOverrideUrlLoading", desc, [
        b.invoke(LOAD, par(desc, 1), par(desc, 2)), [0x0F]])], parent="android.webkit.WebViewClient"), tree())
    assert r.findings == []


@pytest.mark.parametrize("pinned", [False, True])
def test_nested_intent_goes_through_a_helper(pinned):
    arg = "(Landroid/content/Intent;)V"

    def build(b):
        nested = [b.invoke("com.app.Main->getIntent()Landroid/content/Intent;", 15, result=1), b.text(2, "next"),
                  b.invoke(f"{INTENT}getParcelableExtra({S})Landroid/os/Parcelable;", 1, 2, result=3)]
        fix = [b.text(5, "com.app"), b.text(6, "com.app.Inner"), b.invoke(f"{INTENT}setClassName({S}{S})Landroid/content/Intent;", 3, 5, 6)]
        b.add("com.app.Main", [("onCreate", "()V", [*nested, *(fix if pinned else []), b.invoke("com.app.Nav->go" + arg, 4, 3), RET])])
        b.add("com.app.Nav", [("go", arg, [b.invoke("com.app.Main->" + START, 2, par(arg, 1)), RET])])

    r = scan_code(build, tree())
    if pinned:                                     # the component is overwritten: only what was pinned can start
        assert r.findings == []
    else:
        assert one(r, "mobile.intent.redirection").detail["path"] == ["com.app.Main.onCreate", "com.app.Nav.go"]


def test_restarting_with_the_own_intent_is_no_redirection():
    r = scan_code(lambda b: b.add("com.app.Main", [("again", "()V", [
        b.invoke("com.app.Main->getIntent()Landroid/content/Intent;", 15, result=1), b.invoke("com.app.Main->" + START, 15, 1), RET])]), tree())
    assert r.findings == []


OPEN = f"(Landroid/net/Uri;{S})Landroid/os/ParcelFileDescriptor;"
FILE = f"java.io.File-><init>(Ljava/io/File;{S})V"


def provider(b, check=""):
    uri = par(OPEN, 1)
    name = [b.invoke(URI + "getLastPathSegment()" + S, uri, result=2)]
    if check == "name":
        name += [b.new(5, "java.io.File"), b.invoke(f"java.io.File-><init>({S})V", 5, 2), b.invoke("java.io.File->getName()" + S, 5, result=2)]
    after = [b.invoke("java.io.File->getCanonicalPath()" + S, 3, result=6), b.text(7, "/data/files"),
             b.invoke(f"java.lang.String->startsWith({S})Z", 6, 7, result=0), IF] if check == "canonical" else []
    b.add("com.app.Files", [("openFile", OPEN, [*name, b.new(3, "java.io.File"), b.invoke(FILE, 3, 4, 2), *after, RET_OBJ(3)])],
          parent="android.content.ContentProvider")


def shared(exported):
    return tree(components=[el("provider", {"_name": ".Files", "_authorities": "com.app.files", "_exported": exported})])


def test_provider_file_name_traversal():
    r = scan_code(provider, shared(True))
    lead = one(r, "mobile.storage.path-traversal")
    assert (lead.severity, lead.confidence, lead.cwe) == ("medium", "tentative", "CWE-22")
    card = next(c for c in r.data["test_plan"] if c["component"] == "com.app.Files")
    assert "mobile.storage.path-traversal" in card["leads"]
    assert "adb shell 'content read --uri content://com.app.files/..%2F..%2Fraven-test.txt'" in card["commands"]
    for check in ("canonical", "name"):
        assert "mobile.storage.path-traversal" not in ids(scan_code(lambda b: provider(b, check), shared(True)))
    assert "mobile.storage.path-traversal" not in ids(scan_code(provider, shared(False)))


@pytest.mark.parametrize("safe", [False, True])
def test_zip_entry_names_and_display_names(safe):
    zip_name = "java.util.zip.ZipEntry->getName()" + S

    def build(b):
        check = lambda r: [b.text(7, ".."), b.invoke("java.lang.String->contains(Ljava/lang/CharSequence;)Z", r, 7, result=0), IF] if safe else []
        b.add("com.app.Unpack", [("all", "()V", [b.invoke(zip_name, 4, result=1), *check(1), b.new(3, "java.io.File"), b.invoke(FILE, 3, 5, 1), RET])])
        b.add("com.app.Main", [("receive", "()V", [
            b.text(1, "_display_name"), b.invoke(f"android.database.Cursor->getColumnIndex({S})I", 4, 1, result=2),
            b.invoke("android.database.Cursor->getString(I)" + S, 4, 2, result=3), *check(3), b.new(6, "java.io.File"), b.invoke(FILE, 6, 5, 3), RET])])
        b.add("com.app.Other", [("read", "()V", [
            b.text(1, "title"), b.invoke(f"android.database.Cursor->getColumnIndex({S})I", 4, 1, result=2),
            b.invoke("android.database.Cursor->getString(I)" + S, 4, 2, result=3), b.new(6, "java.io.File"), b.invoke(FILE, 6, 5, 3), RET])])

    found = {(f.url.rsplit("/", 1)[1], f.severity) for f in scan_code(build, tree()).findings}
    assert found == (set() if safe else {("com.app.Unpack", "low"), ("com.app.Main", "medium")})


@pytest.mark.parametrize("outside", [True, False])
def test_code_loaded_from_shared_storage(outside):
    path = f"java.io.File->getAbsolutePath(){S}"
    where = "com.app.Main->getExternalFilesDir(" + S + ")Ljava/io/File;" if outside else "com.app.Main->getFilesDir()Ljava/io/File;"
    init = f"dalvik.system.DexClassLoader-><init>({S}{S}{S}Ljava/lang/ClassLoader;)V"
    r = scan_code(lambda b: b.add("com.app.Main", [("plug", "()V", [
        b.num(1, 0), b.invoke(where, *((15, 1) if outside else (15,)), result=2), b.invoke(path, 2, result=3), b.new(4, "dalvik.system.DexClassLoader"),
        b.invoke(init, 4, 3, 5, 6, 7), RET])]), tree())
    assert ids(r) == ({"mobile.code.dynamic-loading"} if outside else set())


def test_javascript_bridge_lists_what_a_page_can_call():
    arg = f"({S})V"

    def build(b, marked=True):
        b.add("com.app.Bridge", [("run", arg, [b.invoke(f"java.lang.Runtime->exec({S})Ljava/lang/Process;", 1, par(arg, 1)), RET]), ("hidden", "()V", [RET])],
              marks={"methods": {("run", arg): [("android.webkit.JavascriptInterface", {})]}} if marked else None)
        b.add("com.app.Main", [("setup", "()V", [
            b.num(0, 1), b.invoke("android.webkit.WebSettings->setJavaScriptEnabled(Z)V", 5, 0), b.new(1, "com.app.Bridge"),
            b.invoke("com.app.Bridge-><init>()V", 1), b.text(2, "native"),
            b.invoke(f"android.webkit.WebView->addJavascriptInterface(Ljava/lang/Object;{S})V", 6, 1, 2), RET])])

    r = scan_code(build, tree())
    bridge = one(r, "mobile.webview.js-bridge")
    assert bridge.evidence == "addJavascriptInterface as native; native: run" and bridge.detail["callable"] == {"native": ["run"]}
    run = one(r, "mobile.code.exec")
    assert run.severity == "medium" and run.detail["source"] == "bridge"
    assert scan_code(lambda b: build(b, False), tree()).findings == []       # nothing is callable, nobody passes the text


def test_script_text_result_echo_and_sql_from_an_intent():
    grant = el("provider", {"_name": ".Files", "_authorities": "com.app.files", "_exported": False, "_grantUriPermissions": True})
    js = f"android.webkit.WebView->evaluateJavascript({S}Landroid/webkit/ValueCallback;)V"
    query = f"(Ljava/lang/String;)V"

    def build(b):
        b.add("com.app.Main", [
            ("script", "()V", [*extra(b, "name", 2), b.invoke(js, 3, 2, 4), RET]),
            ("fixed", "()V", [b.text(2, "go()"), b.invoke(js, 3, 2, 4), RET]),
            ("echo", "()V", [b.invoke("com.app.Main->getIntent()Landroid/content/Intent;", 15, result=1), b.num(2, -1),
                             b.invoke("com.app.Main->setResult(ILandroid/content/Intent;)V", 15, 2, 1), RET]),
            ("fresh", "()V", [b.new(1, "android.content.Intent"), b.invoke(INTENT + "<init>()V", 1), b.num(2, -1),
                              b.invoke("com.app.Main->setResult(ILandroid/content/Intent;)V", 15, 2, 1), RET]),
            ("find", "()V", [*extra(b, "q", 2), b.invoke("com.app.Db->by" + query, 3, 2), RET])])
        sb = "java.lang.StringBuilder->"
        b.add("com.app.Db", [("by", query, [
            b.new(1, "java.lang.StringBuilder"), b.invoke(sb + "<init>()V", 1), b.text(2, "select * from t where n = '"),
            b.invoke(sb + f"append({S})Ljava/lang/StringBuilder;", 1, 2), b.invoke(sb + f"append({S})Ljava/lang/StringBuilder;", 1, par(query, 1)),
            b.invoke(sb + "toString()" + S, 1, result=3),
            b.invoke(f"android.database.sqlite.SQLiteDatabase->execSQL({S})V", 4, 3), RET])])

    r = scan_code(build, tree(components=[grant]))
    assert one(r, "mobile.webview.script-injection").param == "script"
    assert one(r, "mobile.intent.result-echo").param == "echo"
    sql = one(r, "mobile.sql.concatenation")
    assert sql.severity == "medium" and sql.detail["path"] == ["com.app.Main.find", "com.app.Db.by"]
    assert "mobile.intent.result-echo" not in ids(scan_code(build, tree()))      # no provider hands out grants


def test_pending_intent_state_belongs_to_the_intent_and_not_to_the_method():
    pending = "android.app.PendingIntent->getActivity(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;"

    def build(explicit, flags):
        def made(b):
            first = [b.new(1, "android.content.Intent"), b.invoke(INTENT + "<init>()V", 1)]
            other = [b.new(2, "android.content.Intent"), [0x1C | 5 << 8, b.type("com.app.Inner")],
                     b.invoke(INTENT + "<init>(Landroid/content/Context;Ljava/lang/Class;)V", 2, 15, 5)]
            b.add("com.app.Main", [("notify", "()V", [*first, *other, b.num(3, 0), b.num(4, flags),
                                                      b.invoke(pending, 15, 3, 2 if explicit else 1, 4, static=True), RET])])
        return made

    lead = one(scan_code(build(False, 0x02000000), tree()), "mobile.intent.pending-mutable")
    assert "empty Intent" in lead.evidence
    for explicit, flags in ((True, 0x02000000), (False, 0x04000000)):
        assert scan_code(build(explicit, flags), tree()).findings == []


# ── limits and damaged input ─────────────────────────────────────────────────

def test_recursion_wide_arguments_and_the_edge_limit(monkeypatch):
    arg = f"(J{S}D{S})V"

    def build(b):
        call = b.invoke("com.app.Loop->turn" + arg, 15, 15, 15, 15, 15)
        b.add("com.app.Loop", [("turn", arg, [[0x74 | 7 << 8, call[1], par(arg, 0)], b.invoke(LOAD, 3, par(arg, 4)), RET])])
        b.add("com.app.Main", [("go", "()V", [*extra(b, "u", 5), [0x07 | 4 << 8 | 5 << 12], b.num(2, 0), b.num(3, 0), b.num(6, 0), b.num(7, 0),
                                              [0x01 | 0 << 8 | 2 << 12], b.text(8, "x"), [0x74 | 7 << 8, call[1], 2], RET])])
        # registers 2..8 of the last call: this, long, text (v5), double, text (v8, a constant)

    assert flow.parameters(arg) == ("J", S, "D", S) and load_findings(scan_code(build, tree())) == []
    monkeypatch.setattr(flow, "MAX_EDGES", 1)
    r = scan_code(lambda b: web_class(b, "com.app.Main"), tree())
    assert any("size limit" in n for n in r.data["notes"])


def test_damaged_annotations_stop_quietly(monkeypatch):
    b = DexBuilder()
    for i in range(50):
        b.add(f"com.app.C{i}", [("m", "()V", None, 0x401)], marks={"methods": {("m", "()V"): [("com.app.A", {"value": ["x"] * 40})]}})
    raw = bytearray(b.build())
    at = struct.unpack_from("<I", raw, 0x64)[0]
    shared_by_all = struct.unpack_from("<I", raw, at + 20)[0]
    for i in range(50):
        struct.pack_into("<I", raw, at + 32 * i + 20, shared_by_all)
    monkeypatch.setattr(dex, "MAX_ANNOTATION_ITEMS", 100)
    d = dex.Dex(bytes(raw))
    assert sum(len(d.annotated(c).methods) for c in d.classes()) <= 3            # one budget for the file, however often it is shared
    nested = b"\x1c\x01" * 50 + b"\x1e"                                          # arrays in arrays
    d = dex.Dex(bytes(raw) + nested)
    with pytest.raises(IndexError, match="nested"):
        d._value(len(raw), 0)
