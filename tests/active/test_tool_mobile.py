"""The mobile tool against small packages built byte by byte here (no SDK, no sample files)."""
from __future__ import annotations

import datetime
import io
import json
import plistlib
import random
import struct
import time
import zipfile

import pytest

from raven.active.engine import merge_findings
from raven.active.mobile import android, archive, axml, dex, flow, ios, native
from raven.active.session import coerce_params
from raven.active.tools import mobile

ANDROID = axml.ANDROID_NS
IDS = {name: ident for ident, name in axml.ATTRS.items()}
STRIPE = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dcXk2v"
GOOGLE = "AI" + "zaSyD3v9QkT7wLmN2xR8pYbH5cGfJ1aUeZ0s4"


# ── builders ─────────────────────────────────────────────────────────────────

def pad(data, to=4):
    return data + b"\0" * (-len(data) % to)


def pool(strings, utf8=False):
    blob, offsets = b"", []
    for s in strings:
        offsets.append(len(blob))
        raw = s.encode("utf-8" if utf8 else "utf-16-le")
        blob += bytes([len(s), len(raw)]) + raw + b"\0" if utf8 else struct.pack("<H", len(s)) + raw + b"\0\0"
    start = 28 + 4 * len(strings)
    body = pad(blob)
    return struct.pack("<HHIIIIII", 1, 28, start + len(body), len(strings), 0, 0x100 if utf8 else 0, start, 0) \
        + struct.pack(f"<{len(offsets)}I", *offsets) + body


def compile_xml(tree, utf8=False, names=True):
    """AXML of ``(tag, {attribute: value}, [children])``; ``android:`` attributes get their resource id.
    Values: str, bool, int, or ``("ref", id)``. ``names=False`` blanks the attribute names."""
    used = []

    def collect(node):
        used.extend(k[8:] for k in node[1] if k.startswith("android:"))
        for child in node[2]:
            collect(child)

    collect(tree)
    used = sorted(set(used), key=IDS.get)
    strings = list(used if names else [""] * len(used))

    def idx(s):
        if s not in strings[len(used):]:
            strings.append(s)
        return strings.index(s, len(used))

    def chunk(kind, body):
        return struct.pack("<HHIII", kind, 16, 16 + len(body), 1, 0xFFFFFFFF) + body

    def element(node):
        tag, attrs, children = node
        rows = b""
        for k, v in attrs.items():
            mine = k.startswith("android:")
            key = used.index(k[8:]) if mine else idx(k)
            raw = 0xFFFFFFFF
            if isinstance(v, str):
                kind, data = 3, idx(v)
                raw = data
            elif isinstance(v, bool):
                kind, data = 0x12, 0xFFFFFFFF if v else 0
            elif isinstance(v, tuple):
                kind, data = 1, v[1]
            else:
                kind, data = 0x10, v
            rows += struct.pack("<IIIHBBI", idx(ANDROID) if mine else 0xFFFFFFFF, key, raw, 8, 0, kind, data & 0xFFFFFFFF)
        out = chunk(0x0102, struct.pack("<IIHHHHHH", 0xFFFFFFFF, idx(tag), 20, 20, len(attrs), 0, 0, 0) + rows)
        return out + b"".join(map(element, children)) + chunk(0x0103, struct.pack("<II", 0xFFFFFFFF, idx(tag)))

    body = element(tree)
    ids = struct.pack("<HHI", 0x0180, 8, 8 + 4 * len(used)) + b"".join(struct.pack("<I", IDS[n]) for n in used)
    body = pool(strings, utf8) + ids + body
    return struct.pack("<HHI", 3, 8, 8 + len(body)) + body


def compile_arsc(values):
    """resources.arsc of ``{(type, name): value}``; ids are 0x7f<type><index> in the given order."""
    types = list(dict.fromkeys(t for t, _ in values))
    strings, keys, chunks = [], [n for _, n in values], b""
    for t, kind in enumerate(types, 1):
        rows = [(n, v) for (k, n), v in values.items() if k == kind]
        entries = b""
        for name, v in rows:
            if isinstance(v, bool):
                code, data = 0x12, 0xFFFFFFFF if v else 0
            else:
                strings.append(v)
                code, data = 3, len(strings) - 1
            entries += struct.pack("<HHIHBBI", 8, 0, keys.index(name), 8, 0, code, data)
        start = 20 + 64 + 4 * len(rows)
        chunks += struct.pack("<HHIBBHII", 0x0201, 84, start + len(entries), t, 0, 0, len(rows), start) \
            + struct.pack("<I", 64) + b"\0" * 60 + struct.pack(f"<{len(rows)}I", *range(0, 16 * len(rows), 16)) + entries
    type_pool, key_pool = pool(types), pool(keys, utf8=True)
    package = struct.pack("<I", 0x7F) + b"\0" * 256 + struct.pack("<IIIII", 288, 0, 288 + len(type_pool), 0, 0)
    package = struct.pack("<HHI", 0x0200, 288, 8 + len(package) + len(type_pool) + len(key_pool) + len(chunks)) \
        + package + type_pool + key_pool + chunks
    body = pool(strings, utf8=True) + package
    return struct.pack("<HHII", 2, 12, 12 + len(body), 1) + body


def leb(n):
    out = b""
    while True:
        out += bytes([n & 0x7F | (0x80 if n > 0x7F else 0)])
        n >>= 7
        if not n:
            return out


class DexBuilder:
    """Writes the tables RAVEN reads. Tables are in order of first use, which a device would refuse."""

    def __init__(self):
        self.strings, self.types, self.protos, self.fields, self.methods, self.classes = [], [], [], [], [], []

    def _id(self, table, value):
        if value not in table:
            table.append(value)
        return table.index(value)

    def string(self, s):
        return self._id(self.strings, s)

    def type(self, d):
        if not d.startswith("[") and "." in d:
            d = "L" + d.replace(".", "/") + ";"
        return self._id(self.types, self.string(d))

    def proto(self, desc):
        params, ret = desc[1:].split(")")
        out = []
        while params:
            n = len(params) - len(params.lstrip("["))
            n = params.index(";") + 1 if params[n] == "L" else n + 1
            out.append(self.type(params[:n]))
            params = params[n:]
        return self._id(self.protos, (self.string("V"), self.type(ret), tuple(out)))

    def method(self, cls, name, desc):
        return self._id(self.methods, (self.type(cls), self.proto(desc), self.string(name)))

    def field(self, cls, name, kind="java.lang.String"):
        return self._id(self.fields, (self.type(cls), self.type(kind), self.string(name)))

    # instructions
    def text(self, reg, s):
        return [0x1A | reg << 8, self.string(s)]

    def num(self, reg, n):
        return [0x14 | reg << 8, n & 0xFFFF, n >> 16 & 0xFFFF]

    def invoke(self, target, *regs, static=False, result=None):
        cls, rest = target.split("->")
        name, desc = rest.split("(")
        count, regs = len(regs), [*regs, 0, 0, 0, 0, 0]
        out = [(0x71 if static else 0x6E) | count << 12 | regs[4] << 8, self.method(cls, name, "(" + desc),
               regs[0] | regs[1] << 4 | regs[2] << 8 | regs[3] << 12]
        return out + ([0x0C | result << 8] if result is not None else [])

    def new(self, reg, cls):
        return [0x22 | reg << 8, self.type(cls)]

    def add(self, name, methods=(), parent="java.lang.Object", interfaces=(), constants=None, fields=(), marks=None):
        """``methods``: ``(name, descriptor, [instructions] or None, access flags = 1)``; 8 is static. Code has 16 registers,
        the parameters are in the last ones. ``fields``: names of instance fields. ``marks``: annotations, as
        ``{"fields" | "methods" | "parameters": {name or (name, descriptor): [(type, {element: value})]}}``."""
        rows = []
        for n, d, code, *flags in methods:
            flags = flags[0] if flags else 1
            words = sum(2 if t in "JD" else 1 for t in flow.parameters(d)) + (not flags & 8)
            rows.append((self.method(name, n, d), None if code is None else [u for part in code for u in part], flags, words))
        static = [(self.field(name, n), self.string(v)) for n, v in (constants or {}).items()]
        own = sorted(self.field(name, n) for n in fields)
        marks = marks or {}
        tables = ([(self.field(name, n), self._set(m)) for n, m in marks.get("fields", {}).items()],
                  [(self.method(name, *ref), self._set(m)) for ref, m in marks.get("methods", {}).items()],
                  [(self.method(name, *ref), [self._set(m) for m in group]) for ref, group in marks.get("parameters", {}).items()])
        self.classes.append((self.type(name), self.type(parent), [self.type(i) for i in interfaces],
                             sorted(rows, key=lambda r: r[0]), sorted(static), own, tables))

    def _set(self, marks):
        return [b"\x01" + self._mark(kind, values) for kind, values in marks]

    def _mark(self, kind, values):
        return leb(self.type(kind)) + leb(len(values)) + b"".join(leb(self.string(k)) + self._value(v) for k, v in values.items())

    def _value(self, v):
        if isinstance(v, bool):
            return bytes([0x1F | v << 5])
        if isinstance(v, str):
            return b"\x77" + struct.pack("<I", self.string(v))
        if isinstance(v, int):
            return b"\x64" + struct.pack("<i", v)
        return b"\x1c" + leb(len(v)) + b"".join(map(self._value, v))

    def build(self):
        counts = [len(t) for t in (self.strings, self.types, self.protos, self.fields, self.methods, self.classes)]
        at, offsets = 0x70, []
        for count, width in zip(counts, (4, 4, 12, 8, 8, 32)):
            offsets.append(at)
            at += count * width
        data = b""

        def put(blob, align=4):
            nonlocal data
            data = pad(data, align)
            where = at + len(data)
            data += blob
            return where

        def type_list(items):
            return put(struct.pack("<I", len(items)) + struct.pack(f"<{len(items)}H", *items)) if items else 0

        def mark_set(items):
            if not items:
                return 0
            where = [put(item, 1) for item in items]
            return put(struct.pack(f"<I{len(where)}I", len(where), *where))

        def directory(tables):
            if not any(tables):
                return 0
            plain = [[(i, mark_set(items)) for i, items in sorted(table)] for table in tables[:2]]
            listed = []
            for i, groups in sorted(tables[2]):
                refs = [mark_set(items) for items in groups]
                listed.append((i, put(struct.pack(f"<I{len(refs)}I", len(refs), *refs))))
            return put(struct.pack("<IIII", 0, *map(len, tables)) + b"".join(struct.pack("<II", *row) for t in (*plain, listed) for row in t))

        protos = b"".join(struct.pack("<III", s, r, type_list(p)) for s, r, p in self.protos)
        classes = b""
        for cls, parent, interfaces, methods, fields, own, tables in self.classes:
            body, last = leb(len(fields)) + leb(len(own)) + leb(len(methods)) + leb(0), 0
            for f, _ in fields:
                body, last = body + leb(f - last) + leb(0x19), f
            last = 0
            for f in own:
                body, last = body + leb(f - last) + leb(1), f
            last = 0
            for m, units, flags, words in methods:
                code = 0 if units is None else put(
                    struct.pack("<HHHHII", 16, words, 5, 0, 0, len(units)) + struct.pack(f"<{len(units)}H", *units))
                body, last = body + leb(m - last) + leb(flags) + leb(code), m
            static = put(leb(len(fields)) + b"".join(b"\x37" + struct.pack("<H", v) for _, v in fields)) if fields else 0
            classes += struct.pack("<8I", cls, 1, parent, type_list(interfaces), 0xFFFFFFFF, directory(tables), put(body), static)
        strings = b"".join(struct.pack("<I", put(leb(len(s)) + s.encode() + b"\0", 1)) for s in self.strings)
        head = b"dex\n035\0" + b"\0" * 24
        tables = b"".join(struct.pack("<II", c, o) for c, o in zip(counts, offsets))
        size = at + len(data)
        return head + struct.pack("<IIIIII", size, 0x70, 0x12345678, 0, 0, 0) + tables + struct.pack("<II", len(data), at) \
            + strings + struct.pack(f"<{len(self.types)}I", *self.types) + protos \
            + b"".join(struct.pack("<HHI", *f) for f in self.fields) + b"".join(struct.pack("<HHI", *m) for m in self.methods) \
            + classes + data


def zipped(files):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return out.getvalue()


def el(tag, attrs=None, *children):
    return tag, {("android:" + k[1:] if k[0] == "_" else k): v for k, v in (attrs or {}).items()}, list(children)


def link(scheme, host, **more):
    return el("intent-filter", {"_autoVerify": True} if more.pop("verify", False) else {},
              el("action", {"_name": "android.intent.action.VIEW"}),
              el("category", {"_name": "android.intent.category.BROWSABLE"}),
              el("data", {"_scheme": scheme, "_host": host, **more}))


def manifest(*components, app=None, target=33, minimum=24):
    return el("manifest", {"package": "com.app", "_versionCode": 7, "_versionName": "1.2"},
              el("uses-sdk", {"_minSdkVersion": minimum, "_targetSdkVersion": target}),
              el("uses-permission", {"_name": "android.permission.CAMERA"}),
              el("application", {"_allowBackup": False, **(app or {})}, *components))


def apk(tree=None, **files):
    return zipped({"AndroidManifest.xml": compile_xml(tree or manifest()), **files.pop("extra", {}), **files})


def scan(data, scope=()):
    result = mobile.run(None, {"file": data, "scope_hosts": list(scope)})
    json.dumps(result.to_dict())
    merge_findings(result.findings)
    return result


def ids(result):
    return {f.check_id for f in result.findings}


def one(result, check):
    found = [f for f in result.findings if f.check_id == check]
    assert len(found) == 1, [(f.check_id, f.evidence) for f in result.findings]
    return found[0]


def scan_code(build, tree=None, **kw):
    b = DexBuilder()
    build(b)
    return scan(apk(tree, extra={"classes.dex": b.build()}), **kw)


# ── manifest and resources ───────────────────────────────────────────────────

@pytest.mark.parametrize("utf8,names", [(False, True), (True, True), (True, False)])
def test_manifest_components_links_and_commands(utf8, names):
    tree = manifest(
        el("activity", {"_name": ".Deep$Link", "_exported": True}, link("myapp", "open", _pathPrefix="/item"),
           link("https", "app.corp.io", verify=True)),
        el("activity", {"_name": ".Inner", "_exported": False}),
        el("provider", {"_name": ".Data", "_exported": True, "_authorities": "com.app.data"}),
        el("service", {"_name": ".Sync", "_exported": True, "_permission": "android.permission.BIND_JOB_SERVICE"}),
        app={"_debuggable": True})
    r = scan(zipped({"AndroidManifest.xml": compile_xml(tree, utf8, names)}))
    d = r.data
    assert (d["package"], d["version_name"], d["version_code"], d["sdk"]["target"]) == ("com.app", "1.2", "7", 33)
    assert d["permissions"] == ["android.permission.CAMERA"]
    assert {c["name"]: c["exported"] for c in d["components"]} == {
        "com.app.Deep$Link": True, "com.app.Inner": False, "com.app.Data": True, "com.app.Sync": True}
    links = {row["pattern"]: row for row in d["deep_links"]}
    assert links["https://app.corp.io/*"]["verify_requested"] and links["https://app.corp.io/*"]["verified"] is None
    assert links["myapp://open/item*"]["command"] == (
        "adb shell 'am start -W -a android.intent.action.VIEW -c android.intent.category.BROWSABLE "
        "-d \"myapp://open/itemraven-test\" -n com.app/com.app.Deep\\$Link'")
    assert "adb shell 'content query --uri content://com.app.data/'" in d["commands"]
    assert one(r, "mobile.android.debuggable").url == "apk://com.app/application"
    provider = one(r, "mobile.android.exported-provider")
    assert provider.severity == "medium" and provider.cwe == "CWE-926" and provider.url == "apk://com.app/com.app.Data"
    assert "mobile.android.exported-service" not in ids(r)


def test_hostile_names_never_reach_the_shell_commands():
    tree = manifest(el("activity", {"_name": ".A'; reboot;'", "_exported": True}, link("x", "h")),
                    el("activity", {"_name": ".B", "_exported": True}, link("x", "h'\"`$(reboot)", _path="/a b;c")))
    d = scan(apk(tree)).data
    commands = [row["command"] for row in d["deep_links"]] + d["commands"]
    assert any(commands)
    assert not any(c in "".join(commands).replace("adb shell '", "") for c in ("`", "$(", ";", "reboot;"))


def test_resources_network_config_and_file_provider_are_resolved():
    arsc = compile_arsc({("string", "maps_key"): GOOGLE, ("string", "backend"): "https://api.corp.io/v1/",
                         ("bool", "debug"): True, ("xml", "net"): "res/a.xml", ("xml", "paths"): "res/b.xml"})
    tree = manifest(
        el("provider", {"_name": "androidx.core.content.FileProvider", "_authorities": "com.app.files", "_exported": False,
                        "_grantUriPermissions": True},
           el("meta-data", {"_name": "android.support.FILE_PROVIDER_PATHS", "_resource": ("ref", 0x7F030001)})),
        app={"_debuggable": ("ref", 0x7F020000), "_networkSecurityConfig": ("ref", 0x7F030000)})
    net = el("network-security-config", {}, el("base-config", {"cleartextTrafficPermitted": True},
             el("trust-anchors", {}, el("certificates", {"src": "user"}))))
    paths = el("paths", {}, el("root-path", {"name": "all", "path": ""}), el("files-path", {"name": "img", "path": "img/"}))
    r = scan(apk(tree, extra={"resources.arsc": arsc, "res/a.xml": compile_xml(net), "res/b.xml": compile_xml(paths)}))
    assert {"mobile.android.debuggable", "mobile.nsc.cleartext-permitted", "mobile.nsc.user-ca-trusted"} <= ids(r)
    assert one(r, "mobile.storage.fileprovider-paths").evidence == '<root-path path="">'
    key = one(r, "mobile.secret.publishable")
    assert key.severity == "info" and GOOGLE not in json.dumps(r.to_dict())
    assert r.data["endpoints"][0]["url"] == "https://api.corp.io/v1/" and r.data["flags"]["cleartext_permitted"]


def test_plain_modern_app_is_quiet():
    r = scan(apk(manifest(el("activity", {"_name": ".Main", "_exported": True}, el(
        "intent-filter", {}, el("action", {"_name": "android.intent.action.MAIN"}),
        el("category", {"_name": "android.intent.category.LAUNCHER"}))))))
    assert r.findings == []


# ── code ─────────────────────────────────────────────────────────────────────

SETTINGS = "android.webkit.WebSettings->"
S = "Ljava/lang/String;"


def web_class(b, name, *, universal=1, js=1, host_check=False, source=True):
    load = [b.invoke("android.content.Intent->getDataString()" + S, 1, result=2)] if source else [b.text(2, "https://app.corp.io/")]
    if host_check:
        load.append(b.invoke("android.net.Uri->getHost()" + S, 3, result=4))
    b.add(name, [
        ("setup", "()V", [b.num(0, js), b.invoke(SETTINGS + "setJavaScriptEnabled(Z)V", 5, 0), b.num(0, universal),
                          b.invoke(SETTINGS + "setAllowUniversalAccessFromFileURLs(Z)V", 5, 0), b.text(1, "bridge"),
                          b.invoke("android.webkit.WebView->addJavascriptInterface(Ljava/lang/Object;" + S + ")V", 6, 7, 1), [0x0E]]),
        ("open", "()V", load + [b.invoke(f"com.app.MyWebView->loadUrl({S})V", 6, 2), [0x0E]])])


def test_webview_rules_and_severity_follow_the_exported_state():
    tree = manifest(el("activity", {"_name": ".Web", "_exported": True}), el("activity", {"_name": ".Hidden", "_exported": False}))

    def build(b):
        web_class(b, "com.app.Web")
        web_class(b, "com.app.Hidden", universal=0)
        web_class(b, "com.app.Clean", universal=0, js=0, source=False)
        web_class(b, "com.google.android.gms.Lib")

    r = scan_code(build, tree)
    by = {(f.check_id, f.url.rsplit("/", 1)[1]): f for f in r.findings}
    assert by[("mobile.webview.file-url-access", "com.app.Web")].severity == "medium"
    assert by[("mobile.webview.intent-url", "com.app.Web")].severity == "medium"
    assert by[("mobile.webview.intent-url", "com.app.Web")].confidence == "tentative"
    assert by[("mobile.webview.js-bridge", "com.app.Web")].evidence == "addJavascriptInterface as bridge"
    assert by[("mobile.webview.intent-url", "com.app.Hidden")].severity == "low"
    assert ("mobile.webview.file-url-access", "com.app.Hidden") not in by
    assert not [k for k in by if k[1] in ("com.app.Clean", "com.google.android.gms.Lib")]


def tls_classes(b, prefix, safe):
    proceed = b.invoke("android.webkit.SslErrorHandler->proceed()V", 2)
    cancel = b.invoke("android.webkit.SslErrorHandler->cancel()V", 2)
    b.add(prefix + "Client", [("onReceivedSslError", "(Landroid/webkit/WebView;Landroid/webkit/SslErrorHandler;"
                               "Landroid/net/http/SslError;)V", [[0x38, 5], proceed, cancel, [0x0E]] if safe else [proceed, [0x0E]])],
          parent="android.webkit.WebViewClient")
    check = [b.invoke("com.app.Pins->check()V", 1, static=True)] if safe else []
    b.add(prefix + "Trust", [("checkServerTrusted", "([Ljava/security/cert/X509Certificate;" + S + ")V", check + [[0x0E]])],
          interfaces=["javax.net.ssl.X509TrustManager"])
    verify = "(" + S + "Ljavax/net/ssl/SSLSession;)Z"
    b.add(prefix + "Names", [("verify", verify, [[0x12 | (0 if safe else 1) << 12], [0x0F]])],
          interfaces=["javax.net.ssl.HostnameVerifier"])
    b.add(prefix + "Lambda", [("verify", verify, [b.invoke(f"{prefix}Host->lambda$x(" + S + ")Z", 1, static=True), [0x0A], [0x0F]])],
          interfaces=["javax.net.ssl.HostnameVerifier"])
    b.add(prefix + "Host", [("lambda$x", "(" + S + ")Z", [[0x12 | (0 if safe else 1) << 12], [0x0F]])])


def test_tls_rules():
    bad = scan_code(lambda b: tls_classes(b, "com.app.", False))
    assert one(bad, "mobile.tls.ssl-error-proceed").confidence == "firm"
    trust = one(bad, "mobile.tls.trust-manager")
    assert (trust.severity, trust.confidence, trust.url) == ("medium", "firm", "apk://com.app/com.app.Trust")
    assert "MASVS-NETWORK-1" in trust.references[0]
    assert {f.url for f in bad.findings if f.check_id == "mobile.tls.hostname-verifier"} == {
        "apk://com.app/com.app.Names", "apk://com.app/com.app.Lambda"}
    assert scan_code(lambda b: tls_classes(b, "com.app.", True)).findings == []


BUILDER = "java.lang.StringBuilder->"


def joined(b, before, unknown, out):
    """out = before + unknown, as javac writes it."""
    return [b.new(out, "java.lang.StringBuilder"), b.invoke(BUILDER + "<init>()V", out), b.text(9, before),
            b.invoke(BUILDER + f"append({S})Ljava/lang/StringBuilder;", out, 9),
            b.invoke(BUILDER + f"append({S})Ljava/lang/StringBuilder;", out, unknown),
            b.invoke(BUILDER + "toString()" + S, out, result=out)]


def data_class(b, name, safe):
    query = "android.database.sqlite.SQLiteDatabase->rawQuery(" + S + "[" + S + ")Landroid/database/Cursor;"
    fixed = b.text(3, "select * from users where id = ?")
    key = ([b.num(0, 16), [0x23 | 4 << 8, b.type("[B")], b.invoke("java.security.SecureRandom->nextBytes([B)V", 5, 4)] if safe else
           [b.text(4, "0123456789abcdef"), b.invoke("java.lang.String->getBytes()[B", 4, result=4)])
    b.add(name, [
        ("find", f"({S})V", ([fixed] if safe else joined(b, "select * from users where name = '", 2, 3))
         + [b.invoke(query, 1, 3, 6), [0x0E]]),
        ("log", f"({S})V", joined(b, "screen opened: " if safe else "access_token=", 2, 3)
         + [b.text(1, "App"), b.invoke(f"android.util.Log->d({S}{S})I", 1, 3, static=True), [0x0E]]),
        ("run", f"({S})V", ([b.text(3, "getprop")] if safe else joined(b, "ping ", 2, 3))
         + [b.invoke(f"java.lang.Runtime->exec({S})Ljava/lang/Process;", 1, 3), [0x0E]]),
        ("seal", "()V", key + [b.text(0, "AES/GCM/NoPadding" if safe else "AES"),
                               b.invoke(f"javax.crypto.Cipher->getInstance({S})Ljavax/crypto/Cipher;", 0, static=True),
                               b.text(2, "AES"), b.invoke(f"javax.crypto.spec.SecretKeySpec-><init>([B{S})V", 5, 4, 2),
                               b.invoke("javax.crypto.spec.IvParameterSpec-><init>([B)V", 5, 4), [0x0E]]),
        ("save", "()V", [b.text(1, "prefs"), b.num(2, 0 if safe else 1), b.invoke(
            f"com.app.Main->getSharedPreferences({S}I)Landroid/content/SharedPreferences;", 3, 1, 2), [0x0E]])])


def test_data_rules():
    r = scan_code(lambda b: data_class(b, "com.app.Store", False), manifest(target=22, minimum=19, app={"_usesCleartextTraffic": False}))
    assert {"mobile.sql.concatenation", "mobile.storage.log-secret", "mobile.code.exec", "mobile.crypto.weak-cipher",
            "mobile.crypto.fixed-key", "mobile.crypto.fixed-iv", "mobile.storage.world-readable"} <= ids(r)
    sql = one(r, "mobile.sql.concatenation")
    assert (sql.severity, sql.confidence, sql.param) == ("low", "tentative", "find")
    safe = scan_code(lambda b: data_class(b, "com.app.Store", True))
    assert safe.findings == [] and safe.data["commands_run_by_app"] == {"getprop": "com.app.Store"}


def intent_class(b, name, safe):
    intent, start = "android.content.Intent->", [b.new(1, "android.content.Intent"), b.text(2, "com.app.DONE")]
    start += [b.invoke(intent + f"<init>({S})V", 1, 2)]
    if safe:
        start += [b.text(3, "com.app"), b.invoke(intent + f"setPackage({S})Landroid/content/Intent;", 1, 3)]
    b.add(name, [
        ("forward", "()V", [b.text(2, "next"), b.invoke(intent + f"getParcelableExtra({S})Landroid/os/Parcelable;", 1, 2, result=3),
                            [] if safe else [0x07 | 4 << 8 | 3 << 12],
                            b.invoke("com.app.Main->startActivity(Landroid/content/Intent;)V", 0, 4), [0x0E]]),
        ("notify", "()V", start + [b.invoke(intent + f"putExtra({S}{S})Landroid/content/Intent;", 1, 2, 5),
                                   b.invoke("com.app.Main->sendBroadcast(Landroid/content/Intent;)V", 0, 1), [0x0E]]),
        ("pending", "()V", start + [b.num(3, 0), b.num(4, 0x04000000 if safe else 0x02000000), b.invoke(
            "android.app.PendingIntent->getBroadcast(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;",
            0, 3, 1, 4, static=True), [0x0E]])])


def test_intent_rules():
    tree = manifest(el("activity", {"_name": ".Main", "_exported": True, "_permission": "com.app.P"}))
    r = scan_code(lambda b: intent_class(b, "com.app.Main", False), tree)
    assert one(r, "mobile.intent.redirection").severity == "medium"
    assert {"mobile.intent.implicit-broadcast", "mobile.intent.pending-mutable"} <= ids(r)
    assert scan_code(lambda b: intent_class(b, "com.app.Main", True), tree).findings == []


def test_register_tracking_handles_switch_tables_and_wide_arguments():
    b = DexBuilder()
    table = [0x0100, 1, 0, 0, 0x6E1A, 0xFFFF]      # packed-switch payload that looks like code
    b.add("com.app.A", [("m", "()V", [b.num(0, 5), [0x18 | 1 << 8, 1, 2, 3, 4], b.text(4, "x"),
                                      b.invoke(f"com.app.B->go(IJ{S})V", 9, 0, 1, 2, 4), [0x0E], [0], table, b.text(5, "end")])])
    d = dex.Dex(b.build())
    m, = d.methods(next(d.classes()), lambda c, n: True, [10_000])
    assert m.calls[0].args == (None, 5, None, "x") and m.calls[0].desc == f"(IJ{S})V"
    assert [d.strings[i] for i in m.strings] == ["x", "end"] and m.invokes == 1


def test_mutf8():
    assert dex.mutf8(b"a\xc0\x80b") == "a\0b"
    assert dex.mutf8("\U0001f600".encode("utf-16-le").decode("utf-16-le", "surrogatepass").encode()) == "\U0001f600"
    assert dex.mutf8(b"\xed\xa0\xbd\xed\xb8\x80") == "\U0001f600"
    assert dex.mutf8(b"\xff\xfe!")[-1] == "!"


# ── strings ──────────────────────────────────────────────────────────────────

def test_endpoints_secrets_and_cloud_resources_are_located():
    def build(b):
        b.add("com.app.Api", [("call", "()V", [b.text(0, "https://api.corp.io/v2/users?id="), b.text(1, "api/v1/orders/{id}"),
                                               b.text(2, "https://other.net/x"), b.text(3, "text/plain"), [0x0E]])])
        b.add("com.app.BuildConfig", constants={"STRIPE": STRIPE, "API_SECRET": "9f8b2c7d1e6a4053b7c8", "FLAVOR": "prod"})
        b.add("com.app.Files", [("up", "()V", [b.text(0, "https://corp-uploads.s3.amazonaws.com/"),
                                               b.text(1, "https://corp-app.firebaseio.com"), [0x0E]])])
        b.string("http://schemas.android.com/apk/res/android")

    r = scan_code(build, scope=["*.corp.io"])
    d = r.data
    assert d["endpoints"][0] == {"url": "https://api.corp.io/v2/users?id=", "host": "api.corp.io", "where": ["com.app.Api"],
                                 "in_scope": True}
    assert [e["in_scope"] for e in d["endpoints"]].count(True) == 1 and "schemas.android.com" not in d["hosts"]
    assert r.urls == ["https://api.corp.io/v2/users?id="] and r.hosts == ["api.corp.io"]
    assert d["paths"] == [{"path": "api/v1/orders/{id}", "where": ["com.app.Api"]}]
    assert {(c["kind"], c["name"]) for c in d["cloud"]} == {
        ("s3", "corp-uploads.s3.amazonaws.com"), ("firebase-database", "corp-app.firebaseio.com")}
    secrets = {f.detail["pattern"]: f for f in r.findings if f.check_id == "mobile.secret"}
    stripe = secrets.pop("stripe-live-secret-key")
    assert (stripe.severity, stripe.confidence, stripe.url) == ("high", "firm", "apk://com.app/com.app.BuildConfig")
    generic, = secrets.values()
    assert generic.confidence == "tentative" and generic.severity in ("info", "low", "medium")
    text = json.dumps(r.to_dict())
    assert STRIPE not in text and "9f8b2c7d1e6a4053b7c8" not in text


def test_cleartext_endpoints_only_matter_when_cleartext_is_permitted():
    def build(b):
        b.add("com.app.Api", [("call", "()V", [b.text(0, "http://old.corp.io/login"), [0x0E]])])

    assert "mobile.network.cleartext-endpoint" not in ids(scan_code(build))
    r = scan_code(build, manifest(app={"_usesCleartextTraffic": True}))
    assert one(r, "mobile.network.cleartext-endpoint").evidence == "http://old.corp.io/login"


def hermes(strings):
    store, table = b"", b""
    for s in strings:
        wide = not s.isascii()
        raw = s.encode("utf-16-le" if wide else "ascii")
        table += struct.pack("<I", int(wide) | len(store) << 1 | len(s) << 24)
        store += raw
    head = native.HERMES_MAGIC + struct.pack("<I", 90) + b"\0" * 28 + struct.pack("<IIIIII", 1, 1, 1, len(strings), 0, len(store))
    return pad(head, 128) + b"\0" * (16 + 4 + 4) + table + store


def test_bundled_scripts():
    bundle = hermes(["get", "https://api.corp.io/rn", "https://cdn.corp.io/", "żółć"])
    r = scan(apk(extra={"assets/index.android.bundle": bundle, "assets/www/cordova.js": "",
                        "assets/www/app.js": 'fetch("/api/v3/me",{method:"POST"});var k="' + STRIPE + '"'}))
    assert {e["url"] for e in r.data["endpoints"]} == {"https://api.corp.io/rn", "https://cdn.corp.io/"}
    assert r.data["paths"] == [{"path": "POST /api/v3/me", "where": ["assets/www/app.js"]}]
    assert r.data["frameworks"] == ["React Native", "Cordova"]
    assert r.data["scripts"][0]["type"] == "Hermes bytecode 90"
    assert one(r, "mobile.secret").url.endswith("assets/www/app.js")
    version, runs = native.hermes_strings(bundle[:8] + b"\x01" + bundle[9:])      # unknown layout: runs of text
    assert version == 1 and "https://cdn.corp.io/" in "".join(runs)


# ── native code, signing, containers ─────────────────────────────────────────

def elf(stack_flags, relro=True, extra=b""):
    headers = [(0x6474E551, stack_flags, 0, 0)] + ([(0x6474E552, 4, 0, 0)] if relro else [])
    at = 64 + 56 * (len(headers) + 1)
    headers.append((2, 6, at, 32))
    out = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 64, 0, 0, 64, 56, len(headers), 0, 0, 0)
    for kind, flags, offset, size in headers:
        out += struct.pack("<IIQQQQQQ", kind, flags, offset, 0, 0, size, size, 8)
    return out + struct.pack("<QQQQ", 30, 8, 0, 0) + extra


def test_native_libraries():
    good = elf(6, extra=b"__stack_chk_fail\0https://native.corp.io/x\0")
    r = scan(apk(extra={"lib/arm64-v8a/libgood.so": good, "lib/arm64-v8a/libbad.so": elf(7, relro=False),
                        "lib/x86/libgood.so": good, "lib/arm64-v8a/libjiagu.so": b"junk"}))
    rows = {n["name"]: n for n in r.data["native"]}
    assert rows["libgood.so"]["relro"] == "full" and rows["libgood.so"]["nx"] and rows["libgood.so"]["canary"]
    assert rows["libbad.so"]["relro"] == "none" and rows["libbad.so"]["nx"] is False and r.data["abis"] == ["arm64-v8a", "x86"]
    hard = [f for f in r.findings if f.check_id == "mobile.native.hardening"]
    assert {(f.severity, "libbad.so" in f.url + f.evidence, "libgood.so" in f.evidence) for f in hard} == {
        ("low", True, False), ("info", True, False)}
    assert r.data["protections"] == {"packer": ["Qihoo 360 Jiagu"]}
    assert r.data["hosts"] == {"native.corp.io": 1}


def certificate(name):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import pkcs7
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    day = datetime.datetime(2025, 1, 1)
    cert = x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key()).serial_number(1) \
        .not_valid_before(day).not_valid_after(day.replace(year=2055)).sign(key, hashes.SHA256())
    der = serialization.Encoding.DER
    signed = pkcs7.PKCS7SignatureBuilder().set_data(b"x").add_signer(cert, key, hashes.SHA256()).sign(
        der, [pkcs7.PKCS7Options.DetachedSignature])
    return cert.public_bytes(der), signed


def with_v2_block(data, der):
    def item(blob):
        return struct.pack("<I", len(blob)) + blob

    signer = item(item(item(b"") + item(item(der)) + item(b"")) + item(b"") + item(b""))
    value = item(signer)
    pair = struct.pack("<QI", len(value) + 4, 0x7109871A) + value
    size = struct.pack("<Q", len(pair) + 24)
    block = size + pair + size + b"APK Sig Block 42"
    end = data.rfind(b"PK\x05\x06")
    directory = struct.unpack_from("<I", data, end + 16)[0]
    return data[:directory] + block + data[directory:end + 16] + struct.pack("<I", directory + len(block)) + data[end + 20:]


def test_signature_schemes_and_certificates():
    der, block = certificate("Android Debug")
    v1 = {"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n", "META-INF/CERT.RSA": block}
    r = scan(apk(extra=v1))
    assert r.data["signing"]["schemes"] == ["v1"] and r.data["signing"]["debug"]
    assert {"mobile.signing.v1-only", "mobile.signing.debug-certificate"} == ids(r)
    real = scan(with_v2_block(apk(extra=v1), certificate("Corp")[0]))
    assert real.data["signing"]["schemes"] == ["v1", "v2"]
    assert {c["subject"] for c in real.data["signing"]["certificates"]} == {"CN=Android Debug", "CN=Corp"}
    assert "mobile.signing.v1-only" not in ids(real)
    assert scan(with_v2_block(apk(), certificate("Corp")[0])).findings == []


def test_split_containers_read_the_base_manifest_and_the_split_code():
    b = DexBuilder()
    web_class(b, "com.app.Web")
    split = zipped({"AndroidManifest.xml": compile_xml(el("manifest", {"package": "com.app", "split": "feature"})),
                    "classes.dex": b.build()})
    for base, other in (("splits/base-master.apk", "splits/feature-master.apk"), ("base.apk", "config.feature.apk")):
        r = scan(zipped({"toc.pb": b"x", other: split, base: apk()}))
        assert r.data["version_name"] == "1.2" and "mobile.webview.intent-url" in ids(r)
    with pytest.raises(ValueError, match="no readable APK"):
        scan(zipped({"readme.txt": "x"}))


def message(*fields):
    out = b""
    for number, value in fields:
        value = value.encode() if isinstance(value, str) else value
        out += leb(number << 3) + leb(value) if isinstance(value, int) else leb(number << 3 | 2) + leb(len(value)) + value
    return out


def test_app_bundle_manifest():
    def proto(node):
        tag, attrs, children = node
        rows = [(4, message((1, ANDROID), (2, k[8:]), (3, str(v).lower() if isinstance(v, bool) else str(v)), (5, IDS[k[8:]]))
                 if k.startswith("android:") else message((2, k), (3, v))) for k, v in attrs.items()]
        return message((1, message((3, tag), *rows, *((5, proto(c)) for c in children))))

    tree = manifest(el("activity", {"_name": ".Web", "_exported": True}, link("myapp", "open")))
    b = DexBuilder()
    web_class(b, "com.app.Web")
    r = scan(zipped({"base/manifest/AndroidManifest.xml": proto(tree), "base/dex/classes.dex": b.build()}))
    assert r.data["package"] == "com.app" and r.data["deep_links"][0]["pattern"] == "myapp://open/*"
    assert "mobile.webview.intent-url" in ids(r)


# ── iOS ──────────────────────────────────────────────────────────────────────

def macho(strings, flags=0x200000, cryptid=0, entitlements=None):
    text = b"\0".join(s.encode() for s in strings) + b"\0"
    sign = b""
    if entitlements is not None:
        xml = plistlib.dumps(entitlements)
        sign = b"\xfa\xde\x0c\xc0" + struct.pack(">IIII", 28 + len(xml), 1, 5, 20) + b"\xfa\xde\x71\x71" + struct.pack(">I", 8 + len(xml)) + xml
    at = 32 + 152 + 24 + 16
    segment = struct.pack("<II16sQQQQIIII", 0x19, 152, b"__TEXT", 0, 0, 0, 0, 5, 5, 1, 0) \
        + struct.pack("<16s16sQQIIIIIIII", b"__cstring", b"__TEXT", 0, len(text), at, 0, 0, 0, 0, 0, 0, 0)
    return struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 3, 192, flags, 0) + segment \
        + struct.pack("<IIIIII", 0x2C, 24, 0, 0, cryptid, 0) + struct.pack("<IIII", 0x1D, 16, at + len(text), len(sign)) + text + sign


INFO = {"CFBundleIdentifier": "com.corp.ios", "CFBundleExecutable": "App", "CFBundleShortVersionString": "3.1", "CFBundleVersion": "9",
        "CFBundleURLTypes": [{"CFBundleURLSchemes": ["corp"]}], "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}}


def ipa(info, binary, **extra):
    return zipped({"Payload/App.app/Info.plist": plistlib.dumps(info, fmt=plistlib.FMT_BINARY), "Payload/App.app/App": binary,
                   **{"Payload/App.app/" + k: v for k, v in extra.pop("extra", {}).items()}})


def test_ipa():
    binary = macho(["https://api.corp.io/ios", "setAllowsAnyHTTPSCertificate:forHost:", "/Applications/Cydia.app"], flags=0,
                   entitlements={"get-task-allow": True, "com.apple.developer.associated-domains": ["applinks:app.corp.io"]})
    fat = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">IIIII", 0x0100000C, 0, 32, len(binary), 0) + b"\0" * 4 + binary
    service = plistlib.dumps({"API_KEY": GOOGLE, "STORAGE_BUCKET": "corp-ios.appspot.com"})
    for executable in (binary, fat):
        r = scan(ipa(INFO, executable, extra={"GoogleService-Info.plist": service, "Frameworks/Flutter.framework/Flutter": b"x"}),
                 scope=["api.corp.io"])
        d = r.data
        assert (d["platform"], d["package"], d["frameworks"]) == ("ios", "com.corp.ios", ["Flutter"])
        assert d["endpoints"][0]["in_scope"] and r.urls == ["https://api.corp.io/ios"]
        assert {row["pattern"] for row in d["deep_links"]} == {"corp://*", "https://app.corp.io/*"}
        assert d["protections"] == {"jailbreak_detection": ["/Applications/Cydia.app"]}
        assert {"mobile.ios.get-task-allow", "mobile.ios.url-schemes", "mobile.ios.insecure-api", "mobile.native.hardening",
                "mobile.secret.publishable", "mobile.cloud.resource"} <= ids(r)
        assert any(f.check_id.startswith("mobile.ios.ats") for f in r.findings)
        assert {f.url.split("/")[0] + "//" + f.url.split("/")[2] for f in r.findings} == {"ipa://com.corp.ios"}


def test_hardened_and_encrypted_ipa():
    info = {k: v for k, v in INFO.items() if k not in ("NSAppTransportSecurity", "CFBundleURLTypes")}
    profile = b"\x30\x82junk" + plistlib.dumps({"Name": "Dist", "TeamName": "Corp", "Entitlements": {"aps-environment": "production"}}) + b"tail"
    r = scan(ipa(info, macho(["___stack_chk_fail", "_objc_release"], cryptid=1), extra={"embedded.mobileprovision": profile}))
    assert r.findings == [] and any("encrypted" in n for n in r.data["notes"])
    assert r.data["signing"]["team"] == "Corp" and r.data["entitlements"] == {"aps-environment": "production"}


def test_property_list_bomb_is_refused():
    level = ["x"] * 10
    for _ in range(9):
        level = [level] * 10
    with pytest.raises(ValueError, match="property list"):
        ios.read_plist(plistlib.dumps({"a": level}, fmt=plistlib.FMT_BINARY))


# ── hostile archives ─────────────────────────────────────────────────────────

def test_zip_bombs_are_bounded():
    bomb = zipped({"AndroidManifest.xml": compile_xml(manifest()), "resources.arsc": b"\0" * (80 << 20), "classes.dex": b"\0" * (30 << 20)})
    started = time.time()
    r = scan(bomb)
    assert r.data["package"] == "com.app" and sum("ratio limit" in n for n in r.data["notes"]) == 2
    assert time.time() - started < 3
    small = archive.Archive(zipped({"a": random.Random(1).randbytes(5000), "b": random.Random(2).randbytes(5000)}), archive.Budget(6000))
    assert len(small.read("a")) == 5000
    with pytest.raises(archive.PackageError):
        small.read("b")
    nested = zipped({"base.apk": bomb})
    assert scan(nested).data["package"] == "com.app"


def test_oversized_directory_and_zip64_are_refused(monkeypatch):
    data = apk()
    end = data.rfind(b"PK\x05\x06")
    with pytest.raises(ValueError, match="too large"):
        scan(data[:end + 12] + struct.pack("<I", 1 << 30) + data[end + 16:])
    with pytest.raises(ValueError, match="zip64"):
        scan(data[:end] + b"PK\x06\x07" + b"\0" * 16 + data[end:])
    monkeypatch.setattr(archive, "MAX_ENTRIES", 2)
    with pytest.raises(ValueError, match="more than 2 entries"):
        scan(apk(extra={"a": b"", "b": b""}))


def test_entries_android_reads_but_zip_tools_refuse():
    raw = bytearray(apk())
    central = raw.find(b"PK\x01\x02")
    for at in (6, central + 8):
        raw[at] |= 1                              # "encrypted" flag set, data is not
    with pytest.raises(RuntimeError):
        zipfile.ZipFile(io.BytesIO(raw)).read("AndroidManifest.xml")
    assert scan(bytes(raw)).data["package"] == "com.app"


def test_damaged_input_only_raises_value_error():
    rnd = random.Random(7)
    b = DexBuilder()
    web_class(b, "com.app.Web")
    data_class(b, "com.app.Store", False)
    tree, code = compile_xml(manifest(el("activity", {"_name": ".A", "_exported": True}, link("a", "b")))), b.build()
    table = compile_arsc({("string", "a"): "b", ("bool", "c"): True})
    bad_ipa = macho(["https://a.corp.io/"], entitlements={"a": True})
    seen = 0
    for i in range(150):
        parts = []
        for blob in (tree, table, code, bad_ipa):
            blob = bytearray(blob[:rnd.randrange(len(blob))] if i % 3 == 0 else blob)
            for _ in range(rnd.choice((1, 4))):
                if blob:
                    blob[rnd.randrange(min(len(blob), 400))] = rnd.choice((0, 1, 0x7F, 0xFF))
            parts.append(bytes(blob))
        r = scan(zipped({"AndroidManifest.xml": parts[0], "resources.arsc": parts[1], "classes.dex": parts[2]}))
        seen += bool(r.data["package"])
        scan(ipa(INFO, parts[3]))
        whole = apk()
        try:
            scan(whole[:rnd.randrange(len(whole))])
        except ValueError:
            pass
    assert seen > 20
    for junk in (b"", b"PK", b"hello" * 100, b"PK\x05\x06" + b"\0" * 18):
        with pytest.raises(ValueError):
            scan(junk)


def test_shared_class_data_cannot_multiply_the_work(monkeypatch):
    b = DexBuilder()
    for i in range(300):
        b.add(f"com.app.C{i}")
    b.add("com.app.Big", [(f"m{i}", "()V", [[0x0E]]) for i in range(50)])
    raw = bytearray(b.build())
    at, count = struct.unpack_from("<I", raw, 0x64)[0], 301
    big = struct.unpack_from("<I", raw, at + 32 * (count - 1) + 24)[0]
    for i in range(count):
        struct.pack_into("<I", raw, at + 32 * i + 24, big)
    monkeypatch.setattr(dex, "MAX_MEMBERS", 1000)
    d = dex.Dex(bytes(raw))
    assert sum(1 for c in d.classes() for _ in d.methods(c, lambda c, n: False, [10 ** 6])) == 1000


def test_parameters():
    assert mobile.NEEDS_TARGET is False
    params = coerce_params(mobile, {"file": apk(), "scope_hosts": "*.corp.io\napi.test"})
    assert params["scope_hosts"] == ["*.corp.io", "api.test"] and mobile.run(None, params).lines
    with pytest.raises(ValueError):
        coerce_params(mobile, {"file": "text"})
    assert android.link_example("a://*") == "a://raven-test"


def test_protections_need_use_in_the_apps_own_code():
    def build(calls):
        def made(b):
            b.add("okhttp3.CertificatePinner$Builder", [("add", f"({S}[{S})V", [[0x0E]])])
            b.add("androidx.profile.Check", [("run", "()V", [b.text(1, "goldfish"), b.text(2, "ranchu"), [0x0E]])])
            b.add("com.app.One", [("run", "()V", [b.text(1, "google_sdk"), [0x0E]])])
            if calls:
                b.add("com.app.Net", [("pin", "()V", [b.text(2, "api.corp.io"), b.invoke(f"okhttp3.CertificatePinner$Builder->add({S}[{S})V", 1, 2, 3), [0x0E]])])
                b.add("com.app.Guard", [("run", "()V", [b.text(1, "goldfish"), b.text(2, "google_sdk"), b.text(3, "/system/xbin/su"), [0x0E]])])
        return made
    assert scan_code(build(False)).data["protections"] == {}
    assert set(scan_code(build(True)).data["protections"]) == {"pinning", "emulator_detection", "root_detection"}


def test_noise_seen_in_real_apps_is_dropped():
    launcher = el("activity", {"_name": ".Main", "_exported": True},
                  el("intent-filter", {}, el("action", {"_name": "android.intent.action.MAIN"}), el("category", {"_name": "android.intent.category.LAUNCHER"})),
                  link("app", "open"))
    ecb = "javax.crypto.Cipher->getInstance(" + S + ")Ljavax/crypto/Cipher;"

    def build(b):
        body = [b.text(1, "AES/ECB/PKCS5Padding"), b.invoke(ecb, 1, static=True), b.invoke(ecb, 1, static=True), b.text(2, "auth/invalid-cert-hash"),
                b.text(3, "/auth/reset-password"), b.text(4, "http://dashif.org/guidelines/trickmode"), b.text(5, "https://api.corp.io/v1"), [0x0E]]
        b.add("com.app.Own", [("run", "()V", body)])
        b.add("Ka.q", [("run", "()V", body)])

    r = scan_code(build, manifest(launcher))
    assert "mobile.android.exported-activity" not in ids(r)
    weak = {f.url.rsplit("/", 1)[1]: f.confidence for f in r.findings if f.check_id == "mobile.crypto.weak-cipher"}
    assert weak == {"com.app.Own": "firm", "Ka.q": "tentative"} and sum(f.check_id == "mobile.crypto.weak-cipher" for f in r.findings) == 2
    assert [p["path"] for p in r.data["paths"]] == ["/auth/reset-password"] and list(r.data["hosts"]) == ["api.corp.io"]


def test_glued_strings_of_rust_libraries():
    blob = elf(6, extra=b"__stack_chk_fail\0https://api.corp.comabandonabilityhttps://id.corp.io/x/home/runner/work/a.rshttps://web.corp.io/r?next=https://app.corp.io/a\0")
    r = scan(apk(extra={"lib/arm64-v8a/libcore.so": blob}))
    assert [e["url"] for e in r.data["endpoints"]] == ["https://api.corp.com", "https://id.corp.io/x", "https://web.corp.io/r?next=https://app.corp.io/a"]
