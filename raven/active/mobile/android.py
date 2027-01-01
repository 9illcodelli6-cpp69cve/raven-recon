"""Android packages: manifest, resources, DEX code, native libraries and bundled scripts."""
from __future__ import annotations

import re
import shlex
from urllib.parse import quote

from ...analyzers import mobile_manifest as mm
from .archive import Archive, PackageError, signatures
from .axml import AxmlError, Resources, decode_proto_xml, decode_xml
from .common import MAX_LIST, Report, Strings, hardening
from .dex import MAX_CODE_UNITS, Dex, DexError, Tag
from .native import HERMES_MAGIC, elf_info, hermes_strings, printable

# Widely used libraries whose own code is not reviewed: they are somebody else's target and the
# patterns below are mostly deliberate there. Obfuscated copies are not recognised.
_LIBRARY = (
    "android.", "androidx.", "kotlin.", "kotlinx.", "java.", "javax.", "j$.", "dalvik.", "com.android.", "com.google.",
    "dagger.", "okhttp3.", "okio.", "retrofit2.", "io.reactivex.", "rx.", "com.squareup.", "com.facebook.", "org.apache.",
    "org.bouncycastle.", "org.json.", "org.jetbrains.", "org.intellij.", "org.chromium.", "org.slf4j.", "org.joda.",
    "com.bumptech.", "com.airbnb.", "io.flutter.", "com.unity3d.", "io.grpc.", "com.fasterxml.", "io.sentry.", "coil.",
    "com.adjust.", "com.appsflyer.", "com.braze.", "com.amplitude.", "com.mixpanel.", "com.newrelic.", "com.microsoft.",
    "com.amazonaws.", "com.stripe.", "expo.modules.", "com.swmansion.", "mono.", "io.realm.", "net.sqlcipher.",
    "com.datatheorem.", "com.scottyab.", "com.onesignal.", "io.ktor.", "org.webrtc.", "com.huawei.", "com.bugsnag.",
)
_INVENTORY = {
    "okhttp3.": "OkHttp", "retrofit2.": "Retrofit", "com.google.firebase.": "Firebase", "com.google.gson.": "Gson",
    "com.facebook.react.": "React Native", "com.facebook.login.": "Facebook Login", "io.flutter.": "Flutter",
    "org.apache.cordova.": "Cordova", "com.getcapacitor.": "Capacitor", "com.squareup.picasso.": "Picasso",
    "com.bumptech.glide.": "Glide", "io.reactivex.": "RxJava", "dagger.": "Dagger", "io.realm.": "Realm",
    "net.sqlcipher.": "SQLCipher", "com.stripe.": "Stripe", "com.amazonaws.": "AWS SDK", "io.sentry.": "Sentry",
    "com.appsflyer.": "AppsFlyer", "com.adjust.": "Adjust", "com.braze.": "Braze", "com.apollographql.": "Apollo GraphQL",
    "io.grpc.": "gRPC", "org.bouncycastle.": "Bouncy Castle", "com.auth0.": "Auth0", "net.openid.appauth.": "AppAuth",
    "com.datatheorem.android.trustkit.": "TrustKit", "com.scottyab.rootbeer.": "RootBeer", "com.onesignal.": "OneSignal",
    "androidx.webkit.": "AndroidX WebKit", "androidx.security.crypto.": "AndroidX Security Crypto", "com.unity3d.": "Unity",
}
_PROTECTION_STRINGS = (
    ("pinning", re.compile(r"sha(?:1|256)/[A-Za-z0-9+/]{27,43}=\Z"), "certificate pin"),
    ("root_detection", re.compile(r"(?:/system/(?:x?bin|app)/(?:su|superuser\.apk)|/sbin/su|com\.topjohnwu\.magisk|eu\.chainfire\.supersu|test-keys)\Z", re.I), "su / Magisk paths"),
    ("hook_detection", re.compile(r"(?:frida-?(?:server|agent|gadget)?|re\.frida\.server|libfrida-gadget\.so|de\.robv\.android\.xposed\.\S{0,80}|com\.saurik\.substrate)\Z", re.I), "Frida / Xposed names"),
    ("emulator_detection", re.compile(r"(?:goldfish|ranchu|/dev/qemu_pipe|ro\.kernel\.qemu|google_sdk)\Z"), "emulator properties"),
)
_PROTECTION_CLASSES = (
    ("pinning", "com.datatheorem.android.trustkit."),
    ("root_detection", "com.scottyab.rootbeer."), ("integrity", "com.google.android.play.core.integrity."),
    ("integrity", "com.google.android.gms.safetynet."),
)
_PACKERS = {
    "libjiagu": "Qihoo 360 Jiagu", "libDexHelper": "SecNeo", "libSecShell": "Bangcle", "libsecexe": "Bangcle",
    "libshella": "Tencent Legu", "libshell-super": "Tencent Legu", "libexecmain": "Ijiami", "libdexprotector": "DexProtector",
    "libcovault": "AppSealing", "libapp-protect": "generic packer", "libpairipcore": "Google Play automatic protection",
}
_ENGINES = re.compile(r"lib(?:flutter|unity|il2cpp|hermes\w*|jsc|react\w*|c\+\+_shared|crypto|ssl|jsi|fbjni|folly\w*|"
                      r"monosgen\S*|monodroid|sqlcipher|realm\S*|glog|yoga|v8\S*)\.so\Z")
_SECRET_WORD = re.compile(r"(?i)(?:^|[^a-z])(?:access_?token|auth_?token|refresh_?token|token|passw(?:or)?d|secret|"
                          r"session_?id|authorization|bearer|api_?key|cookie|otp|cvv)[^a-z]{0,4}\Z")
_SQL_OPEN = re.compile(r"(?is)(?:\b(?:select|update|delete|insert|where|and|or)\b.{0,400}|^\s*[\w.]{1,64}\s*)(?:=|like|\bin\s*\()\s*['\"%]{0,3}\Z")
_TEXT_FILE = re.compile(r"^(?:assets|res/raw|root|META-INF/services)/.*\.(?:json|xml|properties|txt|ya?ml|env|conf|cfg|ini|html?|plist|pem|config)$", re.I)
_SCRIPT = re.compile(r"^(?:assets|res/raw)/.*\.(?:js|jsbundle|bundle)$", re.I)
_KEYSTORE = re.compile(r"\.(?:p12|pfx|bks|jks|keystore|key)$", re.I)

# Calls the code rules look at: by class, or by name on any class (the receiver is usually a subclass).
_BY_CLASS = {
    "android.webkit.SslErrorHandler": {"proceed", "cancel"}, "android.util.Log": {"v", "d", "i", "w", "e", "wtf"},
    "android.app.PendingIntent": {"getActivity", "getBroadcast", "getService", "getForegroundService"},
    "android.content.Intent": {"<init>", "setPackage", "setClass", "setClassName", "setComponent", "putExtra"},
    "javax.crypto.Cipher": {"getInstance"}, "javax.crypto.spec.IvParameterSpec": {"<init>"},
    "javax.crypto.spec.SecretKeySpec": {"<init>"}, "okhttp3.CertificatePinner$Builder": {"add"}, "java.lang.Runtime": {"exec"}, "android.net.Uri": {"getHost"},
}
_BY_NAME = frozenset({
    "addJavascriptInterface", "loadUrl", "getSharedPreferences", "openFileOutput", "openOrCreateDatabase", "getDir",
    "rawQuery", "execSQL", "sendBroadcast", "startActivity", "startActivityForResult", "startService",
    "setWebContentsDebuggingEnabled"})


def is_library(name: str) -> bool:
    return name.startswith(_LIBRARY)


def _wanted(cls: str, name: str) -> bool:
    return name in _BY_NAME or name in _BY_CLASS.get(cls, ()) or cls == "android.webkit.WebSettings"


def _outer(name: str) -> str:
    return name.split("$", 1)[0]


# ── code rules ───────────────────────────────────────────────────────────────

class CodeRules:
    """Looks at one decoded method at a time; WebView facts are combined per outer class at the end."""

    def __init__(self, report: Report, exported=(), target=None):
        self.report, self.exported, self.target = report, frozenset(exported), target
        self.webviews: dict = {}
        self.always_true: set = set()
        self.verifiers: list = []
        self.commands: dict = {}
        self.table: list = []          # strings of the DEX file being read
        self.pins = False              # OkHttp ships CertificatePinner; only a call to add() pins anything

    def add(self, rule, m, evidence, **kw):
        if re.match(r"(?:[a-zA-Z]\w?\.)+\w{1,3}(?:\$|$)", m.cls.name):
            kw["confidence"] = "tentative"                # renamed by R8: may be a repackaged library
        self.report.add(rule, m.cls.name, evidence, param=kw.pop("param", m.name), method=m.name + m.desc,
                        exported=self.is_exported(m), **kw)

    def is_exported(self, m) -> bool:
        return _outer(m.cls.name) in self.exported

    def method(self, m) -> None:
        if m.empty and m.returns == 1:
            self.always_true.add((m.cls.name, m.name))
        self._tls(m)
        if not m.calls:
            return
        for c in m.calls:
            handler = getattr(self, "_on_" + _HANDLERS.get(c.name, ""), None)
            if handler:
                handler(m, c)
            elif c.cls == "android.webkit.WebSettings":
                self._settings(m, c)
            elif c.cls == "okhttp3.CertificatePinner$Builder":
                self.pins = True

    # TLS
    def _tls(self, m):
        kinds = m.cls.interfaces + (m.cls.super_name,)
        if m.name == "checkServerTrusted" and m.empty and any(
                k.rsplit(".", 1)[-1] in ("X509TrustManager", "X509ExtendedTrustManager") for k in kinds):
            self.add("mobile.tls.trust-manager", m, "checkServerTrusted has an empty body: no chain is ever rejected",
                     confidence="firm")
        elif m.name == "verify" and "javax.net.ssl.HostnameVerifier" in kinds and m.desc.endswith("SSLSession;)Z"):
            if m.empty and m.returns == 1:
                self._verifier(m)
            elif m.invokes == 1 and not m.branches:
                self.verifiers.append((m, m.only_call))
        elif m.name == "onReceivedSslError" and m.called("proceed") and not m.called("cancel"):
            certain = not m.branches
            self.add("mobile.tls.ssl-error-proceed", m, "onReceivedSslError calls proceed() " + (
                "unconditionally" if certain else "and never cancel(); check the condition around it"),
                severity="medium" if certain else "low", confidence="firm" if certain else "tentative")
        for cls, name in m.fields:
            if name == "ALLOW_ALL_HOSTNAME_VERIFIER" or cls.endswith("NoopHostnameVerifier"):
                self.add("mobile.tls.hostname-verifier", m, f"uses {cls}.{name}", confidence="firm")

    def _verifier(self, m):
        self.add("mobile.tls.hostname-verifier", m, "verify() always returns true", confidence="firm")

    # WebView
    def _web(self, m) -> dict:
        return self.webviews.setdefault(_outer(m.cls.name), {"method": m})

    def _settings(self, m, c):
        value = c.arg(1)
        if c.name == "setJavaScriptEnabled" and value == 1:
            self._web(m)["js"] = True
        elif c.name in ("setAllowUniversalAccessFromFileURLs", "setAllowFileAccessFromFileURLs") and value == 1:
            self._web(m).setdefault("files", {})[c.name] = None
        elif c.name == "setMixedContentMode" and value == 0:
            self.add("mobile.webview.mixed-content", m, "setMixedContentMode(MIXED_CONTENT_ALWAYS_ALLOW)", confidence="firm")

    def _on_bridge(self, m, c):
        if c.desc == "(Ljava/lang/Object;Ljava/lang/String;)V":
            name = c.arg(2) if isinstance(c.arg(2), str) else "?"
            self._web(m).setdefault("bridge", {})[name] = None

    def _on_load(self, m, c):
        if c.desc.startswith("(Ljava/lang/String;") and type(c.arg(1)) is Tag and c.arg(1).intent:
            self._web(m)["intent"] = (m, m.called("getHost"))

    def _on_debugging(self, m, c):
        if c.arg(0) == 1:
            certain = not m.branches
            self.add("mobile.webview.debugging", m, "setWebContentsDebuggingEnabled(true)" + (
                "" if certain else "; the method has conditions, check for a debug-only guard"),
                severity="low" if certain else "info", confidence="firm" if certain else "tentative")

    # storage, SQL, crypto, processes
    def _on_mode(self, m, c):
        mode = c.arg(2) if c.desc.startswith("(Ljava/lang/String;I") else 0
        if isinstance(mode, int) and 0 < mode < 0x10000 and mode & 3:
            old = self.target is None or self.target < 24
            self.add("mobile.storage.world-readable", m, f"{c.name}({c.arg(1) if isinstance(c.arg(1), str) else '?'}, mode={mode})"
                     + ("" if old else "; throws SecurityException at this targetSdkVersion"), severity="low" if old else "info",
                     confidence="firm")

    def _on_sql(self, m, c):
        value = c.arg(1) if c.desc.startswith("(Ljava/lang/String;") else None
        if type(value) is not Tag or not value.concat:
            return
        part = next((s for s in self._strings(m) if len(s) < 2000 and _SQL_OPEN.search(s)), None)
        if part:
            self.add("mobile.sql.concatenation", m, f"{c.name}() gets text built after {part[-120:]!r}",
                     severity="medium" if value.intent and self.is_exported(m) else "low", from_intent=value.intent)

    def _on_cipher(self, m, c):
        name = c.arg(0) if isinstance(c.arg(0), str) else ""
        parts = name.upper().split("/")
        if parts[0] in ("DES", "DESEDE", "RC4", "ARCFOUR", "RC2", "BLOWFISH") or parts[0] == "AES" and (
                len(parts) == 1 or parts[1] == "ECB"):
            self.add("mobile.crypto.weak-cipher", m, f'Cipher.getInstance("{name}")' + (
                " uses ECB by default" if parts == ["AES"] else ""), confidence="firm", param=name)

    def _on_init(self, m, c):
        value = c.arg(1)
        if type(value) is Tag and value.fixed and c.cls.startswith("javax.crypto.spec."):
            key = c.cls.endswith("SecretKeySpec")
            self.add("mobile.crypto.fixed-key" if key else "mobile.crypto.fixed-iv", m,
                     f"{c.cls.rsplit('.', 1)[-1]} is created from bytes that are fixed in the code ({value.fixed})",
                     severity="low" if value.fixed == "zero" else "")

    def _on_exec(self, m, c):
        value = c.arg(1)
        if isinstance(value, str):
            self.commands.setdefault(value[:200], m.cls.name)
        elif type(value) is Tag and (value.concat or value.intent):
            self.add("mobile.code.exec", m, "Runtime.exec() gets text " + ("from an Intent" if value.intent else "assembled at run time"),
                     severity="medium" if value.intent and self.is_exported(m) else "low")

    def _on_log(self, m, c):
        if type(c.arg(1)) is Tag and c.arg(1).concat:
            word = next((s for s in self._strings(m) if _SECRET_WORD.search(s[-60:])), None)
            if word:
                self.add("mobile.storage.log-secret", m, f"Log.{c.name}() in a method that appends a value to {word[-60:]!r}")

    # Intents
    @staticmethod
    def _implicit(m) -> bool:
        made = [c for c in m.calls if c.cls == "android.content.Intent" and c.name == "<init>"]
        return bool(made) and not any("Ljava/lang/Class;" in c.desc or "Landroid/content/Intent;)" in c.desc for c in made) \
            and not m.called("setPackage", "setClass", "setClassName", "setComponent")

    def _on_start(self, m, c):
        if c.desc.startswith("(Landroid/content/Intent;") and any(type(a) is Tag and a.nested for a in c.args):
            self.add("mobile.intent.redirection", m, f"{c.name}() gets an Intent that came inside another Intent",
                     severity="medium" if self.is_exported(m) else "low")

    def _on_broadcast(self, m, c):
        self._on_start(m, c)
        if c.desc == "(Landroid/content/Intent;)V" and "LocalBroadcastManager" not in c.cls and m.called("putExtra") \
                and self._implicit(m):
            self.add("mobile.intent.implicit-broadcast", m, "sendBroadcast() of an Intent with extras and no package or component",
                     param="")

    def _on_pending(self, m, c):
        flags = c.arg(3) if c.cls == "android.app.PendingIntent" else None
        if isinstance(flags, int) and self._implicit(m):
            explicit = bool(flags & 0x02000000)
            if explicit or not flags & 0x04000000 and (self.target or 0) < 31:
                self.add("mobile.intent.pending-mutable", m, f"PendingIntent.{c.name}() with flags 0x{flags & 0xFFFFFFFF:x}"
                         + (" (FLAG_MUTABLE)" if explicit else " (mutable by default below targetSdkVersion 31)"))

    def _strings(self, m) -> list:
        return [self.table[i] for i in m.strings if i < len(self.table)]

    def finish(self) -> None:
        for m, callee in self.verifiers:
            if callee in self.always_true:
                self._verifier(m)
        for name, w in sorted(self.webviews.items()):
            m, js = w["method"], w.get("js", False)
            if "files" in w:
                self.add("mobile.webview.file-url-access", m, ", ".join(f"{n}(true)" for n in w["files"])
                         + (" with JavaScript enabled" if js else ""), severity="medium" if js else "low", confidence="firm")
            if "bridge" in w and js:
                self.add("mobile.webview.js-bridge", m, "addJavascriptInterface as " + ", ".join(sorted(w["bridge"])[:5]),
                         confidence="firm", severity="medium" if "intent" in w and name in self.exported else "low")
            if "intent" in w:
                at, checked = w["intent"]
                severity = "medium" if name in self.exported and not checked else "low"
                self.add("mobile.webview.intent-url", at, "loadUrl() gets a value read from an Intent" + (
                    "; the method reads the host, check how it is compared" if checked else "")
                    + (", in an exported component" if name in self.exported else ""), severity=severity)


_HANDLERS = {
    "addJavascriptInterface": "bridge", "loadUrl": "load", "setWebContentsDebuggingEnabled": "debugging",
    "getSharedPreferences": "mode", "openFileOutput": "mode", "openOrCreateDatabase": "mode", "getDir": "mode",
    "rawQuery": "sql", "execSQL": "sql", "getInstance": "cipher", "<init>": "init", "exec": "exec",
    "v": "log", "d": "log", "i": "log", "w": "log", "e": "log", "wtf": "log",
    "startActivity": "start", "startActivityForResult": "start", "startService": "start", "sendBroadcast": "broadcast",
    "getActivity": "pending", "getBroadcast": "pending", "getService": "pending", "getForegroundService": "pending",
}


def scan_dex(data: bytes, rules: CodeRules, strings: Strings, inventory: dict, budget: list) -> None:
    """One DEX file: string table, constants of each class, then the code of the app's own classes."""
    dex = Dex(data)
    rules.table = dex.strings
    useful = {i for i, s in enumerate(dex.strings) if strings.looks_useful(s)}
    secret_at: dict = {}
    for index, signal in strings.secrets([(s, "") for s in dex.strings]):
        secret_at.setdefault(index, []).append(signal)
    guards: dict = {}                          # string index -> what its presence in the app's own code suggests
    places: dict = {}
    pairs: list = []
    short = total = 0
    for i, s in enumerate(dex.strings):
        if s.startswith("~~") and s[2:5] in ("D8{", "R8{"):
            inventory["compiler"][s[:200]] = None
        for kind, rx, label in _PROTECTION_STRINGS:
            if rx.match(s):
                guards[i] = (kind, label)
    interesting = useful | set(secret_at) | set(guards)
    for cls in dex.classes():
        total += 1
        for kind, prefix in _PROTECTION_CLASSES:
            if cls.name.startswith(prefix):
                inventory["protections"].setdefault(kind, {})[prefix.rstrip(".")] = None
        name = next((n for p, n in _INVENTORY.items() if cls.name.startswith(p)), None)
        if name:
            inventory["libraries"][name] = None
        if is_library(cls.name):
            continue
        short += len(cls.name.rsplit(".", 1)[-1]) <= 2
        inventory["own"] += 1
        pairs += [(f'{n}="{v}"', cls.name) for n, v in dex.constants(cls) if v]
        for m in dex.methods(cls, _wanted, budget):
            rules.method(m)
            for i in m.strings:
                if i in interesting and len(places.setdefault(i, {})) < 5:
                    places[i][cls.name] = None
            if len(pairs) < 100_000:
                pairs += [(f'{n}="{v}"', cls.name) for n, v in m.pairs if v and len(n) < 80]
    markers: dict = {}
    for i, (kind, label) in guards.items():
        for where in places.get(i, ()):
            markers.setdefault((kind, label, where), set()).add(i)
    for (kind, label, _where), found in markers.items():
        if kind != "emulator_detection" or len(found) > 1:          # AndroidX asks for one emulator name too
            inventory["protections"].setdefault(kind, {})[label] = None
    inventory["classes"] += total
    inventory["short_names"] += short
    for i in useful:
        for where in places.get(i) or [""]:
            strings.text(dex.strings[i], where)
    for i, signals in secret_at.items():
        for where in places.get(i, ()):
            for signal in signals:
                strings.hit(signal, where)
    strings.secrets(list(dict.fromkeys(pairs)))


# ── manifest ─────────────────────────────────────────────────────────────────

def _manifest_text(archive: Archive, name: str, resources: Resources) -> str:
    data = archive.read(name, 16 << 20)
    return decode_proto_xml(data) if name.startswith("base/") else decode_xml(data, resources.resolve)


def _xml_resource(archive: Archive, resources: Resources, value: str) -> str:
    """Decoded XML file behind an attribute value (a path after resource resolution)."""
    if value.startswith("@xml/"):      # app bundles keep the reference
        value = f"base/res/{value[1:]}.xml"
    data = archive.get(value, 4 << 20)
    return (decode_proto_xml(data) if value.startswith("base/") else decode_xml(data, resources.resolve)) if data else ""


def _network_config(archive, resources, manifest, report):
    """Parsed network security config and whether cleartext is allowed somewhere."""
    target, text = manifest.effective_target_sdk, ""
    if manifest.application.network_security_config:
        try:
            text = _xml_resource(archive, resources, manifest.application.network_security_config)
        except AxmlError as exc:
            report.notes.append(f"network security config: {exc}")
    if text:
        config = mm.parse_network_security_config(text)
        report.signals(mm.analyze_network_security_config(config, target_sdk=target))
        flags = [c.cleartext_permitted for c in config.domain_configs]
        base = config.base.cleartext_permitted if config.base else None
        pins = any(c.pin_set for c in config.domain_configs)
        return base if base is not None else any(flags) or (target or 28) <= 27, pins
    flag = manifest.application.uses_cleartext_traffic
    return flag if flag is not None else (target or 28) <= 27, False


def _file_provider_paths(archive, resources, manifest, report):
    for c in manifest.components_of("provider"):
        for md in c.meta_data:
            if not md.name.endswith("FILE_PROVIDER_PATHS"):
                continue
            try:
                text = _xml_resource(archive, resources, md.resource or md.value)
            except AxmlError:
                continue
            for tag, attrs in re.findall(r"<([a-z-]+-path)\b([^>]{0,500})>", text):
                path = re.search(r'path="([^"]*)"', re.sub(r'\bname="[^"]*"', "", attrs))
                wide = path is not None and path[1].strip("/.") == ""
                if tag == "root-path" or wide and tag == "external-path":
                    report.add("mobile.storage.fileprovider-paths", c.name, f'<{tag} path="{path[1] if path else ""}">',
                               confidence="firm", param=tag)


_EXAMPLE = "/:?=&%.-_~"


def link_example(pattern: str) -> str:
    """A concrete address for a deep-link pattern, limited to characters no shell interprets."""
    text = re.sub(r"\.?\*", "raven-test", pattern.replace("://*", "://raven-test", 1))
    return quote(re.sub(r"[\\()\[\]{}|^$+]", "", text), safe=_EXAMPLE)


def adb_commands(manifest, links: list) -> tuple:
    """``adb`` commands that open each reachable entry point on the operator's own device."""
    def component(name):
        ok = re.fullmatch(r"[\w.]+", manifest.package, re.A) and re.fullmatch(r"[\w.$]+", name, re.A)
        return f"{manifest.package}/{name}".replace("$", "\\$") if ok else ""

    by_link, plain = {}, []
    for row in links:
        target = component(row["component"])
        if target and row["exported"] and row["kind"] != "content-handler":
            by_link[(row["pattern"], row["component"])] = "adb shell " + shlex.quote(
                "am start -W -a android.intent.action.VIEW -c android.intent.category.BROWSABLE "
                f'-d "{link_example(row["pattern"])}" -n {target}')
    for c in manifest.components:
        target = component(c.name)
        if not target or not c.is_exported or manifest.guard_of(c).get("launch"):
            continue
        if c.kind in ("activity", "activity-alias"):
            plain.append("adb shell " + shlex.quote(f"am start -W -n {target}"))
        elif c.kind == "provider":
            plain += ["adb shell " + shlex.quote(f"content query --uri content://{a}/")
                      for a in c.authorities if re.fullmatch(r"[\w.-]+", a, re.A)]
    return by_link, plain[:500]


# ── package ──────────────────────────────────────────────────────────────────

def _frameworks(names: list, libs: set) -> list:
    rows = (
        ("Flutter", "libflutter.so" in libs or any("assets/flutter_assets/" in n for n in names)),
        ("React Native", any(re.search(r"assets/index\.android\.bundle$", n) for n in names) or "libreactnativejni.so" in libs),
        ("Cordova", any(n.endswith("assets/www/cordova.js") for n in names)),
        ("Capacitor", any(n.endswith("assets/capacitor.config.json") for n in names)),
        ("Xamarin / .NET", "libmonodroid.so" in libs or any("assemblies/" in n for n in names)),
        ("Unity", "libunity.so" in libs), ("Unity IL2CPP", "libil2cpp.so" in libs),
    )
    return [name for name, found in rows if found]


def _native(archives: list, report: Report, strings: Strings) -> tuple:
    rows, seen = [], set()
    found = [(a, n, re.search(r"(?:^|/)lib/([\w-]+)/([^/]+\.so)$", n)) for a in archives for n in a.names(r"lib/[\w-]+/[^/]+\.so$")]
    abis = sorted({m[1] for _a, _n, m in found if m})
    chosen = next((abi for abi in ("arm64-v8a", "armeabi-v7a", "x86_64") if abi in abis), abis[0] if abis else "")
    weak: dict = {}
    for archive, name, m in found:
        if not m or m[1] != chosen or m[2] in seen or len(seen) >= 80:
            continue
        seen.add(m[2])
        data = archive.get(name)
        info = elf_info(data)
        rows.append({"name": m[2], "abi": m[1], "size": len(data), **info})
        if info and info["nx"] is False:
            hardening(report, f"lib/{m[2]}", ["non-executable stack"], "low")
        if info and not _ENGINES.match(m[2]):
            for label, missing in (("stack protector", not info["canary"]), ("full RELRO", info["relro"] != "full")):
                if missing:
                    weak.setdefault(label, []).append(m[2])
            runs = printable(data[:32 << 20])
            for s in runs:
                if "://" in s or strings.looks_useful(s) and len(s) < 200:
                    strings.text(s, f"lib/{m[2]}", paths=False)
            strings.secrets([(s, f"lib/{m[2]}") for s in runs if len(s) >= 16])
    for label, names in weak.items():
        report.add("mobile.native.hardening", "lib", f"no {label}: " + ", ".join(names[:12]), severity="info", confidence="firm",
                   param=label, libraries=names)
    return rows, abis, {m[2] for _a, _n, m in found if m}


def _files(archives: list, report: Report, strings: Strings, scripts: list) -> None:
    left = 300
    for archive in archives:
        for name in archive.names():
            plain = re.sub(r"^(?:base/)", "", name)
            if _KEYSTORE.search(plain) and not plain.startswith("META-INF/"):
                report.add("mobile.secret.keystore", plain, f"file {plain}", param=plain)
            if left <= 0:
                continue
            if _SCRIPT.match(plain):
                left -= 1
                data = archive.get(name, 48 << 20)
                if data[:8] == HERMES_MAGIC:
                    version, found = hermes_strings(data)
                    scripts.append({"file": plain, "type": f"Hermes bytecode {version}", "strings": len(found)})
                    for s in found:
                        if strings.looks_useful(s):
                            strings.text(s, plain)
                    strings.secrets([(s, plain) for s in found])
                elif data:
                    scripts.append({"file": plain, "type": "JavaScript", "bytes": len(data)})
                    strings.javascript(data.decode("utf-8", "replace"), plain)
            elif _TEXT_FILE.match(plain):
                left -= 1
                rows = archive.get(name, 4 << 20).decode("utf-8", "replace").splitlines()
                for row in rows:
                    strings.text(row, plain, paths=False)
                strings.secrets([(row, plain) for row in rows])


def _splits(archive: Archive) -> list:
    """The base package first, then the splits of an APKS / XAPK container."""
    names = archive.names(r"\.apk$")
    splits = [n for n in names if re.search(r"(?:^|/)splits/", n)]
    if splits:
        names = splits
    elif any(n.startswith("standalones/") for n in names):
        names = [n for n in names if n.startswith("standalones/")][:1]
    parts = []
    for name in names[:60]:
        data = archive.get(name, 256 << 20)
        if data:
            try:
                part = Archive(data, archive.budget)
            except PackageError as exc:
                archive.skipped.append(f"{name}: {exc}")
                continue
            base = re.search(r"(?:^|/)base(?:-master)?\.apk$", name) is not None
            parts.append((not base, not part.names(r"^classes\.dex$"), -len(data), len(parts), part))
    if not parts:
        raise PackageError("the container holds no readable APK")
    return [p[-1] for p in sorted(parts, key=lambda p: p[:4])]


def scan_android(archive: Archive, scope=None) -> tuple:
    """``(inventory, findings)`` of an APK, APKS, XAPK or AAB."""
    bundle = "base/manifest/AndroidManifest.xml" in archive
    if bundle or "AndroidManifest.xml" in archive or "classes.dex" in archive:
        archives = [archive]
    else:
        archives = _splits(archive)
    main = archives[0]
    resources = Resources(main.get("resources.arsc", 64 << 20))
    notes = []
    try:
        manifest = mm.parse_android_manifest(
            _manifest_text(main, "base/manifest/AndroidManifest.xml" if bundle else "AndroidManifest.xml", resources))
    except (PackageError, AxmlError, mm.MobileConfigError) as exc:
        notes.append(f"the manifest could not be read: {exc}")
        manifest = mm.AndroidManifest()
    report = Report("apk", manifest.package)
    report.notes += notes
    strings = Strings(report, scope)
    target = manifest.effective_target_sdk

    cleartext, xml_pins = False, False
    if manifest.package:
        report.signals(mm.analyze_android_manifest(manifest), is_library, {c.name for c in manifest.components if c.is_launcher})
        try:
            cleartext, xml_pins = _network_config(main, resources, manifest, report)
        except mm.MobileConfigError as exc:
            report.notes.append(f"network security config: {exc}")
        _file_provider_paths(main, resources, manifest, report)
    for name, value in resources.strings():
        strings.text(value, "resources", paths=False)
    strings.secrets([(f'{name}="{value}"', "resources") for name, value in resources.strings() if len(value) < 5000])

    signing = signatures(main)
    if signing["debug"]:
        report.add("mobile.signing.debug-certificate", "signature", signing["certificates"][0]["subject"], confidence="firm")
    if signing["schemes"] == ["v1"] and (manifest.min_sdk or 1) <= 26:
        report.add("mobile.signing.v1-only", "signature", f"schemes: v1; minSdkVersion {manifest.min_sdk}", confidence="firm")
    for name in sorted(set(main.duplicates))[:10]:
        report.notes.append(f"duplicate zip entry {name[:100]!r}: tools may read another copy than the device")

    inventory = {"compiler": {}, "protections": {}, "libraries": {}, "classes": 0, "own": 0, "short_names": 0}
    if xml_pins:
        inventory["protections"]["pinning"] = {"pin-set in the network security config": None}
    rules = CodeRules(report, (c.name for c in manifest.components if c.is_exported), target)
    budget, dex_files = [MAX_CODE_UNITS], 0
    for a in archives:
        for name in sorted(a.names(r"^(?:[\w-]+/dex/)?classes\d*\.dex$")):
            data = a.get(name)
            if not data:
                continue
            dex_files += 1
            try:
                scan_dex(data, rules, strings, inventory, budget)
            except DexError as exc:
                report.notes.append(f"{name}: {exc}")
    rules.finish()
    if rules.pins:
        inventory["protections"].setdefault("pinning", {})["okhttp3.CertificatePinner"] = None
    if budget[0] <= 0:
        report.notes.append("code scan stopped at the size limit")
    native, abis, libs = _native(archives, report, strings)
    for lib in sorted(libs):
        packer = next((p for prefix, p in _PACKERS.items() if lib.startswith(prefix)), None)
        if packer:
            inventory["protections"].setdefault("packer", {})[packer] = None
    scripts: list = []
    _files(archives, report, strings, scripts)
    found = strings.finish()

    clear = [e["url"] for e in found["endpoints"] if e["url"].lower().startswith(("http://", "ws://"))
             and not re.match(r"\w+://(?:10\.0\.2\.2|127\.)", e["url"])]
    if cleartext and clear:
        report.add("mobile.network.cleartext-endpoint", "manifest", ", ".join(clear[:8]), urls=clear[:100])
    for a in archives:
        report.notes += a.skipped[:20]
    if archive is not main:
        report.notes += archive.skipped[:20]
    report.finish()

    links = mm.deep_link_inventory(android=manifest)[:MAX_LIST]
    by_link, commands = adb_commands(manifest, links)
    app = manifest.application
    data = {
        "platform": "android", "package": manifest.package, "version_name": manifest.version_name,
        "version_code": manifest.version_code,
        "sdk": {"min": manifest.min_sdk, "target": manifest.target_sdk, "compile": manifest.compile_sdk},
        "flags": {"debuggable": app.debuggable, "allow_backup": app.allow_backup, "cleartext_permitted": bool(cleartext)},
        "permissions": list(manifest.uses_permissions)[:MAX_LIST],
        "components": [{"kind": c.kind, "name": c.name, "exported": c.is_exported,
                        "permission": ", ".join(sorted(set(filter(None, manifest.guard_of(c).values())))),
                        "authorities": c.authorities, "library": is_library(c.name)} for c in manifest.components[:MAX_LIST]],
        "deep_links": [{**{k: row[k] for k in ("pattern", "kind", "component", "browsable", "verified", "exported", "permission")},
                        "command": by_link.get((row["pattern"], row["component"]), "")} for row in links],
        "commands": commands, **found, "signing": signing, "frameworks": _frameworks(
            [n for a in archives for n in a.entries], libs),
        "libraries": sorted(inventory["libraries"]), "native": native, "abis": abis, "scripts": scripts,
        "protections": {k: sorted(v) for k, v in sorted(inventory["protections"].items())},
        "compiler": list(inventory["compiler"])[:5], "commands_run_by_app": dict(list(rules.commands.items())[:100]),
        "code": {"dex_files": dex_files, "classes": inventory["classes"], "own_classes": inventory["own"],
                 "obfuscated": inventory["own"] > 50 and inventory["short_names"] / inventory["own"] > 0.4},
        "review": report.review, "notes": list(dict.fromkeys(report.notes)),
    }
    return data, report.findings
