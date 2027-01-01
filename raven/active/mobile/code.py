"""Rules over decoded DEX code, and the reading of one DEX file into strings, routes and findings.

One method is looked at at a time. What depends on where a value came from (Intent, page, provider, zip entry) is only
noted as a sink; :meth:`CodeRules.finish` asks the data flow (``flow.py``) which sources reach it, over all DEX files.
"""
from __future__ import annotations

import re

from .common import Report, Strings, route_strength
from .dex import Dex, Tag
from .flow import Flow, outer
from .routes import class_routes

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
_SECRET_WORD = re.compile(r"(?i)(?:^|[^a-z])(?:access_?token|auth_?token|refresh_?token|token|passw(?:or)?d|secret|"
                          r"session_?id|authorization|bearer|api_?key|cookie|otp|cvv)[^a-z]{0,4}\Z")
_SQL_OPEN = re.compile(r"(?is)(?:\b(?:select|update|delete|insert|where|and|or)\b.{0,400}|^\s*[\w.]{1,64}\s*)(?:=|like|\bin\s*\()\s*['\"%]{0,3}\Z")
# Calls the code rules look at: by class, or by name on any class (the receiver is usually a subclass).
_BY_CLASS = {
    "android.webkit.SslErrorHandler": {"proceed", "cancel"}, "android.util.Log": {"v", "d", "i", "w", "e", "wtf"},
    "android.app.PendingIntent": {"getActivity", "getBroadcast", "getService", "getForegroundService"},
    "android.content.Intent": {"<init>", "setPackage", "setClass", "setClassName", "setComponent", "putExtra", "setSelector"},
    "javax.crypto.Cipher": {"getInstance"}, "javax.crypto.spec.IvParameterSpec": {"<init>"},
    "javax.crypto.spec.SecretKeySpec": {"<init>"}, "okhttp3.CertificatePinner$Builder": {"add"}, "java.lang.Runtime": {"exec"}, "android.net.Uri": {"getHost"},
    "java.io.File": {"<init>"}, "java.nio.file.Path": {"resolve"}, "dalvik.system.DexClassLoader": {"<init>"},
    "dalvik.system.PathClassLoader": {"<init>"}, "java.lang.System": {"load"}, "android.content.SharedPreferences$Editor": {"putString"},
    "retrofit2.Retrofit$Builder": {"baseUrl"}, "androidx.core.content.IntentSanitizer": {"sanitizeByThrowing", "sanitizeByFiltering"},
    "android.content.ComponentName": {"getPackageName", "getClassName"},
}
_BY_NAME = frozenset({
    "addJavascriptInterface", "loadUrl", "getSharedPreferences", "openFileOutput", "openOrCreateDatabase", "getDir",
    "rawQuery", "execSQL", "sendBroadcast", "startActivity", "startActivityForResult", "startService",
    "startForegroundService", "bindService", "setWebContentsDebuggingEnabled", "evaluateJavascript", "loadDataWithBaseURL", "setResult",
    "setContentIntent", "addAction", "setDeleteIntent", "setSelector"})


def is_library(name: str) -> bool:
    return name.startswith(_LIBRARY)


def _wanted(cls: str, name: str) -> bool:
    return name in _BY_NAME or name in _BY_CLASS.get(cls, ()) or cls == "android.webkit.WebSettings"


# ── code rules ───────────────────────────────────────────────────────────────

_OTHER_APP = frozenset({"incoming", "intent", "nested"})
# Sink -> the sources that make it a lead. Anything else that arrives there is the app's own business: a page's address that
# the same WebView goes on to load, or an app that starts itself again with its own Intent.
_ACCEPT = {
    "load": _OTHER_APP, "script": _OTHER_APP, "start": _OTHER_APP | {"page", "bridge"}, "result": frozenset({"incoming", "nested"}),
    "path": frozenset({"caller", "zip", "name", "bridge"}), "loader": _OTHER_APP | {"external", "bridge", "zip"},
    "exec": _OTHER_APP | {"bridge", "caller"}, "sql": _OTHER_APP | {"bridge", "caller"},
}
_SOURCE_TEXT = {
    "incoming": "read from an Intent", "intent": "read from an Intent", "nested": "that came inside another Intent",
    "page": "chosen by the page in the WebView", "bridge": "passed by a page through the JavaScript bridge",
    "caller": "given by the app that calls the provider", "zip": "taken from a zip entry name",
    "name": "taken from the display name another app's provider gives", "external": "on shared storage",
}
_EXTERNAL = re.compile(r"/?(?:sdcard|storage/emulated|mnt/sdcard|data/local/tmp)(?:/|$)")
_BRIDGE = "android.webkit.JavascriptInterface"


class CodeRules:
    """Looks at one decoded method at a time; WebView and data-flow facts are combined at the end."""

    def __init__(self, report: Report, exported=(), target=None, providers=(), grants=()):
        """``providers``: provider classes other apps may call; ``grants``: providers that hand out URI permissions."""
        self.report, self.exported, self.target = report, frozenset(exported), target
        self.grants = frozenset(grants)
        self.reachable = self.exported | frozenset(providers)
        self.flow = Flow(lambda name: not is_library(name), [*providers, *grants])
        self.bridges: dict = {}        # class -> names of the methods a page can call
        self.base_urls: dict = {}      # address given to Retrofit -> class
        self.stored: dict = {}         # preference key that sounds like a credential -> class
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
        return outer(m.cls.name) in self.exported

    def method(self, m) -> None:
        if m.empty and m.returns == 1:
            self.always_true.add((m.cls.name, m.name))
        if m.called("setSelector") and m.called("setComponent") or m.branches and m.called("getPackageName", "getClassName"):
            self.flow.check(m, "target")       # the Intent is stripped, or the app it resolves to is compared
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
        return self.webviews.setdefault(outer(m.cls.name), {"method": m})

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
            mark = c.arg(1).mark if type(c.arg(1)) is Tag else ""
            self._web(m).setdefault("bridge", {})[name] = mark[6:] if mark.startswith("class:") else ""

    def _sink(self, kind, m, value, **info) -> None:
        if type(value) is Tag and value.origins:
            self.flow.sink(kind, m, value.origins, kind == "start", m=m, **info)

    def _on_load(self, m, c):
        if c.desc.startswith("(Ljava/lang/String;"):
            script = type(c.arg(1)) is Tag and c.arg(1).concat and any(s.startswith("javascript:") for s in self._strings(m))
            self._sink("script" if script else "load", m, c.arg(1), name=c.name, headers="Ljava/util/Map;" in c.desc,
                       host=m.called("getHost"))

    def _on_script(self, m, c):
        """evaluateJavascript(script, ...), loadDataWithBaseURL(base, data, ...)."""
        self._sink("script", m, c.arg(1 if c.name == "evaluateJavascript" else 2), name=c.name)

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
            self.flow.sink("sql", m, value.origins, False, m=m, name=c.name, part=part[-120:])

    def _on_cipher(self, m, c):
        name = c.arg(0) if isinstance(c.arg(0), str) else ""
        parts = name.upper().split("/")
        if parts[0] in ("DES", "DESEDE", "RC4", "ARCFOUR", "RC2", "BLOWFISH") or parts[0] == "AES" and (
                len(parts) == 1 or parts[1] == "ECB"):
            self.add("mobile.crypto.weak-cipher", m, f'Cipher.getInstance("{name}")' + (
                " uses ECB by default" if parts == ["AES"] else ""), confidence="firm", param=name)

    def _on_init(self, m, c):
        value = c.arg(1)
        if c.cls == "java.io.File":
            if c.desc.endswith("Ljava/lang/String;)V") and len(c.args) == 3:
                self._sink("path", m, c.arg(2), name="new File(directory, name)")
            elif type(value) is Tag and value.concat:
                self._sink("path", m, value, name="new File(directory + name)")
            return
        if c.cls.startswith("dalvik.system."):
            self._on_loader(m, c, value)
            return
        if type(value) is Tag and value.fixed and c.cls.startswith("javax.crypto.spec."):
            key = c.cls.endswith("SecretKeySpec")
            self.add("mobile.crypto.fixed-key" if key else "mobile.crypto.fixed-iv", m,
                     f"{c.cls.rsplit('.', 1)[-1]} is created from bytes that are fixed in the code ({value.fixed})",
                     severity="low" if value.fixed == "zero" else "")

    def _on_exec(self, m, c):
        value = c.arg(1)
        if isinstance(value, str):
            self.commands.setdefault(value[:200], m.cls.name)
        elif type(value) is Tag and (value.concat or value.origins):
            self.flow.sink("exec", m, value.origins, False, m=m, concat=value.concat)

    def _on_loader(self, m, c, value=None):
        """DexClassLoader, PathClassLoader, System.load: code from a file."""
        value = c.arg(0) if value is None else value
        name = "System.load" if c.name == "load" else c.cls.rsplit(".", 1)[-1]
        if isinstance(value, str) and _EXTERNAL.match(value):
            self.add("mobile.code.dynamic-loading", m, f"{name}({value[:120]!r})")
        else:
            self._sink("loader", m, value, name=name)

    def _on_resolve(self, m, c):
        self._sink("path", m, c.arg(1), name="Path.resolve(name)")

    def _on_result(self, m, c):
        if c.desc == "(ILandroid/content/Intent;)V":
            self._sink("result", m, c.arg(2), name="setResult")

    def _on_store(self, m, c):
        if isinstance(c.arg(1), str) and _SECRET_WORD.search(c.arg(1)[-60:]):
            self.stored.setdefault(c.arg(1)[:80], m.cls.name)

    def _on_base(self, m, c):
        if isinstance(c.arg(1), str):
            self.base_urls.setdefault(c.arg(1)[:500], m.cls.name)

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

    def _builds_implicit(self, m, intent) -> bool:
        """Whether the Intent in an argument names no receiver. Falls back to the whole method when its origin is unknown."""
        mark = intent.mark if type(intent) is Tag else ""
        return mark in ("empty", "implicit") if mark else self._implicit(m)

    def _on_start(self, m, c):
        intent = c.arg(1)
        if c.desc.startswith("(Landroid/content/Intent;") and type(intent) is Tag and not intent.mark.startswith(("explicit", "to:")):
            self._sink("start", m, intent, name=c.name)

    def _on_broadcast(self, m, c):
        self._on_start(m, c)
        if c.desc == "(Landroid/content/Intent;)V" and "LocalBroadcastManager" not in c.cls and m.called("putExtra") \
                and self._builds_implicit(m, c.arg(1)):
            self.add("mobile.intent.implicit-broadcast", m, "sendBroadcast() of an Intent with extras and no package or component",
                     param="")

    def _on_pending(self, m, c):
        flags = c.arg(3) if c.cls == "android.app.PendingIntent" else None
        if not isinstance(flags, int) or not self._builds_implicit(m, c.arg(2)):
            return
        explicit = bool(flags & 0x02000000)
        if explicit or not flags & 0x04000000 and (self.target or 0) < 31:
            empty = type(c.arg(2)) is Tag and c.arg(2).mark == "empty"
            handed = [what for what, names in (("a notification", ("setContentIntent", "addAction", "setDeleteIntent")),
                                               ("an Intent extra", ("putExtra",))) if m.called(*names)]
            self.add("mobile.intent.pending-mutable", m, f"PendingIntent.{c.name}() with flags 0x{flags & 0xFFFFFFFF:x}"
                     + (" (FLAG_MUTABLE)" if explicit else " (mutable by default below targetSdkVersion 31)")
                     + (" around an empty Intent: whoever holds it fills in the target" if empty else ""), handed_to=handed)

    def _strings(self, m) -> list:
        return [self.table[i] for i in m.strings if i < len(self.table)]

    def finish(self) -> None:
        for m, callee in self.verifiers:
            if callee in self.always_true:
                self._verifier(m)
        self._flows()
        for name, w in sorted(self.webviews.items()):
            m, js = w["method"], w.get("js", False)
            if "files" in w:
                self.add("mobile.webview.file-url-access", m, ", ".join(f"{n}(true)" for n in w["files"])
                         + (" with JavaScript enabled" if js else ""), severity="medium" if js else "low", confidence="firm")
            if "bridge" in w and js:
                self._bridge(name, w, m)

    def _bridge(self, name, w, m) -> None:
        callable_, known = {}, True
        for label, cls in w["bridge"].items():
            methods = self.bridges.get(cls)
            known = known and bool(cls) and (cls in self.flow.supers)
            if methods:
                callable_[label] = methods
        if known and not callable_ and (self.target or 0) >= 17:
            return                     # the object has no @JavascriptInterface method: a page can call nothing
        reach = w.get("intent")
        self.add("mobile.webview.js-bridge", m, "addJavascriptInterface as " + ", ".join(sorted(w["bridge"])[:5])
                 + "".join(f"; {label}: {', '.join(names[:8])}" for label, names in sorted(callable_.items())[:3]),
                 confidence="firm", severity="medium" if reach == "exported" else "low", callable=callable_,
                 note="The same screen loads an address from an Intent: see mobile.webview.intent-url." if reach else "")

    def _from(self, hit) -> bool:
        """Whether another app, or a page for bridge and WebView sources, can set the value."""
        if hit.source == "caller":
            return hit.cls in self.reachable or hit.cls in self.grants
        return hit.source in ("page", "bridge") or hit.source in _OTHER_APP | {"name"} and outer(hit.cls) in self.exported

    def _flows(self) -> None:
        hits = self.flow.solve(lambda cls: outer(cls) in self.reachable)
        for index, sink in enumerate(self.flow.sinks):
            found = [h for h in hits.get(index, ()) if h.source in _ACCEPT[sink.kind]]
            best = min(found, key=lambda h: (not self._from(h), bool(h.checks), h.source != "nested", not h.label), default=None)
            getattr(self, "_flow_" + sink.kind)(sink.info["m"], sink.info, best, best is not None and self._from(best))
        if self.flow.full:
            self.report.notes.append("data flow between methods stopped at the size limit; longer paths are missing")

    def _lead(self, rule, m, text, hit, reached, severity, guard="", **detail) -> None:
        """A finding with its way, or a line in the review list when a check was seen on that way."""
        way = " -> ".join(hit.path) if len(hit.path) > 1 else ""
        text += " " + _SOURCE_TEXT[hit.source] + (f" ({hit.label!r})" if hit.label else "") + (f"; way: {way}" if way else "")
        if guard and guard in hit.checks:
            self.report.to_review(rule, text + "; a check was seen on the way, read it", m.cls.name)
            return
        self.add(rule, m, text, severity=severity, source=hit.source, source_class=hit.cls, path=list(hit.path),
                 reachable_from_outside=reached, **detail)

    def _flow_load(self, m, info, hit, reached):
        if hit is None:
            return
        loose = "loose-host" in hit.checks or info["host"]
        self._lead("mobile.webview.intent-url", m, f"{info['name']}() gets a value", hit, reached,
                   "medium" if reached and not loose else "low", "host", with_headers=info["headers"],
                   note=("; ".join(filter(None, (
                       "the method reads the host: check how it is compared" if loose else "",
                       "request headers go along: look for a token in them" if info["headers"] else "")))))
        if "host" not in hit.checks:
            web = self.webviews.get(outer(m.cls.name))
            if web and web.get("intent") != "exported":
                web["intent"] = "exported" if reached else "inside"

    def _flow_script(self, m, info, hit, reached):
        if hit:
            self._lead("mobile.webview.script-injection", m, f"{info['name']}() runs text", hit, reached, "medium" if reached else "low")

    def _flow_start(self, m, info, hit, reached):
        if hit:
            self._lead("mobile.intent.redirection", m, f"{info['name']}() gets an Intent" + (
                " decided by a value" if hit.source != "nested" else ""), hit, reached, "medium" if reached else "low", "target")

    def _flow_result(self, m, info, hit, reached):
        if hit and reached and self.grants:        # without a provider that grants URIs there is nothing to win
            self._lead("mobile.intent.result-echo", m, "setResult() returns an Intent", hit, reached, "medium", "target",
                       providers=sorted(self.grants)[:10])

    def _flow_path(self, m, info, hit, reached):
        if hit is None or hit.source in ("caller", "name") and not reached:
            return
        self._lead("mobile.storage.path-traversal", m, f"{info['name']} with a name", hit, reached,
                   "low" if hit.source == "zip" else "medium", "path")

    def _flow_loader(self, m, info, hit, reached):
        if hit:
            self._lead("mobile.code.dynamic-loading", m, f"{info['name']} loads a file", hit, reached,
                       "medium" if reached or hit.source == "external" else "low")

    def _flow_exec(self, m, info, hit, reached):
        if hit:
            self._lead("mobile.code.exec", m, "Runtime.exec() gets text", hit, reached, "medium" if reached else "low")
        elif info["concat"]:
            self.add("mobile.code.exec", m, "Runtime.exec() gets text assembled at run time")

    def _flow_sql(self, m, info, hit, reached):
        text = f"{info['name']}() gets text built after {info['part']!r}"
        if hit:
            self._lead("mobile.sql.concatenation", m, text + " and a value", hit, reached, "medium" if reached else "low")
        else:
            self.add("mobile.sql.concatenation", m, text)


_HANDLERS = {
    "addJavascriptInterface": "bridge", "loadUrl": "load", "evaluateJavascript": "script", "loadDataWithBaseURL": "script",
    "setResult": "result", "load": "loader", "resolve": "resolve", "putString": "store", "baseUrl": "base",
    "startForegroundService": "start", "bindService": "start", "setWebContentsDebuggingEnabled": "debugging",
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
    shaped = {i: n for i, s in enumerate(dex.strings) if "/" in s and i not in useful and (n := route_strength(s))}
    other = {i for i, s in enumerate(dex.strings) if i not in useful and strings.other_kind(s)}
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
    interesting = useful | set(secret_at) | set(guards) | set(shaped) | other
    number = {dex.strings[i]: i for i in interesting}              # for text that is not loaded by code

    def note(i, name):
        if len(places.setdefault(i, {})) < 5:
            places[i][name] = None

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
        rules.flow.supers[cls.name] = (cls.super_name, cls.interfaces)
        short += len(cls.name.rsplit(".", 1)[-1]) <= 2
        inventory["own"] += 1
        constants, annotated = dex.constants(cls), dex.annotated(cls)
        pairs += [(f'{n}="{v}"', cls.name) for n, v in constants if v]
        found = class_routes(dex, cls, annotated, inventory)
        here = {number[v] for v in [v for _n, v in constants] + found if v in number}
        bridged = {ref for ref, marks in annotated.methods.items() if any(kind == _BRIDGE for kind, _ in marks)}
        if bridged:
            rules.bridges[cls.name] = sorted({name for name, _desc in bridged})
        for m in dex.methods(cls, _wanted, budget, rules.flow, bridged):
            rules.method(m)
            here.update(i for i in m.strings if i in interesting)
            if len(pairs) < 100_000:
                pairs += [(f'{n}="{v}"', cls.name) for n, v in m.pairs if v and len(n) < 80]
        based = any(i in useful and ("://" in dex.strings[i] or strings.is_path(dex.strings[i])) or shaped.get(i) == 2 for i in here)
        for i in here:
            if shaped.get(i) != 1 or based:    # a/b alone is weak: it counts next to an address or a clear path
                note(i, cls.name)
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
    for i in shaped:                           # shape alone says nothing about library strings: only what own code holds
        for where in places.get(i, ()):
            strings.path(dex.strings[i], where)
    for i in other:
        for where in places.get(i, ()):
            strings.other(dex.strings[i], where)
    for i, signals in secret_at.items():
        for where in places.get(i, ()):
            for signal in signals:
                strings.hit(signal, where)
    strings.secrets(list(dict.fromkeys(pairs)))


