"""Parts shared by the Android and iOS scanners: rule texts, findings, strings, secrets, endpoints."""
from __future__ import annotations

import re
from collections import Counter
from urllib.parse import quote, urlsplit

from ...analyzers.js_endpoints import extract_endpoints
from ...analyzers.secrets import scan_secrets
from ...security.redaction import redact
from ..model import SEVERITIES, Finding

MAX_PER_RULE = 30
SCAN_CHUNK = 1_500_000
MAX_SCAN_CHARS = 40_000_000
MAX_LIST = 3000


def _masvs(*names) -> tuple:
    return tuple(f"https://mas.owasp.org/MASVS/controls/{n}/" for n in names)


# id -> (title, default severity, CWE, MASVS controls, remediation)
RULES = {
    "mobile.webview.file-url-access": (
        "WebView lets file:// pages read other files or origins", "medium", "CWE-200", ("MASVS-PLATFORM-2",),
        "Keep setAllowFileAccessFromFileURLs and setAllowUniversalAccessFromFileURLs false; serve local content "
        "with WebViewAssetLoader."),
    "mobile.webview.js-bridge": (
        "JavaScript bridge on a WebView that runs scripts", "low", "CWE-749", ("MASVS-PLATFORM-2",),
        "Expose no bridge to pages you do not control; prefer WebMessageListener with an origin allowlist."),
    "mobile.webview.intent-url": (
        "WebView loads an address taken from an Intent", "low", "CWE-939", ("MASVS-PLATFORM-1", "MASVS-PLATFORM-2"),
        "Parse the address and compare scheme and host with an exact allowlist before loading it."),
    "mobile.webview.script-injection": (
        "Text from an Intent becomes script or HTML in a WebView", "low", "CWE-79", ("MASVS-PLATFORM-2",),
        "Pass data as JSON through a WebMessage; never build script or HTML from a value another app controls."),
    "mobile.webview.debugging": (
        "WebView debugging is switched on", "low", "CWE-489", ("MASVS-RESILIENCE-4",),
        "Call setWebContentsDebuggingEnabled(true) only in debuggable builds."),
    "mobile.webview.mixed-content": (
        "WebView allows mixed content", "low", "CWE-319", ("MASVS-NETWORK-1",), "Use MIXED_CONTENT_NEVER_ALLOW."),
    "mobile.tls.ssl-error-proceed": (
        "WebView continues after a certificate error", "medium", "CWE-295", ("MASVS-NETWORK-1",),
        "Call handler.cancel() in onReceivedSslError."),
    "mobile.tls.trust-manager": (
        "TrustManager accepts every certificate", "medium", "CWE-295", ("MASVS-NETWORK-1",),
        "Remove the custom TrustManager; use the platform default and a network security config."),
    "mobile.tls.hostname-verifier": (
        "HostnameVerifier accepts every host name", "medium", "CWE-297", ("MASVS-NETWORK-1",),
        "Use the default verifier (HttpsURLConnection or OkHttp)."),
    "mobile.storage.world-readable": (
        "File or preferences opened as world readable or writable", "low", "CWE-732", ("MASVS-STORAGE-2",),
        "Use MODE_PRIVATE and share data through a permission-guarded ContentProvider."),
    "mobile.storage.fileprovider-paths": (
        "FileProvider shares a very wide path", "low", "CWE-22", ("MASVS-PLATFORM-1",),
        "List only the directory that has to be shared; never use root-path or path=\".\"."),
    "mobile.storage.path-traversal": (
        "File name from another party is joined to a directory", "low", "CWE-22", ("MASVS-STORAGE-2", "MASVS-PLATFORM-1"),
        "Keep only the last name (File.getName()), or compare getCanonicalPath() with the directory before opening."),
    "mobile.storage.backup-secret": (
        "Preference that looks like a credential is part of the backup", "low", "CWE-530", ("MASVS-STORAGE-2",),
        "Exclude the file in fullBackupContent and dataExtractionRules, or keep the value in the Android Keystore."),
    "mobile.applink.not-verified": (
        "App Link is not confirmed by the given assetlinks.json", "low", "CWE-939", ("MASVS-PLATFORM-1",),
        "Publish assetlinks.json with this package and the SHA-256 digest of the certificate the store signs with."),
    "mobile.storage.log-secret": (
        "Value that looks like a credential is written to the log", "low", "CWE-532", ("MASVS-STORAGE-2",),
        "Do not log credentials; strip debug logging from release builds."),
    "mobile.sql.concatenation": (
        "SQL text is assembled by string concatenation", "low", "CWE-89", ("MASVS-CODE-4",),
        "Use ? placeholders with selectionArgs."),
    "mobile.crypto.weak-cipher": (
        "Weak cipher or ECB mode", "low", "CWE-327", ("MASVS-CRYPTO-1",), "Use AES/GCM/NoPadding with a fresh nonce."),
    "mobile.crypto.fixed-key": (
        "Encryption key is fixed in the code", "medium", "CWE-321", ("MASVS-CRYPTO-2",),
        "Create keys in the Android Keystore."),
    "mobile.crypto.fixed-iv": (
        "Initialisation vector is fixed in the code", "low", "CWE-329", ("MASVS-CRYPTO-1",),
        "Use a random IV for every encryption."),
    "mobile.code.exec": (
        "Command line is assembled at run time", "low", "CWE-78", ("MASVS-CODE-4",),
        "Avoid Runtime.exec; pass fixed arguments as an array."),
    "mobile.code.dynamic-loading": (
        "Code is loaded from a file another party can write", "medium", "CWE-94", ("MASVS-CODE-4",),
        "Load code only from the app's own directory, after checking a signature."),
    "mobile.intent.result-echo": (
        "Intent of the caller is handed back with setResult", "low", "CWE-926", ("MASVS-PLATFORM-1",),
        "Return a new Intent: the caller's own one can carry URI grant flags for a provider of this app."),
    "mobile.intent.redirection": (
        "Intent received in an extra is started by the app", "low", "CWE-926", ("MASVS-PLATFORM-1",),
        "Do not start Intents supplied by callers, or check the resolved component against an allowlist."),
    "mobile.intent.pending-mutable": (
        "Mutable PendingIntent around an implicit Intent", "low", "CWE-927", ("MASVS-PLATFORM-1",),
        "Use FLAG_IMMUTABLE and an explicit component."),
    "mobile.intent.implicit-broadcast": (
        "Implicit broadcast carries extras", "low", "CWE-927", ("MASVS-PLATFORM-1",),
        "Set the package, or require a signature permission from receivers."),
    "mobile.secret": (
        "Credential in the app package", "high", "CWE-798", ("MASVS-AUTH-1",),
        "Revoke the value and keep it on the server; anything in the package is public."),
    "mobile.secret.publishable": (
        "Client key in the app package (publishable by design)", "info", "CWE-798", ("MASVS-AUTH-1",),
        "Restrict the key to this app and the APIs it needs."),
    "mobile.secret.keystore": (
        "Key store or private key file in the app package", "low", "CWE-321", ("MASVS-CRYPTO-2",),
        "Do not ship private keys; certificates for pinning need only the public part."),
    "mobile.cloud.resource": (
        "Cloud storage or backend named in the app", "info", "", ("MASVS-AUTH-1",),
        "Check the access rules of the resource."),
    "mobile.network.cleartext-endpoint": (
        "http:// addresses in an app that permits cleartext traffic", "low", "CWE-319", ("MASVS-NETWORK-1",),
        "Use https:// and forbid cleartext traffic."),
    "mobile.signing.debug-certificate": (
        "Signed with the Android debug certificate", "low", "CWE-489", ("MASVS-RESILIENCE-2",),
        "Sign releases with a private release key."),
    "mobile.signing.v1-only": (
        "Only the v1 (JAR) signature is present", "low", "CWE-347", ("MASVS-RESILIENCE-2",),
        "Sign with v2 and v3 too: Android 5.0 to 8.0 accepts v1-only packages with a prepended DEX (CVE-2017-13156)."),
    "mobile.native.hardening": (
        "Native code lacks compiler hardening", "low", "CWE-693", ("MASVS-CODE-4",),
        "Build with a non-executable stack, PIE, full RELRO and stack protector."),
    "mobile.ios.insecure-api": (
        "Binary refers to an insecure API", "low", "CWE-676", ("MASVS-CODE-4",),
        "Replace the API; the evidence names it."),
}
# Signals of raven.analyzers.mobile_manifest: first matching prefix -> (CWE, MASVS control)
_SIGNALS = (
    ("android.debuggable", "CWE-489", "MASVS-RESILIENCE-4"), ("android.test-only", "CWE-489", "MASVS-RESILIENCE-4"),
    ("android.allow-backup", "CWE-530", "MASVS-STORAGE-2"), ("android.cleartext", "CWE-319", "MASVS-NETWORK-1"),
    ("android.exported", "CWE-926", "MASVS-PLATFORM-1"), ("android.provider", "CWE-926", "MASVS-PLATFORM-1"),
    ("android.custom-permission", "CWE-732", "MASVS-PLATFORM-1"), ("android.custom-scheme", "CWE-939", "MASVS-PLATFORM-1"),
    ("android.web-link", "CWE-939", "MASVS-PLATFORM-1"), ("android.low-target", "CWE-1104", "MASVS-CODE-1"),
    ("android.meta-data-key", "CWE-798", "MASVS-AUTH-1"), ("nsc.cleartext", "CWE-319", "MASVS-NETWORK-1"),
    ("nsc.", "CWE-295", "MASVS-NETWORK-1"), ("ios.ats", "CWE-319", "MASVS-NETWORK-1"),
    ("ios.url-schemes", "CWE-939", "MASVS-PLATFORM-1"), ("ios.file-sharing", "CWE-200", "MASVS-STORAGE-2"),
    ("ios.get-task-allow", "CWE-489", "MASVS-RESILIENCE-4"), ("ios.", "", "MASVS-PLATFORM-1"),
)
# Facts every app has some of. They are in ``components`` and the test plan; a code lead or a weak guard makes the finding.
_INVENTORY_ONLY = frozenset({"android.exported-activity", "android.exported-activity-alias", "android.exported-receiver",
                             "android.exported-service", "android.allow-backup"})
PUBLISHABLE = frozenset({"google-api-key", "stripe-publishable-key", "twilio-account-sid"})


class Report:
    """Collects findings (bounded per rule) and the notes about what was not read."""

    def __init__(self, scheme: str, package: str):
        self.base = f"{scheme}://" + (re.sub(r"[^\w.-]", "_", package, flags=re.ASCII)[:200] or "unknown") + "/"
        self.findings: list = []
        self.counts: Counter = Counter()
        self.seen: set = set()
        self.review: list = []
        self.notes: list = []

    def add(self, rule: str, where: str, evidence: str, *, severity: str = "", confidence: str = "tentative",
            title: str = "", param: str = "", **detail) -> None:
        name, default, cwe, controls, fix = RULES[rule]
        self._add(rule, title or name, severity or default, confidence, where, evidence, param, cwe,
                  _masvs(*controls), fix, detail)

    def _add(self, rule, title, severity, confidence, where, evidence, param, cwe, references, fix, detail):
        key = (rule, where, evidence, param)
        if key in self.seen:
            return
        self.seen.add(key)
        self.counts[rule] += 1
        if self.counts[rule] <= MAX_PER_RULE:
            self.findings.append(Finding(
                check_id=rule, title=title[:200], severity=severity, confidence=confidence,
                url=self.base + quote(where[:400], safe="/$.-_"), evidence=evidence, param=param[:200],
                remediation=fix, cwe=cwe, references=references, detail=detail))

    def signals(self, signals, library=lambda name: False, launchers=frozenset()) -> None:
        """Signals of the repo's manifest analyzer. Informational ones only go to the review list, and so does the launcher
        activity, which every app has to export."""
        for s in signals:
            kind = s.kind.removeprefix("mobile_manifest.")
            severity = s.severity
            if (kind == "android.deeplink-activity" or s.detail.get("reason") == "google-api-key"
                    or library(s.detail.get("component", "")) or kind == "android.exported-activity" and s.detail.get("component") in launchers):
                severity = "info"
            if severity == "info" or kind in _INVENTORY_ONLY:
                self.to_review(kind, redact(s.evidence), s.location, s.title)
                continue
            cwe, control = next(((c, m) for p, c, m in _SIGNALS if kind.startswith(p)), ("", "MASVS-CODE-4"))
            self._add("mobile." + kind, s.title, "medium" if severity == "high" else severity,
                      "firm" if s.confidence >= 0.8 else "tentative",
                      s.detail.get("component") or s.location or "manifest", s.evidence or s.title, s.location, cwe,
                      _masvs(control) + tuple(s.references), "", dict(s.detail))

    def to_review(self, kind: str, evidence: str, location: str, title: str = "") -> None:
        """A line for the operator's eye that is no finding."""
        if len(self.review) < 400:
            self.review.append({"kind": kind, "title": title or RULES[kind][0], "evidence": evidence, "location": location})

    def finish(self) -> None:
        for rule, n in sorted(self.counts.items()):
            if n > MAX_PER_RULE:
                self.notes.append(f"{rule}: {n} places, only the first {MAX_PER_RULE} are listed")
        self.findings.sort(key=lambda f: f.rank)


# ── strings: endpoints, cloud resources, secrets ─────────────────────────────

# Rust and Go strings carry no terminator: addresses, build paths and words run into each other
_JOIN = re.compile(r"(?<=[^/?&=#])(?=https?://)")
_GLUE = re.compile(r"/(?:home|Users|root|rustc|builds?)/[\w.-]+/")
_GLUED_HOST = re.compile(r"(\w+://[\w.-]+?\.(?:com|net|org|io|dev|app|eu|co|ai|cloud))(?:[a-z]{6,}|[A-Z]\w*)(?=[/?#:]|$)")
_URL = re.compile(r"(?:https?|wss?)://(?:[^\s/?#@\"'<>]{1,200}@)?[A-Za-z0-9][A-Za-z0-9.-]{1,253}(?::\d{1,5})?(?:[/?#][\w.~:/?#\[\]@!$&()*+,;=%{}-]{0,600})?",
                  re.ASCII | re.I)
_PATH = re.compile(r"/?(?:api|rest|graphql|oauth2?|v\d{1,2}|users?|accounts?|auth|admin|internal|private|payments?|"
                   r"orders?|wallet|mobile)(?:/(?:\{[\w.-]{1,60}\}|[\w.~-]{1,80})){1,15}/?(?:\?[\w=&{}%.-]{0,200})?\Z", re.ASCII)
# An API path by its structure: lower-case segments and placeholders, as opposed to files, media types and dates.
_SEGMENT = re.compile(r"(?:\{[\w.-]{1,60}\}|%(?:\d\$)?[sd]|:[a-z]\w{1,40}|[a-z0-9][\w.~-]{0,79})\Z", re.ASCII)
_HOLE = re.compile(r"[{%:]")
_FILES = re.compile(r"/(?:system(?:_ext)?|proc|sys|dev|sdcard|mnt|etc|vendor|product|apex|s?bin|usr|var|tmp|opt|private/var|lib(?:64)?|root|"
                    r"cache|data/(?:data|local|app|misc|user|system|anr|media)|storage/(?:emulated|sdcard|self)|odm|oem|acct)(?:/|$)")
_NOT_API = frozenset(
    "application audio font image images message model multipart text video assets asset res raw drawable layout packages package lib libs "
    "src build main test tests kotlin kotlinx androidx android java javax com org net io dalvik okhttp http https meta-inf system proc dev "
    "data sdcard storage etc usr var tmp fonts icons webkit europe america asia africa".split())
_NOT_FILE = re.compile(r"\.(?:png|jpe?g|gif|webp|svg|ttf|otf|woff2?|so|dex|jar|aar|apk|dart|kt|java|jsx?|tsx?|css|html?|xml|mp[34]|ogg|wav|proto|"
                       r"properties|txt|version|pem|crt|der|bin|dat|db|riv|glsl|frag|vert|kotlin_\w+|c|cc|cpp|h|rs|go|py|md)\Z", re.I)


def route_strength(text: str) -> int:
    """How much ``text`` looks like an API path: 0 no, 1 only ``a/b``, 2 a leading slash, a placeholder or a version."""
    if len(text) > 300 or _FILES.match(text):
        return 0
    path, _, query = text.partition("?")
    if query and not re.match(r"[\w=&{}%.:$-]*\Z", query, re.ASCII):
        return 0
    rooted = path.startswith("/")
    parts = path.strip("/").split("/")
    if not 2 <= len(parts) <= 16 or not all(map(_SEGMENT.match, parts)) or _NOT_FILE.search(parts[-1]):
        return 0
    words = [p for p in parts if not _HOLE.match(p)]
    if not any(re.search(r"[a-z]{3}", w) for w in words) or all(re.match(r"[dmyhs]{1,4}\Z", w) for w in words):
        return 0
    if not rooted and (parts[0] in _NOT_API or _HOLE.match(parts[0]) or len(parts) == 2 and re.match(r"[\d.]+\Z", parts[1])):
        return 0
    if rooted or len(words) < len(parts) or any(re.match(r"v\d{1,2}\Z", w) for w in words):
        return 2
    return 1


_SCHEME = re.compile(r"([a-z][a-z0-9+.-]{2,40})://[\w.~:/?#@!$&()*+,;=%{}-]{0,400}\Z", re.ASCII)
_COMMON_SCHEMES = frozenset("http https ws wss file market android-app android.resource about data jar chrome res asset ftp rtsp rtmp jdbc "
                            "geo drawable mms udp tcp tls ssl unix package".split())
_GRAPHQL = re.compile(r"\s*(query|mutation|subscription)\b\s*(\w{0,120})\s*(?:\((?:[^()]|\([^()]*\)){0,4000}\))?\s*(?:@[\w(): ,$]{1,200})?\{\s*(?:\w|\.\.\.)")
_NOISE = re.compile(
    r"(?:^|\.)(?:schemas\.[\w.]+|w3\.org|xmlpull\.org|xml\.org|apache\.org|ns\.adobe\.com|java\.sun\.com|example\.(?:com|org|net)|"
    r"developer\.android\.com|developer\.apple\.com|apple\.com\.dtds|developers\.google\.com|issuetracker\.google\.com|"
    r"goo\.gle|goo\.gl|github\.com|github\.io|youtrack\.jetbrains\.com|kotlinlang\.org|mozilla\.org|slf4j\.org|"
    r"openjdk\.java\.net|oracle\.com|json-schema\.org|opensource\.org|creativecommons\.org|ietf\.org|cs\.android\.com|"
    r"javax\.xml\.[\w.]+|dashif\.org|aomedia\.org|gnu\.org|fsf\.org|eclipse\.org|android\.googlesource\.com|domain\.com|default\.url|"
    r"play\.google\.com|flutter\.dev|dart\.dev|reactjs\.org|react\.dev|reactnative\.dev|docs\.[\w.-]+|fb\.me|bit\.ly)$|^(?:cloud|firebase|console\.firebase)\.google\.com$", re.I)
_ERROR_CODE = re.compile(r"(?:auth|storage|functions)/(?=[a-z-]*(?:invalid|not-|-not|failed|unsupported|too-many|already|mismatch|missing|expired|disabled))[a-z-]+\Z")          # Firebase error names, not addresses
_CLOUD = tuple((kind, re.compile(rx, re.I | re.ASCII)) for kind, rx in (
    ("firebase-database", r"(?<![\w.-])[a-z0-9-]{3,63}\.(?:firebaseio\.com|[a-z0-9-]{4,30}\.firebasedatabase\.app)"),
    ("firebase-storage", r"firebasestorage\.googleapis\.com/v0/b/[\w.-]{3,100}|(?<![\w.-])[a-z0-9-]{3,63}\.(?:appspot\.com|firebasestorage\.app)"),
    ("firebase-functions", r"(?<![\w.-])[a-z0-9-]{5,80}\.cloudfunctions\.net"),
    ("s3", r"(?<![\w.-])[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\.s3(?:[.-][a-z0-9-]{4,30})?\.amazonaws\.com|(?<![\w.-])s3(?:[.-][a-z0-9-]{4,30})?\.amazonaws\.com/[a-z0-9][\w.-]{2,62}"),
    ("gcs", r"(?<![\w.-])storage\.(?:googleapis|cloud\.google)\.com/[a-z0-9][\w.-]{2,62}|(?<![\w.-])[a-z0-9][\w-]{2,62}\.storage\.googleapis\.com"),
    ("azure-storage", r"(?<![\w.-])[a-z0-9]{3,24}\.(?:blob|file|table|queue)\.core\.windows\.net"),
    ("aws-api-gateway", r"(?<![\w.-])[a-z0-9]{6,20}\.execute-api\.[a-z0-9-]{6,30}\.amazonaws\.com"),
    ("cognito-pool", r"(?<![\w-])(?:us|eu|ap|sa|ca|me|af|il)-[a-z]{4,12}-\d:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
    ("digitalocean-spaces", r"(?<![\w.-])[a-z0-9][\w-]{2,62}\.[a-z0-9]{4}\.digitaloceanspaces\.com"),
))
_CLOUD_HINT = re.compile(r"fire|appspot|amazonaws|googleapis|cloud|windows\.net|digitalocean|-\d:", re.I)


class Strings:
    """Endpoint, cloud-resource and secret collector over everything readable in the package."""

    def __init__(self, report: Report, scope=None):
        self.report, self.scope = report, scope
        self.endpoints: dict = {}
        self.paths: dict = {}
        self.cloud: dict = {}
        self.others: dict = {"content_uris": {}, "app_links": {}, "graphql": {}}
        self._secrets: dict = {}
        self._left = MAX_SCAN_CHARS

    def looks_useful(self, text: str) -> bool:
        return "://" in text and _URL.search(text) is not None or self.is_path(text) or _CLOUD_HINT.search(text) is not None

    @staticmethod
    def is_path(text: str) -> bool:
        """A path that starts with a word APIs use (api, v1, users ...)."""
        return "/" in text and _PATH.match(text) is not None

    def path(self, text: str, where: str) -> None:
        if not _ERROR_CODE.match(text):
            _note(self.paths, text, where)

    def app_text(self, text: str, where: str) -> None:
        """A string of a container that holds the app's own code (Flutter, React Native): paths by shape, own schemes, GraphQL."""
        if "/" in text and route_strength(text) == 2:
            self.path(text, where)
        else:
            self.other(text, where)

    @staticmethod
    def other_kind(text: str) -> str:
        """``content_uris``, ``app_links`` (own schemes and intent: URIs), ``graphql`` or nothing."""
        if "://" in text or text.startswith("intent:"):
            m = _SCHEME.match(text)
            if m and m[1] not in _COMMON_SCHEMES:
                return "content_uris" if m[1] == "content" else "app_links"
            return "app_links" if text.startswith("intent:") and "#Intent;" in text and len(text) < 2000 else ""
        return "graphql" if "{" in text and text.rstrip().endswith("}") and _GRAPHQL.match(text) else ""

    def other(self, text: str, where: str) -> None:
        kind = self.other_kind(text)
        if kind:
            _note(self.others[kind], text[:4000], where)

    def text(self, text: str, where: str = "", paths: bool = True) -> None:
        """URLs and cloud names in one string. ``where`` is the class or file it came from."""
        if "://" in text:
            native = where.startswith("lib/")
            for part in _JOIN.split(text[:200_000]) if native else (text[:200_000],):
                for m in _URL.finditer(part):
                    url = m.group()
                    cut = _GLUE.search(url, 8) if native else None
                    self.url((_GLUED_HOST.sub(r"\1", url[:cut.start()] if cut else url) if native else url).rstrip(".,;:)]"), where)
        elif paths and _PATH.match(text) and not _ERROR_CODE.match(text):
            _note(self.paths, text, where)
        if _CLOUD_HINT.search(text[:200_000]):
            for kind, rx in _CLOUD:
                for m in rx.finditer(text[:200_000]):
                    _note(self.cloud, (kind, m.group().lower()), where)

    def url(self, url: str, where: str) -> None:
        try:
            host = (urlsplit(url).hostname or "").lower()
        except ValueError:
            return
        if "." in host and not _NOISE.search(host):
            _note(self.endpoints, redact(re.sub(r"//[^/@]*@", "//", url, count=1)), where)

    def javascript(self, text: str, where: str) -> None:
        """Endpoints of a script, through the repo's JavaScript analyzer."""
        for at in range(0, min(len(text), 12 * SCAN_CHUNK), SCAN_CHUNK):
            for e in extract_endpoints(text[at:at + SCAN_CHUNK], source=where):
                target = e.resolved_url or e.url_or_path
                if "://" in target:
                    self.url(target, where)
                elif e.confidence >= 0.5:
                    _note(self.paths, f"{e.method} {target}".strip(), where)
        self.secrets([(text[at:at + SCAN_CHUNK], where) for at in range(0, len(text), SCAN_CHUNK)])
        for m in _CLOUD_HINT.finditer(text):
            self.text(text[max(0, m.start() - 100):m.end() + 100].replace("://", " "), where, paths=False)
            if len(self.cloud) > 200:
                break

    def secrets(self, lines: list) -> list:
        """Scan ``(text, where)`` rows with the repo's secret rules. Returns ``(row index, signal)``."""
        hits, rows, size, first = [], [], 0, 0
        for i, (text, _where) in enumerate(lines + [("", "")]):
            if rows and (size + len(text) > SCAN_CHUNK or i == len(lines)):
                for s in scan_secrets("\n".join(rows)):
                    hits.append((first + s.detail["line"] - 1, s))
                rows, size, first = [], 0, i
            if self._left <= 0:
                note = "secret scan stopped at the size limit"
                if note not in self.report.notes:
                    self.report.notes.append(note)
                break
            line = text[:SCAN_CHUNK].replace("\n", "\r")     # one row per line maps hits back to their row
            rows.append(line)
            size += len(line) + 1
            self._left -= len(line) + 1
        for index, s in hits:
            self.hit(s, lines[index][1])
        return hits

    def hit(self, signal, where: str) -> None:
        if signal.detail["rule"] == "firebase-database-url":
            return                     # listed with the cloud resources
        row = self._secrets.setdefault(signal.detail["fingerprint"], (signal, {}))
        if where and len(row[1]) < 5:
            row[1][where] = None

    def _in_scope(self, host: str):
        return self.scope.allows_host(host) if self.scope else None

    def url_in_scope(self, url: str):
        try:
            return self._in_scope((urlsplit(url).hostname or "").lower())
        except ValueError:
            return False

    def finish(self) -> dict:
        """Emit the secret and cloud findings and return the inventory part."""
        for fingerprint, (s, places) in self._secrets.items():
            rule, severity = s.detail["rule"], s.severity
            firm = s.confidence >= 0.8
            if not firm and severity != "info":      # shape alone is weak evidence
                severity = SEVERITIES[SEVERITIES.index(severity) - 1]
            public = rule in PUBLISHABLE
            self.report.add("mobile.secret.publishable" if public else "mobile.secret", next(iter(places), "strings"),
                            s.evidence, severity="info" if public else severity, confidence="firm" if firm else "tentative",
                            title=s.title.replace(" observed", "") + " in the app package", param=f"{rule}:{fingerprint}",
                            locations=list(places), pattern=rule, fingerprint=fingerprint)
        for (kind, name), places in sorted(self.cloud.items())[:200]:
            self.report.add("mobile.cloud.resource", next(iter(places), "strings"), f"{kind}: {name}", param=name,
                            confidence="firm", title=f"{kind} resource named in the app", locations=list(places))
        endpoints = []
        for url, places in sorted(self.endpoints.items())[:MAX_LIST]:
            host = (urlsplit(url).hostname or "").lower()
            endpoints.append({"url": url, "host": host, "where": list(places), "in_scope": self._in_scope(host)})
        endpoints.sort(key=lambda e: not e["in_scope"])
        if len(self.endpoints) > MAX_LIST or len(self.paths) > MAX_LIST:
            self.report.notes.append(f"endpoint list cut at {MAX_LIST} entries")
        return {"endpoints": endpoints, "hosts": dict(Counter(e["host"] for e in endpoints).most_common(500)),
                "paths": [{"path": p, "where": list(w)} for p, w in sorted(self.paths.items())[:MAX_LIST]],
                "cloud": [{"kind": k, "name": n} for k, n in sorted(self.cloud)[:200]],
                "graphql": [{"type": m[1], "name": m[2], "text": redact(t), "where": list(w)}
                            for t, w in sorted(self.others["graphql"].items())[:500] if (m := _GRAPHQL.match(t))],
                **{kind: [{"uri": redact(t), "where": list(w)} for t, w in sorted(self.others[kind].items())[:500]]
                   for kind in ("content_uris", "app_links")}}


def _note(table: dict, key, where: str) -> None:
    if key not in table and len(table) >= 20_000:
        return
    places = table.setdefault(key, {})
    if where and len(places) < 5:
        places[where] = None


def hardening(report: Report, where: str, missing: list, severity: str) -> None:
    report.add("mobile.native.hardening", where, "missing: " + ", ".join(missing), severity=severity, confidence="firm")
