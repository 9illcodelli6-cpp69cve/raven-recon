"""iOS packages (IPA): property lists, entitlements, the main executable and bundled files."""
from __future__ import annotations

import plistlib
import re
import struct
from xml.parsers.expat import ExpatError

from ...analyzers import mobile_manifest as mm
from . import routes
from .archive import Archive, PackageError
from .common import Report, Strings, hardening
from .native import HERMES_MAGIC, hermes_strings, macho_info

_APIS = (                              # text in the binary -> severity, what it means
    ("setAllowsAnyHTTPSCertificate:forHost:", "medium", "private API that accepts any certificate"),
    ("allowUniversalAccessFromFileURLs", "low", "WebView setting that lets file:// pages read any origin"),
    ("allowFileAccessFromFileURLs", "low", "WebView setting that lets file:// pages read other files"),
    ("kSecAttrAccessibleAlways", "low", "keychain items readable while the device is locked"),
    ("kSecAttrAccessibleAlwaysThisDeviceOnly", "low", "keychain items readable while the device is locked"),
    ("UIWebView", "info", "deprecated WebView without process isolation"),
)
_PROTECTIONS = (
    ("pinning", re.compile(rb"TrustKit|kTSKPinnedDomains|AFSSLPinningMode|ServerTrustManager|PinnedCertificatesTrustEvaluator")),
    ("jailbreak_detection", re.compile(rb"/Applications/Cydia\.app|cydia://|/private/var/lib/apt|DTTJailbreakDetection|/usr/sbin/frida-server")),
)
_TEXT = re.compile(r"\.(?:json|plist|xml|strings|txt|env|conf|config|ya?ml|pem|html?)$", re.I)
_KEYSTORE = re.compile(r"\.(?:p12|pfx|key)$", re.I)


def _tree(value, left, depth=0):
    """Plain, bounded copy: a small binary plist can describe an exponentially large tree."""
    left[0] -= 1
    if left[0] < 0 or depth > 24:
        raise ValueError("property list is too large or too deep")
    if isinstance(value, dict):
        return {str(k)[:1000]: _tree(v, left, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_tree(v, left, depth + 1) for v in value]
    if isinstance(value, (bytes, bytearray)):
        return f"<{len(value)} bytes>"
    return value if isinstance(value, (str, int, float, bool)) or value is None else str(value)


def read_plist(data: bytes) -> dict:
    """XML or binary property list as plain data. Raises ``ValueError`` for anything unreadable."""
    try:
        value = _tree(plistlib.loads(data), [100_000])
    except (ValueError, TypeError, KeyError, IndexError, AttributeError, OverflowError, RecursionError, MemoryError,
            struct.error, ExpatError, plistlib.InvalidFileException) as exc:
        raise ValueError(f"unreadable property list: {type(exc).__name__}") from None
    if not isinstance(value, dict):
        raise ValueError("the property list is not a dictionary")
    return value


def profile(data: bytes) -> dict:
    """The property list inside ``embedded.mobileprovision`` (a signed CMS container)."""
    start, end = data.find(b"<?xml"), data.find(b"</plist>")
    return read_plist(data[start:end + 8]) if 0 <= start < end else {}


def _flat(value, prefix=""):
    """``key="text"`` rows of a property list, so key names give the secret rules their context."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _flat(v, k)
    elif isinstance(value, list):
        for v in value:
            yield from _flat(v, prefix)
    elif isinstance(value, str) and value:
        yield f'{prefix}="{value}"'


def scan_ios(archive: Archive, scope=None) -> tuple:
    """``(inventory, findings)`` of an IPA."""
    plists = archive.names(r"^Payload/[^/]+\.app/Info\.plist$")
    if not plists:
        raise PackageError("no Payload/<name>.app/Info.plist in the archive")
    root = plists[0][:-len("Info.plist")]
    notes = []
    try:
        info = read_plist(archive.read(plists[0], 8 << 20))
    except ValueError as exc:
        info, notes = {}, [f"Info.plist: {exc}"]
    bundle = str(info.get("CFBundleIdentifier", ""))
    report = Report("ipa", bundle)
    report.notes += notes
    strings = Strings(report, scope)

    name = str(info.get("CFBundleExecutable") or root.split("/")[1][:-4])
    binary = archive.get(root + name, 256 << 20)
    macho = macho_info(binary)
    if binary and not macho:
        report.notes.append("the main executable is not a readable Mach-O file")
    entitlements, provisioning = {}, {}
    try:
        provisioning = profile(archive.get(root + "embedded.mobileprovision", 4 << 20))
        entitlements = read_plist(macho["entitlements"]) if macho.get("entitlements") else provisioning.get("Entitlements") or {}
    except ValueError as exc:
        report.notes.append(f"entitlements: {exc}")
    if not isinstance(entitlements, dict):
        entitlements = {}

    report.signals(mm.analyze_info_plist(info, entitlements) + mm.analyze_entitlements(entitlements))
    for row in _flat(info):
        strings.text(row, "Info.plist", paths=False)
    strings.secrets([(row, "Info.plist") for row in _flat(info)])

    protections: dict = {}
    if macho:
        if macho["encrypted"]:
            report.notes.append("the executable is App Store encrypted: its strings and API names are not visible; "
                                "use a decrypted copy from your own device")
        missing = [label for label, bad in (("PIE", not macho["pie"]), ("non-executable stack", macho["executable_stack"])) if bad]
        if missing and macho["type"] == 2:
            hardening(report, name, missing, "low")
        soft = [label for label, bad in (("stack protector", not macho["canary"]), ("ARC", not macho["arc"])) if bad]
        if soft and not macho["encrypted"]:
            hardening(report, name, soft, "info")
        for text in macho["strings"]:
            if strings.looks_useful(text):
                strings.text(text, name)
            else:
                strings.app_text(text, name)
        strings.secrets([(s, name) for s in macho["strings"]])
        for text, severity, meaning in _APIS:
            if re.search(rb"(?<![A-Za-z])" + re.escape(text.encode()) + rb"(?![A-Za-z])", binary):
                report.add("mobile.ios.insecure-api", name, f"{text}: {meaning}", severity=severity, param=text)
    for kind, rx in _PROTECTIONS:
        hits = sorted({m.decode() for m in rx.findall(binary)})
        if hits:
            protections[kind] = hits

    scripts, left = [], 300
    for entry in archive.names("^" + re.escape(root)):
        short = entry[len(root):]
        if _KEYSTORE.search(short):
            report.add("mobile.secret.keystore", short, f"file {short}", param=short)
        script = short.endswith((".js", ".jsbundle"))
        if left <= 0 or short == "Info.plist" or not (script or _TEXT.search(short)) or "_CodeSignature/" in short:
            continue
        left -= 1
        data = archive.get(entry, 48 << 20 if script else 4 << 20)
        if data[:8] == HERMES_MAGIC:
            version, found = hermes_strings(data)
            scripts.append({"file": short, "type": f"Hermes bytecode {version}", "strings": len(found)})
            rows = found
            for s in found:
                strings.app_text(s, short)
        elif script:
            scripts.append({"file": short, "type": "JavaScript", "bytes": len(data)})
            strings.javascript(data.decode("utf-8", "replace"), short)
            continue
        elif data[:6] == b"bplist" or short.endswith((".plist", ".strings")):
            try:
                rows = list(_flat(read_plist(data)))
            except ValueError:
                rows = data.decode("utf-8", "replace").splitlines()
        else:
            rows = data.decode("utf-8", "replace").splitlines()
        for row in rows:
            strings.text(row, short, paths=False)
        strings.secrets([(row, short) for row in rows])
    found = strings.finish()
    seeds, left_out = routes.seeds([], found["endpoints"])
    report.notes += archive.skipped[:20]
    report.finish()

    names = archive.names("^" + re.escape(root))
    frameworks = sorted({m[1] for n in names if (m := re.search(r"/Frameworks/([^/]+)\.(?:framework|dylib)(?:/|$)", n))})
    kinds = [label for label, hit in (
        ("Flutter", "Flutter" in frameworks), ("React Native", any(n.endswith("main.jsbundle") for n in names)),
        ("Cordova", any(n.endswith("www/cordova.js") for n in names)), ("Unity", "UnityFramework" in frameworks),
        ("Xamarin / .NET", any(n.endswith(".dll") for n in names))) if hit]
    ats = info.get("NSAppTransportSecurity")
    data = {
        "platform": "ios", "package": bundle, "version_name": str(info.get("CFBundleShortVersionString", "")),
        "version_code": str(info.get("CFBundleVersion", "")), "sdk": {"min": info.get("MinimumOSVersion")},
        "permissions": sorted(k for k in info if k.endswith("UsageDescription")), "ats": ats if isinstance(ats, dict) else {},
        "deep_links": [{**{k: row[k] for k in ("pattern", "kind", "component", "browsable", "exported", "permission")},
                        "verify_requested": row["verified"], "verified": None}
                       for row in mm.deep_link_inventory(ios_plist=info, entitlements=entitlements)],
        "entitlements": entitlements,
        "signing": {"profile": str(provisioning.get("Name", "")), "team": str(provisioning.get("TeamName", "")),
                    "ad_hoc_devices": len(provisioning.get("ProvisionedDevices") or ()),
                    "enterprise": bool(provisioning.get("ProvisionsAllDevices"))},
        "binary": {k: v for k, v in macho.items() if k not in ("strings", "entitlements")},
        **found, "seeds": seeds, "seeds_left_out": [{"route": r, "why": w} for r, w in left_out], "libraries": frameworks, "frameworks": kinds, "scripts": scripts, "protections": protections,
        "review": report.review, "notes": list(dict.fromkeys(report.notes)),
    }
    return data, report.findings
