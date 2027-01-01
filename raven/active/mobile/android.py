"""Android packages: manifest, resources, native libraries and bundled scripts, and the order everything is read in."""
from __future__ import annotations

import re
from datetime import date

from ...analyzers import mobile_manifest as mm
from .archive import Archive, PackageError, signatures
from .axml import AxmlError, Resources, decode_proto_xml, decode_xml
from . import plan, policy, routes
from .code import CodeRules, is_library, scan_dex
from .common import MAX_LIST, Report, Strings, hardening
from .dex import MAX_CODE_UNITS, DexError
from .native import HERMES_MAGIC, elf_info, hermes_strings, printable
from .plan import link_example         # noqa: F401  (used from here before the plan had its own module)

_PACKERS = {
    "libjiagu": "Qihoo 360 Jiagu", "libDexHelper": "SecNeo", "libSecShell": "Bangcle", "libsecexe": "Bangcle",
    "libshella": "Tencent Legu", "libshell-super": "Tencent Legu", "libexecmain": "Ijiami", "libdexprotector": "DexProtector",
    "libcovault": "AppSealing", "libapp-protect": "generic packer", "libpairipcore": "Google Play automatic protection",
}
_ENGINES = re.compile(r"lib(?:flutter|unity|il2cpp|hermes\w*|jsc|react\w*|c\+\+_shared|crypto|ssl|jsi|fbjni|folly\w*|"
                      r"monosgen\S*|monodroid|sqlcipher|realm\S*|glog|yoga|v8\S*)\.so\Z")
MAX_FILE_TEXT = 24_000_000            # characters of bundled JSON, XML and similar files, per package
_TEXT_FILE = re.compile(r"^(?:assets|res/raw|root|META-INF/services)/.*\.(?:json|xml|properties|txt|ya?ml|env|conf|cfg|ini|html?|plist|pem|config)$", re.I)
_SCRIPT = re.compile(r"^(?:assets|res/raw)/.*\.(?:js|jsbundle|bundle)$", re.I)
_KEYSTORE = re.compile(r"\.(?:p12|pfx|bks|jks|keystore|key)$", re.I)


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
    """Signals of the network security config; returns the parsed file or ``None``."""
    if not manifest.application.network_security_config:
        return None
    try:
        text = _xml_resource(archive, resources, manifest.application.network_security_config)
        config = mm.parse_network_security_config(text) if text else None
    except (AxmlError, mm.MobileConfigError) as exc:
        report.notes.append(f"network security config: {exc}")
        return None
    if config is not None:
        # the date decides whether pins still hold, so this part of the result depends on the day of the scan
        report.signals(mm.analyze_network_security_config(config, now=date.today(), target_sdk=manifest.effective_target_sdk))
    return config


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
                    strings.text(s, f"lib/{m[2]}", paths=m[2] == "libapp.so")
                if m[2] == "libapp.so":                # the compiled Dart code of a Flutter app
                    strings.app_text(s, "lib/libapp.so")
            strings.secrets([(s, f"lib/{m[2]}") for s in runs if len(s) >= 16])
    for label, names in weak.items():
        report.add("mobile.native.hardening", "lib", f"no {label}: " + ", ".join(names[:12]), severity="info", confidence="firm",
                   param=label, libraries=names)
    return rows, abis, {m[2] for _a, _n, m in found if m}


def _files(archives: list, report: Report, strings: Strings, scripts: list) -> None:
    left, chars = 300, MAX_FILE_TEXT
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
                        else:
                            strings.app_text(s, plain)
                    strings.secrets([(s, plain) for s in found])
                elif data:
                    scripts.append({"file": plain, "type": "JavaScript", "bytes": len(data)})
                    strings.javascript(data.decode("utf-8", "replace"), plain)
            elif _TEXT_FILE.match(plain):
                left -= 1
                text = archive.get(name, 4 << 20).decode("utf-8", "replace") if chars > 0 else ""
                chars -= len(text)
                if chars <= 0:
                    note = f"text files were read up to {MAX_FILE_TEXT} characters in total, the rest is not searched"
                    report.notes += [] if note in report.notes else [note]
                rows = [row for row in dict.fromkeys(text.splitlines()) if len(row) > 5]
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


def scan_android(archive: Archive, scope=None, assetlinks: str = "", assetlinks_host: str = "", cert_sha256: str = "") -> tuple:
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

    config = None
    if manifest.package:
        report.signals(mm.analyze_android_manifest(manifest), is_library, {c.name for c in manifest.components if c.is_launcher})
        config = _network_config(main, resources, manifest, report)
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

    net = policy.network(config, manifest)
    inventory = {"compiler": {}, "protections": {}, "libraries": {}, "classes": 0, "own": 0, "short_names": 0, "routes": [], "models": {}}
    if any(r["pins"] for r in net["domains"]):
        inventory["protections"]["pinning"] = {"pin-set in the network security config": None}
    exported = [c for c in manifest.components if c.is_exported and not plan.closed_by_permission(manifest, c)]
    aliased = [c.target_activity for c in exported if c.kind == "activity-alias" and c.target_activity]
    rules = CodeRules(report, [*(c.name for c in exported), *aliased], target,
                      providers=[c.name for c in exported if c.kind == "provider"],
                      grants=[c.name for c in manifest.components_of("provider") if c.grant_uri_permissions or c.grant_uri_patterns])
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
    api = routes.finish(inventory, rules.base_urls, found["endpoints"], strings.url_in_scope)
    seeds, left_out = routes.seeds(api, found["endpoints"])
    backup = {}
    if manifest.package:
        def xml_text(reference):
            try:
                return _xml_resource(main, resources, reference)
            except AxmlError as exc:
                report.notes.append(f"backup rules: {exc}")
                return ""
        backup = policy.backup(xml_text, manifest, report, rules.stored, "AndroidX Security Crypto" in inventory["libraries"])

    clear = [e["url"] for e in found["endpoints"] if e["url"].lower().startswith(("http://", "ws://"))
             and not re.match(r"\w+://(?:10\.0\.2\.2|127\.)", e["url"]) and policy.rules_for(net, e["host"])["cleartext"]]
    if clear:
        report.add("mobile.network.cleartext-endpoint", "manifest", ", ".join(clear[:8]), urls=clear[:100])
    for a in archives:
        report.notes += a.skipped[:20]
    if archive is not main:
        report.notes += archive.skipped[:20]
    links = [{**{k: row[k] for k in ("pattern", "kind", "component", "browsable", "exported", "permission", "host")},
              "verify_requested": row["verified"], "verified": None} for row in mm.deep_link_inventory(android=manifest)[:MAX_LIST]]
    association = policy.app_links(links, manifest.package, signing, assetlinks, assetlinks_host, cert_sha256, report)
    cards, more = plan.test_plan(manifest, links, rules.flow, report.findings, is_library)
    if more:
        report.notes.append(f"test plan: {more} components are not listed")
    report.finish()
    by_link, commands = plan.adb_commands(manifest, links)
    app = manifest.application
    data = {
        "platform": "android", "package": manifest.package, "version_name": manifest.version_name,
        "version_code": manifest.version_code,
        "sdk": {"min": manifest.min_sdk, "target": manifest.target_sdk, "compile": manifest.compile_sdk},
        "flags": {"debuggable": app.debuggable, "allow_backup": app.allow_backup, "cleartext_permitted":
                  net["base"]["cleartext"] or any(r["cleartext"] for r in net["domains"])},
        "permissions": list(manifest.uses_permissions)[:MAX_LIST],
        "components": [{"kind": c.kind, "name": c.name, "exported": c.is_exported,
                        "permission": ", ".join(sorted(set(filter(None, manifest.guard_of(c).values())))),
                        "authorities": c.authorities, "library": is_library(c.name)} for c in manifest.components[:MAX_LIST]],
        "deep_links": [{**row, "command": by_link.get((row["pattern"], row["component"]), "")} for row in links],
        "app_links_check": association, "test_plan": cards, "commands": commands, "network": net, "backup": backup, **found,
        "routes": api, "base_urls": sorted(rules.base_urls)[:100], "seeds": seeds,
        "seeds_left_out": [{"route": r, "why": w} for r, w in left_out], "signing": signing, "frameworks": _frameworks(
            [n for a in archives for n in a.entries], libs),
        "libraries": sorted(inventory["libraries"]), "native": native, "abis": abis, "scripts": scripts,
        "protections": {k: sorted(v) for k, v in sorted(inventory["protections"].items())},
        "compiler": list(inventory["compiler"])[:5], "commands_run_by_app": dict(list(rules.commands.items())[:100]),
        "code": {"dex_files": dex_files, "classes": inventory["classes"], "own_classes": inventory["own"],
                 "obfuscated": inventory["own"] > 50 and inventory["short_names"] / inventory["own"] > 0.4},
        "review": report.review, "notes": list(dict.fromkeys(report.notes)),
    }
    return data, report.findings
