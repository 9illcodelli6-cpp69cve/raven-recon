"""Static analysis of an Android or iOS package (APK, APKS, XAPK, AAB, IPA), without apktool or jadx.

Lists what a mobile hunt needs: a test card for every component another app or a web page can reach, with ready
``adb`` commands for your own device; API routes with verb and parameter names (Retrofit), endpoints, paths, GraphQL
operations and cloud resources; secrets; and insecure use of WebView, TLS, storage, crypto and Intents with the class
it was seen in. Values are followed from an Intent, a page, a provider call or a zip entry through the app's own methods,
fields and Intent extras to the call that uses them.

Everything is offline: the package is read in memory and never unpacked to disk, no command is run, and no address or
key found in it is contacted or tried. Results are static leads. ``firm`` means the code or the manifest states the fact
(an empty ``checkServerTrusted``); ``tentative`` means a pattern that has to be confirmed on a device. Code of well-known
libraries is not reviewed, reflection and runtime-decrypted strings are not seen, and a packed or encrypted app shows
only its shell.

With ``scope_hosts`` the GET routes on those hosts become seeds (``seeds_out`` writes them for ``scan --import`` and
``auto --import``). Hosts that are only named in the package are listed and never added to a scope.

Covers the ground of MobSF (static part), apkleaks and APKiD, with OWASP MASVS references.
"""
from __future__ import annotations

import re
from pathlib import Path

from ...scope import Scope
from ..mobile import routes
from ..mobile.android import scan_android
from ..mobile.archive import Archive
from ..mobile.ios import scan_ios
from ..mobile.policy import fingerprint
from ..session import Param, ToolResult

NAME = "mobile"
HELP = "analyse an APK, APKS, XAPK, AAB or IPA offline: components, deep links, endpoints, secrets, insecure code"
NEEDS_TARGET = False
PARAMS = (
    Param("file", "Package to read: .apk, .apks, .xapk, .aab or .ipa", file=True, binary=True, required=True),
    Param("scope_hosts", "Hosts in scope, such as example.com or *.example.com, to mark endpoints and make seeds", kind="list"),
    Param("seeds_out", "write the GET routes in scope to this file, for scan --import and auto --import", local=True),
    Param("assetlinks", "assetlinks.json you downloaded from a host of an App Link, to compare with the package", file=True),
    Param("assetlinks_host", "host that file came from (not needed when the app verifies only one)"),
    Param("cert_sha256", "SHA-256 digest of the certificate the store signs with, when it is not the one in the file"),
)
PACKAGE_SUFFIXES = (".apk", ".apks", ".xapk", ".aab", ".ipa")


def scan(data: bytes, scope_hosts=(), **association) -> tuple:
    """``(inventory, findings)``. Raises ``ValueError`` when the file is not a readable package."""
    hosts = [re.sub(r"^([^:]+):\d{1,5}$", r"\1", h.strip()) for h in scope_hosts]           # HOST:PORT as --scope takes it
    scope = Scope(hosts, [], [80, 443]) if hosts else None
    archive = Archive(data)
    if archive.names(r"^Payload/[^/]+\.app/"):
        return scan_ios(archive, scope)
    return scan_android(archive, scope, **association)


def app_requests(data: bytes, scope) -> list:
    """The GET requests a package names inside ``scope`` (any object with ``allows_host`` and ``allows_url``), for a hunt.
    Offline; a host the package names is never added to the scope."""
    archive = Archive(data)
    reader = scan_ios if archive.names(r"^Payload/[^/]+\.app/") else scan_android
    return routes.requests(reader(archive, scope)[0], scope)


def _summary(d: dict, findings: list) -> list:
    sdk = d["sdk"]
    lines = [f"{d['platform']} {d['package'] or '(unknown package)'} {d['version_name']} ({d['version_code']})  "
             + "  ".join(f"{k} SDK {v}" for k, v in sdk.items() if v is not None)]
    if d["frameworks"]:
        lines.append("built with: " + ", ".join(d["frameworks"]))
    if d["platform"] == "android":
        reachable = [c for c in d["components"] if c["exported"] and not c["permission"] and not c["library"]]
        lines.append(f"{len(d['components'])} components, {len(reachable)} of the app's own reachable by other apps; "
                     f"signature {'+'.join(d['signing']['schemes']) or 'none'}; "
                     f"{d['code']['dex_files']} DEX files, {d['code']['own_classes']} own classes reviewed")
    for kind, names in d["protections"].items():
        lines.append(f"{kind.replace('_', ' ')}: {', '.join(names[:4])}")
    inside = [e for e in d["endpoints"] if e["in_scope"]]
    lines.append(f"{len(d['endpoints'])} URLs on {len(d['hosts'])} hosts"
                 + (f" ({len(inside)} in scope)" if inside else "") + f", {len(d['paths'])} API paths, "
                 f"{len(d['cloud'])} cloud resources")
    lines += ["  " + e["url"] for e in (inside or d["endpoints"])[:15]]
    if d.get("routes"):
        lines.append(f"{len(d['routes'])} API routes with parameter names, {sum(bool(r['in_scope']) for r in d['routes'])} on a host in scope:")
        lines += [f"  {r['method'] or '(verb?)':7} {r['url'] or r['path'] or '(address chosen at run time)'}" + "".join(
            f"  {label}: {', '.join(r[key][:8])}" for label, key in (("query", "query"), ("body", "body"), ("headers", "headers")) if r[key])
            for r in d["routes"][:15]]
    cards = [c for c in d.get("test_plan", ()) if c["needs_device"]]
    if cards:
        lines.append(f"{len(cards)} components to test on your own device with a test account (data.test_plan); first:")
        lines += [f"  {c['kind']} {c['component']}: {c['reached_by']}" + (f"; leads: {', '.join(c['leads'])}" if c["leads"] else "")
                  + (f"; reads {', '.join(list(c['extras'])[:6])}" if c["extras"] else "") for c in cards[:8]]
    check = d.get("app_links_check") or {}
    if check.get("state", "not checked") != "not checked" or check.get("why"):
        lines.append(f"App Links of {check['checked_host'] or '?'}: {check['state']}" + (f" ({check['why']})" if check["why"] else ""))
    links = [row for row in d["deep_links"] if row["browsable"] and row["exported"]]
    if links:
        lines.append(f"{len(links)} deep links reachable from a web page (your own device only):")
        lines += ["  " + (row.get("command") or row["pattern"]) for row in links[:10]]
    lines += ["note: " + n for n in d["notes"][:10]]
    lines.append(f"{len(findings)} candidates to confirm on a device")
    return lines


def run(session, params) -> ToolResult:
    if params.get("cert_sha256"):
        fingerprint(params["cert_sha256"])            # a typing error is reported before the long part
    data, findings = scan(params["file"], params.get("scope_hosts") or (), assetlinks=params.get("assetlinks") or "",
                          assetlinks_host=params.get("assetlinks_host") or "", cert_sha256=params.get("cert_sha256") or "")
    inside = [e for e in data["endpoints"] if e["in_scope"]]
    urls = [e["url"] for e in inside if e["url"].lower().startswith("http") and "{" not in e["url"]]
    result = ToolResult(data=data, lines=_summary(data, findings), findings=findings,
                        urls=list(dict.fromkeys([*urls, *data["seeds"]])), hosts=sorted({e["host"] for e in inside}))
    if params.get("seeds_out"):
        target = Path(params["seeds_out"]).expanduser()
        target.write_text(routes.seed_text(data), encoding="utf-8")
        result.lines.append(f"{len(data['seeds'])} seeds written: {target} (raven-active scan --import {target})"
                            + ("" if params.get("scope_hosts") else "; give scope_hosts to get any"))
    return result
