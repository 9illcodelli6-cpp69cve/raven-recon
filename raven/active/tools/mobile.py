"""Static analysis of an Android or iOS package (APK, APKS, XAPK, AAB, IPA), without apktool or jadx.

Lists what a mobile hunt needs: components another app can reach, deep links with a ready ``adb``
command for your own device, endpoints and hosts, cloud resources, secrets, and insecure use of
WebView, TLS, storage, crypto and Intents with the class it was seen in.

Everything is offline: the package is read in memory and never unpacked to disk, and no address or
key found in it is contacted or tried. Results are static leads. ``firm`` means the code or the
manifest states the fact (an empty ``checkServerTrusted``); ``tentative`` means a pattern in one
method that has to be confirmed on a device. Code of well-known libraries is not reviewed, reflection
and runtime-decrypted strings are not seen, and a packed or encrypted app shows only its shell.

Covers the ground of MobSF (static part), apkleaks and APKiD, with OWASP MASVS references.
"""
from __future__ import annotations

from ...scope import Scope
from ..mobile.android import scan_android
from ..mobile.archive import Archive
from ..mobile.ios import scan_ios
from ..session import Param, ToolResult

NAME = "mobile"
HELP = "analyse an APK, APKS, XAPK, AAB or IPA offline: components, deep links, endpoints, secrets, insecure code"
NEEDS_TARGET = False
PARAMS = (
    Param("file", "Package to read: .apk, .apks, .xapk, .aab or .ipa", file=True, binary=True, required=True),
    Param("scope_hosts", "Hosts in scope, such as example.com or *.example.com, to mark endpoints", kind="list"),
)


def scan(data: bytes, scope_hosts=()) -> tuple:
    """``(inventory, findings)``. Raises ``ValueError`` when the file is not a readable package."""
    scope = Scope(list(scope_hosts), [], [80, 443]) if scope_hosts else None
    archive = Archive(data)
    if archive.names(r"^Payload/[^/]+\.app/"):
        return scan_ios(archive, scope)
    return scan_android(archive, scope)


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
    links = [row for row in d["deep_links"] if row["browsable"] and row["exported"]]
    if links:
        lines.append(f"{len(links)} deep links reachable from a web page (your own device only):")
        lines += ["  " + (row.get("command") or row["pattern"]) for row in links[:10]]
    lines += ["note: " + n for n in d["notes"][:10]]
    lines.append(f"{len(findings)} candidates to confirm on a device")
    return lines


def run(session, params) -> ToolResult:
    data, findings = scan(params["file"], params.get("scope_hosts") or ())
    inside = [e for e in data["endpoints"] if e["in_scope"]]
    return ToolResult(data=data, lines=_summary(data, findings), findings=findings,
                      urls=[e["url"] for e in inside if e["url"].lower().startswith("http") and "{" not in e["url"]],
                      hosts=sorted({e["host"] for e in inside}))
