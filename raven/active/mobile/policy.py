"""What the package declares about backup, network trust and App Links, as rules per domain or host."""
from __future__ import annotations

import re

from ...analyzers.robots_sitemap import DiscoveryError, parse_well_known_json
from .common import Report

# ── backup ───────────────────────────────────────────────────────────────────

_RULE = re.compile(r"<(/?)([\w-]+)((?:\s+[\w:]+\s*=\s*(?:\"[^\"]*\"|'[^']*'))*)\s*(/?)>")
_ATTR = re.compile(r"(?:\w+:)?(\w+)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')")
DOMAINS = ("sharedpref", "database", "file", "external", "root")
MAX_RULES = 500


def parse_backup_rules(text: str) -> dict:
    """``{"legacy" | "cloud-backup" | "device-transfer": [(include?, domain, path)]}`` of a rules file."""
    out: dict = {}
    section = ""
    for m in _RULE.finditer(text[:500_000]):
        closing, tag, attrs, _ = m.groups()
        if tag == "full-backup-content" and not closing:
            section = "legacy"
            out.setdefault(section, [])
        elif tag in ("cloud-backup", "device-transfer"):
            section = "" if closing else tag
            if section:
                out.setdefault(section, [])
        elif tag in ("include", "exclude") and section and len(out[section]) < MAX_RULES:
            values = {k: a or b for k, a, b in _ATTR.findall(attrs)}
            out[section].append((tag == "include", values.get("domain", ""), values.get("path", "")))
    return out


def backup_state(rules, domain: str) -> str:
    """``all``, ``some`` or ``none`` of a domain is backed up. ``rules`` is ``None`` when the package gives none.

    With at least one <include> only what is included counts; <exclude> wins over both."""
    if rules is None:
        return "all"
    def whole(path):
        return path.strip("./") == ""
    mine = [(inc, path) for inc, d, path in rules if d == domain or d == "root" and whole(path)]
    if any(not inc and whole(path) for inc, path in mine):
        return "none"
    if any(inc for inc, *_ in rules):
        found = [path for inc, path in mine if inc]
        if not found:
            return "none"
        return "all" if any(map(whole, found)) and all(inc for inc, _ in mine) else "some"
    return "some" if mine else "all"


def backup(read, manifest, report: Report, stored: dict, encrypted: bool) -> dict:
    """State per kind of backup; ``read(reference)`` returns the text of an XML resource.

    Only a preference that the app's own code stores under a name such as ``auth_token``, in a backup that includes the
    preferences, becomes a lead. ``allowBackup`` alone is not one."""
    app = manifest.application
    allowed = app.allow_backup is not False
    out: dict = {"allowed": allowed, "explicit": app.allow_backup is not None, "kinds": {}, "credential_keys": sorted(stored)[:50]}
    if not allowed:
        return out
    target, files = manifest.effective_target_sdk or 0, {}
    for name, reference in (("fullBackupContent", app.full_backup_content), ("dataExtractionRules", app.data_extraction_rules)):
        if reference and reference.lower() not in ("true", "false"):
            files[name] = parse_backup_rules(read(reference))
    new, old = files.get("dataExtractionRules"), files.get("fullBackupContent")
    legacy = (old or {}).get("legacy") if old is not None else None
    kinds = {"Android 11 and older": legacy if app.full_backup_content.lower() != "false" else []}
    if app.full_backup_content.lower() == "false":
        kinds["Android 11 and older"] = [(False, "root", "")]
    for section in ("cloud-backup", "device-transfer"):
        # without extraction rules Android 12 and later go on with the old file; a file without the section allows everything
        kinds[f"Android 12 and newer, {section}"] = new.get(section) if new is not None else kinds["Android 11 and older"]
    out["kinds"] = {kind: {d: backup_state(rules, d) for d in DOMAINS} for kind, rules in kinds.items()}
    open_kinds = [kind for kind, state in out["kinds"].items() if state["sharedpref"] == "all"]
    if (manifest.min_sdk or 1) > 30:
        open_kinds = [k for k in open_kinds if "older" not in k]
    if stored and open_kinds and not encrypted:
        keys = sorted(stored)
        report.add("mobile.storage.backup-secret", stored[keys[0]], f"preferences {', '.join(repr(k) for k in keys[:5])} are written and the "
                   f"backup includes all preferences ({'; '.join(open_kinds)})", param="sharedpref", keys=keys[:50],
                   note="Needs the user's backup account, a device transfer or, below targetSdkVersion 31, adb on an unlocked phone."
                        + ("" if target < 31 else " adb backup does not include the data of this app."))
    return out


# ── network security config ──────────────────────────────────────────────────

def network(config, manifest) -> dict:
    """Effective rules: the base and one row per domain. ``config`` is ``None`` without a file."""
    target = manifest.effective_target_sdk or 28
    flag = manifest.application.uses_cleartext_traffic
    default = {"cleartext": (flag if flag is not None and config is None else target <= 27), "user_ca": target <= 23, "pins": 0, "pins_until": ""}
    if config is None:
        return {"base": default, "domains": []}

    def rules(own, parent):
        anchors = {a.src.lower() for a in own.trust_anchors}
        return {"cleartext": parent["cleartext"] if own.cleartext_permitted is None else own.cleartext_permitted,
                "user_ca": "user" in anchors if own.has_trust_anchors else parent["user_ca"],
                "pins": len(own.pin_set.pins) if own.pin_set else parent["pins"],
                "pins_until": own.pin_set.expiration if own.pin_set else parent["pins_until"]}

    base = rules(config.base, default) if config.base else default
    resolved, rows = [], []
    for c in config.domain_configs:
        inherited = resolved[c.parent] if c.parent is not None and 0 <= c.parent < len(resolved) else base
        resolved.append(rules(c, inherited))
        rows += [{"domain": d.name, "subdomains": d.include_subdomains, **resolved[-1]} for d in c.domains]
    return {"base": base, "domains": rows[:1000]}


def rules_for(policy: dict, host: str) -> dict:
    """The rules of the longest matching domain, as the platform picks them."""
    found = [r for r in policy["domains"] if host == r["domain"] or r["subdomains"] and host.endswith("." + r["domain"])]
    return max(found, key=lambda r: len(r["domain"]), default=policy["base"])


# ── App Links ────────────────────────────────────────────────────────────────

_HANDLES = "delegate_permission/common.handle_all_urls"
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def fingerprint(value: str) -> str:
    """SHA-256 digest as 64 lower-case hex digits; raises ``ValueError`` otherwise."""
    plain = re.sub(r"[\s:]", "", value).lower()
    if not _DIGEST.match(plain):
        raise ValueError("a certificate digest has 64 hex digits, such as AB:CD:... from keytool or the Play Console")
    return plain


def app_links(links: list, package: str, signing: dict, document: str, host: str, digest: str, report: Report) -> dict:
    """Compares one ``assetlinks.json`` the operator downloaded with the package. Nothing is fetched.

    Sets ``verified`` on the links of ``host``: ``True``, ``False``, or ``None`` while it is not known."""
    asked = sorted({r["host"] for r in links if r["verify_requested"] and r["host"]})
    out = {"hosts_to_verify": asked, "checked_host": "", "state": "not checked", "why": ""}
    if not document:
        return out
    if not host and len(asked) == 1:
        host = asked[0]
    host = host.lower()
    concerned = [r for r in links if r["verify_requested"] and r["host"] and (
        r["host"] == host or r["host"].startswith("*.") and (host == r["host"][2:] or host.endswith(r["host"][1:])))]
    out["checked_host"] = host
    if not concerned:
        out["why"] = f"no App Link of the package asks to verify {host}" if host else "name the host the file came from (assetlinks_host)"
        return out
    try:
        found = parse_well_known_json("assetlinks", document)
    except DiscoveryError as exc:
        found, reason = None, f"the file is not a readable statement list: {exc}"
    given = fingerprint(digest) if digest else ""
    digests = {given} if given else {c["sha256"] for c in signing["certificates"]}
    unknown = ""
    if found is not None:
        apps = [a for a in found["android_apps"] if a["package_name"] == package and _HANDLES in a["relations"]]
        listed = {re.sub(r"[\s:]", "", f).lower() for a in apps for f in a["sha256_cert_fingerprints"]}
        if apps and listed & digests:
            reason = ""
        elif found["includes"]:
            unknown = reason = "the file includes other statement files, which were not given"
        elif not apps:
            reason = f"no statement gives {package} the relation handle_all_urls"
        elif not digests:
            unknown = reason = "the signing certificate of the package could not be read"
        else:
            reason = "the package is listed with another certificate digest"
    state = None if unknown else not reason
    for row in concerned:
        row["verified"] = state
    out.update(state={True: "verified", False: "not verified", None: "unknown"}[state], why=reason)
    if state is False:
        store = " The store may sign with another key than this file: pass its digest from the Play Console as cert_sha256." \
            if not given and "certificate" in reason else ""
        report.add("mobile.applink.not-verified", concerned[0]["component"], f"{host}: {reason}", param=host, hosts=[host],
                   note="Until the association is confirmed Android opens these links in the browser or asks, and another app can claim them." + store)
    return out
