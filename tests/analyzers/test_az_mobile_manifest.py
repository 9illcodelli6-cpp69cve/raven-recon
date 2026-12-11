"""Mobile configuration review: Android manifest, network security config, plists.

Every credential-shaped value below is assembled at runtime from pieces, so this
file contains no literal that resembles a real secret.
"""
import base64
import datetime
import hashlib
import json
import time

import pytest

from raven.analyzers.base import SEVERITIES, Signal
from raven.analyzers import mobile_manifest as mod
from raven.analyzers.mobile_manifest import (
    AndroidManifest,
    MobileConfigError,
    NetworkSecurityConfig,
    analyze_android_manifest,
    analyze_entitlements,
    analyze_info_plist,
    analyze_network_security_config,
    analyze_string_resources,
    deep_link_inventory,
    parse_android_manifest,
    parse_network_security_config,
    parse_plist,
)

NS = 'xmlns:android="http://schemas.android.com/apk/res/android"'
FAKE_GOOGLE_KEY = "AI" + "za" + "Sy" + "Q7" * 16 + "x"          # 39 characters
FAKE_STRIPE_KEY = "sk_" + "live_" + "a1B2c3D4e5F6" * 2
FAKE_AWS_ID = "AK" + "IA" + "Z7QXJ2MNP4RTWV5K"
FAKE_GITHUB = "gh" + "p_" + "aB3dE6gH9jK2mN5pQ8sT" * 2
FAKE_HEX_TOKEN = "9f8e7d6c5b4a" + "39281706f5e4d3c2b1a0"
APPLE_DOCTYPE = ('<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
                 '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">')

PIN_A = base64.b64encode(hashlib.sha256(b"primary test key").digest()).decode("ascii")
PIN_B = base64.b64encode(hashlib.sha256(b"backup test key").digest()).decode("ascii")

VIEW = '<action android:name="android.intent.action.VIEW"/>'
BROWSABLE = ('<category android:name="android.intent.category.DEFAULT"/>'
             '<category android:name="android.intent.category.BROWSABLE"/>')
LAUNCHER = ('<intent-filter><action android:name="android.intent.action.MAIN"/>'
            '<category android:name="android.intent.category.LAUNCHER"/></intent-filter>')


# --- helpers ---------------------------------------------------------------

def manifest(body="", *, app_attrs="", top="", sdk='<uses-sdk android:minSdkVersion="23" '
             'android:targetSdkVersion="34"/>', package="com.example.app", root_attrs=""):
    return (f'<?xml version="1.0" encoding="utf-8"?>\n'
            f'<manifest {NS} package="{package}" {root_attrs}>{sdk}{top}'
            f'<application {app_attrs}>{body}</application></manifest>')


def parsed(body="", **kwargs):
    return parse_android_manifest(manifest(body, **kwargs))


def signals(body="", **kwargs):
    return analyze_android_manifest(parsed(body, **kwargs))


def by_kind(found, suffix):
    return [s for s in found if s.kind == f"mobile_manifest.{suffix}"]


def one(found, suffix):
    matches = by_kind(found, suffix)
    assert len(matches) == 1, [s.kind for s in found]
    return matches[0]


def dump(found):
    return json.dumps([s.to_dict() for s in found], sort_keys=True)


def plist(body, doctype=APPLE_DOCTYPE):
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n{doctype}\n'
            f'<plist version="1.0"><dict>{body}</dict></plist>')


def nsc(body):
    return f'<?xml version="1.0" encoding="utf-8"?><network-security-config>{body}</network-security-config>'


def error_code(func, *args, **kwargs):
    with pytest.raises(MobileConfigError) as info:
        func(*args, **kwargs)
    return info.value.code


# --- Android manifest: parsing ---------------------------------------------

def test_parses_package_versions_and_sdk_levels():
    m = parsed(root_attrs='android:versionCode="42" android:versionName="1.2.3"')
    assert isinstance(m, AndroidManifest)
    assert (m.package, m.version_code, m.version_name) == ("com.example.app", "42", "1.2.3")
    assert (m.min_sdk, m.target_sdk, m.effective_target_sdk, m.sdk_source) == (23, 34, 34, "manifest")


def test_requested_and_custom_permissions_with_protection_levels():
    top = ('<uses-permission android:name="android.permission.CAMERA"/>'
           '<uses-permission android:name="android.permission.CAMERA"/>'
           '<uses-permission-sdk-23 android:name="android.permission.READ_SMS"/>'
           '<permission android:name="com.example.app.A"/>'
           '<permission android:name="com.example.app.B" android:protectionLevel="signature|privileged"/>'
           '<permission android:name="com.example.app.C" android:protectionLevel="0x1"/>'
           '<permission android:name="com.example.app.D" android:protectionLevel="weird"/>')
    m = parsed(top=top)
    assert m.uses_permissions == ["android.permission.CAMERA", "android.permission.READ_SMS"]
    levels = {p.name.rsplit(".", 1)[1]: (p.protection_level, p.base_level) for p in m.custom_permissions}
    assert levels == {"A": ("normal", "normal"), "B": ("signature|privileged", "signature"),
                      "C": ("0x1", "dangerous"), "D": ("weird", "unknown")}


def test_application_flags_are_parsed_and_unset_flags_stay_none():
    attrs = ('android:debuggable="true" android:allowBackup="false" android:testOnly="true" '
             'android:usesCleartextTraffic="true" android:networkSecurityConfig="@xml/nsc" '
             'android:fullBackupContent="@xml/backup" android:name=".App"')
    app = parsed(app_attrs=attrs).application
    assert (app.debuggable, app.allow_backup, app.test_only, app.uses_cleartext_traffic) == (True, False, True, True)
    assert (app.network_security_config, app.full_backup_content, app.name) == (
        "@xml/nsc", "@xml/backup", "com.example.app.App")
    empty = parsed().application
    assert (empty.debuggable, empty.allow_backup, empty.uses_cleartext_traffic, empty.test_only) == (None,) * 4


def test_resource_reference_flag_is_reported_as_unresolved_not_guessed():
    m = parsed(app_attrs='android:debuggable="@bool/is_debug"')
    assert m.application.debuggable is None
    assert m.application.unresolved == {"debuggable": "@bool/is_debug"}
    found = analyze_android_manifest(m)
    assert not by_kind(found, "android.debuggable")
    assert one(found, "android.unresolved-flag").detail["attribute"] == "debuggable"


def test_component_names_are_resolved_against_the_package():
    m = parsed('<activity android:name=".ui.Main"/><service android:name="Sync"/>'
               '<receiver android:name="org.other.Recv"/>')
    assert [c.name for c in m.components] == [
        "com.example.app.ui.Main", "com.example.app.Sync", "org.other.Recv"]
    assert [c.kind for c in m.components] == ["activity", "service", "receiver"]


def test_explicit_exported_values_and_reason():
    m = parsed('<activity android:name=".A" android:exported="true"/>'
               f'<activity android:name=".B" android:exported="false">{LAUNCHER}</activity>')
    a, b = m.components
    assert (a.exported, a.is_exported) == (True, True)
    assert (b.exported, b.is_exported) == (False, False)
    assert "explicitly" in a.exported_reason and "false" in b.exported_reason


def test_implicit_export_through_intent_filter_explains_the_api_31_rule():
    body = f'<receiver android:name=".R"><intent-filter>{VIEW}</intent-filter></receiver>'
    modern = parsed(body).components[0]
    assert modern.exported is None and modern.is_exported is True
    assert "intent-filter" in modern.exported_reason and "targetSdkVersion 34" in modern.exported_reason
    legacy = parsed(body, sdk='<uses-sdk android:targetSdkVersion="28"/>').components[0]
    assert legacy.is_exported is True and "requires an explicit value" not in legacy.exported_reason


def test_component_without_filter_or_attribute_is_not_exported():
    c = parsed('<service android:name=".S"/>').components[0]
    assert c.exported is None and c.is_exported is False
    assert "no intent-filter" in c.exported_reason


@pytest.mark.parametrize("sdk,expected,phrase", [
    ('<uses-sdk android:minSdkVersion="8" android:targetSdkVersion="16"/>', True, "16 or lower"),
    ('<uses-sdk android:minSdkVersion="8" android:targetSdkVersion="17"/>', False, "17 or higher"),
    ('<uses-sdk android:minSdkVersion="14"/>', True, "effective target 14"),
    ("", False, "SDK levels are absent"),
])
def test_provider_export_default_follows_target_sdk(sdk, expected, phrase):
    c = parsed('<provider android:name=".P" android:authorities="com.example.app.p"/>', sdk=sdk).components[0]
    assert c.is_exported is expected
    assert phrase in c.exported_reason


def test_sdk_arguments_fill_in_for_apktool_output_but_never_override_the_manifest():
    body = '<provider android:name=".P" android:authorities="a"/>'
    xml = manifest(body, sdk="")
    m = parse_android_manifest(xml, min_sdk=9, target_sdk=15)
    assert (m.sdk_source, m.target_sdk, m.components[0].is_exported) == ("argument", 15, True)
    kept = parse_android_manifest(manifest(body), target_sdk=15)
    assert (kept.sdk_source, kept.target_sdk, kept.components[0].is_exported) == ("manifest", 34, False)
    assert error_code(parse_android_manifest, xml, target_sdk="34") == "type"
    assert error_code(parse_android_manifest, xml, min_sdk=True) == "type"


def test_unresolved_exported_value_is_not_treated_as_exported():
    m = parsed('<activity android:name=".A" android:exported="@bool/exp"/>')
    c = m.components[0]
    assert c.exported is None and c.is_exported is False and c.exported_raw == "@bool/exp"
    found = analyze_android_manifest(m)
    assert one(found, "android.exported-unresolved").detail["value"] == "@bool/exp"
    assert not by_kind(found, "android.exported-activity")


def test_intent_filter_data_is_merged_into_a_cross_product_of_patterns():
    body = (f'<activity android:name=".D"><intent-filter android:autoVerify="true">{VIEW}{BROWSABLE}'
            '<data android:scheme="https"/><data android:scheme="myapp"/>'
            '<data android:host="Example.com" android:port="8443"/>'
            '<data android:pathPrefix="/open"/><data android:path="/exact"/>'
            '<data android:pathPattern="/u/.*/edit"/><data android:pathSuffix=".pdf"/>'
            '</intent-filter></activity>')
    flt = parsed(body).components[0].intent_filters[0]
    assert flt.auto_verify and flt.browsable and flt.schemes() == ["https", "myapp"]
    patterns = [p["pattern"] for p in flt.link_patterns()]
    assert patterns == [
        "https://example.com:8443/open*", "https://example.com:8443/exact",
        "https://example.com:8443/u/.*/edit", "https://example.com:8443*.pdf",
        "myapp://example.com:8443/open*", "myapp://example.com:8443/exact",
        "myapp://example.com:8443/u/.*/edit", "myapp://example.com:8443*.pdf"]
    kinds = {p["path_kind"] for p in flt.link_patterns()}
    assert kinds == {"prefix", "exact", "pattern", "suffix"}


def test_scheme_only_and_host_only_patterns():
    body = (f'<activity android:name=".D"><intent-filter>{VIEW}<data android:scheme="pay"/></intent-filter>'
            f'<intent-filter>{VIEW}<data android:scheme="https" android:host="*.example.org"/></intent-filter>'
            f'<intent-filter>{VIEW}<data android:mimeType="image/*"/></intent-filter></activity>')
    filters = parsed(body).components[0].intent_filters
    assert [p["pattern"] for p in filters[0].link_patterns()] == ["pay://*"]
    assert [p["pattern"] for p in filters[1].link_patterns()] == ["https://*.example.org/*"]
    assert filters[2].link_patterns() == [] and filters[2].data[0].mime_type == "image/*"


def test_provider_authorities_grants_and_path_permissions():
    body = ('<provider android:name=".P" android:authorities="com.example.app.files; com.example.app.alt" '
            'android:exported="false" android:grantUriPermissions="true" '
            'android:readPermission="com.example.app.READ" android:writePermission="com.example.app.WRITE">'
            '<grant-uri-permission android:pathPrefix="/shared/"/>'
            '<path-permission android:pathPrefix="/public" android:readPermission="com.example.app.PUB"/>'
            '</provider>')
    p = parsed(body).components[0]
    assert p.authorities == ["com.example.app.files", "com.example.app.alt"]
    assert p.grant_uri_permissions is True
    assert p.grant_uri_patterns == [{"path": "", "path_prefix": "/shared/", "path_pattern": ""}]
    assert p.path_permissions[0]["read_permission"] == "com.example.app.PUB"
    assert (p.read_permission, p.write_permission) == ("com.example.app.READ", "com.example.app.WRITE")


def test_meta_data_key_is_redacted_at_parse_time():
    body = (f'<meta-data android:name="com.google.android.geo.API_KEY" android:value="{FAKE_GOOGLE_KEY}"/>'
            '<meta-data android:name="com.example.channel" android:value="stable"/>'
            '<meta-data android:name="com.example.res" android:resource="@xml/paths"/>')
    m = parsed(body)
    key, channel, res = m.meta_data
    assert key.redacted and key.reason == "google-api-key" and key.value.startswith("AI" + "za")
    assert (channel.redacted, channel.value) == (False, "stable")
    assert res.resource == "@xml/paths"
    assert FAKE_GOOGLE_KEY not in json.dumps(m.to_dict())
    assert FAKE_GOOGLE_KEY not in dump(analyze_android_manifest(m))


def test_renamed_android_namespace_prefix_is_honoured():
    xml = ('<manifest xmlns:a="http://schemas.android.com/apk/res/android" package="com.x">'
           '<application a:debuggable="true"><activity a:name=".M" a:exported="true"/></application></manifest>')
    m = parse_android_manifest(xml)
    assert m.application.debuggable is True
    assert m.components[0].name == "com.x.M" and m.components[0].is_exported


def test_android_prefix_bound_to_another_namespace_is_ignored():
    xml = ('<manifest xmlns:android="urn:not-android" package="com.x">'
           '<application android:debuggable="true"/></manifest>')
    assert parse_android_manifest(xml).application.debuggable is None


def test_manifest_without_application_is_a_clean_empty_result():
    m = parse_android_manifest(f'<manifest {NS} package="com.lib"/>')
    assert not m.has_application and m.components == []
    found = analyze_android_manifest(m)
    assert [s.kind for s in found] == ["mobile_manifest.android.sdk-unknown"]


def test_to_dict_is_json_serialisable_and_carries_effective_target():
    body = (f'<activity android:name=".M" android:exported="true">{LAUNCHER}</activity>'
            '<provider android:name=".P" android:authorities="a"/>')
    data = parsed(body).to_dict()
    assert json.loads(json.dumps(data))["effective_target_sdk"] == 34
    assert data["components"][0]["intent_filters"][0]["actions"] == ["android.intent.action.MAIN"]


# --- Android manifest: analysis --------------------------------------------

def test_exported_components_without_guard_are_review_candidates_with_reason():
    body = ('<activity android:name=".A" android:exported="true"/>'
            '<service android:name=".S" android:exported="true"/>'
            f'<receiver android:name=".R"><intent-filter>{VIEW}</intent-filter></receiver>'
            '<activity android:name=".Hidden"/>')
    found = signals(body)
    activity = one(found, "android.exported-activity")
    service = one(found, "android.exported-service")
    receiver = one(found, "android.exported-receiver")
    assert (activity.severity, service.severity, receiver.severity) == ("low", "medium", "low")
    assert activity.detail["explicit"] is True and receiver.detail["explicit"] is False
    assert "intent-filter" in receiver.detail["exported_reason"]
    assert receiver.confidence < activity.confidence
    assert "Hidden" not in dump(found)
    assert all("vulnerab" not in s.title.lower() for s in found)


def test_launcher_and_disabled_components_are_downgraded_to_info():
    body = (f'<activity android:name=".Main" android:exported="true">{LAUNCHER}</activity>'
            '<service android:name=".Off" android:exported="true" android:enabled="false"/>')
    found = signals(body)
    assert one(found, "android.exported-activity").severity == "info"
    assert one(found, "android.exported-activity").detail["launcher"] is True
    assert one(found, "android.exported-service").severity == "info"


def test_signature_guard_suppresses_the_exported_signal():
    top = '<permission android:name="com.example.app.SIG" android:protectionLevel="signature"/>'
    body = '<service android:name=".S" android:exported="true" android:permission="com.example.app.SIG"/>'
    found = signals(body, top=top)
    assert not [s for s in found if "exported" in s.kind]
    assert not by_kind(found, "android.custom-permission-weak-level")


def test_application_level_permission_is_the_default_guard():
    top = '<permission android:name="com.example.app.SIG" android:protectionLevel="signature"/>'
    found = signals('<service android:name=".S" android:exported="true"/>', top=top,
                    app_attrs='android:permission="com.example.app.SIG"')
    assert not by_kind(found, "android.exported-service")


def test_normal_level_custom_permission_is_flagged_as_declared_and_as_weak_guard():
    top = '<permission android:name="com.example.app.OPEN"/>'
    body = '<provider android:name=".P" android:authorities="a" android:exported="true" android:permission="com.example.app.OPEN"/>'
    found = signals(body, top=top)
    weak = one(found, "android.custom-permission-weak-level")
    assert weak.detail["guards"] == ["provider:com.example.app.P"]
    guard = one(found, "android.exported-weak-guard")
    assert guard.severity == "medium" and guard.detail["permission"] == "com.example.app.OPEN"
    assert not by_kind(found, "android.exported-provider")


def test_undeclared_non_platform_guard_is_noted_but_platform_guards_are_not():
    body = ('<service android:name=".A" android:exported="true" android:permission="com.partner.sdk.BIND"/>'
            '<service android:name=".B" android:exported="true" android:permission="android.permission.BIND_JOB_SERVICE"/>')
    found = signals(body)
    note = one(found, "android.exported-guard-undeclared")
    assert note.severity == "info" and note.detail["component"] == "com.example.app.A"


def test_activity_alias_does_not_inherit_the_application_permission():
    body = ('<activity android:name=".T" android:permission="com.example.app.SIG"/>'
            '<activity-alias android:name=".Alias" android:targetActivity=".T" android:exported="true"/>')
    found = signals(body, app_attrs='android:permission="com.example.app.SIG"')
    alias = one(found, "android.exported-activity-alias")
    assert alias.detail["target_activity"] == "com.example.app.T"
    assert "supplants" in alias.detail["alias_note"]


def test_exported_provider_priority_depends_on_which_access_is_unguarded():
    body = ('<provider android:name=".Open" android:authorities="open" android:exported="true"/>'
            '<provider android:name=".ReadOnlyGuard" android:authorities="half" android:exported="true" '
            'android:readPermission="android.permission.READ_CONTACTS"/>'
            '<provider android:name=".Closed" android:authorities="closed" android:exported="false"/>')
    found = by_kind(signals(body), "android.exported-provider")
    assert [(s.detail["component"].rsplit(".", 1)[1], s.severity, s.detail["unguarded_access"]) for s in found] == [
        ("Open", "high", ["read", "write"]), ("ReadOnlyGuard", "medium", ["write"])]
    assert found[0].detail["authorities"] == ["open"]


def test_grant_uri_permissions_signal_names_the_file_provider_paths_resource():
    body = ('<provider android:name="androidx.core.content.FileProvider" android:authorities="com.example.app.fp" '
            'android:exported="false" android:grantUriPermissions="true">'
            '<meta-data android:name="android.support.FILE_PROVIDER_PATHS" android:resource="@xml/paths"/></provider>')
    grant = one(signals(body), "android.provider-grant-uri")
    assert grant.severity == "low" and grant.detail["file_provider_paths"] == "@xml/paths"
    assert grant.detail["grant_uri_permissions"] is True


def test_debuggable_and_test_only_flags():
    found = signals(app_attrs='android:debuggable="true" android:testOnly="true"')
    assert one(found, "android.debuggable").severity == "medium"
    assert one(found, "android.test-only").severity == "low"
    assert not by_kind(signals(app_attrs='android:debuggable="false"'), "android.debuggable")


def test_allow_backup_explicit_default_and_disabled():
    explicit = one(signals(app_attrs='android:allowBackup="true" android:fullBackupContent="@xml/b"'),
                   "android.allow-backup")
    default = one(signals(), "android.allow-backup")
    assert explicit.detail["explicit"] is True and explicit.detail["full_backup_content"] == "@xml/b"
    assert default.detail["explicit"] is False and default.confidence < explicit.confidence
    assert not by_kind(signals(app_attrs='android:allowBackup="false"'), "android.allow-backup")


def test_cleartext_traffic_explicit_and_default_by_target_sdk():
    assert one(signals(app_attrs='android:usesCleartextTraffic="true"'), "android.cleartext-traffic").severity == "low"
    old = one(signals(sdk='<uses-sdk android:targetSdkVersion="27"/>'), "android.cleartext-traffic")
    assert "27" in old.title and old.detail["effective_target_sdk"] == 27
    assert not by_kind(signals(sdk='<uses-sdk android:targetSdkVersion="28"/>'), "android.cleartext-traffic")
    with_nsc = signals(sdk='<uses-sdk android:targetSdkVersion="27"/>',
                       app_attrs='android:networkSecurityConfig="@xml/n"')
    assert not by_kind(with_nsc, "android.cleartext-traffic")


@pytest.mark.parametrize("target,severity", [(19, "medium"), (22, "medium"), (23, "low"),
                                             (27, "low"), (28, "info"), (30, "info")])
def test_low_target_sdk_priority_and_missing_protections(target, severity):
    signal = one(signals(sdk=f'<uses-sdk android:minSdkVersion="16" android:targetSdkVersion="{target}"/>'),
                 "android.low-target-sdk")
    assert signal.severity == severity
    listed = signal.detail["protections_not_applied"]
    assert listed and all(int(item.split(":")[0].split()[1]) > target for item in listed)


def test_modern_target_has_no_low_target_signal_and_unknown_sdk_is_stated():
    assert not by_kind(signals(), "android.low-target-sdk")
    unknown = signals(sdk="", root_attrs='android:compileSdkVersion="34"')
    assert one(unknown, "android.sdk-unknown").detail["compile_sdk_hint"] == 34
    assert not by_kind(unknown, "android.low-target-sdk")


def test_dangerous_permission_inventory_is_informational():
    top = "".join(f'<uses-permission android:name="android.permission.{n}"/>' for n in (
        "INTERNET", "READ_CONTACTS", "ACCESS_FINE_LOCATION", "SYSTEM_ALERT_WINDOW"))
    inventory = one(signals(top=top), "android.permission-inventory")
    assert inventory.severity == "info"
    assert inventory.detail["dangerous"] == [
        "android.permission.ACCESS_FINE_LOCATION", "android.permission.READ_CONTACTS"]
    assert inventory.detail["notable"] == ["android.permission.SYSTEM_ALERT_WINDOW"]
    assert inventory.detail["requested_total"] == 4


def test_deep_link_custom_scheme_unverified_web_link_and_app_link_signals():
    body = (f'<activity android:name=".Open" android:exported="true"><intent-filter>{VIEW}{BROWSABLE}'
            '<data android:scheme="myapp" android:host="open"/></intent-filter></activity>'
            f'<activity android:name=".Web" android:exported="true"><intent-filter>{VIEW}{BROWSABLE}'
            '<data android:scheme="https" android:host="www.example.com" android:pathPrefix="/r/"/></intent-filter></activity>'
            f'<activity android:name=".Verified" android:exported="true"><intent-filter android:autoVerify="true">{VIEW}{BROWSABLE}'
            '<data android:scheme="https" android:host="app.example.com"/></intent-filter></activity>')
    found = signals(body)
    deep = by_kind(found, "android.deeplink-activity")
    assert sorted(s.detail["patterns"][0] for s in deep) == [
        "https://app.example.com/*", "https://www.example.com/r/*", "myapp://open/*"]
    scheme = one(found, "android.custom-scheme")
    assert scheme.detail == {**scheme.detail, "scheme": "myapp", "components": ["com.example.app.Open"]}
    assert one(found, "android.web-link-unverified").detail["component"] == "com.example.app.Web"
    assert one(found, "android.app-links").detail["hosts"] == ["app.example.com"]


def test_non_browsable_and_content_filters_are_not_deep_link_signals():
    body = (f'<activity android:name=".Share" android:exported="true"><intent-filter>{VIEW}'
            '<data android:scheme="internal"/></intent-filter>'
            f'<intent-filter>{VIEW}{BROWSABLE}<data android:scheme="content"/></intent-filter></activity>')
    m = parsed(body)
    found = analyze_android_manifest(m)
    assert not by_kind(found, "android.deeplink-activity") and not by_kind(found, "android.custom-scheme")
    kinds = {(r["scheme"], r["kind"], r["browsable"]) for r in deep_link_inventory(m)}
    assert kinds == {("internal", "custom-scheme", False), ("content", "content-handler", True)}


def test_task_affinity_and_launch_mode_notes_are_informational():
    body = ('<activity android:name=".A" android:launchMode="singleTask"/>'
            '<activity android:name=".B" android:taskAffinity="com.other.task" android:allowTaskReparenting="true"/>'
            '<activity android:name=".C" android:taskAffinity=""/>'
            '<activity android:name=".D"/>')
    task = one(signals(body), "android.task-config")
    assert task.severity == "info"
    assert [(a["component"].rsplit(".", 1)[1], a["notes"]) for a in task.detail["activities"]] == [
        ("A", ["launchMode=singleTask"]),
        ("B", ["taskAffinity=com.other.task", "allowTaskReparenting=true"])]
    assert not by_kind(signals('<activity android:name=".D"/>'), "android.task-config")


def test_meta_data_key_signals_cover_component_level_entries_and_stay_redacted():
    body = (f'<meta-data android:name="payments.secret_key" android:value="{FAKE_STRIPE_KEY}"/>'
            f'<service android:name=".S"><meta-data android:name="push.token" android:value="{FAKE_HEX_TOKEN}"/></service>'
            '<meta-data android:name="analytics.api_key" android:value="@string/analytics_key"/>')
    found = by_kind(signals(body), "android.meta-data-key")
    assert [(s.detail["reason"], s.severity) for s in found] == [
        ("stripe-secret-key", "medium"), ("key-like-name", "low")]
    text = dump(found)
    assert FAKE_STRIPE_KEY not in text and FAKE_HEX_TOKEN not in text
    assert FAKE_STRIPE_KEY[8:] not in text and "@string" not in text


def test_signals_are_sorted_by_priority_and_output_is_deterministic():
    body = ('<provider android:name=".P" android:authorities="a" android:exported="true"/>'
            '<activity android:name=".A" android:exported="true"/>')
    xml = manifest(body, app_attrs='android:debuggable="true"')
    first = analyze_android_manifest(parse_android_manifest(xml))
    second = analyze_android_manifest(parse_android_manifest(xml))
    assert dump(first) == dump(second)
    ranks = [SEVERITIES.index(s.severity) for s in first]
    assert ranks == sorted(ranks, reverse=True) and first[0].severity == "high"
    assert all(isinstance(s, Signal) and s.analyzer == "mobile_manifest" for s in first)


def test_analyzers_reject_wrong_argument_types_cleanly():
    assert error_code(analyze_android_manifest, "<manifest/>") == "type"
    assert error_code(analyze_network_security_config, {}) == "type"
    assert error_code(analyze_info_plist, None) == "type"
    assert error_code(analyze_info_plist, {}, entitlements=[]) == "type"
    assert error_code(analyze_entitlements, "x") == "type"
    assert error_code(deep_link_inventory, android={}) == "type"
    assert error_code(deep_link_inventory, ios_plist="x") == "type"


# --- XML safety -------------------------------------------------------------

def test_any_doctype_is_rejected_in_android_xml_even_the_apple_one():
    plain = f'<!DOCTYPE manifest><manifest {NS} package="a"/>'
    apple = f'{APPLE_DOCTYPE}<manifest {NS} package="a"/>'
    assert error_code(parse_android_manifest, plain) == "doctype"
    assert error_code(parse_android_manifest, apple) == "doctype"
    assert error_code(parse_network_security_config, "<!DOCTYPE x><network-security-config/>") == "doctype"
    assert error_code(analyze_string_resources, "<!DOCTYPE x><resources/>") == "doctype"


def test_entity_expansion_attack_is_refused_before_any_expansion():
    bomb = ('<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY a "aaaaaaaaaa">'
            '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]>'
            f'<manifest {NS} package="&c;"/>')
    started = time.perf_counter()
    assert error_code(parse_android_manifest, bomb) == "doctype"
    assert time.perf_counter() - started < 0.5


def test_external_entity_and_undeclared_entity_are_refused():
    xxe = ('<!DOCTYPE m [<!ENTITY x SYSTEM "file:///etc/hostname">]>'
           f'<manifest {NS} package="&x;"/>')
    assert error_code(parse_android_manifest, xxe) == "doctype"
    assert error_code(parse_android_manifest, f'<manifest {NS}><application>&nope;</application></manifest>') == "malformed"


def test_doctype_text_inside_a_comment_or_cdata_is_not_a_declaration():
    xml = (f'<manifest {NS} package="a"><!-- <!DOCTYPE x> <!ENTITY y "z"> -->'
           '<application><![CDATA[<!DOCTYPE x>]]></application></manifest>')
    assert parse_android_manifest(xml).package == "a"


@pytest.mark.parametrize("payload,code", [
    (b"\x03\x00\x08\x00\x1c\x02\x00\x00\x01\x00\x1c\x00", "binary-axml"),
    ("\x03\x00\x08\x00\x1c\x02\x00\x00", "binary-axml"),
    (b"bplist00\xd1\x01\x02", "binary-plist"),
    ("bplist00", "binary-plist"),
    (b"PK\x03\x04\x14\x00\x08\x08", "archive"),
    ("<manifest\x00/>", "binary"),
    (b"\xff\xfe<\x00", "malformed"),
])
def test_binary_formats_are_detected_by_magic_bytes(payload, code):
    for func in (parse_android_manifest, parse_plist, parse_network_security_config):
        with pytest.raises(MobileConfigError) as info:
            func(payload)
        assert info.value.code == code
        assert "\x00" not in str(info.value)
    if code.startswith("binary-"):
        assert "first" in str(info.value)


@pytest.mark.parametrize("value,code", [("", "empty"), ("   \n\t", "empty"), (None, "type"),
                                        (123, "type"), (["<manifest/>"], "type"),
                                        ("<manifest", "malformed"), ("not xml at all", "malformed"),
                                        ("<a></b>", "malformed"), ("<manifest/><manifest/>", "malformed"),
                                        ("\ud800<manifest/>", "malformed")])
def test_empty_wrong_type_and_malformed_input_raise_the_documented_error(value, code):
    for func in (parse_android_manifest, parse_plist, parse_network_security_config, analyze_string_resources):
        assert error_code(func, value) == code


def test_oversized_input_is_rejected_without_parsing():
    big = f'<manifest {NS} package="a">' + " " * mod.MAX_XML_CHARS + "</manifest>"
    assert error_code(parse_android_manifest, big) == "too-large"
    assert error_code(parse_plist, b"<" * (mod.MAX_XML_CHARS * 4 + 1)) == "too-large"


def test_depth_element_and_attribute_limits():
    deep = "<manifest>" + "<a>" * mod.MAX_DEPTH + "</a>" * mod.MAX_DEPTH + "</manifest>"
    assert error_code(parse_android_manifest, deep) == "limit"
    wide = "<manifest>" + "<a/>" * (mod.MAX_NODES + 1) + "</manifest>"
    assert error_code(parse_android_manifest, wide) == "limit"
    attrs = " ".join(f'a{i}="1"' for i in range(mod.MAX_ATTRS + 1))
    assert error_code(parse_android_manifest, f"<manifest {attrs}/>") == "limit"


def test_unexpected_root_elements_are_named_in_the_error():
    assert error_code(parse_android_manifest, "<resources/>") == "unexpected-root"
    assert error_code(parse_network_security_config, "<manifest/>") == "unexpected-root"
    assert error_code(analyze_string_resources, "<manifest/>") == "unexpected-root"
    assert error_code(parse_plist, "<dict/>") == "unexpected-root"


def test_bytes_input_with_bom_and_utf16_is_decoded():
    xml = manifest('<activity android:name=".M"/>')
    assert parse_android_manifest(b"\xef\xbb\xbf" + xml.encode("utf-8")).package == "com.example.app"
    assert parse_android_manifest(bytearray(xml.encode("utf-8"))).components[0].name.endswith(".M")
    assert parse_android_manifest(xml.replace('encoding="utf-8"', 'encoding="utf-16"').encode("utf-16")).package == "com.example.app"
    assert parse_android_manifest("\ufeff" + xml).package == "com.example.app"


def test_long_attribute_values_are_clipped_and_component_count_is_bounded(monkeypatch):
    m = parsed(f'<activity android:name="{"A" * 5000}" android:exported="true"/>')
    assert len(m.components[0].name) <= mod.MAX_NAME_CHARS
    monkeypatch.setattr(mod, "MAX_COMPONENTS", 3)
    many = parsed('<service android:name=".S"/>' * 10)
    assert len(many.components) == 3 and many.truncated
    assert by_kind(analyze_android_manifest(many), "android.components-truncated")


def test_signal_count_is_capped_with_a_note(monkeypatch):
    monkeypatch.setattr(mod, "MAX_SIGNALS", 10)
    found = signals("".join(f'<service android:name=".S{i}" android:exported="true"/>' for i in range(40)))
    assert len(found) == 10
    assert found[-1].kind == "mobile_manifest.truncated" and found[-1].detail["omitted"] > 30


# --- network security config -------------------------------------------------

FULL_NSC = nsc(
    '<base-config cleartextTrafficPermitted="true"><trust-anchors><certificates src="system"/>'
    '<certificates src="user" overridePins="true"/></trust-anchors></base-config>'
    '<domain-config cleartextTrafficPermitted="false"><domain includeSubdomains="true">API.example.com</domain>'
    '<domain>cdn.example.com</domain>'
    f'<pin-set expiration="2030-01-01"><pin digest="SHA-256">{PIN_A}</pin>'
    f'<pin digest="SHA-256">{PIN_B}</pin></pin-set>'
    '<domain-config><domain>legacy.api.example.com</domain><trust-anchors><certificates src="@raw/my_ca"/>'
    '</trust-anchors></domain-config></domain-config>'
    '<domain-config cleartextTrafficPermitted="true"><domain>insecure.example.net</domain></domain-config>'
    '<debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides>')


def test_network_security_config_structure_is_parsed_with_nesting():
    cfg = parse_network_security_config(FULL_NSC)
    assert isinstance(cfg, NetworkSecurityConfig)
    assert cfg.base.cleartext_permitted is True
    assert [(a.src, a.override_pins) for a in cfg.base.trust_anchors] == [("system", False), ("user", True)]
    first, nested, insecure = cfg.domain_configs
    assert [(d.name, d.include_subdomains) for d in first.domains] == [
        ("api.example.com", True), ("cdn.example.com", False)]
    assert (first.pin_set.expiration, len(first.pin_set.pins), first.pin_set.pins[0].digest) == ("2030-01-01", 2, "SHA-256")
    assert [p.value for p in first.pin_set.pins] == [PIN_A, PIN_B]
    assert (nested.depth, nested.parent, nested.trust_anchors[0].src) == (1, 0, "@raw/my_ca")
    assert (insecure.depth, insecure.parent) == (0, None)
    assert cfg.debug_overrides.trust_anchors[0].src == "user"
    assert json.loads(json.dumps(cfg.to_dict()))["domain_configs"][1]["parent"] == 0


def test_effective_cleartext_is_inherited_from_parent_then_base():
    cfg = parse_network_security_config(FULL_NSC)
    first, nested, insecure = cfg.domain_configs
    assert cfg.effective_cleartext(first) is False
    assert cfg.effective_cleartext(nested) is False      # from the enclosing domain-config
    assert cfg.effective_cleartext(insecure) is True
    orphan = parse_network_security_config(nsc("<domain-config><domain>a.example</domain></domain-config>"))
    assert orphan.effective_cleartext(orphan.domain_configs[0]) is None


def test_cleartext_and_user_ca_signals_distinguish_base_domain_and_debug_scope():
    found = analyze_network_security_config(parse_network_security_config(FULL_NSC))
    cleartext = by_kind(found, "nsc.cleartext-permitted")
    assert [(s.severity, s.detail["scope"]) for s in cleartext] == [("medium", "base-config"), ("low", "domain-config")]
    assert "insecure.example.net" in cleartext[1].title
    user = one(found, "nsc.user-ca-trusted")
    assert user.severity == "medium" and user.detail["override_pins"] is True
    debug = one(found, "nsc.debug-overrides")
    assert debug.severity == "info" and "user-added" in debug.title
    assert one(found, "nsc.custom-trust-anchor").detail["resources"] == ["@raw/my_ca"]


def test_user_ca_in_a_domain_config_only_is_lower_priority():
    xml = nsc('<domain-config><domain>dev.example.com</domain><trust-anchors>'
              '<certificates src="user"/></trust-anchors></domain-config>')
    user = one(analyze_network_security_config(parse_network_security_config(xml)), "nsc.user-ca-trusted")
    assert user.severity == "low" and "dev.example.com" in user.title


def test_domain_config_scope_is_listed_with_effective_values():
    found = analyze_network_security_config(parse_network_security_config(FULL_NSC))
    scopes = by_kind(found, "nsc.domain-config")
    assert len(scopes) == 3
    first = next(s for s in scopes if "cdn.example.com" in s.title)
    assert "*.api.example.com" in first.title and first.detail["has_pin_set"] is True
    nested = next(s for s in scopes if s.detail["nested_depth"] == 1)
    assert nested.detail["effective_cleartext"] is False and nested.detail["parent"] == 0


def test_pinning_reports_backup_count_and_expiration_only_with_injected_date():
    cfg = parse_network_security_config(FULL_NSC)
    undated = one(analyze_network_security_config(cfg), "nsc.pinning")
    assert undated.detail["pin_count"] == 2 and undated.detail["backup_pin_count"] == 1
    assert undated.detail["expired"] is None and undated.detail["expiration"] == "2030-01-01"
    before = analyze_network_security_config(cfg, now=datetime.date(2029, 12, 22))
    assert one(before, "nsc.pinning").detail["days_remaining"] == 10
    assert not by_kind(before, "nsc.pin-set-expired")
    for moment in (datetime.date(2030, 1, 1), datetime.datetime(2031, 5, 5, 12, 0), "2030-06-30"):
        after = analyze_network_security_config(cfg, now=moment)
        assert one(after, "nsc.pin-set-expired").severity == "low"
        assert one(after, "nsc.pinning").detail["expired"] is True
    assert not by_kind(before, "nsc.no-pinning")


def test_single_pin_empty_pin_set_and_invalid_expiration():
    xml = nsc('<domain-config><domain>one.example</domain><pin-set expiration="soon">'
              f'<pin digest="SHA-256">{PIN_A}</pin></pin-set></domain-config>'
              '<domain-config><domain>none.example</domain><pin-set/></domain-config>')
    found = analyze_network_security_config(parse_network_security_config(xml), now="2026-01-01")
    assert one(found, "nsc.pin-no-backup").detail["backup_pin_count"] == 0
    assert one(found, "nsc.pin-expiration-invalid").detail["expiration_valid"] is False
    assert one(found, "nsc.pin-set-empty").severity == "low"
    assert not by_kind(found, "nsc.pin-set-expired")


def test_missing_pinning_and_platform_defaults_use_the_target_sdk_when_given():
    cfg = parse_network_security_config(nsc(""))
    found = analyze_network_security_config(cfg, target_sdk=23)
    assert one(found, "nsc.no-pinning").severity == "info"
    defaults = one(found, "nsc.platform-defaults").detail
    assert defaults["default_cleartext_permitted"] is True and defaults["default_user_ca_trusted"] is True
    modern = one(analyze_network_security_config(cfg, target_sdk=34), "nsc.platform-defaults").detail
    assert modern["default_cleartext_permitted"] is False and modern["default_user_ca_trusted"] is False
    assert "target_sdk" not in one(analyze_network_security_config(cfg), "nsc.platform-defaults").detail
    assert error_code(analyze_network_security_config, cfg, now="yesterday") == "type"
    assert error_code(analyze_network_security_config, cfg, target_sdk=0) == "type"


def test_network_security_config_analysis_is_deterministic_and_serialisable():
    cfg = parse_network_security_config(FULL_NSC)
    first = dump(analyze_network_security_config(cfg, now="2031-01-01", target_sdk=30))
    assert first == dump(analyze_network_security_config(parse_network_security_config(FULL_NSC), now="2031-01-01", target_sdk=30))
    assert json.loads(first)


# --- strings.xml --------------------------------------------------------------

def test_string_resources_with_key_shapes_are_flagged_and_redacted():
    xml = ('<?xml version="1.0" encoding="utf-8"?><resources>'
           f'<string name="google_maps_key">{FAKE_GOOGLE_KEY}</string>'
           f'<string name="aws_access_key_id">{FAKE_AWS_ID}</string>'
           f'<string name="gh">{FAKE_GITHUB}</string>'
           '<string name="app_name">Example App</string>'
           '<string name="api_key">YOUR_API_KEY_GOES_HERE</string>'
           '<string name="password_hint">Enter your password to continue</string>'
           '<string name="token_endpoint">https://auth.example.com/oauth/token</string>'
           '<string name="secret_provider_class">com.example.app.secret.KeyProvider</string>'
           '<integer name="max">5</integer></resources>')
    found = analyze_string_resources(xml)
    assert sorted(s.detail["reason"] for s in found) == ["aws-access-key-id", "github-token", "google-api-key"]
    assert {s.kind for s in found} == {"mobile_manifest.android.string-resource-key"}
    text = dump(found)
    for raw in (FAKE_GOOGLE_KEY, FAKE_AWS_ID, FAKE_GITHUB):
        assert raw not in text and raw[6:] not in text


def test_secret_heuristics_cover_embedded_urls_pem_and_entropy_but_skip_noise():
    reason = mod._secret_reason
    assert reason("map_url", f"https://maps.example.com/js?key={FAKE_GOOGLE_KEY}&v=3") == "google-api-key"
    assert reason("db", "postgres://app:" + "s3cr3tPassw0rd" + "@db.example.com/main") == "url-with-credentials"
    assert reason("pem", "-----BEGIN " + "RSA PRIVATE KEY-----" + "MIIB") == "private-key-block"
    mixed = "Zq8Lm2Xc5Vb7Nk1Jh4" + "Gf6Ds9Ap3Wo0EuRtYiUpAsDfGhJkLz"
    assert reason("blob", mixed) == "high-entropy-value"
    assert reason("client_token", FAKE_HEX_TOKEN) == "key-like-name"
    assert reason("build_hash", FAKE_HEX_TOKEN) == ""                 # hex without a naming hint
    for noise in ("@string/api_key", "$(API_SECRET_KEY)", "${apiSecretKey}", "12345678901234567890",
                  "com.example.app.TokenRefreshService", "short", "", "true",
                  "https://example.com/a/very/long/path/without/credentials"):
        assert reason("api_secret_token", noise) == ""
    assert reason("api_key", None) == "" and reason("api_key", 12345678901234567890) == ""


# --- plist parsing --------------------------------------------------------------

def test_plist_types_are_converted_to_python_values():
    data = parse_plist(plist(
        "<key>s</key><string>text &amp; more</string><key>i</key><integer>-42</integer>"
        "<key>h</key><integer>0x1F</integer><key>r</key><real>1.5e3</real>"
        "<key>t</key><true/><key>f</key><false/><key>d</key><date>2024-01-02T03:04:05Z</date>"
        "<key>b</key><data>\n\taGVsbG8=\n</data><key>a</key><array><string>x</string><integer>1</integer></array>"
        "<key>n</key><dict><key>inner</key><array/></dict><key>e</key><string></string>"))
    assert data == {"s": "text & more", "i": -42, "h": 31, "r": 1500.0, "t": True, "f": False,
                    "d": "2024-01-02T03:04:05Z", "b": b"hello", "a": ["x", 1],
                    "n": {"inner": []}, "e": ""}


@pytest.mark.parametrize("doctype", [
    APPLE_DOCTYPE,
    APPLE_DOCTYPE.replace("-//Apple//", "-//Apple Computer//"),
    APPLE_DOCTYPE.replace("http://", "https://"),
    APPLE_DOCTYPE.replace('" "', '"\n  "'),
    "",
])
def test_only_the_known_apple_doctype_is_tolerated(doctype):
    assert parse_plist(plist("<key>k</key><string>v</string>", doctype=doctype)) == {"k": "v"}


@pytest.mark.parametrize("doctype", [
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd" '
    '[<!ENTITY x "boom">]>',
    '<!DOCTYPE plist SYSTEM "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com.evil.example/PropertyList-1.0.dtd">',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "file:///etc/passwd">',
    "<!DOCTYPE plist>",
    '<!DOCTYPE plist [<!ENTITY % remote SYSTEM "http://203.0.113.5/x.dtd"> %remote;]>',
])
def test_other_doctypes_and_entities_are_rejected_in_plists(doctype):
    assert error_code(parse_plist, plist("<key>k</key><string>&x;</string>", doctype=doctype)) == "doctype"
    assert error_code(parse_plist, plist("<key>k</key><string>v</string>", doctype=doctype)) == "doctype"


def test_a_second_doctype_after_the_apple_one_is_not_accepted():
    xml = plist("<key>k</key><string>v</string>", doctype=APPLE_DOCTYPE + '<!DOCTYPE plist [<!ENTITY x "y">]>')
    assert error_code(parse_plist, xml) == "doctype"


@pytest.mark.parametrize("body", [
    "<key>a</key>", "<string>orphan</string>", "<key>a</key><key>b</key><string>v</string>",
    "<key>a</key><integer>12abc</integer>", "<key>a</key><integer>" + "9" * 5000 + "</integer>",
    "<key>a</key><real>nan</real>", "<key>a</key><real>1e99999</real>",
    "<key>a</key><data>***not base64***</data>", "<key>a</key><script>x</script>",
])
def test_malformed_plist_content_raises_a_clean_error(body):
    assert error_code(parse_plist, plist(body)) == "malformed"


def test_plist_top_level_shape_and_depth_are_enforced():
    assert error_code(parse_plist, '<plist version="1.0"><array/></plist>') == "unexpected-root"
    assert error_code(parse_plist, '<plist version="1.0"><dict/><dict/></plist>') == "malformed"
    assert error_code(parse_plist, '<plist version="1.0"/>') == "malformed"
    nested = "<array>" * 80 + "</array>" * 80
    assert error_code(parse_plist, plist(f"<key>a</key>{nested}")) == "limit"
    assert parse_plist(plist("<key>k</key><string>1</string><key>k</key><string>2</string>")) == {"k": "2"}


# --- Info.plist analysis ----------------------------------------------------------

def test_ats_arbitrary_loads_priority_depends_on_overriding_keys():
    plain = analyze_info_plist(parse_plist(plist(
        "<key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict>")))
    assert one(plain, "ios.ats-arbitrary-loads").severity == "medium"
    overridden = analyze_info_plist(parse_plist(plist(
        "<key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/>"
        "<key>NSAllowsArbitraryLoadsInWebContent</key><true/><key>NSAllowsLocalNetworking</key><true/></dict>")))
    arbitrary = one(overridden, "ios.ats-arbitrary-loads")
    assert arbitrary.severity == "low"
    assert arbitrary.detail["overriding_keys"] == ["NSAllowsArbitraryLoadsInWebContent", "NSAllowsLocalNetworking"]
    assert one(overridden, "ios.ats-web-content").severity == "low"
    assert one(overridden, "ios.ats-local-networking").severity == "info"
    assert not analyze_info_plist({"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": False}})


def test_ats_per_domain_exceptions_list_their_flags():
    found = analyze_info_plist({"NSAppTransportSecurity": {
        "NSExceptionDomains": {
            "legacy.example.com": {"NSExceptionAllowsInsecureHTTPLoads": True, "NSIncludesSubdomains": True,
                                   "NSExceptionMinimumTLSVersion": "TLSv1.0"},
            "cdn.example.net": {"NSExceptionRequiresForwardSecrecy": False},
            "broken.example": "yes",
        },
        "NSPinnedDomains": {"api.example.com": {}},
    }})
    domains = by_kind(found, "ios.ats-exception-domain")
    assert [(s.detail["domain"], s.severity) for s in domains] == [
        ("legacy.example.com", "low"), ("cdn.example.net", "info")]
    assert domains[0].detail["flags"] == [
        "insecure HTTP loads allowed", "minimum TLS version TLSv1.0", "includes subdomains"]
    assert one(found, "ios.ats-pinned-domains").detail["domains"] == ["api.example.com"]


INFO_PLIST = plist(
    "<key>CFBundleIdentifier</key><string>com.example.ios</string>"
    "<key>CFBundleURLTypes</key><array><dict><key>CFBundleURLName</key><string>com.example.ios.auth</string>"
    "<key>CFBundleURLSchemes</key><array><string>ExampleApp</string><string>fb1234567890</string></array></dict>"
    "<dict><key>CFBundleURLSchemes</key><array><string>exampleapp</string><string>ExampleApp</string></array></dict></array>"
    "<key>LSApplicationQueriesSchemes</key><array><string>whatsapp</string><string>tel</string></array>"
    "<key>NSCameraUsageDescription</key><string>Scan documents</string>"
    "<key>NSLocationWhenInUseUsageDescription</key><string>Find nearby stores</string>"
    "<key>UIFileSharingEnabled</key><true/><key>LSSupportsOpeningDocumentsInPlace</key><true/>")
ENTITLEMENTS = plist(
    "<key>get-task-allow</key><true/>"
    "<key>application-identifier</key><string>ABCDE12345.com.example.ios</string>"
    "<key>com.apple.developer.team-identifier</key><string>ABCDE12345</string>"
    "<key>aps-environment</key><string>development</string>"
    "<key>com.apple.security.application-groups</key><array><string>group.com.example.shared</string></array>"
    "<key>keychain-access-groups</key><array><string>ABCDE12345.com.example.ios</string><string>ABCDE12345.*</string></array>"
    "<key>com.apple.developer.associated-domains</key><array><string>applinks:Example.com</string>"
    "<string>applinks:*.example.org?mode=developer</string><string>webcredentials:example.com</string>"
    "<string>applinks:example.com</string></array>")


def test_url_schemes_usage_descriptions_file_sharing_and_queried_schemes():
    found = analyze_info_plist(parse_plist(INFO_PLIST))
    schemes = one(found, "ios.url-schemes")
    assert schemes.severity == "low"
    assert schemes.detail["schemes"] == ["ExampleApp", "fb1234567890", "exampleapp"]
    assert schemes.detail["entries"][0] == {"scheme": "ExampleApp", "url_name": "com.example.ios.auth", "role": ""}
    usage = one(found, "ios.usage-descriptions")
    assert usage.detail["keys"] == {"NSCameraUsageDescription": "Scan documents",
                                    "NSLocationWhenInUseUsageDescription": "Find nearby stores"}
    sharing = one(found, "ios.file-sharing")
    assert sharing.detail["opens_documents_in_place"] is True and "Files app" in sharing.detail["note"]
    assert one(found, "ios.queried-schemes").detail["schemes"] == ["whatsapp", "tel"]
    assert not by_kind(found, "ios.associated-domains")


def test_associated_domains_are_noted_in_info_plist_review_only_with_entitlements():
    info, ent = parse_plist(INFO_PLIST), parse_plist(ENTITLEMENTS)
    noted = one(analyze_info_plist(info, ent), "ios.associated-domains")
    assert noted.detail["universal_link_hosts"] == ["*.example.org", "example.com"]
    assert noted.detail["custom_schemes"] == ["ExampleApp", "fb1234567890", "exampleapp"]
    assert not by_kind(analyze_info_plist(info, {}), "ios.associated-domains")


def test_embedded_plist_keys_are_redacted_and_placeholders_ignored():
    body = (f"<key>GoogleAPIKey</key><string>{FAKE_GOOGLE_KEY}</string>"
            f"<key>Payments</key><dict><key>Keys</key><array><string>plain</string><string>{FAKE_STRIPE_KEY}</string></array></dict>"
            f"<key>FacebookClientToken</key><string>{FAKE_HEX_TOKEN}</string>"
            "<key>SentryAuthToken</key><string>$(SENTRY_AUTH_TOKEN)</string>"
            f"<key>NSCameraUsageDescription</key><string>{FAKE_GOOGLE_KEY}</string>"
            "<key>CFBundleIdentifier</key><string>com.example.ios.secret.tokenwallet</string>")
    found = by_kind(analyze_info_plist(parse_plist(plist(body))), "ios.plist-key")
    assert sorted((s.location, s.detail["reason"]) for s in found) == [
        ("FacebookClientToken", "key-like-name"), ("GoogleAPIKey", "google-api-key"),
        ("Payments.Keys[1]", "stripe-secret-key")]
    text = dump(found)
    for raw in (FAKE_GOOGLE_KEY, FAKE_STRIPE_KEY, FAKE_HEX_TOKEN):
        assert raw not in text


def test_hostile_value_types_in_a_plist_dict_do_not_break_analysis():
    weird = {
        "NSAppTransportSecurity": "yes", "CFBundleURLTypes": [1, "x", {"CFBundleURLSchemes": "notalist"},
                                                               {"CFBundleURLSchemes": [5, None, " ok "]}],
        "LSApplicationQueriesSchemes": {"a": 1}, "UIFileSharingEnabled": "true",
        "NSFooUsageDescription": 7, 5: "non-string key", "blob": b"\x00\x01", "nested": [[[]]],
    }
    found = analyze_info_plist(weird)
    assert one(found, "ios.url-schemes").detail["schemes"] == ["ok"]
    assert one(found, "ios.usage-descriptions").detail["keys"] == {"NSFooUsageDescription": ""}
    assert not by_kind(found, "ios.file-sharing")
    assert analyze_entitlements({"keychain-access-groups": "x", "get-task-allow": "true",
                                 "com.apple.developer.associated-domains": [None, 3]}) == []


# --- entitlements -------------------------------------------------------------------

def test_entitlements_get_task_allow_groups_and_identity():
    found = analyze_entitlements(parse_plist(ENTITLEMENTS))
    assert one(found, "ios.get-task-allow").severity == "medium"
    assert one(found, "ios.app-groups").detail["groups"] == ["group.com.example.shared"]
    keychain = one(found, "ios.keychain-groups")
    assert keychain.severity == "low" and keychain.detail["wildcard_groups"] == ["ABCDE12345.*"]
    identity = one(found, "ios.entitlement-inventory")
    assert identity.detail["aps_environment"] == "development" and identity.severity == "info"
    assert found[0].severity == "medium" and dump(found) == dump(analyze_entitlements(parse_plist(ENTITLEMENTS)))


def test_entitlements_associated_domains_split_by_service_with_modes_and_wildcards():
    found = analyze_entitlements(parse_plist(ENTITLEMENTS))
    domains = one(found, "ios.associated-domains")
    assert domains.detail["applinks"] == ["*.example.org", "example.com"]
    assert domains.detail["webcredentials"] == ["example.com"]
    assert domains.detail["wildcards"] == ["*.example.org"]
    assert "2 applinks" in domains.title and "1 webcredentials" in domains.title
    mode = one(found, "ios.associated-domains-alternate-mode")
    assert mode.detail["entries"][0]["mode"] == "developer"


def test_release_style_entitlements_produce_no_debug_signal():
    release = {"get-task-allow": False, "keychain-access-groups": ["TEAM.com.example.ios"],
               "com.apple.developer.default-data-protection": "NSFileProtectionNone",
               "com.apple.security.cs.disable-library-validation": True}
    found = analyze_entitlements(release)
    assert not by_kind(found, "ios.get-task-allow")
    assert one(found, "ios.keychain-groups").severity == "info"
    assert one(found, "ios.entitlement-inventory").severity == "low"
    assert one(found, "ios.hardened-runtime-exceptions").detail["keys"] == [
        "com.apple.security.cs.disable-library-validation"]
    assert analyze_entitlements({}) == []


# --- deep link inventory --------------------------------------------------------------

def test_deep_link_inventory_combines_platforms_sorted_and_deduplicated():
    body = (f'<activity android:name=".Open" android:exported="true" android:permission="com.example.app.P">'
            f'<intent-filter android:autoVerify="true">{VIEW}{BROWSABLE}'
            '<data android:scheme="https" android:host="example.com" android:pathPrefix="/open"/></intent-filter>'
            f'<intent-filter>{VIEW}{BROWSABLE}<data android:scheme="exampleapp" android:host="open"/></intent-filter>'
            f'<intent-filter>{VIEW}{BROWSABLE}<data android:scheme="exampleapp" android:host="open"/></intent-filter>'
            '</activity><service android:name=".S"><intent-filter><data android:scheme="svc"/></intent-filter></service>')
    rows = deep_link_inventory(parsed(body), parse_plist(INFO_PLIST), parse_plist(ENTITLEMENTS))
    assert [(r["platform"], r["kind"], r["pattern"]) for r in rows] == [
        ("android", "app-link", "https://example.com/open*"),
        ("android", "custom-scheme", "exampleapp://open/*"),
        ("ios", "custom-scheme", "exampleapp://*"),
        ("ios", "custom-scheme", "exampleapp://*"),
        ("ios", "custom-scheme", "fb1234567890://*"),
        ("ios", "universal-link", "https://*.example.org/*"),
        ("ios", "universal-link", "https://example.com/*"),
    ]
    assert len({tuple(sorted(r)) for r in rows}) == 1                 # identical key set on every row
    android = rows[0]
    assert (android["verified"], android["exported"], android["permission"], android["component"]) == (
        True, True, "com.example.app.P", "com.example.app.Open")
    assert [r["component"] for r in rows[2:4]] == ["", "com.example.ios.auth"]
    assert rows == deep_link_inventory(parsed(body), parse_plist(INFO_PLIST), parse_plist(ENTITLEMENTS))
    assert json.loads(json.dumps(rows))


def test_deep_link_inventory_accepts_any_subset_of_inputs():
    assert deep_link_inventory() == []
    assert deep_link_inventory(ios_plist={}) == []
    only_ios = deep_link_inventory(entitlements=parse_plist(ENTITLEMENTS))
    assert {r["kind"] for r in only_ios} == {"universal-link"}
    assert deep_link_inventory(parsed('<activity android:name=".A"/>')) == []


# --- hostile input and performance -----------------------------------------------------

def test_link_pattern_cross_product_is_bounded():
    data = "".join(f'<data android:scheme="s{i}" android:host="h{i}.example" android:pathPrefix="/p{i}"/>'
                   for i in range(60))
    m = parsed(f'<activity android:name=".A" android:exported="true"><intent-filter>{VIEW}{BROWSABLE}{data}</intent-filter></activity>')
    assert len(m.components[0].intent_filters[0].link_patterns()) == mod.MAX_ITEMS
    assert len(deep_link_inventory(m)) <= mod.MAX_ITEMS
    deep = one(analyze_android_manifest(m), "android.deeplink-activity")
    assert len(deep.detail["patterns"]) <= mod.MAX_ITEMS and len(deep.evidence) <= 300


def test_control_characters_and_markup_in_values_stay_inert_in_output():
    body = ('<activity android:name="&#10;&#9;Evil&lt;script&gt;&#x202E;" android:exported="true"/>'
            '<meta-data android:name="note&#13;&#10;injected: line" android:value="v"/>')
    found = signals(body)
    exported = one(found, "android.exported-activity")
    assert "\n" not in exported.title and "\n" not in exported.evidence and "\t" not in exported.location
    assert "\n" not in parsed(body).meta_data[0].name


@pytest.mark.parametrize("builder", [
    lambda n: f'<manifest {NS} package="a"><application>' + '<activity android:name=".A" android:exported="true"/>' * (n // 52) + "</application></manifest>",
    lambda n: f'<manifest {NS} package="a"><application><meta-data android:name="api_key" android:value="' + ("ey" + "J") * (n // 3) + '"/></application></manifest>',
    lambda n: f'<manifest {NS} package="a"><application>' + ('<meta-data android:name="secret_token" android:value="' + ("ey" + "JhbGciOiJ") * 40 + '.ey' + 'J"/>') * (n // 500) + "</application></manifest>",
    lambda n: "<manifest " + 'a="' + "&amp;" * (n // 5) + '"/>',
    lambda n: "<manifest>" + "<a>" * (n // 3),
    lambda n: "<!DOCTYPE " + "x" * n,
    lambda n: "<!--" + "-" * n,
])
def test_one_megabyte_of_hostile_manifest_text_is_handled_quickly(builder):
    payload = builder(1_000_000)
    assert len(payload) >= 900_000
    started = time.perf_counter()
    try:
        found = analyze_android_manifest(parse_android_manifest(payload))
        assert len(found) <= mod.MAX_SIGNALS
    except MobileConfigError:
        pass
    assert time.perf_counter() - started < 2.0


def test_one_megabyte_plist_and_string_resources_are_handled_quickly():
    entries = "".join(f"<key>api_key_{i}</key><string>{'Ab1' * 30}{i}</string>" for i in range(8000))
    payload = plist(entries + "<key>pad</key><string>" + ("ey" + "J.") * 60_000 + "</string>")
    strings = "<resources>" + "".join(
        f'<string name="token_{i}">{"xY9-" * 25}{i}</string>' for i in range(8000)) + "</resources>"
    assert len(payload) >= 1_000_000 and len(strings) >= 900_000
    started = time.perf_counter()
    found = analyze_info_plist(parse_plist(payload))
    resources = analyze_string_resources(strings)
    assert time.perf_counter() - started < 2.0
    assert len(found) <= mod.MAX_SIGNALS and len(resources) <= mod.MAX_SIGNALS
    assert found[-1].kind == "mobile_manifest.truncated"


def test_module_exports_and_result_objects_offer_to_dict():
    for name in mod.__all__:
        assert hasattr(mod, name)
    for cls in (mod.IntentData, mod.IntentFilter, mod.MetaData, mod.Component, mod.CustomPermission,
                mod.ApplicationInfo, mod.AndroidManifest, mod.TrustAnchor, mod.Pin, mod.PinSet,
                mod.NscDomain, mod.NscConfig, mod.NetworkSecurityConfig):
        assert callable(getattr(cls, "to_dict"))
    assert issubclass(MobileConfigError, Exception) and MobileConfigError("x").code == "malformed"
