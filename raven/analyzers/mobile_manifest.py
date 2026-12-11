"""Offline review of mobile app configuration text.

Purpose
-------
Turn configuration files that a researcher has *already extracted* from an app
in a program's scope into a structured inventory and a list of review signals:

* a decoded ``AndroidManifest.xml`` (apktool / jadx output),
* ``res/xml/network_security_config.xml``,
* ``res/values/strings.xml``,
* an iOS ``Info.plist`` in XML form,
* an ``.entitlements`` plist in XML form.

Limits
------
* **Offline and pure.** Nothing here opens a socket, resolves a name, reads or
  writes a file, or spawns a process. Every function transforms the text or the
  objects it is given. Hosts named in the configuration (app-link domains,
  associated domains) are listed for manual review and never contacted.
* **No unpacking and no binary decoding.** APK/IPA archives, compiled binary
  AXML manifests and binary plists are recognised by their magic bytes and
  rejected with :class:`MobileConfigError`; decode them first (apktool, jadx,
  ``plutil -convert xml1``) and pass the XML text.
* **XML is hostile input.** Any ``DOCTYPE``/``ENTITY`` declaration is rejected,
  with one exception: the fixed, well-known Apple plist ``DOCTYPE`` line is
  blanked out before parsing a plist. Entities are never expanded, input size,
  element count, attribute count and nesting depth are bounded.
* **Signals are review priorities, not verdicts.** An exported component, a
  custom URL scheme or a cleartext flag is something to test by hand on the
  researcher's own device and account, not a finding by itself.
* **Resource references are not resolved.** A value such as ``@bool/debug`` or
  ``@string/maps_key`` is reported as unresolved; the module only sees the text
  it is given. apktool keeps SDK levels in ``apktool.yml``, so they can be
  supplied through ``min_sdk=`` / ``target_sdk=``.
* **Secrets are redacted.** Values that look like keys are masked when they are
  parsed, so neither the result objects nor the signals carry the raw value.
"""
from __future__ import annotations

import base64
import binascii
import datetime as _dt
import math
import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Optional
from xml.parsers import expat

from raven.analyzers.base import MAX_INPUT_CHARS, Signal, bound, clip, redact, sort_signals

__all__ = [
    "MobileConfigError",
    "IntentData",
    "IntentFilter",
    "MetaData",
    "Component",
    "CustomPermission",
    "ApplicationInfo",
    "AndroidManifest",
    "TrustAnchor",
    "Pin",
    "PinSet",
    "NscDomain",
    "NscConfig",
    "NetworkSecurityConfig",
    "parse_android_manifest",
    "analyze_android_manifest",
    "parse_network_security_config",
    "analyze_network_security_config",
    "analyze_string_resources",
    "parse_plist",
    "analyze_info_plist",
    "analyze_entitlements",
    "deep_link_inventory",
]

ANALYZER = "mobile_manifest"
ANDROID_NS = "http://schemas.android.com/apk/res/android"

# Hard ceilings. Real manifests of very large apps stay far below these.
MAX_XML_CHARS = MAX_INPUT_CHARS
MAX_DEPTH = 64
MAX_NODES = 100_000
MAX_ATTRS = 256
MAX_NAME_CHARS = 512
MAX_COMPONENTS = 5_000
MAX_ITEMS = 200            # per-list ceiling (filters, actions, patterns, detail lists)
MAX_SIGNALS = 2_000
MAX_SECRET_SCAN = 512      # characters of one value inspected for key-like shape
MAX_SECRET_CHECKS = 5_000  # values inspected per document

_REF_MANIFEST = "https://developer.android.com/guide/topics/manifest/manifest-intro"
_REF_EXPORTED = "https://developer.android.com/privacy-and-security/risks/android-exported"
_REF_PROVIDER = "https://developer.android.com/guide/topics/manifest/provider-element"
_REF_ALIAS = "https://developer.android.com/guide/topics/manifest/activity-alias-element"
_REF_DEEPLINK = "https://developer.android.com/training/app-links"
_REF_BACKUP = "https://developer.android.com/identity/data/autobackup"
_REF_NSC = "https://developer.android.com/privacy-and-security/security-config"
_REF_PERMISSION = "https://developer.android.com/guide/topics/manifest/permission-element"
_REF_TASKS = "https://developer.android.com/guide/components/activities/tasks-and-back-stack"
_REF_MASVS = "https://mas.owasp.org/MASVS/"
_REF_ATS = "https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity"
_REF_URL_SCHEME = "https://developer.apple.com/documentation/xcode/defining-a-custom-url-scheme-for-your-app"
_REF_ASSOCIATED = "https://developer.apple.com/documentation/xcode/supporting-associated-domains"
_REF_ENTITLEMENTS = "https://developer.apple.com/documentation/bundleresources/entitlements"


class MobileConfigError(Exception):
    """Raised when input cannot be reviewed as mobile configuration text.

    ``code`` is a stable machine id: ``type``, ``empty``, ``too-large``,
    ``binary-axml``, ``binary-plist``, ``archive``, ``binary``, ``doctype``,
    ``limit``, ``malformed`` or ``unexpected-root``.
    """

    def __init__(self, message: str, code: str = "malformed") -> None:
        super().__init__(message)
        self.code = code


# --- bounded XML reading ----------------------------------------------------

class _Node:
    """Minimal element: tag, raw attributes, children and direct character data."""

    __slots__ = ("tag", "attrs", "children", "parts")

    def __init__(self, tag: str, attrs: dict) -> None:
        self.tag = tag
        self.attrs = attrs
        self.children: list = []
        self.parts: list = []

    @property
    def text(self) -> str:
        return "".join(self.parts)

    def find_all(self, tag: str) -> list:
        return [child for child in self.children if child.tag == tag]

    def find(self, tag: str) -> Optional["_Node"]:
        for child in self.children:
            if child.tag == tag:
                return child
        return None


def _coerce_text(data: Any, what: str) -> str:
    """Return bounded XML text, rejecting binary formats by their magic bytes."""
    if isinstance(data, (bytes, bytearray, memoryview)):
        if len(data) > MAX_XML_CHARS * 4:
            raise MobileConfigError(f"{what}: input is larger than the supported size", "too-large")
        raw = bytes(data)
        _reject_magic(raw[:8].decode("latin-1"), what)
        if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
            text = raw.decode("utf-16", "replace")
        else:
            text = raw.decode("utf-8-sig", "replace")
    elif isinstance(data, str):
        text = data
    else:
        raise MobileConfigError(
            f"{what}: expected XML text (str or bytes), got {type(data).__name__}", "type")
    if len(text) > MAX_XML_CHARS:
        raise MobileConfigError(
            f"{what}: input is larger than {MAX_XML_CHARS} characters", "too-large")
    if text.startswith("\ufeff"):
        text = text[1:]
    _reject_magic(text[:8], what)
    if not text.strip():
        raise MobileConfigError(f"{what}: input is empty", "empty")
    if "\x00" in text[:4096]:
        raise MobileConfigError(
            f"{what}: input contains NUL bytes and is not XML text; decode it first", "binary")
    return text


def _reject_magic(head: str, what: str) -> None:
    if head.startswith("\x03\x00\x08\x00"):
        raise MobileConfigError(
            f"{what}: input is a compiled binary XML (AXML) file; decode it first with "
            "apktool or jadx and pass the XML text", "binary-axml")
    if head.startswith("bplist"):
        raise MobileConfigError(
            f"{what}: input is a binary plist; convert it to XML first "
            "(for example 'plutil -convert xml1') and pass the XML text", "binary-plist")
    if head.startswith("PK\x03\x04"):
        raise MobileConfigError(
            f"{what}: input is a zip archive (APK/IPA); unpack and decode it first, "
            "this module only reads extracted XML text", "archive")


def _forbid(construct: str, what: str) -> Callable:
    def handler(*_args: Any) -> None:
        raise MobileConfigError(
            f"{what}: {construct} declarations are not allowed in reviewed XML", "doctype")
    return handler


def _parse_xml(text: str, what: str) -> _Node:
    """Parse into a bounded element tree. No namespace processing, no entities."""
    parser = expat.ParserCreate()
    parser.buffer_text = True
    stack: list = []
    state = {"root": None, "count": 0}

    def start(tag: str, attrs: dict) -> None:
        if len(stack) >= MAX_DEPTH:
            raise MobileConfigError(f"{what}: nesting is deeper than {MAX_DEPTH} levels", "limit")
        state["count"] += 1
        if state["count"] > MAX_NODES:
            raise MobileConfigError(f"{what}: more than {MAX_NODES} elements", "limit")
        if len(attrs) > MAX_ATTRS:
            raise MobileConfigError(
                f"{what}: an element has more than {MAX_ATTRS} attributes", "limit")
        node = _Node(tag, attrs)
        if stack:
            stack[-1].children.append(node)
        else:
            state["root"] = node
        stack.append(node)

    def end(_tag: str) -> None:
        stack.pop()

    def chars(data: str) -> None:
        if stack:
            stack[-1].parts.append(data)

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = chars
    # Any DTD is refused before its internal subset is read, so no entity can be
    # declared; the remaining handlers are defence in depth.
    parser.StartDoctypeDeclHandler = _forbid("DOCTYPE", what)
    parser.EntityDeclHandler = _forbid("ENTITY", what)
    parser.UnparsedEntityDeclHandler = _forbid("ENTITY", what)
    parser.NotationDeclHandler = _forbid("NOTATION", what)
    parser.ExternalEntityRefHandler = _forbid("external entity", what)
    try:
        parser.Parse(text, True)
    except MobileConfigError:
        raise
    except expat.ExpatError as exc:
        reason = expat.ErrorString(exc.code) if isinstance(exc.code, int) else "syntax error"
        raise MobileConfigError(
            f"{what}: not well-formed XML ({reason} at line {exc.lineno}, column {exc.offset})",
            "malformed") from None
    except (UnicodeError, ValueError, RecursionError, MemoryError):
        raise MobileConfigError(f"{what}: text cannot be parsed as XML", "malformed") from None
    root = state["root"]
    if root is None:
        raise MobileConfigError(f"{what}: no root element", "malformed")
    return root


# --- small value helpers ----------------------------------------------------

def _s(value: Any, limit: int = MAX_NAME_CHARS) -> str:
    return clip(value, limit) if value else ""


def _bool(value: str) -> Optional[bool]:
    text = value.strip().lower()
    if text in ("true", "1", "-1", "0xffffffff"):
        return True
    if text in ("false", "0", "0x0", "0x00000000"):
        return False
    return None


_INT_RE = re.compile(r"-?[0-9]{1,9}\Z")
_HEX_RE = re.compile(r"0x[0-9a-fA-F]{1,8}\Z")


def _int(value: str) -> Optional[int]:
    text = value.strip()
    if _INT_RE.match(text):
        return int(text)
    if _HEX_RE.match(text):
        return int(text, 16)
    return None


def _unique(values: Any, limit: int = MAX_ITEMS) -> list:
    out = list(dict.fromkeys(v for v in values if v))
    return out[:limit]


def _cap(values: Any, limit: int = MAX_ITEMS) -> list:
    return list(values)[:limit]


def _signal(kind: str, title: str, severity: str, confidence: float, evidence: str = "",
            location: str = "", detail: Optional[dict] = None, references: tuple = ()) -> Signal:
    return Signal(analyzer=ANALYZER, kind=f"{ANALYZER}.{kind}", title=clip(title, 200),
                  severity=severity, confidence=confidence, evidence=evidence,
                  location=clip(location, 200), detail=detail or {}, references=references)


def _finish(signals: list) -> list:
    ordered = sort_signals(signals)
    if len(ordered) > MAX_SIGNALS:
        omitted = len(ordered) - (MAX_SIGNALS - 1)
        ordered = ordered[: MAX_SIGNALS - 1]
        ordered.append(_signal(
            "truncated", f"{omitted} lower-priority signals were omitted", "info", 1.0,
            detail={"omitted": omitted, "limit": MAX_SIGNALS}))
    return ordered


# --- key-like value detection -----------------------------------------------

# Vendor prefixes are assembled from pieces so this file never contains a
# contiguous credential-shaped literal.
_KNOWN_TOKENS = (
    ("google-api-key", re.compile("AI" + "za" + r"[0-9A-Za-z_-]{35}", re.ASCII)),
    ("aws-access-key-id", re.compile("A[KS]" + "IA" + r"[0-9A-Z]{16}", re.ASCII)),
    ("stripe-secret-key", re.compile("[sr]k" + "_" + "(?:live|test)" + "_" + r"[0-9A-Za-z]{16,128}", re.ASCII)),
    ("github-token", re.compile("gh" + "[pousr]" + "_" + r"[0-9A-Za-z]{36,255}", re.ASCII)),
    ("slack-token", re.compile("xo" + "x[abprs]" + r"-[0-9A-Za-z-]{10,255}", re.ASCII)),
    ("google-oauth-client-secret", re.compile("GOC" + "SPX" + r"-[0-9A-Za-z_-]{20,64}", re.ASCII)),
    ("sendgrid-api-key", re.compile("S" + "G" + r"\.[0-9A-Za-z_-]{16,32}\.[0-9A-Za-z_-]{16,64}", re.ASCII)),
    ("jwt", re.compile(r"eyJ[0-9A-Za-z_-]{8,400}\.eyJ[0-9A-Za-z_-]{8,400}\.[0-9A-Za-z_-]{0,400}", re.ASCII)),
)
_HIGH_PRIORITY_TOKENS = frozenset({
    "aws-access-key-id", "stripe-secret-key", "github-token", "slack-token",
    "google-oauth-client-secret", "sendgrid-api-key", "private-key-block",
})
# Values are cut into candidate tokens first and each token is matched whole, so
# the scan is linear no matter what the value contains.
_TOKEN_SPLIT = re.compile(r"[^0-9A-Za-z_.-]+", re.ASCII)
_NAME_HINT = re.compile(
    r"api[_.-]?key|apikey|secret|token|passw|private[_.-]?key|access[_.-]?key|auth[_.-]?key"
    r"|credential|license[_.-]?key|licence[_.-]?key|app[_.-]?key|sdk[_.-]?key|signing",
    re.IGNORECASE | re.ASCII)
_URL_CREDENTIALS = re.compile(
    r"[A-Za-z][A-Za-z0-9+.-]{1,20}://[^/\s:@]{1,256}:[^/\s@]{1,256}@", re.ASCII)
_KEY_CHARS = re.compile(r"[0-9A-Za-z_+/=.:~-]{1,512}\Z", re.ASCII)
_B64_CHARS = re.compile(r"[0-9A-Za-z_+/=-]{1,512}\Z", re.ASCII)
_DOTTED_NAME = re.compile(r"[A-Za-z_$][0-9A-Za-z_$]{0,80}(?:\.[A-Za-z_$][0-9A-Za-z_$]{0,80}){1,24}\Z", re.ASCII)
_PLACEHOLDER_WORDS = (
    "your_", "your-", "example", "changeme", "placeholder", "xxxx", "todo", "dummy",
    "sample", "replace", "insert", "redacted",
)


def _entropy(value: str) -> float:
    counts = Counter(value)
    total = len(value)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def _is_noise(value: str) -> bool:
    """Values that are never worth flagging: references, placeholders, names, URLs."""
    if value[:1] in "@?$%<{" or value.isdigit():
        return True
    if any(c.isspace() for c in value) or "://" in value:
        return True
    lowered = value.lower()
    if lowered in ("true", "false", "null", "none", "yes", "no"):
        return True
    if any(word in lowered for word in _PLACEHOLDER_WORDS):
        return True
    return bool(_DOTTED_NAME.match(value))


def _secret_reason(name: str, value: Any) -> str:
    """Why ``value`` looks like a credential, or an empty string when it does not."""
    if not isinstance(value, str):
        return ""
    text = bound(value, MAX_SECRET_SCAN).strip()
    if len(text) < 12:
        return ""
    if "-----BEGIN " in text and "PRIVATE KEY" in text:
        return "private-key-block"
    for token in _TOKEN_SPLIT.split(text)[:32]:
        if len(token) < 16:
            continue
        for label, pattern in _KNOWN_TOKENS:
            if pattern.fullmatch(token):
                return label
    if _URL_CREDENTIALS.match(text):
        return "url-with-credentials"
    if _is_noise(text):
        return ""
    has_digit = any(c.isdigit() for c in text)
    has_upper = any(c.isupper() for c in text)
    has_lower = any(c.islower() for c in text)
    if _NAME_HINT.search(bound(name, 256)) and len(text) >= 16 and _KEY_CHARS.match(text):
        if has_digit or (has_upper and has_lower):
            return "key-like-name"
    if len(text) >= 32 and _B64_CHARS.match(text) and has_digit and has_upper and has_lower:
        if _entropy(text) >= 4.3:
            return "high-entropy-value"
    return ""


def _secret_priority(reason: str) -> tuple:
    if reason in _HIGH_PRIORITY_TOKENS:
        return "medium", 0.8
    if reason in ("google-api-key", "jwt", "url-with-credentials"):
        return "low", 0.75
    if reason == "key-like-name":
        return "low", 0.5
    return "info", 0.35


def _secret_signal(kind: str, label: str, name: str, shown: str, reason: str, location: str) -> Signal:
    severity, confidence = _secret_priority(reason)
    return _signal(
        kind, f"{label} looks like an embedded key: {clip(name, 80)}", severity, confidence,
        evidence=f"{clip(name, 120)} = {shown}", location=location,
        detail={"name": _s(name), "value": shown, "reason": reason,
                "note": "Value is redacted. Confirm what the key grants with the program's "
                        "rules in mind before using it anywhere."},
        references=(_REF_MASVS,))


# --- Android manifest model ---------------------------------------------------

@dataclass
class IntentData:
    """One ``<data>`` element of an intent filter."""

    scheme: str = ""
    host: str = ""
    port: str = ""
    path: str = ""
    path_prefix: str = ""
    path_pattern: str = ""
    path_suffix: str = ""
    path_advanced_pattern: str = ""
    mime_type: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class IntentFilter:
    actions: list = field(default_factory=list)
    categories: list = field(default_factory=list)
    data: list = field(default_factory=list)
    auto_verify: bool = False
    priority: Optional[int] = None

    @property
    def browsable(self) -> bool:
        return "android.intent.category.BROWSABLE" in self.categories

    @property
    def is_launcher(self) -> bool:
        return "android.intent.action.MAIN" in self.actions and any(
            c.endswith("LAUNCHER") for c in self.categories)

    def schemes(self) -> list:
        return _unique(d.scheme.lower() for d in self.data)

    def link_patterns(self) -> list:
        """URL patterns this filter accepts.

        Android merges every ``<data>`` element of one filter: any listed scheme
        combines with any listed authority and any listed path, so the result is
        the cross product (bounded to ``MAX_ITEMS``).
        """
        schemes = self.schemes()
        if not schemes:
            return []
        hosts = _unique((d.host.lower(), d.port) for d in self.data if d.host)
        paths: list = []
        for d in self.data:
            for kind, value in (("exact", d.path), ("prefix", d.path_prefix),
                                ("pattern", d.path_pattern), ("suffix", d.path_suffix),
                                ("advanced", d.path_advanced_pattern)):
                if value:
                    paths.append((kind, value))
        paths = _unique(paths)
        out: list = []
        for scheme in schemes:
            for host, port in hosts or [("", "")]:
                authority = (host + (f":{port}" if port else "")) if host else "*"
                for kind, value in paths or [("any", "")]:
                    if kind == "any":
                        shown = "/*" if host else ""
                    elif kind == "prefix":
                        shown = value + "*"
                    elif kind == "suffix":
                        shown = "*" + value
                    else:
                        shown = value
                    out.append({"scheme": scheme, "host": host, "port": port, "path": value,
                                "path_kind": kind, "pattern": f"{scheme}://{authority}{shown}"})
                    if len(out) >= MAX_ITEMS:
                        return out
        return out

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class MetaData:
    """``<meta-data>`` entry. ``value`` is already redacted when ``redacted`` is true."""

    name: str
    value: str = ""
    resource: str = ""
    redacted: bool = False
    reason: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Component:
    kind: str                           # activity | activity-alias | service | receiver | provider
    name: str
    exported: Optional[bool] = None     # explicit android:exported, None when absent/unresolved
    is_exported: bool = False           # effective value after the default rules
    exported_reason: str = ""
    exported_raw: str = ""
    enabled: Optional[bool] = None
    permission: str = ""
    read_permission: str = ""
    write_permission: str = ""
    intent_filters: list = field(default_factory=list)
    authorities: list = field(default_factory=list)
    grant_uri_permissions: Optional[bool] = None
    grant_uri_patterns: list = field(default_factory=list)
    path_permissions: list = field(default_factory=list)
    launch_mode: str = ""
    task_affinity: Optional[str] = None
    allow_task_reparenting: Optional[bool] = None
    target_activity: str = ""
    process: str = ""
    meta_data: list = field(default_factory=list)

    @property
    def is_launcher(self) -> bool:
        return any(f.is_launcher for f in self.intent_filters)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CustomPermission:
    name: str
    protection_level: str = "normal"    # as written (default "normal")
    base_level: str = "normal"          # normal | dangerous | signature | signatureOrSystem | internal | unknown
    group: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ApplicationInfo:
    name: str = ""
    debuggable: Optional[bool] = None
    allow_backup: Optional[bool] = None
    uses_cleartext_traffic: Optional[bool] = None
    test_only: Optional[bool] = None
    enabled: Optional[bool] = None
    network_security_config: str = ""
    full_backup_content: str = ""
    data_extraction_rules: str = ""
    backup_agent: str = ""
    permission: str = ""
    task_affinity: Optional[str] = None
    # Flags whose value is a resource reference the module cannot resolve.
    unresolved: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class AndroidManifest:
    package: str = ""
    version_code: str = ""
    version_name: str = ""
    min_sdk: Optional[int] = None
    target_sdk: Optional[int] = None
    max_sdk: Optional[int] = None
    compile_sdk: Optional[int] = None
    sdk_source: str = "unknown"         # manifest | argument | unknown
    shared_user_id: str = ""
    uses_permissions: list = field(default_factory=list)
    custom_permissions: list = field(default_factory=list)
    has_application: bool = False
    application: ApplicationInfo = field(default_factory=ApplicationInfo)
    components: list = field(default_factory=list)
    meta_data: list = field(default_factory=list)
    truncated: bool = False

    @property
    def effective_target_sdk(self) -> Optional[int]:
        """``targetSdkVersion``, falling back to ``minSdkVersion`` as the platform does."""
        return self.target_sdk if self.target_sdk is not None else self.min_sdk

    def components_of(self, kind: str) -> list:
        return [c for c in self.components if c.kind == kind]

    def guard_of(self, component: Component) -> dict:
        """Effective permission guard of a component.

        The application-level ``android:permission`` is the default for activities,
        services, receivers and providers. For an ``activity-alias`` only its own
        attribute is used: the documentation states that it supplants the target's
        permission and that no permission is needed through the alias when unset.
        """
        default = "" if component.kind == "activity-alias" else self.application.permission
        base = component.permission or default
        if component.kind == "provider":
            return {"read": component.read_permission or base,
                    "write": component.write_permission or base}
        return {"launch": base}

    def to_dict(self) -> dict:
        data = asdict(self)
        data["effective_target_sdk"] = self.effective_target_sdk
        return data


_COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")
_BASE_LEVELS = {0: "normal", 1: "dangerous", 2: "signature", 3: "signatureOrSystem", 4: "internal"}
_BASE_LEVEL_NAMES = {name.lower(): name for name in _BASE_LEVELS.values()}


def _android_getter(root: _Node) -> Callable:
    """Attribute reader for the ``android:`` namespace without namespace processing.

    Prefixes bound to the Android namespace on the root are honoured (obfuscated
    builds rename the prefix). ``android`` is assumed when the root declares no
    binding for it, which keeps hand-trimmed fragments readable.
    """
    prefixes: list = []
    android_declared = False
    for key, value in root.attrs.items():
        if key.startswith("xmlns:"):
            prefix = key[6:]
            if prefix == "android":
                android_declared = True
            if value == ANDROID_NS:
                prefixes.append(prefix)
    if not android_declared:
        prefixes.append("android")
    prefixes = sorted(set(prefixes))

    def get(node: _Node, name: str, default: Any = "") -> Any:
        for prefix in prefixes:
            value = node.attrs.get(f"{prefix}:{name}")
            if value is not None:
                return _s(value.strip())
        return default

    return get


def _resolve_class(package: str, name: str) -> str:
    if not name:
        return ""
    if name.startswith("."):
        name = package + name
    elif "." not in name and package:
        name = f"{package}.{name}"
    return _s(name)


def _base_level(raw: str) -> str:
    if not raw:
        return "normal"
    number = _int(raw)
    if number is not None:
        return _BASE_LEVELS.get(number & 0xF, "unknown")
    first = raw.split("|", 1)[0].strip().lower()
    return _BASE_LEVEL_NAMES.get(first, "unknown")


def _parse_meta(node: _Node, get: Callable) -> MetaData:
    name = get(node, "name")
    value = get(node, "value")
    reason = _secret_reason(name, value)
    return MetaData(name=name, value=redact(value) if reason else value,
                    resource=get(node, "resource"), redacted=bool(reason), reason=reason)


def _parse_filter(node: _Node, get: Callable) -> IntentFilter:
    data = [
        IntentData(
            scheme=get(d, "scheme"), host=get(d, "host"), port=get(d, "port"),
            path=get(d, "path"), path_prefix=get(d, "pathPrefix"),
            path_pattern=get(d, "pathPattern"), path_suffix=get(d, "pathSuffix"),
            path_advanced_pattern=get(d, "pathAdvancedPattern"), mime_type=get(d, "mimeType"))
        for d in node.find_all("data")[:MAX_ITEMS]
    ]
    return IntentFilter(
        actions=_unique(get(a, "name") for a in node.find_all("action")),
        categories=_unique(get(c, "name") for c in node.find_all("category")),
        data=data,
        auto_verify=_bool(get(node, "autoVerify")) is True,
        priority=_int(get(node, "priority")))


def _exported_state(kind: str, raw: str, has_filters: bool, target: Optional[int]) -> tuple:
    """Return ``(explicit, effective, reason)`` for a component's exported status."""
    explicit = _bool(raw) if raw else None
    if explicit is not None:
        return explicit, explicit, f"android:exported is set to {str(explicit).lower()} explicitly"
    if raw:
        return None, False, (
            f"android:exported holds an unresolved value ({clip(raw, 60)}); resolve the "
            "resource by hand, it is treated as not exported here")
    if kind == "provider":
        if target is None:
            return None, False, (
                "android:exported is not set; SDK levels are absent from this manifest, so the "
                "default for targetSdkVersion 17 or higher (not exported) is assumed; the "
                "default is exported when targetSdkVersion is 16 or lower")
        if target < 17:
            return None, True, (
                "android:exported is not set; content providers are exported by default when "
                f"targetSdkVersion is 16 or lower (effective target {target})")
        return None, False, (
            "android:exported is not set; content providers are not exported by default when "
            f"targetSdkVersion is 17 or higher (effective target {target})")
    if has_filters:
        reason = ("android:exported is not set; the component declares an intent-filter, so the "
                  "legacy default is exported")
        if target is not None and target >= 31:
            reason += (f" (targetSdkVersion {target} requires an explicit value: Android 12 and "
                       "later refuse to install the app, older devices treat it as exported)")
        return None, True, reason
    return None, False, ("android:exported is not set and there is no intent-filter, so the "
                         "default is not exported")


def _parse_component(node: _Node, get: Callable, package: str, target: Optional[int]) -> Component:
    kind = node.tag
    filters = [_parse_filter(f, get) for f in node.find_all("intent-filter")[:MAX_ITEMS]]
    raw_exported = get(node, "exported")
    explicit, effective, reason = _exported_state(kind, raw_exported, bool(filters), target)
    component = Component(
        kind=kind,
        name=_resolve_class(package, get(node, "name")),
        exported=explicit, is_exported=effective, exported_reason=reason,
        exported_raw=raw_exported,
        enabled=_bool(get(node, "enabled")) if get(node, "enabled") else None,
        permission=get(node, "permission"),
        intent_filters=filters,
        launch_mode=get(node, "launchMode"),
        task_affinity=get(node, "taskAffinity", None),
        allow_task_reparenting=(
            _bool(get(node, "allowTaskReparenting")) if get(node, "allowTaskReparenting") else None),
        target_activity=_resolve_class(package, get(node, "targetActivity")),
        process=get(node, "process"),
        meta_data=[_parse_meta(m, get) for m in node.find_all("meta-data")[:MAX_ITEMS]],
    )
    if kind == "provider":
        component.read_permission = get(node, "readPermission")
        component.write_permission = get(node, "writePermission")
        component.authorities = _unique(
            part.strip() for part in get(node, "authorities").split(";"))
        grant = get(node, "grantUriPermissions")
        component.grant_uri_permissions = _bool(grant) if grant else None
        component.grant_uri_patterns = _cap(
            {"path": get(g, "path"), "path_prefix": get(g, "pathPrefix"),
             "path_pattern": get(g, "pathPattern")}
            for g in node.find_all("grant-uri-permission"))
        component.path_permissions = _cap(
            {"path": get(p, "path"), "path_prefix": get(p, "pathPrefix"),
             "path_pattern": get(p, "pathPattern"), "permission": get(p, "permission"),
             "read_permission": get(p, "readPermission"),
             "write_permission": get(p, "writePermission")}
            for p in node.find_all("path-permission"))
    return component


def _sdk_argument(value: Any, name: str) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 10_000:
        raise MobileConfigError(f"{name} must be a positive integer API level", "type")
    return value


def parse_android_manifest(xml_text: Any, *, min_sdk: Optional[int] = None,
                           target_sdk: Optional[int] = None) -> AndroidManifest:
    """Parse a decoded ``AndroidManifest.xml`` into an :class:`AndroidManifest`.

    ``min_sdk`` / ``target_sdk`` are fallbacks for manifests without a
    ``<uses-sdk>`` element (apktool moves these values to ``apktool.yml``); values
    found in the manifest always win. Raises :class:`MobileConfigError` for binary
    AXML, archives, DOCTYPE/ENTITY declarations, oversized or malformed input.

    Exported defaults applied when ``android:exported`` is absent:

    * activity, activity-alias, service, receiver: exported when the component
      declares at least one intent-filter, otherwise not exported. Apps targeting
      API 31+ must set the attribute on such components.
    * provider: exported when the effective ``targetSdkVersion`` is 16 or lower,
      not exported for 17 or higher. With no SDK information the modern default
      (not exported) is assumed and the reason says so.
    """
    fallback_min = _sdk_argument(min_sdk, "min_sdk")
    fallback_target = _sdk_argument(target_sdk, "target_sdk")
    text = _coerce_text(xml_text, "AndroidManifest")
    root = _parse_xml(text, "AndroidManifest")
    if root.tag != "manifest":
        raise MobileConfigError(
            f"AndroidManifest: root element is <{clip(root.tag, 40)}>, expected <manifest>",
            "unexpected-root")
    get = _android_getter(root)
    manifest = AndroidManifest(
        package=_s(root.attrs.get("package", "").strip()),
        version_code=get(root, "versionCode"),
        version_name=get(root, "versionName"),
        shared_user_id=get(root, "sharedUserId"),
        compile_sdk=_int(get(root, "compileSdkVersion")),
    )

    uses_sdk = root.find("uses-sdk")
    if uses_sdk is not None:
        manifest.min_sdk = _int(get(uses_sdk, "minSdkVersion"))
        manifest.target_sdk = _int(get(uses_sdk, "targetSdkVersion"))
        manifest.max_sdk = _int(get(uses_sdk, "maxSdkVersion"))
    if manifest.min_sdk is not None or manifest.target_sdk is not None:
        manifest.sdk_source = "manifest"
    elif fallback_min is not None or fallback_target is not None:
        manifest.min_sdk, manifest.target_sdk = fallback_min, fallback_target
        manifest.sdk_source = "argument"
    target = manifest.effective_target_sdk

    manifest.uses_permissions = _unique(
        (get(node, "name") for node in root.children
         if node.tag in ("uses-permission", "uses-permission-sdk-23")), MAX_COMPONENTS)
    for node in root.find_all("permission")[:MAX_COMPONENTS]:
        raw_level = get(node, "protectionLevel")
        manifest.custom_permissions.append(CustomPermission(
            name=get(node, "name"), protection_level=raw_level or "normal",
            base_level=_base_level(raw_level), group=get(node, "permissionGroup")))

    app = root.find("application")
    if app is None:
        return manifest
    manifest.has_application = True
    info = manifest.application
    info.name = _resolve_class(manifest.package, get(app, "name"))
    for attr, field_name in (("debuggable", "debuggable"), ("allowBackup", "allow_backup"),
                             ("usesCleartextTraffic", "uses_cleartext_traffic"),
                             ("testOnly", "test_only"), ("enabled", "enabled")):
        raw = get(app, attr)
        if not raw:
            continue
        value = _bool(raw)
        if value is None:
            info.unresolved[attr] = raw
        else:
            setattr(info, field_name, value)
    info.network_security_config = get(app, "networkSecurityConfig")
    info.full_backup_content = get(app, "fullBackupContent")
    info.data_extraction_rules = get(app, "dataExtractionRules")
    info.backup_agent = _resolve_class(manifest.package, get(app, "backupAgent"))
    info.permission = get(app, "permission")
    info.task_affinity = get(app, "taskAffinity", None)

    for node in app.children:
        if node.tag == "meta-data":
            if len(manifest.meta_data) < MAX_COMPONENTS:
                manifest.meta_data.append(_parse_meta(node, get))
        elif node.tag in _COMPONENT_TAGS:
            if len(manifest.components) >= MAX_COMPONENTS:
                manifest.truncated = True
                break
            manifest.components.append(_parse_component(node, get, manifest.package, target))
    return manifest


# --- Android manifest analysis ------------------------------------------------

_DANGEROUS_PERMISSIONS = frozenset("android.permission." + name for name in (
    "READ_CALENDAR", "WRITE_CALENDAR", "CAMERA", "READ_CONTACTS", "WRITE_CONTACTS",
    "GET_ACCOUNTS", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
    "ACCESS_BACKGROUND_LOCATION", "ACCESS_MEDIA_LOCATION", "RECORD_AUDIO", "READ_PHONE_STATE",
    "READ_PHONE_NUMBERS", "CALL_PHONE", "ANSWER_PHONE_CALLS", "READ_CALL_LOG", "WRITE_CALL_LOG",
    "ADD_VOICEMAIL", "USE_SIP", "PROCESS_OUTGOING_CALLS", "ACCEPT_HANDOVER", "BODY_SENSORS",
    "BODY_SENSORS_BACKGROUND", "ACTIVITY_RECOGNITION", "SEND_SMS", "RECEIVE_SMS", "READ_SMS",
    "RECEIVE_WAP_PUSH", "RECEIVE_MMS", "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
    "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO",
    "READ_MEDIA_VISUAL_USER_SELECTED", "BLUETOOTH_SCAN", "BLUETOOTH_ADVERTISE",
    "BLUETOOTH_CONNECT", "UWB_RANGING", "NEARBY_WIFI_DEVICES", "POST_NOTIFICATIONS",
))
# Not runtime permissions, but broad capabilities worth knowing about.
_NOTABLE_PERMISSIONS = frozenset("android.permission." + name for name in (
    "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "MANAGE_EXTERNAL_STORAGE",
    "QUERY_ALL_PACKAGES", "WRITE_SETTINGS", "PACKAGE_USAGE_STATS", "READ_LOGS",
    "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
    "USE_FULL_SCREEN_INTENT", "SCHEDULE_EXACT_ALARM",
))
_PLATFORM_PERMISSION_PREFIXES = ("android.", "com.android.", "com.google.android.")

# Platform protections that only apply from a given targetSdkVersion upward.
_TARGET_BEHAVIOURS = (
    (17, "content providers are not exported by default"),
    (23, "runtime permission model for dangerous permissions"),
    (24, "user-installed CAs are not trusted by default; file:// URIs cannot be shared across apps"),
    (28, "cleartext traffic is disabled by default"),
    (29, "scoped storage"),
    (30, "package visibility filtering"),
    (31, "explicit android:exported on components with intent-filters; explicit PendingIntent mutability"),
    (34, "explicit export flag for runtime-registered receivers; stricter implicit-intent delivery"),
)
_NON_LINK_SCHEMES = frozenset({"content", "file", "android.resource", "about", "data", "blob"})
_WEB_SCHEMES = frozenset({"http", "https"})


def _link_kind(scheme: str, auto_verify: bool) -> str:
    if scheme in _WEB_SCHEMES:
        return "app-link" if auto_verify else "web-link"
    if scheme in _NON_LINK_SCHEMES:
        return "content-handler"
    return "custom-scheme"


def _component_links(component: Component) -> list:
    """Deep-link rows for one activity or alias, one per accepted URL pattern."""
    rows: list = []
    if component.kind not in ("activity", "activity-alias"):
        return rows
    for flt in component.intent_filters:
        for pattern in flt.link_patterns():
            row = dict(pattern)
            row["kind"] = _link_kind(pattern["scheme"], flt.auto_verify)
            row["browsable"] = flt.browsable
            row["auto_verify"] = flt.auto_verify
            rows.append(row)
            if len(rows) >= MAX_ITEMS:
                return rows
    return rows


def _application_signals(m: AndroidManifest) -> list:
    out: list = []
    app = m.application
    target = m.effective_target_sdk
    if app.debuggable is True:
        out.append(_signal(
            "android.debuggable", "android:debuggable is true", "medium", 0.9,
            evidence='android:debuggable="true"', location="application",
            detail={"note": "A debuggable build lets adb attach a debugger and use run-as on the "
                            "app's data directory. Expected only in development builds."},
            references=(_REF_MANIFEST, _REF_MASVS)))
    if app.test_only is True:
        out.append(_signal(
            "android.test-only", "android:testOnly is true", "low", 0.9,
            evidence='android:testOnly="true"', location="application",
            detail={"note": "Test-only packages are installed with adb -t and are not meant for release."},
            references=(_REF_MANIFEST,)))
    if app.allow_backup is not False and "allowBackup" not in app.unresolved:
        explicit = app.allow_backup is True
        out.append(_signal(
            "android.allow-backup",
            "android:allowBackup is true" if explicit
            else "android:allowBackup is not set (platform default is true)",
            "low", 0.85 if explicit else 0.6,
            evidence='android:allowBackup="true"' if explicit else "android:allowBackup absent",
            location="application",
            detail={"explicit": explicit,
                    "full_backup_content": app.full_backup_content,
                    "data_extraction_rules": app.data_extraction_rules,
                    "backup_agent": app.backup_agent,
                    "note": "Review which app data is included in cloud backup and device "
                            "transfer. fullBackupContent / dataExtractionRules XML narrows the "
                            "set; for targetSdkVersion 31+ adb backup no longer includes app "
                            "data of non-debuggable apps."},
            references=(_REF_BACKUP,)))
    if app.uses_cleartext_traffic is True:
        out.append(_signal(
            "android.cleartext-traffic", "android:usesCleartextTraffic is true", "low", 0.85,
            evidence='android:usesCleartextTraffic="true"', location="application",
            detail={"network_security_config": app.network_security_config,
                    "note": "On API 24+ a networkSecurityConfig, when present, overrides this "
                            "attribute; review that file for the effective policy."},
            references=(_REF_NSC,)))
    elif (app.uses_cleartext_traffic is None and "usesCleartextTraffic" not in app.unresolved
          and not app.network_security_config and target is not None and target <= 27):
        out.append(_signal(
            "android.cleartext-traffic",
            f"Cleartext traffic is permitted by default (targetSdkVersion {target} is 27 or lower)",
            "low", 0.7, evidence="android:usesCleartextTraffic absent", location="application",
            detail={"effective_target_sdk": target,
                    "note": "The default changes to not permitted at targetSdkVersion 28."},
            references=(_REF_NSC,)))
    for attr in sorted(app.unresolved):
        out.append(_signal(
            "android.unresolved-flag",
            f"android:{attr} references a value this module cannot resolve", "info", 0.9,
            evidence=f"android:{attr}={clip(app.unresolved[attr], 80)}", location="application",
            detail={"attribute": attr, "value": _s(app.unresolved[attr]),
                    "note": "Resolve the resource in res/values to know the effective flag."}))
    if m.shared_user_id:
        out.append(_signal(
            "android.shared-user-id", "android:sharedUserId is set", "info", 0.9,
            evidence=f"android:sharedUserId={m.shared_user_id}", location="manifest",
            detail={"shared_user_id": m.shared_user_id,
                    "note": "Apps signed with the same key and sharing this id run as one UID "
                            "and can read each other's data."},
            references=(_REF_MANIFEST,)))
    return out


def _sdk_signals(m: AndroidManifest) -> list:
    target = m.effective_target_sdk
    if target is None:
        return [_signal(
            "android.sdk-unknown", "SDK levels are not present in this manifest", "info", 0.9,
            location="uses-sdk",
            detail={"compile_sdk_hint": m.compile_sdk,
                    "note": "Defaults that depend on targetSdkVersion (provider export, cleartext "
                            "traffic, user CA trust) were assumed at their modern values. apktool "
                            "stores the levels in apktool.yml; pass them as min_sdk= / target_sdk=."})]
    if target >= 31:
        return []
    missing = [f"API {level}: {text}" for level, text in _TARGET_BEHAVIOURS if target < level]
    severity = "medium" if target < 23 else "low" if target < 28 else "info"
    return [_signal(
        "android.low-target-sdk", f"targetSdkVersion is {target}", severity, 0.85,
        evidence=f"targetSdkVersion={target} minSdkVersion={m.min_sdk}", location="uses-sdk",
        detail={"target_sdk": m.target_sdk, "min_sdk": m.min_sdk, "effective_target_sdk": target,
                "sdk_source": m.sdk_source, "protections_not_applied": missing,
                "note": "Platform protections are opt-in by target level; the listed ones do not "
                        "apply to this build. Recent Android releases refuse to install apps "
                        "with very old targets, so check behaviour on the device used for testing."},
        references=(_REF_MANIFEST,))]


def _permission_signals(m: AndroidManifest) -> list:
    out: list = []
    dangerous = sorted(p for p in m.uses_permissions if p in _DANGEROUS_PERMISSIONS)
    notable = sorted(p for p in m.uses_permissions if p in _NOTABLE_PERMISSIONS)
    if dangerous or notable:
        out.append(_signal(
            "android.permission-inventory",
            f"{len(dangerous)} dangerous and {len(notable)} other notable permissions requested",
            "info", 0.9, evidence=", ".join((dangerous + notable)[:8]), location="uses-permission",
            detail={"dangerous": _cap(dangerous), "notable": _cap(notable),
                    "requested_total": len(m.uses_permissions)},
            references=(_REF_PERMISSION,)))
    guarded: dict = {}
    for component in m.components:
        for permission in sorted(set(m.guard_of(component).values())):
            if permission:
                guarded.setdefault(permission, []).append(f"{component.kind}:{component.name}")
    for permission in sorted(m.custom_permissions, key=lambda p: p.name):
        if permission.base_level not in ("normal", "dangerous"):
            continue
        users = guarded.get(permission.name, [])
        out.append(_signal(
            "android.custom-permission-weak-level",
            f"Custom permission declared with protectionLevel {permission.base_level}: "
            f"{clip(permission.name, 100)}",
            "low", 0.85,
            evidence=f"{permission.name} protectionLevel={permission.protection_level}",
            location=f"permission:{permission.name}",
            detail={"name": permission.name, "protection_level": permission.protection_level,
                    "base_level": permission.base_level, "guards": _cap(users),
                    "note": "Any installed app can request a normal or dangerous permission, so "
                            "it does not restrict access to the app's own signer."},
            references=(_REF_PERMISSION,)))
    return out


def _guard_review(m: AndroidManifest, component: Component, guard: dict) -> list:
    """Signals about the quality of a permission guard on an exported component."""
    out: list = []
    declared = {p.name: p for p in m.custom_permissions}
    for permission in sorted(set(guard.values())):
        if not permission:
            continue
        custom = declared.get(permission)
        location = f"{component.kind}:{component.name}"
        if custom is not None and custom.base_level in ("normal", "dangerous"):
            out.append(_signal(
                "android.exported-weak-guard",
                f"Exported {component.kind} is guarded by a {custom.base_level}-level custom "
                f"permission: {clip(component.name, 100)}",
                "medium" if component.kind in ("provider", "service") else "low", 0.8,
                evidence=f"{component.name} permission={permission} "
                         f"protectionLevel={custom.protection_level}",
                location=location,
                detail={"component": component.name, "kind": component.kind,
                        "permission": permission, "protection_level": custom.protection_level,
                        "exported_reason": component.exported_reason,
                        "note": "Another app can declare <uses-permission> for this permission "
                                "and reach the component."},
                references=(_REF_EXPORTED, _REF_PERMISSION)))
        elif custom is None and not permission.startswith(_PLATFORM_PERMISSION_PREFIXES):
            out.append(_signal(
                "android.exported-guard-undeclared",
                f"Guard permission of an exported {component.kind} is not declared in this "
                f"manifest: {clip(permission, 100)}",
                "info", 0.6, evidence=f"{component.name} permission={permission}",
                location=location,
                detail={"component": component.name, "kind": component.kind,
                        "permission": permission,
                        "note": "Find which package defines the permission and its "
                                "protectionLevel; if no installed package defines it, the first "
                                "app to declare it decides the level."},
                references=(_REF_PERMISSION,)))
    return out


def _component_signals(m: AndroidManifest) -> list:
    out: list = []
    for component in m.components:
        location = f"{component.kind}:{component.name}"
        if component.exported is None and component.exported_raw:
            out.append(_signal(
                "android.exported-unresolved",
                f"android:exported of a {component.kind} is an unresolved value: "
                f"{clip(component.name, 100)}", "info", 0.8,
                evidence=f"android:exported={clip(component.exported_raw, 80)}",
                location=location,
                detail={"component": component.name, "kind": component.kind,
                        "value": component.exported_raw}))
        if component.kind == "provider":
            out.extend(_provider_signals(m, component))
            continue
        if not component.is_exported:
            continue
        guard = m.guard_of(component)
        if guard["launch"]:
            out.extend(_guard_review(m, component, guard))
            continue
        disabled = component.enabled is False
        launcher_only = bool(component.intent_filters) and all(
            f.is_launcher for f in component.intent_filters)
        if disabled or launcher_only:
            severity = "info"
        elif component.kind == "service":
            severity = "medium"
        else:
            severity = "low"
        detail = {
            "component": component.name, "kind": component.kind,
            "exported_reason": component.exported_reason, "explicit": component.exported is True,
            "enabled": component.enabled, "launcher": component.is_launcher,
            "actions": _cap(_unique(a for f in component.intent_filters for a in f.actions), 50),
            "note": "Review what the component does with Intent extras and data sent by "
                    "another app on the same device.",
        }
        if component.kind == "activity-alias":
            detail["target_activity"] = component.target_activity
            detail["alias_note"] = (
                "Per the activity-alias documentation the alias permission supplants the "
                "target's; a permission on the target activity or the application is not "
                "counted as a guard here. Confirm on a device.")
        out.append(_signal(
            f"android.exported-{component.kind}",
            f"Exported {component.kind} without a permission guard: {clip(component.name, 120)}",
            severity, 0.9 if component.exported is True else 0.75,
            evidence=f"{component.name}: {component.exported_reason}", location=location,
            detail=detail, references=(_REF_EXPORTED, _REF_ALIAS if component.kind == "activity-alias" else _REF_MANIFEST)))
    return out


def _provider_signals(m: AndroidManifest, component: Component) -> list:
    out: list = []
    location = f"provider:{component.name}"
    guard = m.guard_of(component)
    base_detail = {
        "component": component.name, "kind": "provider",
        "authorities": _cap(component.authorities, 50),
        "exported_reason": component.exported_reason, "read_permission": guard["read"],
        "write_permission": guard["write"], "enabled": component.enabled,
        "path_permissions": _cap(component.path_permissions, 50),
    }
    if component.is_exported:
        unguarded = [name for name in ("read", "write") if not guard[name]]
        if unguarded:
            severity = "high" if len(unguarded) == 2 else "medium"
            if component.enabled is False:
                severity = "info"
            detail = dict(base_detail)
            detail["unguarded_access"] = unguarded
            detail["note"] = ("Review query/insert/update/delete/openFile handling for callers "
                              "from another app; path-permission entries only add access.")
            out.append(_signal(
                "android.exported-provider",
                f"Exported content provider without a {' and '.join(unguarded)} permission: "
                f"{clip(component.name, 100)}",
                severity, 0.9 if component.exported is True else 0.7,
                evidence=f"{';'.join(component.authorities)}: {component.exported_reason}",
                location=location, detail=detail, references=(_REF_PROVIDER, _REF_EXPORTED)))
        out.extend(_guard_review(m, component, guard))
    if component.grant_uri_permissions is True or component.grant_uri_patterns:
        paths_resource = next(
            (md.resource or md.value for md in component.meta_data
             if md.name.endswith("FILE_PROVIDER_PATHS")), "")
        detail = dict(base_detail)
        detail.update({
            "grant_uri_permissions": component.grant_uri_permissions,
            "grant_uri_patterns": _cap(component.grant_uri_patterns, 50),
            "file_provider_paths": paths_resource,
            "note": "URI grants let the app hand out temporary access to provider content. "
                    "Review code paths that forward an Intent with grant flags and, for a "
                    "FileProvider, how wide the configured paths are.",
        })
        out.append(_signal(
            "android.provider-grant-uri",
            f"Content provider allows URI permission grants: {clip(component.name, 100)}",
            "low", 0.85,
            evidence=f"{';'.join(component.authorities)} grantUriPermissions="
                     f"{component.grant_uri_permissions} exported={component.is_exported}",
            location=location, detail=detail, references=(_REF_PROVIDER,)))
    return out


def _link_signals(m: AndroidManifest) -> list:
    out: list = []
    custom_schemes: dict = {}
    verified_hosts: dict = {}
    for component in m.components:
        rows = _component_links(component)
        browsable = [r for r in rows if r["browsable"] and r["kind"] != "content-handler"]
        if not browsable:
            continue
        location = f"{component.kind}:{component.name}"
        patterns = _unique(r["pattern"] for r in browsable)
        out.append(_signal(
            "android.deeplink-activity",
            f"Browsable deep-link activity: {clip(component.name, 120)}", "low", 0.85,
            evidence=", ".join(patterns[:5]), location=location,
            detail={"component": component.name, "kind": component.kind,
                    "patterns": patterns, "exported": component.is_exported,
                    "permission": m.guard_of(component)["launch"],
                    "note": "Reachable from a web page or another app. Review how the URL, its "
                            "path and query parameters are used (WebView loads, redirects, "
                            "account actions)."},
            references=(_REF_DEEPLINK,)))
        for row in browsable:
            if row["kind"] == "custom-scheme":
                custom_schemes.setdefault(row["scheme"], set()).add(component.name)
            elif row["kind"] == "app-link" and row["host"]:
                verified_hosts.setdefault(row["host"], set()).add(component.name)
        unverified = _unique(r["pattern"] for r in browsable if r["kind"] == "web-link")
        if unverified:
            out.append(_signal(
                "android.web-link-unverified",
                f"http(s) deep links without autoVerify: {clip(component.name, 110)}",
                "low", 0.7, evidence=", ".join(unverified[:5]), location=location,
                detail={"component": component.name, "patterns": unverified,
                        "note": "Without verified app links the domain association is not "
                                "checked, so another app can declare the same hosts."},
                references=(_REF_DEEPLINK,)))
    for scheme in sorted(custom_schemes):
        out.append(_signal(
            "android.custom-scheme", f"Custom URL scheme registered: {clip(scheme, 60)}://",
            "low", 0.85, evidence=f"{scheme}://", location=f"scheme:{scheme}",
            detail={"scheme": scheme, "components": _cap(sorted(custom_schemes[scheme]), 50),
                    "note": "Schemes are not owned: any installed app can register the same "
                            "one and receive links meant for this app. Review what is sent "
                            "through it (tokens, OAuth callbacks)."},
            references=(_REF_DEEPLINK,)))
    if verified_hosts:
        hosts = sorted(verified_hosts)
        out.append(_signal(
            "android.app-links", f"App links with autoVerify declared for {len(hosts)} host(s)",
            "info", 0.85, evidence=", ".join(hosts[:8]), location="intent-filter",
            detail={"hosts": _cap(hosts),
                    "note": "Verification depends on /.well-known/assetlinks.json on each host; "
                            "review those files by hand. This module does not fetch them."},
            references=(_REF_DEEPLINK,)))
    return out


def _task_signals(m: AndroidManifest) -> list:
    notes: list = []
    for component in m.components:
        if component.kind not in ("activity", "activity-alias"):
            continue
        reasons: list = []
        if component.launch_mode.lower() in ("singletask", "singleinstance", "singleinstancepertask", "2", "3", "4"):
            reasons.append(f"launchMode={component.launch_mode}")
        if component.task_affinity and component.task_affinity != m.package:
            reasons.append(f"taskAffinity={component.task_affinity}")
        if component.allow_task_reparenting is True:
            reasons.append("allowTaskReparenting=true")
        if reasons:
            notes.append({"component": component.name, "notes": reasons,
                          "exported": component.is_exported})
    app_affinity = m.application.task_affinity
    if not notes and (not app_affinity or app_affinity == m.package):
        return []
    return [_signal(
        "android.task-config",
        f"Task affinity / launch mode settings on {len(notes)} activit"
        f"{'y' if len(notes) == 1 else 'ies'}",
        "info", 0.7,
        evidence="; ".join(f"{n['component']}: {', '.join(n['notes'])}" for n in notes[:3]),
        location="application",
        detail={"activities": _cap(notes), "application_task_affinity": app_affinity,
                "note": "Non-default task settings are worth a look for task-hijacking style "
                        "UI confusion, mainly on older Android versions. An empty taskAffinity "
                        "is the usual hardening."},
        references=(_REF_TASKS,))]


def _meta_signals(m: AndroidManifest) -> list:
    out: list = []
    entries = [("application", md) for md in m.meta_data]
    for component in m.components:
        entries.extend((f"{component.kind}:{component.name}", md) for md in component.meta_data)
    for owner, md in entries:
        if md.redacted:
            out.append(_secret_signal(
                "android.meta-data-key", "Manifest meta-data", md.name, md.value, md.reason,
                f"meta-data:{md.name} ({owner})"))
    return out


def analyze_android_manifest(m: AndroidManifest) -> list[Signal]:
    """Review signals for a parsed manifest, highest review priority first."""
    if not isinstance(m, AndroidManifest):
        raise MobileConfigError("analyze_android_manifest expects an AndroidManifest", "type")
    signals: list = []
    signals.extend(_sdk_signals(m))
    signals.extend(_application_signals(m) if m.has_application else [])
    signals.extend(_permission_signals(m))
    signals.extend(_component_signals(m))
    signals.extend(_link_signals(m))
    signals.extend(_task_signals(m))
    signals.extend(_meta_signals(m))
    if m.truncated:
        signals.append(_signal(
            "android.components-truncated",
            f"Only the first {MAX_COMPONENTS} components were read", "info", 1.0,
            location="application"))
    return _finish(signals)


# --- Android network security config ------------------------------------------

@dataclass
class TrustAnchor:
    src: str                # system | user | @raw/<name>
    override_pins: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Pin:
    digest: str
    value: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class PinSet:
    expiration: str = ""
    pins: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class NscDomain:
    name: str
    include_subdomains: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class NscConfig:
    kind: str                                   # base-config | domain-config | debug-overrides
    domains: list = field(default_factory=list)
    cleartext_permitted: Optional[bool] = None  # None: inherited
    has_trust_anchors: bool = False
    trust_anchors: list = field(default_factory=list)
    pin_set: Optional[PinSet] = None
    depth: int = 0
    parent: Optional[int] = None                # index into domain_configs for nested configs

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class NetworkSecurityConfig:
    base: Optional[NscConfig] = None
    domain_configs: list = field(default_factory=list)
    debug_overrides: Optional[NscConfig] = None

    def effective_cleartext(self, config: NscConfig) -> Optional[bool]:
        """Own value, else the nearest ancestor's, else the base-config's (may be None)."""
        current: Optional[NscConfig] = config
        for _ in range(MAX_DEPTH + 1):
            if current is None:
                break
            if current.cleartext_permitted is not None:
                return current.cleartext_permitted
            if current.parent is None or not 0 <= current.parent < len(self.domain_configs):
                break
            current = self.domain_configs[current.parent]
        return self.base.cleartext_permitted if self.base is not None else None

    def to_dict(self) -> dict:
        return asdict(self)


def _nsc_attr(node: _Node, name: str) -> str:
    value = node.attrs.get(name)
    if value is None:
        value = node.attrs.get(f"android:{name}", "")
    return _s(value.strip())


def _nsc_config(node: _Node, kind: str, depth: int = 0, parent: Optional[int] = None) -> NscConfig:
    config = NscConfig(kind=kind, depth=depth, parent=parent)
    raw = _nsc_attr(node, "cleartextTrafficPermitted")
    config.cleartext_permitted = _bool(raw) if raw else None
    config.domains = [
        NscDomain(name=_s(d.text.strip().lower()),
                  include_subdomains=_bool(_nsc_attr(d, "includeSubdomains")) is True)
        for d in node.find_all("domain")[:MAX_ITEMS] if d.text.strip()
    ]
    anchors = node.find("trust-anchors")
    if anchors is not None:
        config.has_trust_anchors = True
        config.trust_anchors = [
            TrustAnchor(src=_nsc_attr(c, "src"),
                        override_pins=_bool(_nsc_attr(c, "overridePins")) is True)
            for c in anchors.find_all("certificates")[:MAX_ITEMS]
        ]
    pin_set = node.find("pin-set")
    if pin_set is not None:
        config.pin_set = PinSet(
            expiration=_nsc_attr(pin_set, "expiration"),
            pins=[Pin(digest=_nsc_attr(p, "digest"), value=_s(p.text.strip(), 128))
                  for p in pin_set.find_all("pin")[:MAX_ITEMS]])
    return config


def parse_network_security_config(xml_text: Any) -> NetworkSecurityConfig:
    """Parse ``res/xml/network_security_config.xml`` (decoded text).

    Nested ``<domain-config>`` elements are flattened into ``domain_configs`` in
    document order, each carrying the index of its parent so inheritance can be
    followed.
    """
    text = _coerce_text(xml_text, "network security config")
    root = _parse_xml(text, "network security config")
    if root.tag != "network-security-config":
        raise MobileConfigError(
            f"network security config: root element is <{clip(root.tag, 40)}>, expected "
            "<network-security-config>", "unexpected-root")
    config = NetworkSecurityConfig()
    base = root.find("base-config")
    if base is not None:
        config.base = _nsc_config(base, "base-config")
    debug = root.find("debug-overrides")
    if debug is not None:
        config.debug_overrides = _nsc_config(debug, "debug-overrides")
    pending = [(node, 0, None) for node in reversed(root.find_all("domain-config"))]
    while pending and len(config.domain_configs) < MAX_COMPONENTS:
        node, depth, parent = pending.pop()
        index = len(config.domain_configs)
        config.domain_configs.append(_nsc_config(node, "domain-config", depth, parent))
        pending.extend((child, depth + 1, index) for child in reversed(node.find_all("domain-config")))
    return config


_DATE_RE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})\Z")


def _as_date(value: Any) -> Optional[_dt.date]:
    if isinstance(value, _dt.datetime):
        return value.date()
    if isinstance(value, _dt.date):
        return value
    if isinstance(value, str):
        match = _DATE_RE.match(value.strip())
        if match:
            try:
                return _dt.date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
            except ValueError:
                return None
    return None


def _domain_label(config: NscConfig) -> str:
    if config.kind != "domain-config":
        return config.kind
    names = [("*." if d.include_subdomains else "") + d.name for d in config.domains]
    return ", ".join(names[:6]) or "domain-config without domains"


def analyze_network_security_config(cfg: NetworkSecurityConfig, *, now: Any = None,
                                    target_sdk: Optional[int] = None) -> list[Signal]:
    """Review signals for a parsed network security config.

    ``now`` (a ``date``, ``datetime`` or ``YYYY-MM-DD`` string) enables the pin
    expiration check; without it expiration dates are only reported, so the output
    does not depend on the clock. ``target_sdk`` adds the platform defaults that
    apply when the file leaves a value unset.
    """
    if not isinstance(cfg, NetworkSecurityConfig):
        raise MobileConfigError(
            "analyze_network_security_config expects a NetworkSecurityConfig", "type")
    today = _as_date(now)
    if now is not None and today is None:
        raise MobileConfigError("now must be a date, a datetime or a YYYY-MM-DD string", "type")
    target = _sdk_argument(target_sdk, "target_sdk")
    out: list = []
    configs = ([cfg.base] if cfg.base is not None else []) + list(cfg.domain_configs)

    for index, config in enumerate(configs):
        label = _domain_label(config)
        location = config.kind if config.kind == "base-config" else f"domain-config[{index - (1 if cfg.base else 0)}]"
        if config.cleartext_permitted is True:
            is_base = config.kind == "base-config"
            out.append(_signal(
                "nsc.cleartext-permitted",
                "Cleartext traffic is permitted for all domains (base-config)" if is_base
                else f"Cleartext traffic is permitted for: {clip(label, 120)}",
                "medium" if is_base else "low", 0.9,
                evidence=f'<{config.kind} cleartextTrafficPermitted="true"> {label}',
                location=location,
                detail={"scope": config.kind,
                        "domains": [d.to_dict() for d in config.domains],
                        "note": "Review which requests actually use http:// and what they carry."},
                references=(_REF_NSC,)))
        user_anchors = [a for a in config.trust_anchors if a.src.lower() == "user"]
        if user_anchors:
            is_base = config.kind == "base-config"
            override = any(a.override_pins for a in user_anchors)
            out.append(_signal(
                "nsc.user-ca-trusted",
                "User-added CAs are trusted for all connections (base-config)" if is_base
                else f"User-added CAs are trusted for: {clip(label, 120)}",
                "medium" if is_base else "low", 0.9,
                evidence=f'<{config.kind}> <certificates src="user"'
                         f'{" overridePins=true" if override else ""}/> {label}',
                location=location,
                detail={"scope": config.kind, "override_pins": override,
                        "domains": [d.to_dict() for d in config.domains],
                        "note": "A CA installed by the device user is accepted in release "
                                "builds, so traffic can be inspected on a non-rooted test "
                                "device; it also widens the trust set for every user."},
                references=(_REF_NSC,)))
        custom = sorted({a.src for a in config.trust_anchors if a.src.startswith("@")})
        if custom:
            out.append(_signal(
                "nsc.custom-trust-anchor",
                f"Custom CA resource trusted in {config.kind}", "info", 0.85,
                evidence=", ".join(custom[:5]), location=location,
                detail={"scope": config.kind, "resources": _cap(custom, 50), "domains": label}))
        if config.kind == "domain-config":
            out.append(_signal(
                "nsc.domain-config",
                f"Domain-specific network policy: {clip(label, 140)}", "info", 0.85,
                evidence=label, location=location,
                detail={"domains": [d.to_dict() for d in config.domains],
                        "cleartext_permitted": config.cleartext_permitted,
                        "effective_cleartext": cfg.effective_cleartext(config),
                        "trust_anchors": [a.to_dict() for a in config.trust_anchors],
                        "has_pin_set": config.pin_set is not None,
                        "nested_depth": config.depth, "parent": config.parent}))
        if config.pin_set is not None:
            out.extend(_pin_signals(config, config.pin_set, label, location, today))

    debug = cfg.debug_overrides
    if debug is not None:
        user = any(a.src.lower() == "user" for a in debug.trust_anchors)
        out.append(_signal(
            "nsc.debug-overrides",
            "debug-overrides trust user-added CAs" if user else "debug-overrides are present",
            "info", 0.85,
            evidence="<debug-overrides> " + ", ".join(a.src for a in debug.trust_anchors[:5]),
            location="debug-overrides",
            detail={"trust_anchors": [a.to_dict() for a in debug.trust_anchors],
                    "note": "Applies only when the build is debuggable; relevant together with "
                            "android:debuggable in the manifest."},
            references=(_REF_NSC,)))
    if not any(c.pin_set is not None and c.pin_set.pins for c in configs):
        out.append(_signal(
            "nsc.no-pinning", "No certificate pinning is declared in this file", "info", 0.7,
            location="network-security-config",
            detail={"note": "Pinning may still be implemented in code (OkHttp "
                            "CertificatePinner, TrustManager); this only describes the XML."},
            references=(_REF_NSC,)))
    if cfg.base is None or cfg.base.cleartext_permitted is None or not cfg.base.has_trust_anchors:
        detail: dict = {
            "base_config_present": cfg.base is not None,
            "note": "Unset values fall back to platform defaults: cleartext is permitted up to "
                    "targetSdkVersion 27, user-added CAs are trusted up to targetSdkVersion 23.",
        }
        if target is not None:
            detail["target_sdk"] = target
            if cfg.base is None or cfg.base.cleartext_permitted is None:
                detail["default_cleartext_permitted"] = target <= 27
            if cfg.base is None or not cfg.base.has_trust_anchors:
                detail["default_user_ca_trusted"] = target <= 23
        out.append(_signal(
            "nsc.platform-defaults", "Some base policy values are left to platform defaults",
            "info", 0.8, location="base-config", detail=detail, references=(_REF_NSC,)))
    return _finish(out)


def _pin_signals(config: NscConfig, pin_set: PinSet, label: str, location: str,
                 today: Optional[_dt.date]) -> list:
    out: list = []
    count = len(pin_set.pins)
    expires = _as_date(pin_set.expiration)
    expired = bool(today and expires and expires <= today)
    digests = sorted({p.digest for p in pin_set.pins})
    detail = {
        "domains": [d.to_dict() for d in config.domains], "pin_count": count,
        "backup_pin_count": max(count - 1, 0), "digests": digests,
        "expiration": pin_set.expiration, "expiration_valid": expires is not None,
        "expired": expired if today else None,
        "days_remaining": (expires - today).days if today and expires else None,
        "override_by_trust_anchor": any(a.override_pins for a in config.trust_anchors),
    }
    out.append(_signal(
        "nsc.pinning", f"Certificate pinning declared for: {clip(label, 130)}", "info", 0.9,
        evidence=f"{count} pin(s), expiration={pin_set.expiration or 'none'}",
        location=location, detail=detail, references=(_REF_NSC,)))
    if count == 0:
        out.append(_signal(
            "nsc.pin-set-empty", f"pin-set without pins for: {clip(label, 130)}", "low", 0.8,
            evidence="<pin-set> has no <pin>", location=location, detail=detail))
    elif count == 1:
        out.append(_signal(
            "nsc.pin-no-backup", f"pin-set has no backup pin for: {clip(label, 120)}",
            "info", 0.85, evidence="1 pin", location=location, detail=detail,
            references=(_REF_NSC,)))
    if expired:
        out.append(_signal(
            "nsc.pin-set-expired",
            f"pin-set expired on {pin_set.expiration} for: {clip(label, 110)}", "low", 0.9,
            evidence=f'<pin-set expiration="{pin_set.expiration}">', location=location,
            detail=dict(detail, note="After the expiration date the platform stops enforcing "
                                     "the pins for this configuration."),
            references=(_REF_NSC,)))
    elif pin_set.expiration and expires is None:
        out.append(_signal(
            "nsc.pin-expiration-invalid",
            f"pin-set expiration is not a yyyy-MM-dd date for: {clip(label, 100)}", "info", 0.8,
            evidence=f"expiration={clip(pin_set.expiration, 40)}", location=location,
            detail=detail))
    return out


# --- strings.xml ---------------------------------------------------------------

def analyze_string_resources(xml_text: Any) -> list[Signal]:
    """Signals for ``res/values/strings.xml`` entries whose value looks like a key.

    Only ``<string name="...">`` entries directly under ``<resources>`` are read
    (inline markup inside a string is ignored). Values are redacted.
    """
    text = _coerce_text(xml_text, "string resources")
    root = _parse_xml(text, "string resources")
    if root.tag != "resources":
        raise MobileConfigError(
            f"string resources: root element is <{clip(root.tag, 40)}>, expected <resources>",
            "unexpected-root")
    out: list = []
    for node in root.find_all("string")[:MAX_SECRET_CHECKS]:
        name = _s(node.attrs.get("name", ""))
        value = node.text.strip()
        reason = _secret_reason(name, value)
        if reason:
            out.append(_secret_signal(
                "android.string-resource-key", "String resource", name, redact(value), reason,
                f"string:{name}"))
    return _finish(out)


# --- XML property lists --------------------------------------------------------

_APPLE_DOCTYPE = re.compile(
    r'<!DOCTYPE\s{1,16}plist\s{1,16}PUBLIC\s{1,16}"-//Apple(?: Computer)?//DTD PLIST 1\.0//EN"'
    r'\s{1,16}"https?://www\.apple\.com/DTDs/PropertyList-1\.0\.dtd"\s{0,16}>')
_PLIST_INT = re.compile(r"[+-]?(?:[0-9]{1,20}|0[xX][0-9a-fA-F]{1,16})\Z")
_PLIST_REAL = re.compile(r"[+-]?(?:[0-9]{1,40}(?:\.[0-9]{0,40})?|\.[0-9]{1,40})(?:[eE][+-]?[0-9]{1,4})?\Z")


def _plist_value(node: _Node) -> Any:
    tag = node.tag
    if tag == "dict":
        result: dict = {}
        key: Optional[str] = None
        for child in node.children:
            if child.tag == "key":
                if key is not None:
                    raise MobileConfigError("plist: a <key> has no value")
                key = child.text
            else:
                if key is None:
                    raise MobileConfigError("plist: a value inside <dict> has no <key>")
                result[key] = _plist_value(child)   # a repeated key keeps its last value
                key = None
        if key is not None:
            raise MobileConfigError("plist: a <key> has no value")
        return result
    if tag == "array":
        return [_plist_value(child) for child in node.children]
    if tag == "string":
        return node.text
    if tag == "true":
        return True
    if tag == "false":
        return False
    if tag == "integer":
        text = node.text.strip()
        if not _PLIST_INT.match(text):
            raise MobileConfigError("plist: <integer> is not a bounded integer")
        return int(text, 0) if "x" in text.lower() else int(text)
    if tag == "real":
        text = node.text.strip()
        if not _PLIST_REAL.match(text):
            raise MobileConfigError("plist: <real> is not a finite decimal number")
        value = float(text)
        if not math.isfinite(value):
            raise MobileConfigError("plist: <real> is not a finite decimal number")
        return value
    if tag == "date":
        return node.text.strip()
    if tag == "data":
        try:
            return base64.b64decode("".join(node.text.split()), validate=True)
        except (binascii.Error, ValueError):
            raise MobileConfigError("plist: <data> is not valid base64") from None
    raise MobileConfigError(f"plist: unsupported element <{clip(tag, 40)}>")


def parse_plist(xml_text: Any) -> dict:
    """Convert an XML property list into Python values.

    ``dict``/``array``/``string``/``integer``/``real``/``true``/``false`` map to the
    obvious Python types, ``<date>`` stays an ISO-8601 string and ``<data>`` becomes
    ``bytes``. The top-level value must be a ``<dict>`` (true for ``Info.plist`` and
    entitlements). Only the fixed Apple plist DOCTYPE line is tolerated; any other
    DOCTYPE or ENTITY raises :class:`MobileConfigError`, as do binary plists,
    oversized, over-nested or malformed documents.
    """
    text = _coerce_text(xml_text, "plist")
    position = text.find("<!DOCTYPE")
    if position != -1:
        match = _APPLE_DOCTYPE.match(text, position)
        if match:
            # Blank the one known-harmless declaration in place so reported line
            # and column numbers stay true; anything else reaches the parser and
            # is refused there.
            text = text[:position] + " " * (match.end() - position) + text[match.end():]
    root = _parse_xml(text, "plist")
    if root.tag != "plist":
        raise MobileConfigError(
            f"plist: root element is <{clip(root.tag, 40)}>, expected <plist>", "unexpected-root")
    if len(root.children) != 1:
        raise MobileConfigError("plist: <plist> must contain exactly one value")
    value = _plist_value(root.children[0])
    if not isinstance(value, dict):
        raise MobileConfigError("plist: top-level value is not a <dict>", "unexpected-root")
    return value


def _require_plist(plist: Any, what: str) -> dict:
    if not isinstance(plist, dict):
        raise MobileConfigError(f"{what} expects the dict returned by parse_plist", "type")
    return plist


def _str_list(value: Any, limit: int = MAX_ITEMS) -> list:
    if not isinstance(value, list):
        return []
    return _unique((_s(item.strip()) for item in value if isinstance(item, str)), limit)


def _url_schemes(plist: dict) -> list:
    """``(scheme, url_name, role)`` rows from ``CFBundleURLTypes`` in document order."""
    rows: list = []
    types = plist.get("CFBundleURLTypes")
    if not isinstance(types, list):
        return rows
    for entry in types[:MAX_ITEMS]:
        if not isinstance(entry, dict):
            continue
        name = entry.get("CFBundleURLName")
        role = entry.get("CFBundleTypeRole")
        for scheme in _str_list(entry.get("CFBundleURLSchemes")):
            rows.append((scheme, _s(name) if isinstance(name, str) else "",
                         _s(role) if isinstance(role, str) else ""))
    return rows[:MAX_ITEMS]


def _associated_domains(entitlements: dict) -> list:
    """Parsed ``com.apple.developer.associated-domains`` entries."""
    rows: dict = {}
    for entry in _str_list(entitlements.get("com.apple.developer.associated-domains")):
        service, sep, rest = entry.partition(":")
        if not sep:
            service, rest = "", entry
        domain, _, query = rest.partition("?")
        mode = query[5:] if query.startswith("mode=") else ""
        row = {"service": service.lower(), "domain": domain.lower(), "mode": mode,
               "wildcard": domain.startswith("*.")}
        # Entries that differ only in letter case name the same association.
        rows.setdefault((row["service"], row["domain"], row["mode"]), row)
    return list(rows.values())


_ATS_INSECURE_KEYS = ("NSExceptionAllowsInsecureHTTPLoads", "NSThirdPartyExceptionAllowsInsecureHTTPLoads")
_ATS_TLS_KEYS = ("NSExceptionMinimumTLSVersion", "NSThirdPartyExceptionMinimumTLSVersion")
_ATS_PFS_KEYS = ("NSExceptionRequiresForwardSecrecy", "NSThirdPartyExceptionRequiresForwardSecrecy")
_ATS_OVERRIDE_KEYS = ("NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia", "NSAllowsLocalNetworking")
_OLD_TLS = frozenset({"tlsv1.0", "tlsv1.1"})


def _ats_signals(plist: dict) -> list:
    out: list = []
    ats = plist.get("NSAppTransportSecurity")
    if not isinstance(ats, dict):
        return out
    overrides = [key for key in _ATS_OVERRIDE_KEYS if key in ats]
    if ats.get("NSAllowsArbitraryLoads") is True:
        out.append(_signal(
            "ios.ats-arbitrary-loads", "NSAllowsArbitraryLoads is true", "low" if overrides else "medium",
            0.6 if overrides else 0.9, evidence="NSAppTransportSecurity.NSAllowsArbitraryLoads = true",
            location="NSAppTransportSecurity",
            detail={"overriding_keys": overrides,
                    "note": "Disables App Transport Security for every connection. On iOS 10 "
                            "and later the key is ignored when any of the listed overriding "
                            "keys is present."},
            references=(_REF_ATS,)))
    for key, text in (("NSAllowsArbitraryLoadsInWebContent", "web views"),
                      ("NSAllowsArbitraryLoadsForMedia", "media loaded with AVFoundation")):
        if ats.get(key) is True:
            out.append(_signal(
                "ios.ats-" + ("web-content" if "Web" in key else "media"),
                f"{key} is true", "low", 0.9, evidence=f"NSAppTransportSecurity.{key} = true",
                location="NSAppTransportSecurity",
                detail={"note": f"ATS is disabled for {text}."}, references=(_REF_ATS,)))
    if ats.get("NSAllowsLocalNetworking") is True:
        out.append(_signal(
            "ios.ats-local-networking", "NSAllowsLocalNetworking is true", "info", 0.9,
            evidence="NSAppTransportSecurity.NSAllowsLocalNetworking = true",
            location="NSAppTransportSecurity", references=(_REF_ATS,)))
    domains = ats.get("NSExceptionDomains")
    if isinstance(domains, dict):
        for name in sorted(k for k in domains if isinstance(k, str))[:MAX_ITEMS]:
            entry = domains[name]
            if not isinstance(entry, dict):
                continue
            flags: list = []
            severity = "info"
            if any(entry.get(key) is True for key in _ATS_INSECURE_KEYS):
                flags.append("insecure HTTP loads allowed")
                severity = "low"
            tls = next((entry[k] for k in _ATS_TLS_KEYS if isinstance(entry.get(k), str)), "")
            if tls.strip().lower() in _OLD_TLS:
                flags.append(f"minimum TLS version {clip(tls, 12)}")
                severity = "low"
            if any(entry.get(key) is False for key in _ATS_PFS_KEYS):
                flags.append("forward secrecy not required")
            subdomains = entry.get("NSIncludesSubdomains") is True
            if subdomains:
                flags.append("includes subdomains")
            out.append(_signal(
                "ios.ats-exception-domain",
                f"ATS exception for {clip(name, 100)}" + (f": {flags[0]}" if flags else ""),
                severity, 0.9, evidence=f"{clip(name, 100)}: {', '.join(flags) or 'exception entry'}",
                location=f"NSExceptionDomains.{clip(name, 120)}",
                detail={"domain": _s(name), "flags": flags, "includes_subdomains": subdomains,
                        "keys": sorted(_s(k) for k in entry if isinstance(k, str))[:50]},
                references=(_REF_ATS,)))
    pinned = ats.get("NSPinnedDomains")
    if isinstance(pinned, dict) and pinned:
        names = sorted(_s(k) for k in pinned if isinstance(k, str))[:MAX_ITEMS]
        out.append(_signal(
            "ios.ats-pinned-domains", f"ATS certificate pinning declared for {len(names)} domain(s)",
            "info", 0.9, evidence=", ".join(names[:6]), location="NSAppTransportSecurity.NSPinnedDomains",
            detail={"domains": names}, references=(_REF_ATS,)))
    return out


def _plist_secret_signals(plist: dict) -> list:
    """Walk string values (bounded, iterative) and flag key-like ones, redacted."""
    out: list = []
    checks = 0
    pending: list = [("", plist)]
    while pending and checks < MAX_SECRET_CHECKS:
        path, value = pending.pop()
        if isinstance(value, dict):
            for key in sorted((k for k in value if isinstance(k, str)), reverse=True):
                pending.append((f"{path}.{clip(key, 80)}" if path else clip(key, 80), value[key]))
        elif isinstance(value, list):
            for index in range(min(len(value), MAX_ITEMS) - 1, -1, -1):
                pending.append((f"{path}[{index}]", value[index]))
        elif isinstance(value, str):
            checks += 1
            leaf = path.rsplit(".", 1)[-1]
            if leaf.endswith("UsageDescription"):
                continue
            reason = _secret_reason(leaf, value)
            if reason:
                out.append(_secret_signal(
                    "ios.plist-key", "Plist value", path, redact(value.strip()), reason, path))
    return out


def analyze_info_plist(plist: dict, entitlements: Optional[dict] = None) -> list[Signal]:
    """Review signals for a parsed ``Info.plist``.

    Pass the parsed entitlements as well to have associated domains (universal
    links) noted next to the custom URL schemes.
    """
    plist = _require_plist(plist, "analyze_info_plist")
    if entitlements is not None:
        entitlements = _require_plist(entitlements, "analyze_info_plist (entitlements)")
    out = _ats_signals(plist)

    schemes = _url_schemes(plist)
    names = _unique(scheme for scheme, _name, _role in schemes)
    if names:
        out.append(_signal(
            "ios.url-schemes", f"{len(names)} custom URL scheme(s) registered", "low", 0.85,
            evidence=", ".join(f"{name}://" for name in names[:8]), location="CFBundleURLTypes",
            detail={"schemes": names,
                    "entries": [{"scheme": s, "url_name": n, "role": r} for s, n, r in schemes],
                    "note": "URL schemes are not exclusive: another installed app can register "
                            "the same scheme. Review what the app accepts and sends through "
                            "them (OAuth callbacks, tokens, actions without confirmation)."},
            references=(_REF_URL_SCHEME,)))
    if entitlements is not None:
        domains = _associated_domains(entitlements)
        if domains:
            applinks = sorted({d["domain"] for d in domains if d["service"] == "applinks"})
            out.append(_signal(
                "ios.associated-domains",
                f"Associated domains declared in entitlements ({len(domains)} entr"
                f"{'y' if len(domains) == 1 else 'ies'})", "info", 0.85,
                evidence=", ".join(f"{d['service']}:{d['domain']}" for d in domains[:6]),
                location="entitlements:com.apple.developer.associated-domains",
                detail={"entries": domains, "universal_link_hosts": applinks,
                        "custom_schemes": names,
                        "note": "Universal links are bound to the listed hosts through their "
                                "apple-app-site-association file; custom schemes are not."},
                references=(_REF_ASSOCIATED,)))

    usage = sorted(k for k in plist if isinstance(k, str) and k.endswith("UsageDescription"))
    if usage:
        out.append(_signal(
            "ios.usage-descriptions", f"{len(usage)} privacy usage description(s) declared",
            "info", 0.9, evidence=", ".join(clip(k, 60) for k in usage[:8]), location="Info.plist",
            detail={"keys": {clip(k, 120): clip(plist[k], 200) if isinstance(plist[k], str) else ""
                             for k in usage[:MAX_ITEMS]}}))
    if plist.get("UIFileSharingEnabled") is True:
        in_place = plist.get("LSSupportsOpeningDocumentsInPlace") is True
        out.append(_signal(
            "ios.file-sharing", "UIFileSharingEnabled is true", "low", 0.9,
            evidence="UIFileSharingEnabled = true"
                     + (", LSSupportsOpeningDocumentsInPlace = true" if in_place else ""),
            location="UIFileSharingEnabled",
            detail={"opens_documents_in_place": in_place,
                    "note": "The app's Documents directory is reachable through Finder/iTunes "
                            "file sharing" + (" and the Files app" if in_place else "")
                            + ". Review what the app stores there."}))
    queried = _str_list(plist.get("LSApplicationQueriesSchemes"))
    if queried:
        out.append(_signal(
            "ios.queried-schemes", f"{len(queried)} URL scheme(s) queried with canOpenURL",
            "info", 0.9, evidence=", ".join(queried[:10]), location="LSApplicationQueriesSchemes",
            detail={"schemes": queried}))
    out.extend(_plist_secret_signals(plist))
    return _finish(out)


_HARDENED_RUNTIME_EXCEPTIONS = (
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.allow-unsigned-executable-memory",
    "com.apple.security.cs.allow-dyld-environment-variables",
    "com.apple.security.cs.disable-executable-page-protection",
)


def analyze_entitlements(plist: dict) -> list[Signal]:
    """Review signals for a parsed ``.entitlements`` plist."""
    plist = _require_plist(plist, "analyze_entitlements")
    out: list = []
    for key in ("get-task-allow", "com.apple.security.get-task-allow"):
        if plist.get(key) is True:
            out.append(_signal(
                "ios.get-task-allow", f"{key} is true", "medium", 0.9, evidence=f"{key} = true",
                location=f"entitlements:{key}",
                detail={"note": "Other processes may attach a debugger to this build. Expected "
                                "for development-signed builds, not for a store release."},
                references=(_REF_ENTITLEMENTS,)))
    groups = _str_list(plist.get("com.apple.security.application-groups"))
    if groups:
        out.append(_signal(
            "ios.app-groups", f"{len(groups)} application group(s)", "info", 0.9,
            evidence=", ".join(groups[:6]), location="entitlements:com.apple.security.application-groups",
            detail={"groups": groups,
                    "note": "Data in a group container is shared with the vendor's other apps "
                            "and extensions in the same group."},
            references=(_REF_ENTITLEMENTS,)))
    keychain = _str_list(plist.get("keychain-access-groups"))
    if keychain:
        wildcard = [g for g in keychain if g.endswith("*")]
        out.append(_signal(
            "ios.keychain-groups", f"{len(keychain)} keychain access group(s)",
            "low" if wildcard else "info", 0.9, evidence=", ".join(keychain[:6]),
            location="entitlements:keychain-access-groups",
            detail={"groups": keychain, "wildcard_groups": wildcard,
                    "note": "Keychain items in a shared group are readable by every app of the "
                            "team that lists the group."},
            references=(_REF_ENTITLEMENTS,)))
    domains = _associated_domains(plist)
    if domains:
        by_service: dict = {}
        for row in domains:
            by_service.setdefault(row["service"] or "unknown", []).append(row["domain"])
        developer_mode = [r for r in domains if r["mode"]]
        out.append(_signal(
            "ios.associated-domains",
            "Associated domains: " + ", ".join(
                f"{len(by_service[s])} {s}" for s in sorted(by_service)),
            "info", 0.9, evidence=", ".join(f"{r['service']}:{r['domain']}" for r in domains[:6]),
            location="entitlements:com.apple.developer.associated-domains",
            detail={"entries": domains,
                    "applinks": sorted(set(by_service.get("applinks", []))),
                    "webcredentials": sorted(set(by_service.get("webcredentials", []))),
                    "wildcards": sorted({r["domain"] for r in domains if r["wildcard"]}),
                    "note": "Each host serves /.well-known/apple-app-site-association; review "
                            "those files by hand. This module does not fetch them."},
            references=(_REF_ASSOCIATED,)))
        if developer_mode:
            out.append(_signal(
                "ios.associated-domains-alternate-mode",
                "Associated domain entries use an alternate mode", "low", 0.85,
                evidence=", ".join(f"{r['domain']}?mode={r['mode']}" for r in developer_mode[:5]),
                location="entitlements:com.apple.developer.associated-domains",
                detail={"entries": developer_mode,
                        "note": "developer/managed modes bypass Apple's CDN for the association "
                                "file and are meant for development or managed devices."},
                references=(_REF_ASSOCIATED,)))
    exceptions = [key for key in _HARDENED_RUNTIME_EXCEPTIONS if plist.get(key) is True]
    if exceptions:
        out.append(_signal(
            "ios.hardened-runtime-exceptions",
            f"{len(exceptions)} hardened runtime exception(s) enabled", "low", 0.85,
            evidence=", ".join(exceptions), location="entitlements",
            detail={"keys": exceptions}, references=(_REF_ENTITLEMENTS,)))
    environment = plist.get("aps-environment")
    protection = plist.get("com.apple.developer.default-data-protection")
    identity = {
        "application_identifier": plist.get("application-identifier"),
        "team_identifier": plist.get("com.apple.developer.team-identifier"),
        "aps_environment": environment,
        "default_data_protection": protection,
    }
    identity = {k: _s(v) for k, v in identity.items() if isinstance(v, str)}
    if identity:
        weak_protection = protection == "NSFileProtectionNone"
        out.append(_signal(
            "ios.entitlement-inventory",
            "Default data protection is NSFileProtectionNone" if weak_protection
            else "Signing identity and environment entitlements",
            "low" if weak_protection else "info", 0.85,
            evidence=", ".join(f"{k}={v}" for k, v in sorted(identity.items())),
            location="entitlements", detail=identity, references=(_REF_ENTITLEMENTS,)))
    return _finish(out)


# --- cross-platform deep link inventory ---------------------------------------

def deep_link_inventory(android: Optional[AndroidManifest] = None, ios_plist: Optional[dict] = None,
                        entitlements: Optional[dict] = None) -> list[dict]:
    """Flat, de-duplicated list of the URL entry points an app registers.

    Each row has the same keys: ``platform``, ``kind`` (``custom-scheme``,
    ``web-link``, ``app-link``, ``universal-link`` or ``content-handler``),
    ``pattern``, ``scheme``, ``host``, ``path``, ``path_kind``, ``component``,
    ``browsable``, ``verified`` (the OS checks a domain association), ``exported``,
    ``permission`` and ``source``. Rows are sorted for stable output.
    """
    rows: dict = {}

    def add(row: dict) -> None:
        key = (row["platform"], row["kind"], row["pattern"], row["component"])
        rows.setdefault(key, row)

    if android is not None:
        if not isinstance(android, AndroidManifest):
            raise MobileConfigError("deep_link_inventory: android must be an AndroidManifest", "type")
        for component in android.components:
            for link in _component_links(component):
                add({"platform": "android", "kind": link["kind"], "pattern": link["pattern"],
                     "scheme": link["scheme"], "host": link["host"], "path": link["path"],
                     "path_kind": link["path_kind"], "component": component.name,
                     "browsable": link["browsable"],
                     "verified": link["kind"] == "app-link",
                     "exported": component.is_exported,
                     "permission": android.guard_of(component)["launch"],
                     "source": "intent-filter"})
    if ios_plist is not None:
        plist = _require_plist(ios_plist, "deep_link_inventory (ios_plist)")
        for scheme, url_name, _role in _url_schemes(plist):
            add({"platform": "ios", "kind": "custom-scheme", "pattern": f"{scheme.lower()}://*",
                 "scheme": scheme.lower(), "host": "", "path": "", "path_kind": "any",
                 "component": url_name, "browsable": True, "verified": False, "exported": True,
                 "permission": "", "source": "CFBundleURLTypes"})
    if entitlements is not None:
        plist = _require_plist(entitlements, "deep_link_inventory (entitlements)")
        for row in _associated_domains(plist):
            if row["service"] != "applinks" or not row["domain"]:
                continue
            add({"platform": "ios", "kind": "universal-link", "pattern": f"https://{row['domain']}/*",
                 "scheme": "https", "host": row["domain"], "path": "", "path_kind": "any",
                 "component": "", "browsable": True, "verified": True, "exported": True,
                 "permission": "", "source": "associated-domains"})
    return [rows[key] for key in sorted(rows)]
