"""Compiled Android XML (AXML), app-bundle XML (protobuf) and ``resources.arsc`` readers.

``decode_xml`` returns ordinary XML text, so the repo's manifest analyzers can read it.
Attribute names come from the resource id first, as the platform does: obfuscators blank or
falsify the names in the string pool but cannot change the ids.
"""
from __future__ import annotations

import re
import struct
from typing import Callable, Optional
from xml.sax.saxutils import escape, quoteattr

ANDROID_NS = "http://schemas.android.com/apk/res/android"
MAX_NODES = 100_000
MAX_XML_CHARS = 2_000_000
MAX_RESOURCES = 600_000
MAX_POOL_CHARS = 32_000_000

# Public framework attribute ids (AOSP core/res/res/values/public-final.xml).
ATTRS = {
    0x01010000: "theme", 0x01010001: "label", 0x01010002: "icon", 0x01010003: "name", 0x01010006: "permission",
    0x01010007: "readPermission", 0x01010008: "writePermission", 0x01010009: "protectionLevel",
    0x0101000A: "permissionGroup", 0x0101000B: "sharedUserId", 0x0101000C: "hasCode", 0x0101000E: "enabled",
    0x0101000F: "debuggable", 0x01010010: "exported", 0x01010011: "process", 0x01010012: "taskAffinity",
    0x01010017: "excludeFromRecents", 0x01010018: "authorities", 0x0101001B: "grantUriPermissions",
    0x0101001C: "priority", 0x0101001D: "launchMode", 0x01010021: "targetPackage", 0x01010024: "value",
    0x01010025: "resource", 0x01010026: "mimeType", 0x01010027: "scheme", 0x01010028: "host", 0x01010029: "port",
    0x0101002A: "path", 0x0101002B: "pathPrefix", 0x0101002C: "pathPattern", 0x0101002D: "action",
    0x0101002E: "data", 0x0101002F: "targetClass", 0x01010202: "targetActivity", 0x01010204: "allowTaskReparenting",
    0x0101020C: "minSdkVersion", 0x0101021B: "versionCode", 0x0101021C: "versionName", 0x0101022D: "noHistory",
    0x01010270: "targetSdkVersion", 0x01010271: "maxSdkVersion", 0x01010272: "testOnly", 0x0101027F: "backupAgent",
    0x01010280: "allowBackup", 0x01010281: "glEsVersion", 0x0101028E: "required", 0x010103A9: "isolatedProcess",
    0x010103BF: "singleUser", 0x01010445: "documentLaunchMode", 0x01010473: "fullBackupOnly",
    0x010104EA: "extractNativeLibs", 0x010104EB: "fullBackupContent", 0x010104EC: "usesCleartextTraffic",
    0x010104EE: "autoVerify", 0x01010505: "directBootAware", 0x01010519: "version",
    0x01010527: "networkSecurityConfig", 0x01010549: "splitName", 0x0101055B: "isFeatureSplit",
    0x01010572: "compileSdkVersion", 0x01010573: "compileSdkVersionCodename", 0x0101057A: "appComponentFactory",
    0x01010591: "isSplitRequired", 0x01010599: "foregroundServiceType", 0x01010603: "requestLegacyExternalStorage",
    0x0101061E: "pathSuffix", 0x01010620: "pathAdvancedPattern", 0x0101063E: "dataExtractionRules",
    0x01010644: "usesPermissionFlags",
}
_NAME = re.compile(r"[A-Za-z_][\w.-]{0,200}\Z", re.ASCII)
_BAD_XML = re.compile("[^\t\n\r\x20-\uD7FF\uE000-\uFFFD\U00010000-\U0010FFFF]")
NONE = 0xFFFFFFFF


class AxmlError(ValueError):
    pass


def _u32(data, at):
    return struct.unpack_from("<I", data, at)[0]


class StringPool:
    """A string pool chunk; strings are decoded on demand."""

    def __init__(self, data: bytes, at: int):
        header, size, count, _styles, flags, start = struct.unpack_from("<HIIIII", data, at + 2)
        self.data, self.end, self.utf8 = data, min(at + size, len(data)), bool(flags & 0x100)
        self.base = at + start
        table = at + header
        self.count = max(0, min(count, (min(self.base, self.end) - table) // 4))   # the count field is not trusted
        self.offsets = struct.unpack_from(f"<{self.count}I", data, table)
        self._cache: dict = {}
        self._chars = 0

    def __len__(self):
        return self.count

    def get(self, index: int) -> str:
        if not 0 <= index < self.count or self._chars > MAX_POOL_CHARS:
            return ""
        if index not in self._cache:
            try:
                value = self._decode(self.base + self.offsets[index])
            except (IndexError, struct.error):
                value = ""
            self._chars += len(value)
            self._cache[index] = value
        return self._cache[index]

    def _decode(self, at: int) -> str:
        d = self.data
        if self.utf8:
            for _ in range(2):         # UTF-16 length, then byte length
                size = d[at]
                at += 1
                if size & 0x80:
                    size = (size & 0x7F) << 8 | d[at]
                    at += 1
            return d[at:min(at + size, self.end)].decode("utf-8", "replace")
        size = struct.unpack_from("<H", d, at)[0]
        at += 2
        if size & 0x8000:
            size = (size & 0x7FFF) << 16 | struct.unpack_from("<H", d, at)[0]
            at += 2
        return d[at:min(at + 2 * size, self.end)].decode("utf-16-le", "replace")


def _value(kind: int, data: int, text: Callable, resolve: Optional[Callable]) -> str:
    if kind == 0x03:
        return text(data)
    if kind in (0x01, 0x07):
        return (resolve(data) if resolve and data else None) or f"@0x{data:08x}"
    if kind in (0x02, 0x08):
        return f"?0x{data:08x}"
    if kind == 0x12:
        return "true" if data else "false"
    if kind == 0x10:
        return str(data - (1 << 32) if data >> 31 else data)
    if kind == 0x04:
        return f"{struct.unpack('<f', struct.pack('<I', data))[0]:g}"
    return "" if kind == 0 else f"0x{data:x}"


class _Writer:
    """Builds bounded XML text. Namespaces are re-declared on the root with fixed prefixes."""

    def __init__(self):
        self.out, self.size, self.nodes, self.stack, self.spaces = [], 0, 0, [], {ANDROID_NS: "android"}
        self.done = False

    def _add(self, text):
        self.size += len(text)
        if self.size > MAX_XML_CHARS:
            raise AxmlError("decoded XML is larger than the limit")
        self.out.append(text)

    def start(self, tag, attrs):
        self.nodes += 1
        if self.nodes > MAX_NODES:
            raise AxmlError(f"more than {MAX_NODES} elements")
        if self.done:
            return
        tag = tag if _NAME.match(tag) else "unnamed"
        self._add("<" + tag)
        if not self.stack:
            self.root = len(self.out)
            self.out.append("")
        seen = set()
        for uri, name, value in attrs:
            if uri:
                name = f"{self.spaces.setdefault(uri, f'ns{len(self.spaces)}')}:{name}"
            if name not in seen:
                seen.add(name)
                self._add(f" {name}={quoteattr(_BAD_XML.sub('', value))}")
        self._add(">")
        self.stack.append(tag)

    def end(self):
        if self.stack:
            self._add(f"</{self.stack.pop()}>")
            self.done = not self.stack

    def text(self, value):
        if self.stack and value:
            self._add(escape(_BAD_XML.sub("", value)))

    def result(self) -> str:
        if not self.nodes:
            raise AxmlError("no elements in the compiled XML")
        while self.stack:
            self.end()
        self.out[self.root] = "".join(f" xmlns:{p}={quoteattr(_BAD_XML.sub('', u))}" for u, p in self.spaces.items())
        return "".join(self.out)


def decode_xml(data: bytes, resolve: Optional[Callable] = None) -> str:
    """XML text of a compiled file. ``resolve(resource_id)`` returns text for references or None."""
    if data[:3] == b"\xef\xbb\xbf" or data.lstrip()[:1] == b"<":
        return data[:MAX_XML_CHARS].decode("utf-8", "replace")
    if len(data) < 8 or data[2:4] != b"\x08\x00":
        raise AxmlError("not a compiled Android XML file")
    writer, pool, ids, at = _Writer(), None, (), 8
    try:
        while at + 8 <= len(data):
            kind, header, size = struct.unpack_from("<HHI", data, at)
            if size < 8:
                break
            if kind == 0x0001 and pool is None:
                pool = StringPool(data, at)
            elif kind == 0x0180:
                count = max(0, min(size, len(data) - at) - header) // 4
                ids = struct.unpack_from(f"<{count}I", data, at + header)
            elif kind == 0x0102 and pool is not None:
                _start(data, at + header, pool, ids, resolve, writer)
            elif kind == 0x0103:
                writer.end()
            elif kind == 0x0104 and pool is not None:
                writer.text(pool.get(_u32(data, at + header)))
            at += size
    except struct.error:
        if not writer.nodes:
            raise AxmlError("truncated compiled XML") from None
    return writer.result()


def _start(data, at, pool, ids, resolve, writer):
    _ns, name, first, step, count = struct.unpack_from("<IIHHH", data, at)
    attrs = []
    for i in range(count if step >= 20 else 0):
        here = at + first + i * step
        if here + 20 > len(data):
            break
        ns, key, raw, _size, _zero, kind, value = struct.unpack_from("<IIIHBBI", data, here)
        ident = ids[key] if key < len(ids) else 0
        label, uri = ATTRS.get(ident, ""), ANDROID_NS
        if not label:
            label, uri = pool.get(key), pool.get(ns) if ns != NONE else ""
            if not _NAME.match(label):
                label = f"attr_{ident or key:08x}"
        attrs.append((uri, label, pool.get(raw) if kind == 0x03 and raw != NONE else
                      _value(kind, value, pool.get, resolve)))
    writer.start(pool.get(name), attrs)


# ── resources.arsc ───────────────────────────────────────────────────────────

_WANTED = frozenset({"string", "bool", "integer", "xml", "raw", "array"})


class Resources:
    """Simple values (string, bool, integer, file paths) of ``resources.arsc``, default configuration
    first. Styles, arrays, plurals and locale variants are left out."""

    def __init__(self, data: bytes = b""):
        self.values: dict = {}         # id -> (type, name, kind, data)
        self.pool: Optional[StringPool] = None
        self.truncated = False
        if data:
            try:
                self._parse(data)
            except (struct.error, IndexError):
                self.truncated = True

    def _parse(self, data):
        at = 12
        while at + 8 <= len(data) and len(self.values) < MAX_RESOURCES:
            kind, _header, size = struct.unpack_from("<HHI", data, at)
            if size < 8:
                break
            if kind == 0x0001 and self.pool is None:
                self.pool = StringPool(data, at)
            elif kind == 0x0200:
                self._package(data, at, min(at + size, len(data)))
            at += size

    def _package(self, data, start, end):
        header, _size, package = struct.unpack_from("<HII", data, start + 2)
        types_at, _last, keys_at = struct.unpack_from("<III", data, start + 268)
        types, keys = StringPool(data, start + types_at), StringPool(data, start + keys_at)
        at, others = start + header, []
        while at + 8 <= end:
            kind, _header, size = struct.unpack_from("<HHI", data, at)
            if size < 8:
                break
            if kind == 0x0201:
                name = types.get(data[at + 8] - 1)
                if name in _WANTED:
                    config = data[at + 24:at + 20 + min(_u32(data, at + 20), 128)]
                    if any(config):
                        others.append((at, name))
                    else:
                        self._type(data, at, package, name, keys)
            at += size
        have = {v[0] for v in self.values.values()}
        for at, name in others:        # a type that only exists with a qualifier, such as xml-v24
            if name not in have:
                self._type(data, at, package, name, keys)

    def _type(self, data, at, package, name, keys):
        header, size = struct.unpack_from("<HI", data, at + 2)
        type_id, flags = data[at + 8], data[at + 9]
        count, start = struct.unpack_from("<II", data, at + 12)
        end, table, base = min(at + size, len(data)), at + header, (package & 0xFF) << 24 | type_id << 16
        for i in range(min(count, 65_536)):
            if flags & 1:              # sparse: (index, offset / 4)
                index, offset = struct.unpack_from("<HH", data, table + 4 * i)
                offset *= 4
            elif flags & 2:            # 16-bit offsets
                index, offset = i, struct.unpack_from("<H", data, table + 2 * i)[0]
                offset = NONE if offset == 0xFFFF else offset * 4
            else:
                index, offset = i, _u32(data, table + 4 * i)
            entry = at + start + offset
            if offset == NONE or entry + 8 > end:
                continue
            size, bits, key = struct.unpack_from("<HHI", data, entry)
            if bits & 8:               # compact entry: key and type share the header
                value = (name, keys.get(size), bits >> 8, key)
            elif bits & 1 or entry + 16 > end:
                continue
            else:
                value = (name, keys.get(key), data[entry + 11], _u32(data, entry + 12))
            self.values.setdefault(base | index, value)
            if len(self.values) >= MAX_RESOURCES:
                self.truncated = True
                return

    def resolve(self, ident: int) -> Optional[str]:
        """Text of a resource, following a few references; ``@type/name`` when it has no simple value."""
        label = None
        for _ in range(5):
            row = self.values.get(ident)
            if row is None:
                return label
            label = label or f"@{row[0]}/{row[1]}"
            if row[2] not in (0x01, 0x07):
                return _value(row[2], row[3], self.pool.get if self.pool else lambda i: "", None) or label
            ident = row[3]
        return label

    def strings(self) -> list:
        """``(name, value)`` of every string resource."""
        get = self.pool.get if self.pool else lambda i: ""
        return [(name, get(data)) for kind, name, code, data in self.values.values() if kind == "string" and code == 3]


# ── app bundle (AAB) manifest: aapt2 Resources.proto, XmlNode ────────────────

def _fields(buf: bytes):
    """``(field number, value)`` of one protobuf message; length-delimited values are bytes."""
    at, end = 0, len(buf)

    def varint():
        nonlocal at
        value = shift = 0
        while True:
            if at >= end or shift > 63:
                raise AxmlError("broken protobuf XML")
            byte = buf[at]
            at += 1
            value |= (byte & 0x7F) << shift
            if byte < 0x80:
                return value
            shift += 7

    while at < end:
        tag = varint()
        kind = tag & 7
        if kind == 0:
            yield tag >> 3, varint()
        elif kind == 2:
            size = varint()
            if size > end - at:
                raise AxmlError("broken protobuf XML")
            yield tag >> 3, buf[at:at + size]
            at += size
        elif kind in (1, 5):
            at += 8 if kind == 1 else 4
        else:
            raise AxmlError("broken protobuf XML")


def decode_proto_xml(data: bytes) -> str:
    """XML text of a bundle's ``base/manifest/AndroidManifest.xml``. References stay as written."""
    writer = _Writer()

    def text(value):
        return value.decode("utf-8", "replace") if isinstance(value, bytes) else ""

    def node(buf, depth):
        if depth > 64:
            raise AxmlError("nesting is too deep")
        for field, value in _fields(buf):
            if field == 2:
                writer.text(text(value))
            elif field == 1 and isinstance(value, bytes):
                parts = list(_fields(value))
                attrs = []
                for n, raw in parts:
                    if n == 4 and isinstance(raw, bytes):
                        a = dict(_fields(raw))
                        ident = a.get(5) if isinstance(a.get(5), int) else 0
                        name = ATTRS.get(ident) or text(a.get(2))
                        attrs.append((ANDROID_NS if ident in ATTRS else text(a.get(1)),
                                      name if _NAME.match(name) else f"attr_{ident:08x}", text(a.get(3))))
                writer.start(next((text(v) for n, v in parts if n == 3), ""), attrs)
                for n, child in parts:
                    if n == 5 and isinstance(child, bytes):
                        node(child, depth + 1)
                writer.end()

    node(data, 0)
    return writer.result()
