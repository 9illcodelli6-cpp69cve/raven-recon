"""Packages made to break or stall the reader: archives that explode, entries on top of each other, damaged tables."""
from __future__ import annotations

import random
import struct
import time
import zipfile
import zlib

import pytest

from raven.active.mobile import archive, axml, dex
from raven.active.tools import mobile

from .test_mobile_routes import api
from .test_tool_mobile import DexBuilder, apk, compile_arsc, compile_xml, el, manifest, scan, web_class, zipped


def raw_zip(rows):
    """A zip of ``(name, header offset or None, packed data, size)`` rows; a header offset reuses earlier bytes."""
    out, central = b"", b""
    for name, at, packed, size in rows:
        name = name.encode()
        if at is None:
            at = len(out)
            out += struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 8, 0, 0, 0, len(packed), size, len(name), 0) + name + packed
        central += struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, 8, 0, 0, 0, len(packed), size, len(name), 0, 0, 0, 0, 0, at) + name
    return out + central + struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, len(rows), len(rows), len(central), len(out), 0)


def deflate(data):
    z = zlib.compressobj(9, zlib.DEFLATED, -15)
    return z.compress(data) + z.flush()


def test_entries_on_the_same_bytes_are_read_once():
    tree = compile_xml(manifest())
    packed, bomb = deflate(tree), deflate(b"a b\n" * (1 << 20))
    rows = [("AndroidManifest.xml", None, packed, len(tree)), ("assets/a0.json", None, bomb, 4 << 20)]
    at = len(raw_zip(rows[:1])) - 22 - 46 - len("AndroidManifest.xml")
    rows += [(f"assets/a{i}.json", at, bomb, 4 << 20) for i in range(1, 300)]
    started = time.time()
    r = scan(raw_zip(rows))
    assert r.data["package"] == "com.app" and sum("overlaps" in n for n in r.data["notes"]) >= 1
    assert time.time() - started < 6                                     # 1.2 GB when every entry counted


def test_nested_entries_are_refused_and_rereading_is_not():
    inner = b"PK" + b"x" * 200
    a = archive.Archive(zipped({"a": inner, "b": b"y" * 50}))
    assert a.read("a") == a.read("a") == inner and a.read("b") == b"y" * 50
    first = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 0, 0, 0, 0, 30, 30, 1, 0) + b"b" + b"z" * 30       # a stored entry inside another
    data = raw_zip([("a", None, deflate(b"q"), 1)])
    head = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 0, 0, 0, 0, len(first), len(first), 1, 0) + b"a" + first
    entry = lambda name, at, size: struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, 0, 0, 0, 0, size, size, 1, 0, 0, 0, 0, 0, at) + name
    central = entry(b"a", 0, len(first)) + entry(b"b", 31, 30)
    both = archive.Archive(head + central + struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 2, 2, len(central), len(head), 0))
    assert both.read("b") == b"z" * 30
    with pytest.raises(archive.PackageError, match="overlaps"):
        both.read("a")
    assert data[:2] == b"PK"


def test_many_small_bombs_share_one_budget(monkeypatch):
    monkeypatch.setattr(archive.Budget.__init__, "__defaults__", (20 << 20,))
    files = {f"assets/f{i}.json": b"{}\n" * (1 << 20) for i in range(40)}
    started = time.time()
    r = scan(apk(extra=files))
    assert r.data["package"] == "com.app" and any("limit" in n for n in r.data["notes"]) and time.time() - started < 6


def test_damaged_dex_with_annotations_and_routes():
    b = DexBuilder()
    api(b)
    web_class(b, "com.app.Web")
    good, rnd, routes = b.build(), random.Random(11), 0
    tables = struct.unpack_from("<I", good, 0x64)[0]
    started = time.time()
    for i in range(300):
        raw = bytearray(good[:rnd.randrange(0x70, len(good))] if i % 5 == 0 else good)
        for _ in range(rnd.choice((1, 3, 10))):
            at = rnd.randrange(tables, len(raw)) if len(raw) > tables and i % 2 else rnd.randrange(0x70, len(raw)) if len(raw) > 0x70 else 0
            raw[at] = rnd.choice((0, 1, 0x1C, 0x1D, 0x7F, 0x80, 0xFF))
        r = scan(apk(extra={"classes.dex": bytes(raw)}), ["api.corp.io"])
        routes += bool(r.data["routes"])
    assert routes > 50 and time.time() - started < 20


def test_table_sizes_are_checked_against_the_file():
    b = DexBuilder()
    web_class(b, "com.app.Web")
    good = b.build()
    for at in (0x38, 0x40, 0x50, 0x58, 0x60):
        raw = bytearray(good)
        struct.pack_into("<I", raw, at, 0x7FFFFFFF)
        with pytest.raises(dex.DexError, match="outside the file"):
            dex.Dex(bytes(raw))


def test_damaged_resource_tables():
    good = compile_arsc({("string", "a"): "https://api.corp.io/", ("bool", "c"): True, ("xml", "n"): "res/n.xml"})
    tree = compile_xml(manifest(app={"_networkSecurityConfig": ("ref", 0x7F030000), "_fullBackupContent": ("ref", 0x7F030000)}))
    rnd = random.Random(3)
    started = time.time()
    for i in range(300):
        raw = bytearray(good)
        for _ in range(rnd.choice((1, 2, 6))):
            raw[rnd.randrange(8, len(raw))] = rnd.choice((0, 1, 0x7F, 0x80, 0xFF))
        r = scan(zipped({"AndroidManifest.xml": tree, "resources.arsc": bytes(raw), "res/n.xml": compile_xml(el("network-security-config", {}))}))
        assert r.data["package"] == "com.app"
    for size in (0xFFFFFFFF, 0x7FFFFFFF, 0x10000000):                    # a count that would reserve gigabytes
        raw = bytearray(good)
        struct.pack_into("<I", raw, 20, size)
        axml.Resources(bytes(raw)).strings()
    assert time.time() - started < 15


def test_backup_rules_and_statement_files_are_bounded():
    from raven.active.mobile import policy
    started = time.time()
    policy.parse_backup_rules("<include " + 'a="b" ' * 90_000)
    policy.parse_backup_rules("<" * 400_000)
    assert sum(map(len, policy.parse_backup_rules("<full-backup-content>" + '<include domain="file" path="a"/>' * 5000).values())) == policy.MAX_RULES
    for text in ("[" * 100_000, "null", '{"a": 1}', "[1, 2, null]"):
        r = mobile.run(None, {"file": apk(manifest(el("activity", {"_name": ".A", "_exported": True}, el(
            "intent-filter", {"_autoVerify": True}, el("action", {"_name": "android.intent.action.VIEW"}),
            el("category", {"_name": "android.intent.category.BROWSABLE"}), el("data", {"_scheme": "https", "_host": "a.corp.io"}))))), "assetlinks": text})
        assert r.data["app_links_check"]["state"] == "not verified"
    assert time.time() - started < 5
