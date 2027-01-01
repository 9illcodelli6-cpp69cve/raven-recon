"""Small readers for ELF libraries, Mach-O executables and Hermes bytecode (strings and hardening flags)."""
from __future__ import annotations

import re
import struct

_PRINTABLE = re.compile(rb"[\x20-\x7e]{6,2000}")
MAX_STRINGS = 400_000


def printable(data: bytes) -> list:
    """Distinct ASCII runs, in order."""
    out: dict = {}
    for m in _PRINTABLE.finditer(data):
        out[m.group()] = None
        if len(out) >= MAX_STRINGS:
            break
    return [s.decode("ascii") for s in out]


# ── ELF ──────────────────────────────────────────────────────────────────────

def elf_info(data: bytes) -> dict:
    """Hardening flags of a shared library; ``{}`` when it is not a readable little-endian ELF file."""
    if data[:4] != b"\x7fELF" or data[5:6] != b"\x01" or data[4:5] not in (b"\x01", b"\x02"):
        return {}
    wide = data[4] == 2
    try:
        kind = struct.unpack_from("<H", data, 16)[0]
        table = struct.unpack_from("<Q" if wide else "<I", data, 32 if wide else 28)[0]
        step, count = struct.unpack_from("<HH", data, 54 if wide else 42)
        out = {"nx": True, "pie": kind == 3, "relro": "none", "canary": b"__stack_chk_fail" in data,
               "fortify": b"_chk\0" in data.replace(b"__stack_chk_fail", b"")}
        relro = now = stack_seen = False
        for i in range(min(count, 128)):
            at = table + i * step
            if wide:
                seg, flags, offset, _va, _pa, size = struct.unpack_from("<IIQQQQ", data, at)
            else:
                seg, offset, _va, _pa, size, _mem, flags = struct.unpack_from("<IIIIIII", data, at)
            if seg == 0x6474E551:      # PT_GNU_STACK
                stack_seen, out["nx"] = True, not flags & 1
            elif seg == 0x6474E552:    # PT_GNU_RELRO
                relro = True
            elif seg == 2:             # PT_DYNAMIC
                pair = "<QQ" if wide else "<II"
                width = struct.calcsize(pair)
                for at in range(offset, min(offset + size, len(data) - width, offset + 4096 * width), width):
                    tag, value = struct.unpack_from(pair, data, at)
                    if tag == 0:
                        break
                    now = now or tag == 24 or (tag == 30 and value & 8) or (tag == 0x6FFFFFFB and value & 1)
                    if tag == 22 or (tag == 30 and value & 4):
                        out["text_relocations"] = True
        out["relro"] = ("full" if now else "partial") if relro else "none"
        if not stack_seen:
            out["nx"] = None           # the kernel default decides
        return out
    except (struct.error, OverflowError):
        return {}


# ── Mach-O ───────────────────────────────────────────────────────────────────

_CPU = {0x0100000C: "arm64", 12: "armv7", 0x01000007: "x86_64", 7: "i386"}


def _slice(data: bytes) -> bytes:
    """The arm64 (else first) image of a universal binary."""
    if data[:4] not in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        return data
    wide = data[3] == 0xBF
    count, rows = struct.unpack_from(">I", data, 4)[0], []
    for i in range(min(count, 16)):
        cpu, _sub, offset, size = struct.unpack_from(">IIQQ" if wide else ">IIII", data, 8 + i * (32 if wide else 20))
        rows.append((cpu != 0x0100000C, offset, size))
    return data[min(rows)[1]:min(rows)[1] + min(rows)[2]] if rows else b""


def macho_info(data: bytes) -> dict:
    """Flags, linked libraries, string tables and entitlements of an executable; ``{}`` if unreadable."""
    try:
        data = _slice(data)
        magic = struct.unpack_from("<I", data)[0]
        if magic not in (0xFEEDFACF, 0xFEEDFACE):
            return {}
        wide = magic == 0xFEEDFACF
        cpu, _sub, kind, count, _size, flags = struct.unpack_from("<IIIIII", data, 4)
        out = {"arch": _CPU.get(cpu, str(cpu)), "type": kind, "pie": bool(flags & 0x200000),
               "executable_stack": bool(flags & 0x20000), "encrypted": False, "libraries": [],
               "canary": b"___stack_chk_guard" in data or b"___stack_chk_fail" in data,
               "arc": b"_objc_release" in data or b"_objc_storeStrong" in data, "strings": [], "entitlements": b""}
        at, text = 32 if wide else 28, []
        for _ in range(min(count, 2000)):
            command, size = struct.unpack_from("<II", data, at)
            if size < 8:
                break
            if command in (0x21, 0x2C):                    # LC_ENCRYPTION_INFO(_64)
                out["encrypted"] = bool(struct.unpack_from("<I", data, at + 16)[0])
            elif command in (0xC, 0x80000018, 0x8000001F):  # LC_LOAD_DYLIB, weak, re-export
                name = struct.unpack_from("<I", data, at + 8)[0]
                out["libraries"].append(data[at + name:at + size].split(b"\0")[0].decode("utf-8", "replace")[:300])
            elif command == 0x1D:                          # LC_CODE_SIGNATURE
                start, length = struct.unpack_from("<II", data, at + 8)
                out["entitlements"] = _entitlements(data[start:start + length])
            elif command in (0x19, 0x1):                   # LC_SEGMENT(_64)
                first, step = (72, 80) if wide else (56, 68)
                sections = struct.unpack_from("<I", data, at + (64 if wide else 48))[0]
                for i in range(min(sections, 256)):
                    here = at + first + i * step
                    if data[here:here + 16].rstrip(b"\0") in (b"__cstring", b"__objc_methname"):
                        length, offset = (struct.unpack_from("<QI", data, here + 40) if wide
                                          else struct.unpack_from("<II", data, here + 36))
                        text.append(data[offset:offset + length])
            at += size
        out["strings"] = printable(b"\0".join(text) if text else data)
        return out
    except (struct.error, OverflowError):
        return {}


def _entitlements(blob: bytes) -> bytes:
    """XML entitlements of an embedded code signature."""
    if blob[:4] != b"\xfa\xde\x0c\xc0":
        return b""
    for i in range(min(struct.unpack_from(">I", blob, 8)[0], 32)):
        _slot, at = struct.unpack_from(">II", blob, 12 + 8 * i)
        if blob[at:at + 4] == b"\xfa\xde\x71\x71":
            return blob[at + 8:at + struct.unpack_from(">I", blob, at + 4)[0]]
    return b""


# ── Hermes ───────────────────────────────────────────────────────────────────

HERMES_MAGIC = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"


def hermes_strings(data: bytes) -> tuple:
    """``(bytecode version, strings)``. The string table layout is the one of versions 76 to 96;
    for anything else the storage is scanned for printable runs, whose ends are approximate."""
    version = struct.unpack_from("<I", data, 8)[0] if len(data) >= 128 else 0
    try:
        functions, kinds, identifiers, count, overflow, storage = struct.unpack_from("<IIIIII", data, 40)
        table = 128 + functions * 16 + kinds * 4 + identifiers * 4
        store = table + count * 4 + overflow * 8
        if not 76 <= version <= 96 or not 0 < count <= MAX_STRINGS or store + storage > len(data):
            raise struct.error
        out = []
        for row in struct.unpack_from(f"<{count}I", data, table):
            wide, at, size = row & 1, row >> 1 & 0x7FFFFF, row >> 24
            if size == 0xFF:
                if at >= overflow:
                    raise struct.error
                at, size = struct.unpack_from("<II", data, table + count * 4 + at * 8)
            size = min(size, 20_000)
            if at + size * (1 + wide) > storage:
                raise struct.error
            out.append(data[store + at:store + at + size * (1 + wide)].decode("utf-16-le" if wide else "latin-1",
                                                                              "replace"))
        return version, out
    except struct.error:
        return version, printable(data)
