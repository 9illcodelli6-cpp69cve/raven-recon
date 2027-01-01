"""Bounded, in-memory zip reading plus the APK signing block.

``zipfile`` only lists the entries. The data is read here because Android accepts entries that
``zipfile`` refuses (a false "encrypted" flag, an unknown compression method), a common trick to
break analysis tools, and because the output limit has to hold while inflating.
"""
from __future__ import annotations

import io
import re
import struct
import warnings
import zipfile
import zlib
from bisect import bisect

MAX_ENTRIES = 80_000
MAX_DIRECTORY = 16 * 1024 * 1024
MAX_ENTRY = 96 * 1024 * 1024
MAX_TOTAL = 768 * 1024 * 1024
MAX_RATIO = 250                       # only enforced above RATIO_FLOOR bytes of output
RATIO_FLOOR = 8 * 1024 * 1024


class PackageError(ValueError):
    """The file (or one entry) cannot be read safely."""


def _end_record(data: bytes) -> int:
    """Offset of the end-of-central-directory record, refusing oversized or zip64 directories."""
    at = data.rfind(b"PK\x05\x06", max(0, len(data) - 65_557))
    if at < 0 or at + 22 > len(data):
        raise PackageError("not a zip archive (APK, AAB and IPA files are zip archives)")
    size = struct.unpack_from("<I", data, at + 12)[0]
    if size > MAX_DIRECTORY or data[max(0, at - 20):at - 16 if at >= 16 else 0] == b"PK\x06\x07":
        raise PackageError("the zip directory is too large or uses zip64")
    return at


class Budget:
    """Decompressed bytes shared by an archive and the archives nested in it."""

    def __init__(self, total: int = MAX_TOTAL):
        self.left = total


class Archive:
    def __init__(self, data: bytes, budget: Budget = None):
        self.data, self.budget = bytes(data), budget or Budget()
        self.end = _end_record(self.data)
        try:
            infos = zipfile.ZipFile(io.BytesIO(self.data)).infolist()
        except (zipfile.BadZipFile, ValueError, struct.error, OSError, NotImplementedError, RecursionError) as exc:
            raise PackageError(f"broken zip archive: {exc}") from None
        if len(infos) > MAX_ENTRIES:
            raise PackageError(f"more than {MAX_ENTRIES} entries")
        self.entries: dict = {}
        self.duplicates: list = []
        for info in infos:
            if info.orig_filename in self.entries:
                self.duplicates.append(info.orig_filename)
            self.entries[info.orig_filename] = info
        self.skipped: list = []
        self._read: list = []          # sorted (start, end, name) of the bytes that were used

    def names(self, pattern: str = "") -> list:
        rx = re.compile(pattern)
        return [n for n in self.entries if rx.search(n)]

    def __contains__(self, name) -> bool:
        return name in self.entries

    def _refuse_shared(self, name: str, start: int, end: int) -> int:
        """One stretch of the file belongs to one entry. Entries that share their data are how a small archive holds
        terabytes; no build tool writes them. Returns the place of the stretch in the sorted list."""
        at = bisect(self._read, (start, end, name))
        for a, b, other in self._read[max(0, at - 2):at + 2]:
            if other != name and a < end and start < b:
                raise PackageError(f"{name[:200]!r} overlaps {other[:200]!r}: entries that share bytes are not read")
        return at

    def read(self, name: str, limit: int = MAX_ENTRY) -> bytes:
        """Full content of an entry. Raises :class:`PackageError` above ``limit``."""
        info = self.entries.get(name)
        if info is None:
            raise PackageError(f"no entry {name[:200]!r}")
        head, data = info.header_offset, self.data
        if head < 0 or data[head:head + 4] != b"PK\x03\x04" or head + 30 > len(data):
            raise PackageError(f"broken local header for {name[:200]!r}")
        name_len, extra_len = struct.unpack_from("<HH", data, head + 26)
        start = head + 30 + name_len + extra_len
        limit = min(limit, self.budget.left)
        if info.compress_type == 8:
            packed = memoryview(data)[start:start + info.compress_size]
            cap = limit
            if len(packed) * MAX_RATIO < limit:
                cap = min(limit, max(RATIO_FLOOR, len(packed) * MAX_RATIO))
            self._refuse_shared(name, head, start + 1)
            inflate = zlib.decompressobj(-15)
            try:
                out = inflate.decompress(packed, cap + 1)
            except zlib.error as exc:
                raise PackageError(f"broken data in {name[:200]!r}: {exc}") from None
            if len(out) > cap:
                self.budget.left -= cap
                raise PackageError(f"{name[:200]!r} inflates past the size or ratio limit")
            used = len(packed) - len(inflate.unconsumed_tail) - len(inflate.unused_data)
        else:                          # Android reads anything that is not deflate as stored
            out = data[start:start + info.file_size]
            if len(out) > limit:
                raise PackageError(f"{name[:200]!r} is larger than the size limit")
            used = len(out)
        self.budget.left -= len(out)
        at = self._refuse_shared(name, head, start + used)
        if (head, start + used, name) not in self._read[max(0, at - 1):at]:
            self._read.insert(at, (head, start + used, name))
        return out

    def get(self, name: str, limit: int = MAX_ENTRY) -> bytes:
        """Like :meth:`read`, but a missing or refused entry is noted and returns ``b""``."""
        if name not in self.entries:
            return b""
        try:
            return self.read(name, limit)
        except PackageError as exc:
            self.skipped.append(str(exc))
            return b""


# ── Android signatures ───────────────────────────────────────────────────────

_SCHEMES = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}


def _chunks(buf: bytes, at: int, end: int):
    """u32 length-prefixed items, as used all over the signing block."""
    while at + 4 <= end:
        size = struct.unpack_from("<I", buf, at)[0]
        if size > end - at - 4:
            return
        yield at + 4, at + 4 + size
        at += 4 + size


def _block_certificates(buf: bytes) -> list:
    out = []
    for signers in list(_chunks(buf, 0, len(buf)))[:1]:
        for signer in list(_chunks(buf, *signers))[:10]:
            signed = next(_chunks(buf, *signer), None)
            parts = list(_chunks(buf, *signed))[:2] if signed else []
            if len(parts) == 2:        # digests, certificates
                out += [buf[a:b] for a, b in list(_chunks(buf, *parts[1]))[:10]]
    return out


def _describe(der: bytes) -> dict:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    try:
        cert = x509.load_der_x509_certificate(der)
        return {"subject": cert.subject.rfc4514_string()[:300], "sha256": cert.fingerprint(hashes.SHA256()).hex(),
                "not_after": cert.not_valid_after_utc.date().isoformat(),
                "key_bits": getattr(cert.public_key(), "key_size", 0)}
    except Exception:                  # hostile DER: the library raises many types
        return {}


def signatures(archive: Archive) -> dict:
    """Signature schemes present and the signer certificates. Nothing is cryptographically verified."""
    with warnings.catch_warnings():    # odd but readable certificates only make the library warn
        warnings.simplefilter("ignore")
        return _signatures(archive)


def _signatures(archive: Archive) -> dict:
    data, schemes, ders = archive.data, [], []
    signed_files = archive.names(r"^META-INF/[^/]+\.(?:RSA|DSA|EC)$")
    if signed_files and "META-INF/MANIFEST.MF" in archive:
        schemes.append("v1")
        from cryptography.hazmat.primitives.serialization import Encoding, pkcs7
        for name in signed_files[:5]:
            try:
                ders += [c.public_bytes(Encoding.DER)
                         for c in pkcs7.load_der_pkcs7_certificates(archive.get(name, 1 << 20))[:10]]
            except Exception:
                archive.skipped.append(f"unreadable certificate file {name[:100]}")
    directory = struct.unpack_from("<I", data, archive.end + 16)[0]
    if 32 <= directory <= len(data) and data[directory - 16:directory] == b"APK Sig Block 42":
        size = struct.unpack_from("<Q", data, directory - 24)[0]
        at, end = directory - size, directory - 24
        while 0 <= at and at + 12 <= end:
            length, ident = struct.unpack_from("<QI", data, at)
            if not 4 <= length <= end - at - 8:
                break
            if ident in _SCHEMES:
                schemes.append(_SCHEMES[ident])
                if length < 1 << 20:
                    ders += _block_certificates(data[at + 12:at + 8 + length])
            at += 8 + length
    certificates = [c for c in map(_describe, dict.fromkeys(ders)) if c]
    return {"schemes": sorted(set(schemes)), "certificates": certificates[:10],
            "debug": any("CN=Android Debug" in c["subject"] for c in certificates)}
