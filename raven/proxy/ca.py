"""The certificate authority of one workspace.

It lives for a week, can sign for the workspace's scope only (critical name constraints, so a stolen
key cannot impersonate any other site) and is never put into a trust store by raven. Its key is a
0600 file; a file with other permissions, another owner or a link in its place is refused, not
repaired. All leaf certificates of a run share one key that exists in memory only. The browser window
trusts the hash of that key, so the trust ends with the run.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import ipaddress
import os
import secrets
import ssl
import stat
import threading
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CA_DAYS, LEAF_DAYS = 7, 2
MAX_CONTEXTS = 256
_PEM = serialization.Encoding.PEM


class UnsafeFile(ValueError):
    """A private file that somebody else could have read or replaced."""


def private_file(path: Path) -> None:
    """Refuse ``path`` unless it is an ordinary file that only this user can read."""
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise UnsafeFile(f"{path} is not an ordinary file: remove it")
    if hasattr(os, "getuid") and (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077):
        raise UnsafeFile(f"{path} belongs to or can be read by another user: remove it")


def private_folder(path: Path) -> None:
    """Refuse a folder in which somebody else can make files: one put there as the database's ``-wal`` would be written
    to by us and stay readable by its maker, whatever the mode of the database is."""
    info = os.stat(path)
    if hasattr(os, "getuid") and (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o022):
        raise UnsafeFile(f"{path} belongs to or can be changed by another user: use a folder of your own, or chmod go-w it")


def create_private(path: Path, data: bytes) -> None:
    """Write a new 0600 file; an existing one (or a link) is an error."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(data)


def _name(text: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text[:64])])


def _general(host: str) -> x509.GeneralName:
    try:
        return x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        return x509.DNSName(host)


def constraints(scope) -> x509.NameConstraints:
    """Names the authority may sign for. A DNS constraint always covers the names below it, so an
    exact rule is slightly widened here; the proxy itself asks ``scope`` for every host."""
    names, nets = set(), set()
    for rule in scope.include:
        base = rule.removeprefix("*.")
        try:
            nets.add(ipaddress.ip_network(base))
        except ValueError:
            names.add(base)
    allowed = [*map(x509.DNSName, sorted(names)), *map(x509.IPAddress, sorted(nets, key=str))]
    # A kind of name without an entry would be unrestricted.
    closed = [] if nets else [x509.IPAddress(ipaddress.ip_network(n)) for n in ("0.0.0.0/0", "::/0")]
    closed += [] if names else [x509.DNSName("")]
    return x509.NameConstraints(allowed, closed or None)


class Authority:
    """Loads or creates the CA in ``folder`` and hands out server contexts for in-scope hosts."""

    def __init__(self, folder: Path, scope):
        self.scope = scope
        self._folder, self._file = folder, folder / "ca-key.pem"
        self.key, self.cert = self._load_or_create()
        self.cert_path = folder / "ca.pem"
        with contextlib.suppress(FileNotFoundError):
            self.cert_path.unlink()
        create_private(self.cert_path, self.cert.public_bytes(_PEM))
        self._leaf_key = ec.generate_private_key(ec.SECP256R1())
        self._password = secrets.token_hex(32)
        self._contexts: OrderedDict = OrderedDict()
        self._lock = threading.Lock()

    def _load_or_create(self):
        if os.path.lexists(self._file):
            private_file(self._file)
            loaded = self._load()
            if loaded:
                return loaded
            self._file.unlink()                  # expired, or made for another scope
        key = ec.generate_private_key(ec.SECP256R1())
        now, name = datetime.now(timezone.utc), _name("RAVEN proxy " + secrets.token_hex(4))
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(hours=1)).not_valid_after(now + timedelta(days=CA_DAYS))
                .add_extension(x509.BasicConstraints(True, 0), True)
                .add_extension(x509.KeyUsage(False, False, False, False, False, True, False, False, False), True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
                .add_extension(constraints(self.scope), True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
                .sign(key, hashes.SHA256()))
        create_private(self._file, key.private_bytes(_PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
                       + cert.public_bytes(_PEM))
        return key, cert

    def _load(self):
        """Key and certificate of the file, or None when they no longer fit this workspace."""
        data = self._file.read_bytes()
        try:
            key, cert = serialization.load_pem_private_key(data, None), x509.load_pem_x509_certificate(data)
            cert.verify_directly_issued_by(cert)
            fits = (cert.public_key() == key.public_key()
                    and cert.extensions.get_extension_for_class(x509.NameConstraints).value == constraints(self.scope)
                    and cert.not_valid_before_utc <= datetime.now(timezone.utc) < cert.not_valid_after_utc - timedelta(days=1))
        except (ValueError, TypeError, InvalidSignature, x509.ExtensionNotFound):
            return None
        return (key, cert) if fits else None

    def leaf_hash(self) -> str:
        """Base64 SHA-256 of this run's public key, as ``--ignore-certificate-errors-spki-list`` wants it."""
        spki = self._leaf_key.public_key().public_bytes(serialization.Encoding.DER,
                                                        serialization.PublicFormat.SubjectPublicKeyInfo)
        return base64.b64encode(hashlib.sha256(spki).digest()).decode()

    def _leaf(self, host: str) -> x509.Certificate:
        now = datetime.now(timezone.utc)
        return (x509.CertificateBuilder().subject_name(_name("RAVEN proxy")).issuer_name(self.cert.subject)
                .public_key(self._leaf_key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(hours=1)).not_valid_after(now + timedelta(days=LEAF_DAYS))
                .add_extension(x509.SubjectAlternativeName([_general(host)]), False)
                .add_extension(x509.BasicConstraints(False, None), True)
                .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(self._leaf_key.public_key()), False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), False)
                .sign(self.key, hashes.SHA256()))

    def context(self, host: str) -> ssl.SSLContext:
        """TLS server context for ``host``, HTTP/1.1 only. A handshake that asks for another name fails."""
        if not self.scope.allows_host(host):
            raise ValueError("no certificate for a host outside the scope")
        with self._lock:
            if host not in self._contexts:
                self._contexts[host] = self._make(host)
                if len(self._contexts) > MAX_CONTEXTS:
                    self._contexts.popitem(last=False)
            self._contexts.move_to_end(host)
            return self._contexts[host]

    def _make(self, host: str) -> ssl.SSLContext:
        # ssl only loads files: this one holds the key encrypted under a password that stays in memory.
        pem = self._folder / f"leaf-{secrets.token_hex(8)}.pem"
        create_private(pem, self._leaf(host).public_bytes(_PEM) + self.cert.public_bytes(_PEM) + self._leaf_key.private_bytes(
            _PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(self._password.encode())))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            context.load_cert_chain(pem, password=self._password)
        finally:
            pem.unlink()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.set_alpn_protocols(["http/1.1"])
        context.sni_callback = lambda _sock, name, _ctx: (
            ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME if name and name.lower().rstrip(".") != host else None)
        return context
