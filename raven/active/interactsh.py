"""Out-of-band server client for the public interactsh protocol (Burp Collaborator style).

    oob = InteractshOob.register("oob.example.net", token="...")   # a server YOU chose
    handle = oob.new(finding)      # handle.host = <correlation id><nonce>.<server>
    oob.poll()                     # [Interaction(token=<nonce>, ...)]
    oob.close()                    # deregister: the server drops what it stored

Off unless the operator names a server: there is no built-in default, because whoever runs
it learns which addresses were tested, and when. This module talks to that one server
only, over HTTPS (plain HTTP is accepted for loopback, for tests), without redirects or
proxies, and sends it nothing but the protocol's own fields: a fresh public key, a random
id and a random secret. Target names, scan headers and cookies never go there.

Protocol (github.com/projectdiscovery/interactsh): ``POST /register`` with an RSA-2048
public key, ``GET /poll?id=&secret=`` returns interactions encrypted with an AES-256 key
that is itself wrapped with RSA-OAEP/SHA-256, ``POST /deregister``. Requests: one to
register, one per poll, one to close.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import logging
import re
import secrets
import string
import threading
import time
import urllib.error
import urllib.request
from typing import Optional
from urllib.parse import urlencode, urlsplit

from ..analysis import clean
from ..security.redaction import MASK, forget_secret, redact, register_secret
from .oob import Interaction, Oob, OobHandle

ID_LENGTH, NONCE_LENGTH = 20, 13        # the server's defaults; it finds ids by this length
TIMEOUT = 10.0
MAX_RESPONSE = 8 * 1024 * 1024
MAX_INTERACTIONS = 5000                 # per poll
RAW_LIMIT = 2048
_ALPHABET = string.ascii_lowercase + string.digits
_LOG = logging.getLogger("raven.active.oob")


class OobError(ValueError):
    """The out-of-band server cannot be used. The text never holds the secret or token."""


# ── redaction (shared with the oob-listen tool) ──────────────────────────────

_SENSITIVE_HEADER = re.compile(
    r"([A-Za-z0-9_-]{0,64}(?:auth|cookie|token|secret|session|passw|credential|signature|api-?key)[A-Za-z0-9_-]{0,64})\s{0,4}:", re.I)


def redact_raw(text, limit: int = RAW_LIMIT) -> str:
    """Printable excerpt of a received request without credential header values."""
    out, folded = [], False
    for line in str(text)[:limit * 4].splitlines():
        if folded and line[:1] in " \t":
            continue                            # continuation of a masked header
        m = _SENSITIVE_HEADER.match(line)
        folded = bool(m)
        out.append(f"{m.group(1)}: {MASK}" if m else clean(line, limit))
    return redact("\n".join(out))[:limit]


# ── transport ────────────────────────────────────────────────────────────────

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def _http_fetch(method: str, url: str, headers: dict, body: Optional[bytes]) -> tuple:
    """``(status, body bytes)``; no redirect, no proxy, bounded size and total time."""
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    deadline = time.monotonic() + TIMEOUT * 2
    try:
        response = opener.open(request, timeout=TIMEOUT)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        data = bytearray()
        while chunk := response.read1(65536):
            data += chunk
            if len(data) > MAX_RESPONSE or time.monotonic() > deadline:
                raise OobError("response too large or too slow")
        return response.status, bytes(data)


def _base_url(server: str) -> tuple:
    """``(origin to call, DNS name handles live under)`` for the operator's server."""
    text = (server or "").strip()
    if not text:
        raise OobError("name an out-of-band server; there is no default one")
    try:
        u = urlsplit(text if "://" in text else "https://" + text)
        host, port = (u.hostname or "").rstrip("."), u.port
    except ValueError:
        raise OobError("invalid out-of-band server address") from None
    if u.username is not None or u.query or u.fragment or u.path.strip("/"):
        raise OobError("give the out-of-band server as a host name, without path or credentials")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    loopback = host == "localhost" or bool(ip and ip.is_loopback)
    if ip and not loopback:
        raise OobError("the out-of-band server must be a domain name: payloads use its subdomains")
    if not ip and not re.fullmatch(r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", host):
        raise OobError("invalid out-of-band server address")
    if u.scheme != "https" and not (u.scheme == "http" and loopback):
        raise OobError("the out-of-band server must use https")
    shown = f"[{host}]" if ":" in host else host
    return f"{u.scheme}://{shown}" + (f":{port}" if port else ""), host


# ── crypto ───────────────────────────────────────────────────────────────────

def _decrypt(key: bytes, blob: bytes) -> dict:
    """One interaction. Servers use AES-CTR; releases before that change used AES-CFB,
    and the message does not say which, so the second is tried when the first is not JSON."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    iv, data = blob[:16], blob[16:]
    if len(iv) < 16:
        raise ValueError("short message")

    def ctr():
        return Cipher(algorithms.AES(key), modes.CTR(iv)).decryptor().update(data)

    def cfb():                                  # C[i] xor E(C[i-1]); the library's CFB is deprecated
        previous = (iv + data)[:-(-len(data) // 16) * 16]
        stream = Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(previous)
        return bytes(a ^ b for a, b in zip(data, stream))

    for decode in (ctr, cfb):
        try:
            value = json.loads(decode().decode("utf-8"))
        except (ValueError, RecursionError):
            continue
        if isinstance(value, dict):
            return value
    raise ValueError("not an interaction")


def _random_id(length: int) -> str:
    return "".join(secrets.choice(_ALPHABET) for _ in range(length))


class InteractshOob(Oob):
    """Handles on one registered interactsh session. Create with :meth:`register`."""

    def __init__(self, base: str, domain: str, private_key, token: str, fetch):
        super().__init__(domain=domain)
        self.correlation_id, self._secret = _random_id(ID_LENGTH), secrets.token_urlsafe(24)
        self._base, self._key, self._fetch = base, private_key, fetch or _http_fetch
        self._headers = {"User-Agent": "oob-client", "Accept": "application/json"}
        if token:
            self._headers["Authorization"] = token
        self._poll_lock = threading.Lock()
        self._warned = self._closed = False

    @classmethod
    def register(cls, server: str, token: str = "", *, fetch=None) -> "InteractshOob":
        """New session on ``server``. ``fetch(method, url, headers, body) -> (status, bytes)``
        replaces the transport in tests. Raises :class:`OobError`."""
        base, domain = _base_url(server)
        if not re.fullmatch(r"[\x21-\x7e]{0,512}", token or ""):
            raise OobError("the out-of-band server token has invalid characters")
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import rsa
        except ImportError:
            raise OobError("out-of-band testing needs the 'cryptography' package") from None
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        oob = cls(base, domain, key, token, fetch)
        register_secret(token)
        register_secret(oob._secret)
        pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                                            serialization.PublicFormat.SubjectPublicKeyInfo)
        try:
            answer = oob._call("POST", "/register", {
                "public-key": base64.b64encode(pem).decode(), "secret-key": oob._secret,
                "correlation-id": oob.correlation_id})
            if answer.get("message") != "registration successful":
                raise OobError("unexpected registration answer (is this an interactsh server?)")
        except OobError as exc:
            forget_secret(oob._secret)
            raise OobError(f"out-of-band server {domain}: {exc}") from None
        return oob

    def _call(self, method: str, path: str, payload: Optional[dict] = None) -> dict:
        headers, body = dict(self._headers), None
        if payload is not None:
            body = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        try:
            status, data = self._fetch(method, self._base + path, headers, body)
        except OobError:
            raise
        except Exception as exc:                # the URL (with the secret) stays out of the text
            raise OobError(f"no answer ({type(getattr(exc, 'reason', None) or exc).__name__})") from None
        if status == 401:
            raise OobError("the server wants a valid token (--oob-token)")
        if status != 200:
            raise OobError(f"HTTP {status}")
        try:
            value = json.loads(data)
        except (ValueError, RecursionError):
            value = None
        if not isinstance(value, dict):
            raise OobError("the answer is not interactsh JSON")
        return value

    def _warn(self, text: str) -> None:
        if not self._warned:
            self._warned = True
            _LOG.warning("out-of-band server %s: %s; blind findings may be missing", self.domain, text)

    def new(self, finding=None, label: str = "") -> Optional[OobHandle]:
        if not self.enabled:
            return None
        nonce = _random_id(NONCE_LENGTH)
        handle = OobHandle(nonce, f"{self.correlation_id}{nonce}.{self.domain}", finding, label)
        with self._lock:
            self.handles[nonce] = handle
        return handle

    def poll(self) -> list:
        """Interactions for our handles since the last poll. Never raises; the first problem
        is logged. Data that is not encrypted to our key (``extra``, ``tlddata``: traffic
        of other users of the server) is ignored."""
        with self._poll_lock:
            if self._closed:
                return []
            try:
                answer = self._call("GET", "/poll?" + urlencode({"id": self.correlation_id, "secret": self._secret}))
                rows = answer.get("data") or []
                if not isinstance(rows, list):
                    raise OobError("the answer is not interactsh JSON")
                key = self._unwrap(answer.get("aes_key")) if rows else b""
            except OobError as exc:
                self._warn(str(exc))
                return []
        out = []
        for row in rows[:MAX_INTERACTIONS]:
            try:
                hit = self._interaction(_decrypt(key, base64.b64decode(row, validate=True)))
            except (ValueError, TypeError, binascii.Error):
                self._warn("an interaction could not be decrypted")
                continue
            if hit:
                out.append(hit)
        return out

    def _unwrap(self, wrapped) -> bytes:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        try:
            key = self._key.decrypt(base64.b64decode(wrapped, validate=True), padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
        except (ValueError, TypeError):
            key = b""
        if len(key) != 32:
            raise OobError("the session key could not be decrypted")
        return key

    def _interaction(self, item: dict) -> Optional[Interaction]:
        # Resolvers randomise the case of names (0x20), hence lower().
        unique = str(item.get("unique-id") or "").lower()
        nonce = unique[ID_LENGTH:]
        if unique[:ID_LENGTH] != self.correlation_id or nonce not in self.handles:
            return None
        return Interaction(nonce, clean(item.get("protocol") or "unknown", 20).lower(),
                           clean(item.get("remote-address") or "", 80),
                           clean(item.get("timestamp") or "", 40), redact_raw(item.get("raw-request") or ""))

    def close(self) -> None:
        """Deregister. Safe to call twice; no handle can be made afterwards."""
        with self._poll_lock:
            if self._closed:
                return
            self._closed = True
            try:
                self._call("POST", "/deregister", {"correlation-id": self.correlation_id, "secret-key": self._secret})
            except OobError as exc:
                _LOG.info("out-of-band server %s: deregistration failed: %s", self.domain, exc)
            forget_secret(self._secret)
            self.domain = ""
