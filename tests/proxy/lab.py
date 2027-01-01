"""Loopback origins for the proxy tests: a TLS or plain server whose answers are written byte by byte,
and a small client that speaks through the proxy. Names end in .test and never leave this process."""
from __future__ import annotations

import base64
import datetime as dt
import re
import socket
import ssl
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from raven.proxy.ca import Authority
from raven.proxy.server import RecordingProxy
from raven.proxy.store import TrafficStore
from raven.scope import Scope


def wait_for(condition, seconds=5.0):
    end = time.monotonic() + seconds
    while not condition() and time.monotonic() < end:
        time.sleep(0.005)
    return condition()


class PublicCa:
    """Stands for the public certificate authorities the proxy trusts."""

    def __init__(self, folder):
        self.folder = folder
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cert = self._sign(self.key.public_key(), "lab root", None)
        self.client = ssl.create_default_context(cadata=self.cert.public_bytes(serialization.Encoding.PEM).decode())

    def _sign(self, public, name, host):
        now = dt.datetime.now(dt.timezone.utc)
        cn = lambda text: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])
        b = (x509.CertificateBuilder().subject_name(cn(name)).issuer_name(cn("lab root")).public_key(public).serial_number(x509.random_serial_number())
             .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=1))
             .add_extension(x509.BasicConstraints(host is None, None), True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), False))
        if host is None:
            b = b.add_extension(x509.KeyUsage(False, False, False, False, False, True, False, False, False), True)
        else:
            b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), False)
        return b.sign(self.key, hashes.SHA256())

    def server(self, host):
        key = ec.generate_private_key(ec.SECP256R1())
        path = self.folder / f"{host}.pem"
        path.write_bytes(self._sign(key.public_key(), host, host).public_bytes(serialization.Encoding.PEM) + key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(path)
        return context


class Request:
    def __init__(self, head: bytes, sock, rest: bytearray):
        self.raw, self.sock, self._rest = head, sock, rest
        lines = head.decode("latin-1").split("\r\n")
        self.method, self.target, _ = lines[0].split(" ")
        self.pairs = [tuple(line.split(": ", 1)) for line in lines[1:] if line]
        self.headers = {k.lower(): v for k, v in self.pairs}
        self._body = None

    def more(self):
        data = self.sock.recv(65536)
        if not data:
            raise ConnectionError
        self._rest += data

    def body(self) -> bytes:
        if self._body is None:
            if self.headers.get("transfer-encoding") == "chunked":
                out = b""
                while True:
                    while b"\r\n" not in self._rest:
                        self.more()
                    line, _, rest = bytes(self._rest).partition(b"\r\n")
                    size = int(line, 16)
                    while len(rest) < size + 2:
                        self.more()
                        rest = bytes(self._rest).partition(b"\r\n")[2]
                    out += rest[:size]
                    self._rest[:] = rest[size + 2:]
                    if not size:
                        break
                self._body = out
            else:
                size = int(self.headers.get("content-length", 0))
                while len(self._rest) < size:
                    self.more()
                self._body = bytes(self._rest[:size])
                del self._rest[:size]
        return self._body


class Origin:
    """``answer(request)`` returns the bytes to send, or None when it did everything (then the connection ends)."""

    def __init__(self, answer, tls=None):
        self.answer, self.tls = answer, tls
        self.requests, self.connections = [], 0
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                sock, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self._serve, args=(sock,), daemon=True).start()

    def _serve(self, sock):
        try:
            with sock:
                sock.settimeout(20)
                if self.tls:
                    sock = self.tls.wrap_socket(sock, server_side=True)
                buf = bytearray()
                while True:
                    while b"\r\n\r\n" not in buf:
                        data = sock.recv(65536)
                        if not data:
                            return
                        buf += data
                    end = buf.index(b"\r\n\r\n") + 4
                    head = bytes(buf[:end])
                    del buf[:end]
                    req = Request(head, sock, buf)
                    self.requests.append(req)
                    out = self.answer(req)
                    if out is None:
                        sock.close()
                        return
                    req.body()
                    sock.sendall(out)
        except (OSError, ValueError):
            pass

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)        # close alone leaves the thread in accept()
        except OSError:
            pass
        self.sock.close()


def ok(body=b"ok", kind="text/plain", *extra, status="200 OK"):
    lines = [f"HTTP/1.1 {status}", f"Content-Type: {kind}", f"Content-Length: {len(body)}", *extra, "", ""]
    return "\r\n".join(lines).encode() + body


class Lab:
    """A proxy for ``include`` with origins reachable under .test names on their loopback ports."""

    def __init__(self, tmp_path, monkeypatch, include=("app.test",), exclude=(), **options):
        self.dir = tmp_path / "work"
        self.dir.mkdir(mode=0o700)
        self.public = PublicCa(tmp_path)
        self.ports, self.lookups, self.logs, self.origins = set(), [], [], []
        self._options, self._include, self._exclude = options, include, exclude
        real = socket.getaddrinfo

        def lookup(host, port, *args, **kw):
            if str(host).endswith(".test"):
                self.lookups.append(host)
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
            return real(host, port, *args, **kw)
        monkeypatch.setattr(socket, "getaddrinfo", lookup)
        self.proxy = None

    def origin(self, answer, host="app.test", tls=True) -> Origin:
        made = Origin(answer, self.public.server(host) if tls else None)
        self.origins.append(made)
        self.ports.add(made.port)
        return made

    def start(self, *, cap=2 * 1024 * 1024, index=True, **options):
        options = {"allow_private": True, "rate": 100_000.0, "timeout": 5.0, "upstream_tls": self.public.client, **self._options, **options}
        self.scope = Scope(list(self._include), list(self._exclude), sorted(self.ports) or [443])
        self.authority = Authority(self.dir, self.scope)
        self.store = TrafficStore(self.dir, writer=True, cap=cap, log=self.logs.append, index=index)
        self.proxy = RecordingProxy(self.scope, self.store, self.authority, log=self.logs.append, **options)
        self.port = self.proxy.start()
        return self

    def close(self):
        if self.proxy:
            self.proxy.close()
            self.store.close()
        for origin in self.origins:
            origin.close()

    def rows(self, count=1):
        """All recorded exchanges, oldest first, once there are ``count``."""
        reader = TrafficStore(self.dir)
        try:
            wait_for(lambda: len(reader.recent(limit=10_000)) >= count)
            self.store.flush()
            return [reader.get(r["id"]) for r in reversed(reader.recent(limit=10_000))]
        finally:
            reader.close()

    # -- a client
    def auth(self) -> str:
        return "Basic " + base64.b64encode(f"raven:{self.proxy.password}".encode()).decode()

    def dial(self) -> socket.socket:
        return socket.create_connection(("127.0.0.1", self.port), 15)

    def connect(self, host: str, port: int, *, auth=True):
        """``(status, socket)`` after CONNECT."""
        sock = self.dial()
        sock.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n".encode()
                     + (f"Proxy-Authorization: {self.auth()}\r\n".encode() if auth else b"") + b"\r\n")
        head = b""
        while b"\r\n\r\n" not in head:
            data = sock.recv(1)
            if not data:
                break
            head += data
        return int(head.split(b" ")[1]) if head else 0, sock

    def trust(self) -> ssl.SSLContext:
        return ssl.create_default_context(cafile=str(self.authority.cert_path))

    def tunnel(self, host: str, port: int, sni: str = "") -> ssl.SSLSocket:
        status, sock = self.connect(host, port)
        assert status == 200, status
        return self.trust().wrap_socket(sock, server_hostname=sni or host)

    def raw(self, host: str, port: int, data: bytes) -> bytes:
        """Everything that comes back for ``data`` through the tunnel."""
        with self.tunnel(host, port) as sock:
            sock.sendall(data)
            return read_all(sock)

    def get(self, origin: Origin, path="/", *lines, method="GET", body=b"", host="app.test") -> tuple:
        head = [f"{method} {path} HTTP/1.1", f"Host: {host}:{origin.port}", *lines, "Connection: close"]
        if body:
            head.append(f"Content-Length: {len(body)}")
        return answer(self.raw(host, origin.port, "\r\n".join([*head, "", ""]).encode("latin-1") + body))


def read_all(sock) -> bytes:
    out = bytearray()
    try:
        while data := sock.recv(1 << 20):
            out += data
    except (ConnectionError, ssl.SSLError):
        pass
    return bytes(out)


def read_one(sock, buf=None) -> bytes:
    """One answer with a Content-Length on a connection that stays open. ``buf`` keeps what follows it."""
    buf = bytearray() if buf is None else buf
    while b"\r\n\r\n" not in buf:
        data = sock.recv(65536)
        if not data:
            raise ConnectionError("closed")
        buf += data
    end = buf.index(b"\r\n\r\n") + 4
    size = re.search(rb"(?i)\r\ncontent-length: (\d+)", buf[:end])
    end += int(size[1]) if size else 0
    while len(buf) < end:
        buf += sock.recv(65536)
    out = bytes(buf[:end])
    del buf[:end]
    return out


def answer(data: bytes) -> tuple:
    """``(status, headers, body)`` with a chunked body joined."""
    head, _, rest = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    headers = {}
    for line in lines[1:]:
        k, _, v = line.partition(": ")
        headers[k.lower()] = v
    if headers.get("transfer-encoding") == "chunked":
        out = b""
        while rest:
            size, _, rest = rest.partition(b"\r\n")
            size = int(size or b"0", 16)
            if not size:
                headers["complete"] = "yes"
                break
            out, rest = out + rest[:size], rest[size + 2:]
        rest = out
    status = re.match(r"HTTP/1\.[01] (\d+)", lines[0])
    return int(status[1]) if status else 0, headers, rest
