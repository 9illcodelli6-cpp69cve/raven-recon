"""Callback simulator: speaks the interactsh protocol on loopback, so that blind checks can be measured without the internet.

Labs report a lookup with GET /_lab/hit?how=dns|http&name=...&path=..., or append lines "dns NAME" to a file given at the start.
The answers are encrypted as the protocol asks (RSA-OAEP with SHA-256, AES-256-CTR), written here with the standard library only."""
from __future__ import annotations

import base64, hashlib, json, os, re, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from .loopback import only


def _tables():
    """AES S-box from its definition: inverse in GF(2^8), then the affine step."""
    p = q = 1; box = [0x63] * 256
    while True:
        p = p ^ (p << 1) & 0xFF ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xFF
        if q & 0x80: q ^= 0x09
        r = lambda n: (q << n | q >> 8 - n) & 0xFF
        box[p] = q ^ r(1) ^ r(2) ^ r(3) ^ r(4) ^ 0x63
        if p == 1: return box


BOX = _tables()
twice = lambda x: (x << 1 ^ (0x1B if x & 0x80 else 0)) & 0xFF


def aes256_block(key: bytes, block: bytes) -> bytes:
    words = [key[i:i + 4] for i in range(0, 32, 4)]; rcon = 1
    for i in range(8, 60):
        t = words[-1]
        if i % 8 == 0: t = bytes(BOX[b] for b in t[1:] + t[:1]); t = bytes([t[0] ^ rcon]) + t[1:]; rcon = twice(rcon)
        elif i % 8 == 4: t = bytes(BOX[b] for b in t)
        words.append(bytes(a ^ b for a, b in zip(words[-8], t)))
    mix = lambda s, n: [a ^ b for a, b in zip(s, b"".join(words[4 * n:4 * n + 4]))]
    s = mix(block, 0)
    for n in range(1, 15):
        s = [BOX[s[(i + 4 * (i % 4)) % 16]] for i in range(16)]
        if n < 14:
            out = []
            for c in range(0, 16, 4):
                a = s[c:c + 4]; every = a[0] ^ a[1] ^ a[2] ^ a[3]
                out += [a[i] ^ every ^ twice(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
            s = out
        s = mix(s, n)
    return bytes(s)


def aes256_ctr(key: bytes, iv: bytes, text: bytes) -> bytes:
    start, out = int.from_bytes(iv), bytearray()
    for i in range(0, len(text), 16):
        out += bytes(a ^ b for a, b in zip(text[i:i + 16], aes256_block(key, ((start + i // 16) % 2 ** 128).to_bytes(16))))
    return bytes(out)


def rsa_numbers(pem: bytes) -> tuple[int, int]:
    """n and e of a PEM public key (SubjectPublicKeyInfo or PKCS#1)."""
    der = base64.b64decode(b"".join(l for l in pem.splitlines() if l and not l.startswith(b"-")))

    def read(b, at):
        tag, size, at = b[at], b[at + 1], at + 2
        if size & 0x80: n = size & 0x7F; size = int.from_bytes(b[at:at + n]); at += n
        return tag, b[at:at + size], at + size
    _, body, _ = read(der, 0); tag, first, at = read(body, 0)
    if tag == 0x30: _, bits, _ = read(body, at); _, body, _ = read(bits[1:], 0); _, first, at = read(body, 0)
    _, second, _ = read(body, at)
    return int.from_bytes(first), int.from_bytes(second)


def oaep(pem: bytes, message: bytes) -> bytes:
    n, e = rsa_numbers(pem); size = (n.bit_length() + 7) // 8; sha = lambda b: hashlib.sha256(b).digest()
    mask = lambda seed, length: b"".join(sha(seed + i.to_bytes(4)) for i in range(length // 32 + 1))[:length]
    block = sha(b"") + bytes(size - len(message) - 66) + b"\1" + message; seed = os.urandom(32)
    block = bytes(a ^ b for a, b in zip(block, mask(seed, len(block)))); seed = bytes(a ^ b for a, b in zip(seed, mask(block, 32)))
    return pow(int.from_bytes(b"\0" + seed + block), e, n).to_bytes(size)


class Callback:
    def __init__(self, file: str | None = None, host: str = "127.0.0.1"):
        self.file, self.hits, self.sessions, self.lock, me = file, [], {}, threading.Lock(), self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a): pass

            def reply(self, obj, status=200):
                b = json.dumps(obj).encode(); self.send_response(status); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

            def do_POST(self):
                d = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.path == "/register": me.sessions[d["correlation-id"]] = [base64.b64decode(d["public-key"]), 0]
                self.reply({"message": "registration successful"})

            def do_GET(self):
                u = urlsplit(self.path); q = {k: v[0] for k, v in parse_qs(u.query).items()}
                if u.path == "/_lab/hit": me.add(q.get("how", "dns"), q.get("name", "") + " " + q.get("path", "")); return self.reply({})
                if q.get("id") not in me.sessions: return self.reply({"error": "could not get correlation-id"}, 400)
                self.reply(me.poll(q["id"]))
        self.server = ThreadingHTTPServer((only(host), 0), Handler); self.server.daemon_threads = True
        self.url = f"http://localhost:{self.server.server_port}"; self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def add(self, how: str, text: str):
        with self.lock: self.hits.append((how, text))

    def poll(self, ident: str) -> dict:
        with self.lock:
            if self.file and os.path.exists(self.file):
                with open(self.file) as f: lines = f.read().splitlines()
                self.hits += [tuple(l.split(" ", 1)) for l in lines[getattr(self, "read", 0):] if " " in l]; self.read = len(lines)
            pem, at = self.sessions[ident]; fresh = self.hits[at:]; self.sessions[ident][1] = len(self.hits)
        key, rows = os.urandom(32), []
        for how, text in fresh:
            for name in re.findall(re.escape(ident) + r"[a-z0-9]{13}", text.lower()):
                iv = os.urandom(16); row = {"protocol": how, "unique-id": name, "full-id": name, "remote-address": "127.0.0.1", "timestamp": "2027-01-01T00:00:00Z", "raw-request": text[:400]}
                rows.append(base64.b64encode(iv + aes256_ctr(key, iv, json.dumps(row).encode())).decode())
        return {"data": rows, "aes_key": base64.b64encode(oaep(pem, key)).decode()}

    def close(self): self.server.shutdown()
