"""Small self-hosted out-of-band listener for your own VPS or lab: prints fresh tokens, then
records the HTTP and DNS requests that carry one of them.

Use it when blind-test callbacks should not pass through a third-party server. Run it on a
machine the target can reach, put a printed URL into the payload, and watch for the hit:

    oob-listen --bind 0.0.0.0 --http-port 80 --domain oob.example.net --seconds 1800
    oob-listen --bind 0.0.0.0 --domain oob.example.net --dns-port 53 --answer-ip 203.0.113.9

It sends nothing to any target. Every HTTP request gets the same empty 200; no file is
served, nothing received is executed, and only requests with a known token are kept (an
excerpt of at most 2 KB with credential headers masked). The DNS part answers only names
under ``domain`` (delegate that zone to this machine), so it is no open resolver. Loopback
is the default; listening elsewhere must be asked for with ``bind`` and prints a warning.
Stops by itself after ``seconds``, or with Ctrl+C.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
import secrets
import struct
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Callable, Iterable, Optional

from ...analysis import clean
from ..interactsh import redact_raw
from ..oob import Interaction
from ..session import Param, ToolResult

NAME = "oob-listen"
HELP = "self-hosted HTTP/DNS listener that records blind-test callbacks (runs on your own machine)"
NEEDS_TARGET = False
PARAMS = (
    Param("bind", "IP address to listen on; anything but loopback is reachable by others", default="127.0.0.1", local=True),
    Param("http_port", "HTTP port (0 = any free port)", kind="int", default=8080),
    Param("dns_port", "DNS (UDP) port, needs domain (0 = no DNS)", kind="int", default=0),
    Param("domain", "name that points to this machine, used in the payloads"),
    Param("answer_ip", "address the DNS part answers with (default: empty answers)"),
    Param("seconds", "stop after this many seconds (1-86400)", kind="int", default=300),
    Param("new_tokens", "how many tokens to create (1-50)", kind="int", default=1),
)

MAX_HEAD, MAX_BODY = 16_384, 2048
MAX_HITS, MAX_CONNECTIONS = 1000, 64
REQUEST_TIME = 5.0                       # whole request, so slow senders cannot hold a slot
_RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


# ── DNS wire format (one question, no compression: all a resolver sends) ─────

def dns_question(packet: bytes) -> Optional[tuple]:
    """``(name, qtype, raw question)`` of a plain query, or None."""
    if not 17 <= len(packet) <= 4096:
        return None
    _, flags, questions = struct.unpack("!HHH", packet[:6])
    if flags & 0xF800 or questions != 1:           # a response, or not a standard query
        return None
    labels, pos = [], 12
    while pos < len(packet) and packet[pos]:
        size = packet[pos]
        if size > 63 or pos + size - 12 > 254:
            return None
        labels.append(packet[pos + 1:pos + 1 + size].decode("latin-1"))
        pos += size + 1
    if pos + 5 > len(packet) or not labels:
        return None
    qtype, _ = struct.unpack("!HH", packet[pos + 1:pos + 5])
    return ".".join(labels), qtype, packet[12:pos + 5]


def dns_answer(packet: bytes, question: tuple, answer_ip: str = "") -> bytes:
    """Authoritative reply: one A/AAAA record when ``answer_ip`` fits the type, else empty."""
    _, qtype, raw = question
    record = b""
    if answer_ip:
        ip = ipaddress.ip_address(answer_ip)
        if qtype == (1 if ip.version == 4 else 28):
            record = struct.pack("!HHHIH", 0xC00C, qtype, 1, 0, len(ip.packed)) + ip.packed
    flags = 0x8400 | (struct.unpack("!H", packet[2:4])[0] & 0x0100)
    return packet[:2] + struct.pack("!HHHHH", flags, 1, int(bool(record)), 0, 0) + raw + record


# ── listener ─────────────────────────────────────────────────────────────────

def _request_complete(data: bytes) -> bool:
    if data[:1] == b"\x16":                        # TLS ClientHello: one record is enough
        return len(data) >= 5 and len(data) >= 5 + int.from_bytes(data[3:5], "big")
    head, sep, body = data.partition(b"\r\n\r\n")
    if not sep:
        return len(data) >= MAX_HEAD
    m = re.search(rb"(?im)^content-length:[ \t]{0,8}(\d{1,9})", head)
    return len(body) >= min(int(m.group(1)) if m else 0, MAX_BODY)


class Listener:
    """HTTP (and optional DNS) listener on its own thread. ``start`` raises ``OSError`` when
    a port cannot be bound; ``dns_port=None`` means no DNS, port 0 any free port."""

    def __init__(self, tokens: Iterable[str], *, bind: str = "127.0.0.1", http_port: int = 0,
                 dns_port: Optional[int] = None, domain: str = "", answer_ip: str = "",
                 on_hit: Callable[[Interaction], None] = lambda hit: None):
        self.tokens = tuple(t.lower() for t in tokens)
        self.bind, self.http_port, self.dns_port = bind, http_port, dns_port
        self.domain, self.answer_ip, self.on_hit = domain.lower().strip("."), answer_ip, on_hit
        self.hits: list = []
        self.ignored = 0
        self._open = 0
        self._ready, self._error = threading.Event(), None
        self._loop = self._stop = None
        self._thread = threading.Thread(target=lambda: asyncio.run(self._main()), name="oob-listen", daemon=True)

    def start(self) -> "Listener":
        self._thread.start()
        self._ready.wait()
        if self._error:
            raise self._error
        return self

    def stop(self) -> None:
        if self._thread.is_alive():
            try:
                self._loop.call_soon_threadsafe(self._stop.set)
            except RuntimeError:                   # the loop ended in between
                pass
            self._thread.join(5)

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    async def _main(self) -> None:
        self._loop, self._stop = asyncio.get_running_loop(), asyncio.Event()
        server = transport = None
        try:
            server = await asyncio.start_server(self._serve, self.bind, self.http_port)
            self.http_port = server.sockets[0].getsockname()[1]
            if self.dns_port is not None:
                transport, _ = await self._loop.create_datagram_endpoint(
                    lambda: _Dns(self), local_addr=(self.bind, self.dns_port))
                self.dns_port = transport.get_extra_info("sockname")[1]
            self._ready.set()
            await self._stop.wait()
        except OSError as exc:
            self._error = exc
        finally:
            if transport:
                transport.close()
            if server:
                server.close()
            self._ready.set()

    def record(self, protocol: str, peer, data: bytes) -> None:
        text = data.decode("latin-1")
        low = text.lower()
        found = [t for t in self.tokens if t in low]
        if not found or len(self.hits) >= MAX_HITS:
            self.ignored += 1
            return
        at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        for token in found:
            hit = Interaction(token, protocol, str(peer[0]) if peer else "", at, redact_raw(text))
            self.hits.append(hit)
            self.on_hit(hit)

    async def _serve(self, reader, writer) -> None:
        if self._open >= MAX_CONNECTIONS:
            self.ignored += 1
            writer.close()
            return
        self._open += 1
        data = bytearray()

        async def receive():
            while not _request_complete(data) and (chunk := await reader.read(4096)):
                data.extend(chunk)

        try:
            try:
                await asyncio.wait_for(receive(), REQUEST_TIME)
            except (asyncio.TimeoutError, OSError):
                pass                               # judge what did arrive
            if not data:
                return
            tls = data[:1] == b"\x16"
            head, sep, body = bytes(data[:MAX_HEAD + MAX_BODY]).partition(b"\r\n\r\n")
            self.record("tls" if tls else "http", writer.get_extra_info("peername"), head + sep + body[:MAX_BODY])
            if not tls:
                writer.write(_RESPONSE)
                await asyncio.wait_for(writer.drain(), REQUEST_TIME)
        except (asyncio.TimeoutError, OSError):
            pass
        finally:
            self._open -= 1
            writer.close()


class _Dns(asyncio.DatagramProtocol):
    def __init__(self, listener: Listener):
        self.listener = listener

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, packet, peer):
        listener, question = self.listener, dns_question(packet)
        name = question[0].lower() if question else ""
        if not question or name != listener.domain and not name.endswith("." + listener.domain):
            listener.ignored += 1                  # silence: never a reflector for other names
            return
        listener.record("dns", peer, f"{question[0]} type {question[1]}".encode("latin-1"))
        self.transport.sendto(dns_answer(packet, question, listener.answer_ip), peer)


# ── tool ─────────────────────────────────────────────────────────────────────

def _check(params: dict) -> None:
    def ip(name):
        try:
            return ipaddress.ip_address(params[name])
        except ValueError:
            raise ValueError(f"{name} must be an IP address") from None

    ip("bind")
    for name in ("http_port", "dns_port"):
        if not 0 <= params[name] <= 65535:
            raise ValueError(f"{name} must be a port number")
    if not 1 <= params["seconds"] <= 86_400 or not 1 <= params["new_tokens"] <= 50:
        raise ValueError("seconds must be 1-86400 and new_tokens 1-50")
    if params["domain"] and not re.fullmatch(r"[A-Za-z0-9_-]{1,63}(?:\.[A-Za-z0-9_-]{1,63}){1,10}\.?", params["domain"]):
        raise ValueError("domain is not a valid host name")
    if params["dns_port"] and not params["domain"]:
        raise ValueError("dns_port needs domain: only names under it are answered")
    if params["answer_ip"]:
        ip("answer_ip")


def payload_for(token: str, listener: Listener) -> dict:
    """What to put into a request: a host name when there is a domain, else a path."""
    port = "" if listener.http_port == 80 else f":{listener.http_port}"
    if listener.domain:
        host = f"{token}.{listener.domain}"
        return {"token": token, "host": host, "url": f"http://{host}{port}/"}
    ip = ipaddress.ip_address(listener.bind)
    shown = "<address of this machine>" if ip.is_unspecified else f"[{ip}]" if ip.version == 6 else str(ip)
    return {"token": token, "host": "", "url": f"http://{shown}{port}/{token}"}


def run(session, params: dict) -> ToolResult:
    params = {p.name: p.default if params.get(p.name) is None else params[p.name] for p in PARAMS}
    params["domain"], params["answer_ip"] = params["domain"] or "", params["answer_ip"] or ""
    _check(params)

    def say(text):                                 # live: the tokens are needed while it runs
        if session is not None:
            session.log(text)
        else:
            print(clean(text, 500), file=sys.stderr, flush=True)

    lines = []
    if not ipaddress.ip_address(params["bind"]).is_loopback:
        lines.append(f"WARNING: listening on {params['bind']}: other machines can reach this port until it stops")
        say(lines[0])
    listener = Listener([secrets.token_hex(8) for _ in range(params["new_tokens"])], bind=params["bind"],
                        http_port=params["http_port"], dns_port=params["dns_port"] or None,
                        domain=params["domain"], answer_ip=params["answer_ip"],
                        on_hit=lambda h: say(f"hit {h.token} {h.protocol} from {h.remote} at {h.at}"))
    stop = session.client.stop if session is not None else threading.Event()
    with listener:
        payloads = [payload_for(t, listener) for t in listener.tokens]
        for p in payloads:
            lines.append(f"payload {p['url']}")
            say(lines[-1])
        say(f"listening for {params['seconds']} s, Ctrl+C to stop")
        started = time.monotonic()
        try:
            # Short waits: on Windows a long one cannot be interrupted with Ctrl+C.
            while (left := started + params["seconds"] - time.monotonic()) > 0 and not stop.wait(min(left, 0.5)):
                pass
        except KeyboardInterrupt:
            pass
        ran = time.monotonic() - started
    hits = list(listener.hits)
    lines += [f"{h.at} {h.protocol} {h.remote} {h.token}: {h.raw.splitlines()[0][:200] if h.raw else ''}" for h in hits]
    lines.append(f"{len(hits)} hits in {ran:.0f} s, {listener.ignored} other requests ignored")
    return ToolResult(lines=lines, data={
        "bind": listener.bind, "http_port": listener.http_port, "dns_port": listener.dns_port or 0,
        "payloads": payloads, "ignored": listener.ignored,
        "interactions": [{"token": h.token, "protocol": h.protocol, "remote": h.remote, "at": h.at, "raw": h.raw}
                         for h in hits]})
