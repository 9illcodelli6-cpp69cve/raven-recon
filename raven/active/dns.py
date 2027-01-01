"""A small DNS client: UDP with TCP fallback, wildcard detection, polite rate.

This is the module allowed to open DNS sockets. It only ever talks to the configured
resolver(s) - the system's, or the ones the operator names - and never to the name servers
of a target directly. Answers are parsed defensively: wrong id, wrong question, compression
loops and cut-off records are refused.

Without a readable ``/etc/resolv.conf`` (Windows) and without explicit servers, only A and
AAAA lookups work, through the operating system's own resolver, and CNAME chains are not
visible. Pass ``servers`` to get the full client there.
"""
from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Callable, Iterable, Optional

from ..scope import _to_ascii
from .http import StopScan

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
MAX_CHAIN = 16
MAX_RECORDS = 1000
_ROUNDS = 2


class DnsError(ValueError):
    """Malformed name or message."""


@dataclass(frozen=True)
class Answer:
    """``rcode``: a DNS code name, ``TIMEOUT`` (no usable answer from any resolver) or
    ``UNSUPPORTED``. ``records`` are the values at the end of ``cname_chain``."""

    rcode: str
    records: tuple = ()
    cname_chain: tuple = ()

    @property
    def nxdomain(self) -> bool:
        return self.rcode == "NXDOMAIN"


@dataclass(frozen=True)
class Resolved:
    """A name with its addresses. ``NXDOMAIN`` together with a chain means the chain is dangling."""

    name: str
    rcode: str
    addresses: tuple = ()
    cname_chain: tuple = ()

    @property
    def live(self) -> bool:
        return bool(self.addresses)

    @property
    def dangling(self) -> bool:
        return self.rcode == "NXDOMAIN" and bool(self.cname_chain)


@dataclass(frozen=True)
class Wildcard:
    """What random names under ``zone`` answer. ``undetermined``: the probes got no answer."""

    zone: str
    addresses: frozenset = frozenset()
    targets: frozenset = frozenset()        # first CNAME of the probes, see _target()
    varying: bool = False                   # different probes, different answers
    endless: bool = False                   # every probe still brought new networks: no address proves anything
    undetermined: bool = False

    def covers(self, r: Resolved) -> bool:
        """True when ``r`` cannot be told apart from a name that does not exist."""
        if self.undetermined:
            return True
        if r.cname_chain:
            return _target(r) in self.targets
        if not r.addresses or not self.addresses:
            return False
        mine = set(r.addresses)
        if self.endless:
            return True
        if self.varying:            # a pool: unseen neighbours belong to it as well
            return bool({_net(a) for a in mine} & {_net(a) for a in self.addresses})
        return mine <= self.addresses


def _target(r: Resolved) -> str:
    """First CNAME target. The name's own label becomes ``*``: some zones answer x.a.test with x.cdn.test."""
    target, label = r.cname_chain[0], r.name.partition(".")[0]
    return "*" + target[len(label):] if target.startswith((label + ".", label + "-")) else target


def _net(address: str) -> str:
    ip = ipaddress.ip_address(address)
    return str(ipaddress.ip_network(f"{address}/{24 if ip.version == 4 else 48}", strict=False))


# ── wire format ──────────────────────────────────────────────────────────────

def normal_name(name: str) -> str:
    """Lower-case ASCII form without the final dot; raises :class:`DnsError` when invalid."""
    try:
        name = _to_ascii(str(name).strip()).lower().rstrip(".")
    except ValueError as exc:
        raise DnsError(str(exc)) from None
    labels = name.split(".")
    if not name or len(name) > 253 or any(not 1 <= len(lb) <= 63 for lb in labels) \
            or not all(33 <= ord(c) < 127 for c in name):
        raise DnsError("invalid DNS name")
    return name


def encode_name(name: str) -> bytes:
    return b"".join(bytes([len(lb)]) + lb.encode() for lb in normal_name(name).split(".")) + b"\0"


def _need(buf: bytes, end: int) -> None:
    if end > len(buf):
        raise DnsError("message cut off")


def read_name(buf: bytes, off: int) -> tuple:
    """``(name, next offset)``. Pointers may only go backwards, which rules out loops."""
    labels, after, size, floor = [], None, 0, off
    while True:
        _need(buf, off + 1)
        n = buf[off]
        if n & 0xC0 == 0xC0:
            _need(buf, off + 2)
            target = (n & 0x3F) << 8 | buf[off + 1]
            after = off + 2 if after is None else after
            if target >= floor:
                raise DnsError("bad compression pointer")
            off = floor = target
            continue
        if n & 0xC0:
            raise DnsError("bad label type")
        off += 1
        if n == 0:
            return ".".join(labels), off if after is None else after
        _need(buf, off + n)
        size += n + 1
        if size > 254:
            raise DnsError("name too long")
        labels.append("".join(chr(b) if 33 <= b < 127 and b not in b".\\" else f"\\{b:03d}"
                              for b in buf[off:off + n]).lower())
        off += n


def _value(buf: bytes, off: int, end: int, rtype: int) -> Optional[str]:
    data = buf[off:end]
    if rtype in (1, 28):
        if len(data) != (4 if rtype == 1 else 16):
            raise DnsError("bad address length")
        return str(ipaddress.ip_address(data))
    if rtype in (2, 5):
        name, stop = read_name(buf, off)
        if stop != end:
            raise DnsError("bad record length")
        return name
    if rtype == 15:
        _need(data, 3)
        return f"{struct.unpack('!H', data[:2])[0]} {read_name(buf, off + 2)[0] or '.'}"
    if rtype == 16:
        parts, i = [], 0
        while i < len(data):
            _need(data, i + 1 + data[i])
            parts.append(data[i + 1:i + 1 + data[i]])
            i += 1 + data[i]
        return b"".join(parts).decode("utf-8", "replace")
    if rtype == 6:
        mname, at = read_name(buf, off)
        rname, at = read_name(buf, at)
        if at + 20 != end:
            raise DnsError("bad record length")
        return " ".join([mname, rname, *map(str, struct.unpack("!5I", buf[at:end]))])
    if rtype == 257:
        _need(data, 2)
        _need(data, 2 + data[1])
        tag, text = data[2:2 + data[1]], data[2 + data[1]:]
        return f'{data[0]} {tag.decode("ascii", "replace")} "{text.decode("utf-8", "replace")}"'
    return None


def parse(buf: bytes, qid: int, qname: str, qtype: int) -> tuple:
    """``(Answer, truncated)`` of a reply to exactly this question, else :class:`DnsError`."""
    _need(buf, 12)
    rid, flags, questions, answers = struct.unpack("!4H", buf[:8])
    if rid != qid or not flags & 0x8000 or flags & 0x7800 or questions != 1:
        raise DnsError("not a reply to this query")
    asked, off = read_name(buf, 12)
    _need(buf, off + 4)
    if asked != qname or struct.unpack("!2H", buf[off:off + 4]) != (qtype, 1):
        raise DnsError("reply to another question")
    off += 4
    rcode = RCODES.get(flags & 15, f"RCODE{flags & 15}")
    if flags & 0x0200:
        return Answer(rcode), True
    cnames, rows = {}, []
    for _ in range(min(answers, MAX_RECORDS)):
        owner, off = read_name(buf, off)
        _need(buf, off + 10)
        rtype, rclass, _ttl, size = struct.unpack("!2HIH", buf[off:off + 10])
        off += 10
        _need(buf, off + size)
        if rclass == 1 and rtype in (qtype, 5):
            value = _value(buf, off, off + size, rtype)
            if rtype == 5:
                cnames.setdefault(owner, value)
            if rtype == qtype:
                rows.append((owner, value))
        off += size
    # Follow the chain from the question, so unrelated records in the answer never count.
    chain, name = [], qname
    while name in cnames and len(chain) < MAX_CHAIN and cnames[name] not in chain:
        name = cnames[name]
        chain.append(name)
    end = qname if qtype == 5 else name
    return Answer(rcode, tuple(dict.fromkeys(v for o, v in rows if o == end)), tuple(chain)), False


# ── client ───────────────────────────────────────────────────────────────────

def system_servers(path: str = "/etc/resolv.conf") -> list:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            words = [ln.split() for ln in fh.read(65536).splitlines()]
    except OSError:
        return []
    return [w[1] for w in words if len(w) > 1 and w[0] == "nameserver"][:3]


def _endpoint(server) -> tuple:
    """``(family, sockaddr)`` of "ip", "ip:port", "[v6]:port" or ``(ip, port)``. Never looks a name up."""
    if isinstance(server, (tuple, list)):
        host, port = server
    else:
        host, port = str(server).strip(), 53
        if host.startswith("["):
            host, _, rest = host[1:].partition("]")
            port = rest.lstrip(":") or 53
        elif host.count(":") == 1:
            host, port = host.split(":")
    try:
        row = socket.getaddrinfo(host, int(port), type=socket.SOCK_DGRAM, flags=socket.AI_NUMERICHOST)[0]
    except (OSError, ValueError, OverflowError):
        raise ValueError(f"invalid resolver address: {server!r}") from None
    return row[0], row[4]


class Resolver:
    """Thread-safe stub resolver. ``rate`` is queries per second over all threads."""

    def __init__(self, servers=None, timeout: float = 3, rate: float = 50):
        if timeout <= 0 or rate <= 0:
            raise ValueError("timeout and rate must be positive")
        self.servers = [_endpoint(s) for s in (system_servers() if servers is None else servers)]
        self.timeout, self.rate = float(timeout), float(rate)
        self.sent = 0
        self._next = 0.0
        self._lock = threading.Lock()
        self._wild: dict = {}

    def _pace(self) -> None:
        with self._lock:
            now = time.monotonic()
            slot = max(now, self._next)
            self._next = slot + 1.0 / self.rate
            self.sent += 1
        if slot > now:
            time.sleep(slot - now)

    # transport

    def _udp(self, server, packet: bytes, accept) -> tuple:
        fam, addr = server
        with socket.socket(fam, socket.SOCK_DGRAM) as s:
            for _ in range(4):              # unpredictable source port on every platform
                try:
                    s.bind(("", 1024 + secrets.randbelow(64512)))
                    break
                except OSError:
                    continue
            s.connect(addr)                 # the kernel now drops datagrams from anyone else
            s.send(packet)
            deadline = time.monotonic() + self.timeout
            while (left := deadline - time.monotonic()) > 0:
                s.settimeout(left)
                try:
                    return accept(s.recv(65535))
                except DnsError:
                    continue                # forged, late or broken: keep waiting for the real one
        raise TimeoutError

    def _tcp(self, server, packet: bytes, accept) -> tuple:
        fam, addr = server
        deadline = time.monotonic() + self.timeout
        with socket.socket(fam, socket.SOCK_STREAM) as s:
            def left():
                value = deadline - time.monotonic()
                if value <= 0:
                    raise TimeoutError
                return value

            def read(n):
                buf = b""
                while len(buf) < n:
                    s.settimeout(left())
                    chunk = s.recv(n - len(buf))
                    if not chunk:
                        raise ConnectionError("closed")
                    buf += chunk
                return buf

            s.settimeout(left())
            s.connect(addr)
            s.sendall(struct.pack("!H", len(packet)) + packet)
            return accept(read(struct.unpack("!H", read(2))[0]))

    def query(self, name: str, rtype: str = "A") -> Answer:
        """Ask the resolver(s). Never raises for network trouble (``TIMEOUT``); raises
        ``ValueError`` for an invalid name or an unknown type."""
        name, rtype = normal_name(name), rtype.upper()
        if rtype not in TYPES:
            raise ValueError(f"unsupported record type: {rtype}")
        if not self.servers:
            return self._system(name, rtype)
        question = encode_name(name) + struct.pack("!2H", TYPES[rtype], 1)
        last = Answer("TIMEOUT")
        for _ in range(_ROUNDS):
            for server in self.servers:
                qid = secrets.randbelow(65536)
                packet = struct.pack("!6H", qid, 0x0100, 1, 0, 0, 0) + question

                def accept(data, qid=qid):
                    return parse(data, qid, name, TYPES[rtype])

                self._pace()
                try:
                    answer, cut = self._udp(server, packet, accept)
                    if cut:
                        answer, cut = self._tcp(server, packet, accept)
                except (OSError, DnsError):
                    continue
                if cut:
                    continue
                if answer.rcode in ("NOERROR", "NXDOMAIN"):
                    return answer
                last = answer               # SERVFAIL, REFUSED ...: another resolver may know better
        return last

    def _system(self, name: str, rtype: str) -> Answer:
        if rtype not in ("A", "AAAA"):
            return Answer("UNSUPPORTED")
        self._pace()
        try:
            rows = socket.getaddrinfo(name + ".", None, socket.AF_INET if rtype == "A" else socket.AF_INET6,
                                      socket.SOCK_STREAM)
        except socket.gaierror as exc:
            no_data = {getattr(socket, "EAI_NODATA", None), getattr(socket, "EAI_ADDRFAMILY", None), 11004}
            if exc.errno in no_data:
                return Answer("NOERROR")
            return Answer("NXDOMAIN" if exc.errno in (socket.EAI_NONAME, 11001) else "TIMEOUT")
        except OSError:
            return Answer("TIMEOUT")
        return Answer("NOERROR", tuple(dict.fromkeys(r[4][0] for r in rows)))

    # higher level

    def resolve(self, name: str) -> Resolved:
        """Addresses of ``name``: A, and AAAA only when there is no A."""
        name = normal_name(name)
        a = self.query(name, "A")
        if a.rcode == "NOERROR" and not a.records:
            b = self.query(name, "AAAA")
            if b.records or b.cname_chain:
                a = b
        return Resolved(name, a.rcode, a.records, a.cname_chain)

    def resolve_many(self, names: Iterable[str], *, workers: int = 20,
                     stop: Optional[Callable[[], bool]] = None) -> dict:
        """``{name: Resolved}``, invalid names left out. Raises ``StopScan`` once ``stop()`` is true."""
        def one(name):
            if stop is not None and stop():
                raise StopScan("stopped")
            try:
                return self.resolve(name)
            except DnsError:
                return None
        pool = ThreadPoolExecutor(max_workers=max(1, min(workers, 50)), thread_name_prefix="raven-dns")
        try:
            return {r.name: r for r in pool.map(one, list(names)) if r is not None}
        finally:
            pool.shutdown(wait=True, cancel_futures=True)

    def wildcard(self, zone: str, *, refresh: bool = False) -> Optional[Wildcard]:
        """What made-up names directly under ``zone`` resolve to; None when they don't exist.

        Three probes, five more when those disagree (an address pool) and eight more while the last
        ones still bring addresses from other networks. Cached per zone;
        ``refresh=True`` probes again and merges, which catches answers that rotate slowly.
        """
        zone = normal_name(zone)
        with self._lock:
            cached = self._wild.get(zone, False)
        if cached is not False and not refresh:
            return cached
        answers, asked, goal, nets, news = [], 0, 3, set(), 0
        while asked < goal:
            # Lengths differ: some setups only answer for certain label shapes.
            label = secrets.choice("abcdefghijklmnop") + secrets.token_hex(4 + asked % 3 * 3)
            asked += 1
            try:
                r = self.resolve(f"{label}.{zone}")
            except DnsError:                # no room for another label: nothing can be below
                return None
            if r.rcode in ("NOERROR", "NXDOMAIN"):
                answers.append(r)
                fresh = {_net(a) for a in r.addresses if not r.cname_chain} - nets
                nets |= fresh
                news = news + 1 if fresh else 0
                if asked == goal == 8 and news >= 4:
                    goal = 16
            if asked == 3 and len({(r.addresses and frozenset(r.addresses), r.cname_chain and _target(r))
                                   for r in answers}) > 1:
                goal = 8
        hits = [r for r in answers if r.addresses or r.cname_chain]
        old = cached if isinstance(cached, Wildcard) and not cached.undetermined else Wildcard(zone)
        value: Optional[Wildcard] = None
        if not answers:
            value = cached if cached else Wildcard(zone, undetermined=True)
        elif hits or old.addresses or old.targets:
            sets = {frozenset(r.addresses) for r in hits} | ({old.addresses} if old.addresses else set())
            value = Wildcard(zone, old.addresses.union(*(r.addresses for r in hits)),
                             old.targets.union(_target(r) for r in hits if r.cname_chain),
                             old.varying or len(sets) > 1, old.endless or asked == 16 and news >= 4)
        with self._lock:
            self._wild[zone] = value
        return value

    def wildcard_for(self, name: str) -> Optional[Wildcard]:
        """The wildcard that could have produced ``name``. Looking one level up is enough at any
        depth: when that level does not exist itself, the probe below it is answered by the
        same higher wildcard as ``name`` is."""
        parent = normal_name(name).partition(".")[2]
        return self.wildcard(parent) if "." in parent else None
