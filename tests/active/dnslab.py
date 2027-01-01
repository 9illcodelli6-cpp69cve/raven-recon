"""A DNS server on loopback (UDP and TCP on one port) for the tests. Never leaves the machine.

``zone`` maps a name, or ``*.parent``, to ``{"A": [...], "CNAME": "target", "rcode": n}``; values may
be functions of the query number. Everything else answers NXDOMAIN, like a full resolver would.
"""
import ipaddress
import itertools
import socket
import struct
import threading

from .lab import hangup

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}


def wire(name):
    return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".") if x) + b"\0"


def rr(owner, rtype, data, rclass=1):
    return wire(owner) + struct.pack("!2HIH", rtype, rclass, 60, len(data)) + data


def reply(query, records=(), rcode=0, *, flags=0x8180, qid=None, question=None):
    rid = struct.unpack("!H", query[:2])[0] if qid is None else qid
    return struct.pack("!6H", rid, flags | rcode, 1, len(records), 0, 0) + (question or query[12:]) + b"".join(records)


def question_of(packet):
    labels, i = [], 12
    while packet[i]:
        labels.append(packet[i + 1:i + 1 + packet[i]].decode())
        i += 1 + packet[i]
    return ".".join(labels), struct.unpack("!H", packet[i + 1:i + 3])[0]


class DnsLab:
    def __init__(self, zone=None, raw=None):
        """``raw(packet, tcp) -> [datagram, ...]`` replaces the whole behaviour."""
        self.zone, self.raw, self.queries, self.ports, self.ids = zone or {}, raw, [], [], []
        self._n = itertools.count()
        for _ in range(50):
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.bind(("127.0.0.1", 0))
            self.port = self.udp.getsockname()[1]
            self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                self.tcp.bind(("127.0.0.1", self.port))
                break
            except OSError:
                self.udp.close()
                self.tcp.close()
        self.tcp.listen(8)
        self.server = f"127.0.0.1:{self.port}"
        for loop in (self._udp_loop, self._tcp_loop):
            threading.Thread(target=loop, daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        hangup(self.udp, self.tcp)

    def _udp_loop(self):
        while True:
            try:
                data, addr = self.udp.recvfrom(4096)
                if addr is None:                 # hung up
                    return
                self.ports.append(addr[1])
                for out in self._answer(data, False):
                    self.udp.sendto(out, addr)
            except OSError:
                return

    def _tcp_loop(self):
        while True:
            try:
                conn, _ = self.tcp.accept()
            except OSError:
                return
            with conn:
                data = conn.recv(4096)
                for out in self._answer(data[2:], True):
                    conn.sendall(struct.pack("!H", len(out)) + out)

    def _lookup(self, name):
        if name in self.zone:
            return self.zone[name]
        parent = name
        while "." in parent:
            parent = parent.partition(".")[2]
            if f"*.{parent}" in self.zone:
                return self.zone[f"*.{parent}"]
            if parent in self.zone or any(z.endswith("." + parent) for z in self.zone):
                return None
        return None

    def _answer(self, packet, tcp):
        name, qtype = question_of(packet)
        self.queries.append((name, qtype))
        self.ids.append(packet[:2])
        if self.raw:
            return self.raw(packet, tcp)
        records, rcode = [], 0
        for _ in range(10):
            node = self._lookup(name)
            if node is None:
                rcode = 0 if any(z.endswith("." + name) for z in self.zone) else 3
                break
            if node.get("rcode"):
                rcode = node["rcode"]
                break
            if "CNAME" in node and qtype != 5:
                records.append(rr(name, 5, wire(node["CNAME"])))
                name = node["CNAME"]
                continue
            kind = next(k for k, v in TYPES.items() if v == qtype)
            values = node.get(kind, [])
            values = values(next(self._n)) if callable(values) else values
            for v in values if isinstance(values, list) else [values]:
                records.append(rr(name, qtype, v if isinstance(v, bytes) else
                                  wire(v) if qtype in (2, 5) else ipaddress.ip_address(v).packed))
            break
        return [reply(packet, records, rcode)]
