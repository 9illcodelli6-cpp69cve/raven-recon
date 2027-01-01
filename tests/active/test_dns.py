import struct
import threading
import time

import pytest

from raven.active.dns import (Answer, DnsError, Resolved, Resolver, Wildcard, encode_name, normal_name, parse,
                              read_name, system_servers)
from raven.active.http import StopScan

from .dnslab import TYPES, DnsLab, reply, rr, wire


def resolver(lab, **kw):
    return Resolver(servers=[lab.server], **{"timeout": 0.3, "rate": 5000, **kw})


def q(name="a.test", rtype=1, qid=7):
    return struct.pack("!6H", qid, 0x100, 1, 0, 0, 0) + wire(name) + struct.pack("!2H", rtype, 1)


def test_all_record_types():
    zone = {"a.test": {
        "A": ["192.0.2.1", "192.0.2.2"], "AAAA": ["2001:db8::1"], "NS": ["ns1.test"],
        "MX": [struct.pack("!H", 10) + wire("mx.test")], "TXT": [b"\x03v=s\x04pf1 "],
        "SOA": [wire("ns1.test") + wire("root.test") + struct.pack("!5I", 1, 2, 3, 4, 5)],
        "CAA": [b"\x00\x05issueletsencrypt.org"]}, "www.a.test": {"CNAME": "a.test"}}
    with DnsLab(zone) as lab:
        r = resolver(lab)
        got = {t: r.query("A.test.", t).records for t in TYPES if t != "CNAME"}
        assert got == {"A": ("192.0.2.1", "192.0.2.2"), "AAAA": ("2001:db8::1",), "NS": ("ns1.test",), "MX": ("10 mx.test",),
                       "TXT": ("v=spf1 ",), "SOA": ("ns1.test root.test 1 2 3 4 5",), "CAA": ('0 issue "letsencrypt.org"',)}
        assert r.query("www.a.test") == Answer("NOERROR", ("192.0.2.1", "192.0.2.2"), ("a.test",))
        assert r.query("nope.test").nxdomain
        with pytest.raises(ValueError):
            r.query("a.test", "ANY")
        with pytest.raises(ValueError):
            r.query("a..test")


def test_resolve_falls_back_to_aaaa_and_reports_dangling():
    zone = {"v6.test": {"AAAA": ["2001:db8::1"]}, "gone.test": {"CNAME": "x.host.example"}}
    with DnsLab(zone) as lab:
        r = resolver(lab)
        assert r.resolve("v6.test").addresses == ("2001:db8::1",)
        d = r.resolve("gone.test")
        assert d.dangling and not d.live and d.cname_chain == ("x.host.example",)
        assert not r.resolve("none.test").dangling


def test_truncated_reply_uses_tcp():
    def raw(packet, tcp):
        return [reply(packet, [rr("a.test", 16, b"\x04full")])] if tcp else [reply(packet, flags=0x8380)]
    with DnsLab(raw=raw) as lab:
        assert resolver(lab).query("a.test", "TXT").records == ("full",)


def test_forged_replies_are_ignored():
    evil = rr("a.test", 1, b"\x06\x06\x06\x06")

    def raw(packet, tcp):
        qid = struct.unpack("!H", packet[:2])[0]
        return [reply(packet, [evil], qid=qid ^ 1),
                reply(packet, [evil], question=wire("b.test") + struct.pack("!2H", 1, 1)),
                reply(packet, [evil], flags=0x0100), b"\x00", packet[:2] + b"\xff" * 40,
                reply(packet, [rr("other.test", 1, b"\x06\x06\x06\x06"), rr("a.test", 1, b"\xc0\x00\x02\x01")])]
    with DnsLab(raw=raw) as lab:
        assert resolver(lab).query("a.test").records == ("192.0.2.1",)


def test_ids_and_source_ports_vary():
    with DnsLab({"a.test": {"A": ["192.0.2.1"]}}) as lab:
        r = resolver(lab)
        for _ in range(12):
            r.query("a.test")
        assert len(set(lab.ids)) > 8 and len(set(lab.ports)) > 8


def test_compression_and_loops():
    buf = b"\x04test\x00\x01a\xc0\x00"
    assert read_name(buf, 6) == ("a.test", 10)
    for bad in (b"\xc0\x00", b"\x01a\xc0\x00", b"\xc0\x05\x00", b"\x40a\x00", b"\x05ab", b"", (b"\x3f" + b"a" * 63) * 5 + b"\0"):
        with pytest.raises(DnsError):
            read_name(bad, 0)
    assert read_name(b"\x03a.b\x00", 0)[0] == "a\\046b"       # a dot inside a label stays visible


def test_every_cut_of_a_reply_is_refused_cleanly():
    full = reply(q(), [rr("a.test", 5, wire("b.test")), rr("b.test", 1, b"\xc0\x00\x02\x01")])
    assert parse(full, 7, "a.test", 1)[0] == Answer("NOERROR", ("192.0.2.1",), ("b.test",))
    for i in range(len(full)):
        with pytest.raises(DnsError):
            parse(full[:i], 7, "a.test", 1)


def test_cname_loop_in_answer_ends():
    buf = reply(q(), [rr("a.test", 5, wire("b.test")), rr("b.test", 5, wire("a.test"))])
    assert len(parse(buf, 7, "a.test", 1)[0].cname_chain) <= 2


def test_servfail_and_silence_try_the_next_server():
    with DnsLab({"a.test": {"rcode": 2}}) as bad, DnsLab(raw=lambda p, t: []) as silent, \
            DnsLab({"a.test": {"A": ["192.0.2.1"]}}) as good:
        r = Resolver(servers=[bad.server, silent.server, good.server], timeout=0.2, rate=5000)
        assert r.query("a.test").records == ("192.0.2.1",)
        assert resolver(bad).query("a.test").rcode == "SERVFAIL"
        assert resolver(silent, timeout=0.05).query("a.test").rcode == "TIMEOUT"


def test_wildcard_static_level_and_real_name():
    zone = {"z.test": {"A": ["192.0.2.9"]}, "*.w.test": {"A": ["192.0.2.50"]}, "real.w.test": {"A": ["192.0.2.60"]},
            "x.dev.w.test": {"A": ["192.0.2.61"]}, "*.c.test": {"CNAME": "gone.host.example"}}
    with DnsLab(zone) as lab:
        r = resolver(lab)
        assert r.wildcard("z.test") is None
        before = len(lab.queries)
        assert r.wildcard("z.test") is None and len(lab.queries) == before      # cached
        w = r.wildcard("w.test")
        assert w.addresses == {"192.0.2.50"} and not w.varying
        assert w.covers(r.resolve("whatever.w.test")) and not w.covers(r.resolve("real.w.test"))
        assert r.wildcard_for("x.dev.w.test") is None           # dev.w.test exists, so *.w.test stops there
        assert r.wildcard_for("a.nolevel.w.test").covers(r.resolve("a.nolevel.w.test"))
        c = r.wildcard("c.test")                                # a dangling wildcard is still a wildcard
        assert c.targets == {"gone.host.example"} and c.covers(r.resolve("any.c.test"))


def test_wildcard_pool_and_silence():
    zone = {"*.p.test": {"A": lambda n: [f"198.51.100.{n % 200 + 1}"]}, "real.p.test": {"A": ["192.0.2.1"]}}
    with DnsLab(zone) as lab:
        r = resolver(lab)
        w = r.wildcard("p.test")
        assert w.varying and len(lab.queries) == 8
        assert w.covers(Resolved("n.p.test", "NOERROR", ("198.51.100.250",))) and not w.covers(r.resolve("real.p.test"))
    with DnsLab(raw=lambda p, t: []) as lab:
        w = resolver(lab, timeout=0.02).wildcard("s.test")
        assert w.undetermined and w.covers(Resolved("a.s.test", "NOERROR", ("192.0.2.1",)))


def test_resolve_many_stops_and_skips_invalid():
    with DnsLab({"*.m.test": {"A": ["192.0.2.1"]}}) as lab:
        r = resolver(lab)
        got = r.resolve_many([f"n{i}.m.test" for i in range(60)] + ["bad..name"])
        assert len(got) == 60 and all(v.live for v in got.values())
        stop = threading.Event()
        stop.set()
        before = len(lab.queries)
        with pytest.raises(StopScan):
            r.resolve_many(["a.m.test"], stop=stop.is_set)
        assert len(lab.queries) == before


def test_rate_is_shared_by_threads():
    with DnsLab({"*.m.test": {"A": ["192.0.2.1"]}}) as lab:
        t = time.monotonic()
        resolver(lab, rate=50).resolve_many([f"n{i}.m.test" for i in range(11)])
        assert time.monotonic() - t >= 0.19


def test_servers_and_resolv_conf(tmp_path):
    f = tmp_path / "resolv.conf"
    f.write_text("# c\nsearch x\nnameserver 192.0.2.53\nnameserver ::1\noptions a\n")
    assert system_servers(str(f)) == ["192.0.2.53", "::1"] and system_servers(str(tmp_path / "none")) == []
    assert Resolver(servers=["192.0.2.53", "[::1]:5300", ("127.0.0.1", 99)]).servers[1][1][:2] == ("::1", 5300)
    for bad in ("dns.example.com", "1.2.3.4:x"):
        with pytest.raises(ValueError):
            Resolver(servers=[bad])


def test_operating_system_fallback(monkeypatch):
    import raven.active.dns as dns
    asked = []

    def fake(host, port, family=0, *a, **k):
        asked.append(host)
        if host.startswith("no."):
            raise dns.socket.gaierror(dns.socket.EAI_NONAME, "no")
        return [(family, 1, 6, "", ("192.0.2.7", 0))] * 2
    r = Resolver(servers=[])
    monkeypatch.setattr(dns.socket, "getaddrinfo", fake)
    assert r.resolve("a.test").addresses == ("192.0.2.7",) and asked == ["a.test."]     # no search suffix
    assert r.query("no.test").nxdomain and r.query("a.test", "MX").rcode == "UNSUPPORTED"


def test_names():
    assert normal_name("_Dmarc.Example.COM.") == "_dmarc.example.com"
    assert encode_name("a.b") == b"\x01a\x01b\x00"
    for bad in ("", "a b.c", "x" * 64 + ".c", ".".join(["abcdefg"] * 40)):
        with pytest.raises(DnsError):
            normal_name(bad)
    assert Wildcard("z").covers(Resolved("a.z", "NOERROR", ("192.0.2.1",))) is False
