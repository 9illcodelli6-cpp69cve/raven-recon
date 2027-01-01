import json
import threading

import pytest

from raven.active import osint
from raven.active.dns import Resolver
from raven.active.http import Client, StopScan
from raven.active.session import Session, coerce_params
from raven.active.tools import subs
from raven.scope import Scope

from .dnslab import DnsLab, question_of, reply, rr, wire

D = "corp.test"
IP = {"A": ["192.0.2.1"]}


def session(lab, *, include=("corp.test", "*.corp.test"), exclude=(), pages=None, ports=(80, 443)):
    scope, sent = Scope(list(include), list(exclude), list(ports)), []

    def send(req):
        sent.append(req["url"])
        status, headers, body = (pages or {}).get(req["url"], (404, {}, ""))
        return {"ok": True, "status": status, "headers": headers, "body": body}
    s = Session(Client(send, allows_url=scope.allows_url, rate=10_000), scope,
                dns=Resolver(servers=[lab.server], timeout=0.3, rate=20_000))
    s.sent = sent
    return s


@pytest.fixture
def passive(monkeypatch):
    names = []

    def no_network(url):
        raise AssertionError("no network in tests")
    monkeypatch.setattr(osint, "fetch", no_network)
    monkeypatch.setattr(osint, "subdomains", lambda d, **k: osint.NameResult(list(names), {"crt.sh": len(names)}, {"otx": "HTTP 500"}))
    return names


def run(s, **params):
    return subs.run(s, coerce_params(subs, {"domain": D, **params}))


def names(result):
    return {h["name"]: h["source"] for h in result.data["hosts"]}


def test_pipeline_passive_permutation_wordlist(passive):
    passive += ["api-dev.corp.test", "api-stg.corp.test", "web-dev.corp.test", "node01.corp.test", "old.corp.test", "x.other.test"]
    zone = {n: IP for n in ("corp.test", "api-dev.corp.test", "api-stg.corp.test", "web-dev.corp.test", "node01.corp.test",
                            "web-stg.corp.test", "node02.corp.test", "vpn.corp.test")}
    with DnsLab(zone) as lab:
        s = session(lab, exclude=["api-stg.corp.test"])
        r = run(s, max_names=800)
        assert names(r) == {"corp.test": "given", "api-dev.corp.test": "passive", "web-dev.corp.test": "passive",
                            "node01.corp.test": "passive", "web-stg.corp.test": "permutation",
                            "node02.corp.test": "permutation", "vpn.corp.test": "wordlist"}
        asked = {q[0] for q in lab.queries}
        assert "api-stg.corp.test" not in asked and not any("other.test" in q for q in asked)
        assert r.data["counts"]["out_of_scope"] == 2 and r.data["counts"]["resolved"] <= 800
        assert "api-stg" not in json.dumps(r.to_dict()) and sorted(r.hosts) == sorted(names(r))
        assert s.sent == [] and r.findings == [] and any("HTTP 500" in ln for ln in r.lines)


def test_switches_and_budget(passive):
    passive += [f"n{i}-dev.corp.test" for i in range(30)]
    with DnsLab({"corp.test": IP}) as lab:
        r = run(session(lab), brute=False, permute=False, max_names=10)
        assert r.data["counts"]["resolved"] == 10 and any("21 passive names not resolved" in ln for ln in r.lines)
    with DnsLab({"corp.test": IP}) as lab:
        r = run(session(lab), passive=False, permute=False, max_names=20)
        assert r.data["counts"]["resolved"] == 20 and r.data["sources"] == {}


def test_wildcards_do_not_become_hosts(passive):
    passive += ["published.corp.test", "real.corp.test", "svc.pool.corp.test"]
    zone = {"corp.test": IP, "*.corp.test": {"A": ["192.0.2.99"]}, "real.corp.test": {"A": ["192.0.2.7"]},
            "pool.corp.test": IP, "*.pool.corp.test": {"A": lambda n: [f"198.51.100.{n % 250 + 1}"]}}
    with DnsLab(zone) as lab:
        r = run(session(lab), max_names=300)
        assert names(r) == {"corp.test": "given", "real.corp.test": "passive", "pool.corp.test": "parent"}
        assert r.data["counts"]["dns_queries"] < 600
        assert r.data["unverified"] == ["published.corp.test", "svc.pool.corp.test"]
        assert {w["zone"] for w in r.data["wildcards"]} == {"corp.test", "pool.corp.test"}


def test_wildcards_that_never_repeat_or_build_their_target(passive):
    passive += ["www.corp.test", "shop.gslb.corp.test"]
    zone = {"corp.test": IP, "www.corp.test": {"CNAME": "www.host.example"}, "www.host.example": IP, "gslb.corp.test": IP,
            "*.gslb.corp.test": {"A": lambda n: [f"198.{n % 250}.{n * 7 % 250}.9"]}}
    with DnsLab(zone) as lab:
        r = run(session(lab), max_names=300)
        assert set(names(r)) == {"corp.test", "www.corp.test", "gslb.corp.test"}
        assert r.data["unverified"] == ["shop.gslb.corp.test"]

    def synth(packet, tcp):                 # any x.corp.test is an alias of x.cdn.example
        name, qtype = question_of(packet)
        return [reply(packet, [rr(name, 5, wire(name.split(".")[0] + ".cdn.example")),
                               rr(name.split(".")[0] + ".cdn.example", 1, bytes([192, 0, 2, 1]))])]
    with DnsLab(raw=synth) as lab:
        assert names(run(session(lab), max_names=100, passive=False)) == {"corp.test": "given"}


def test_exact_scope_names_are_kept_and_siblings_not_probed(passive):
    passive += ["app.corp.test", "db.corp.test"]
    with DnsLab({"*.corp.test": IP, "corp.test": IP}) as lab:
        r = run(session(lab, include=["corp.test", "app.corp.test"]))
        assert set(names(r)) == {"corp.test", "app.corp.test"} and {q[0] for q in lab.queries} == {"corp.test", "app.corp.test"}


def test_dangling_cnames(passive):
    zone = {"corp.test": IP, "example": IP, "vendor.example": IP, "herokuapp.com": IP, "azurewebsites.net": IP, "elb.amazonaws.com": IP,
            "known.corp.test": {"CNAME": "corp-old.azurewebsites.net"}, "safe.corp.test": {"CNAME": "x1.elb.amazonaws.com"},
            "expired.corp.test": {"CNAME": "cdn.expired-vendor.com"}, "vend.corp.test": {"CNAME": "a.vendor.example"},
            "inner.corp.test": {"CNAME": "gone.corp.test"}, "priv.corp.test": {"CNAME": "db.internal"},
            "fine.corp.test": {"CNAME": "vendor.example"}, "com": IP, "net": IP}
    passive += [n for n in zone if n.endswith("." + D)]
    with DnsLab(zone) as lab:
        s = session(lab)
        r = run(s, brute=False, permute=False)
        got = {f.url.split("/")[2].split(".")[0]: (f.severity, f.confidence) for f in r.findings}
        assert got == {"known": ("medium", "firm"), "expired": ("high", "firm"), "vend": ("low", "tentative")}
        assert all(f.check_id == "takeover.dangling_cname" and "your decision" in f.description for f in r.findings)
        assert set(names(r)) == {"corp.test", "fine.corp.test"} and len(r.data["dangling"]) == 6 and s.sent == []


def test_dangling_wildcard_is_one_finding(passive):
    zone = {"corp.test": IP, "com": IP, "*.corp.test": {"CNAME": "gone.azurewebsites.net"}, "azurewebsites.net": IP, "net": IP}
    with DnsLab(zone) as lab:
        r = run(session(lab), max_names=200)
        assert len(r.findings) == 1 and "wildcard record" in r.findings[0].evidence and r.hosts == ["corp.test"]


def test_probe_reads_page_and_needs_repeat(passive):
    passive += ["pages.corp.test", "flaky.corp.test", "ok.corp.test", "self.corp.test", "howto.corp.test"]
    gone = (404, {"Content-Type": "text/html"}, "<title>Site  not &amp; found</title>There isn't a GitHub Pages site here.")
    zone = {"corp.test": IP, "org.github.io": IP, "ok.corp.test": {"CNAME": "org.github.io"},
            "pages.corp.test": {"CNAME": "org.github.io"}, "flaky.corp.test": {"CNAME": "org.github.io"}, "self.corp.test": IP,
            "howto.corp.test": {"CNAME": "org.github.io"}}
    with DnsLab(zone) as lab:
        pages = {"https://pages.corp.test/": gone, "https://self.corp.test/": gone, "https://howto.corp.test/": (200, {}, gone[2]),     # quotes the text
                 "https://ok.corp.test/": (200, {"Server": "nginx"}, "<title>Hi</title>")}
        s = session(lab, pages=pages)
        r = run(s, brute=False, permute=False, probe=True)
        assert [(f.check_id, f.severity, f.confidence, f.url) for f in r.findings] == [
            ("takeover.unclaimed_service", "high", "firm", "https://pages.corp.test/")]
        host = {h["name"]: h for h in r.data["hosts"]}
        assert host["pages.corp.test"]["title"] == "Site not & found" and host["ok.corp.test"]["status"] == 200
        assert len(s.sent) == 6 + 1 and len(r.urls) == 6
        json.dumps(r.to_dict())


def test_dead_resolver_gives_unverified_names_only(passive):
    passive += ["a.corp.test"]
    with DnsLab(raw=lambda p, t: []) as lab:
        s = session(lab)
        s.dns.timeout = 0.05
        r = run(s)
        assert r.hosts == [] and r.data["unverified"] == ["a.corp.test", "corp.test"] and len(lab.queries) <= 2


def test_scope_and_stop(passive):
    with DnsLab({}) as lab:
        for bad in ("other.test", "test", "127.0.0.1"):
            with pytest.raises(ValueError):
                run(session(lab), domain=bad)
        with pytest.raises(ValueError):
            run(session(lab), max_names=0)
        assert lab.queries == []
        s = session(lab)
        s.client.stop = threading.Event()
        s.client.stop.set()
        with pytest.raises(StopScan):
            run(s)


def test_permutation_rules():
    got = subs.permutations(["api-dev.a.test", "web-stg.a.test", "db01.eu.a.test", "shop.a.test", "a.test", "x.b.test"], "a.test", 500)
    for want in ("api-stg", "web-dev", "db02.eu", "db00.eu", "db01.us", "shop-dev", "dev-shop", "dev.shop"):
        assert f"{want}.a.test" in got
    assert len(got) == len(set(got)) and not {"api-dev.a.test", "shop.a.test"} & set(got)
    assert all(n.endswith(".a.test") for n in got) and len(subs.permutations(["api-dev.a.test"], "a.test", 7)) == 7
    assert subs.permutations(["0123456789abcdef0123.a.test"], "a.test") == [] == subs.permutations([], "a.test")
    many = [f"w{chr(97 + i % 26)}{i}-dev-{i}.a.test" for i in range(3000)]
    assert len(subs.permutations(many, "a.test", 3000)) == 3000
