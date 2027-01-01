"""TLS configuration of in-scope hosts: protocol versions, weak ciphers and the certificate, whose
names are also useful recon. Models: testssl.sh, sslyze and tlsx.

Many bug bounty programs exclude TLS configuration findings: read the exclusions before you report one.

How it works
------------
* Modern versions, cipher, ALPN and the certificate come from ordinary handshakes with Python's ssl.
  Trust is judged by OpenSSL with this machine's CA store, the rest by RAVEN's offline X.509 parser.
* SSLv3, TLS 1.0, TLS 1.1 and weak cipher families are asked for with a hand-built ClientHello. Only the
  ServerHello or alert is read and the connection is closed: such a handshake is never completed.
* No exploit probe of any kind (Heartbleed, ROBOT, padding oracles ...).
* A weak answer is asked for twice, and a control hello that offers only a meaningless cipher must be
  refused. Otherwise the answer is not trusted and nothing is reported.
* HSTS is read from one normal request, and only when the certificate is valid, as browsers do.
  CBC suites and static RSA key exchange are listed, never reported.

``host`` or ``host:port`` is accepted; the port must be in the scope's port list. For a server that only
speaks TLS 1.1 or older the certificate is not read.

Connections per host: about 10 for a healthy server, at most 19.
"""
from __future__ import annotations

import ipaddress
import os
import ssl
import struct
import time
from dataclasses import replace
from urllib.parse import urlsplit

from ...analysis import clean
from ...analyzers.x509_inspect import X509Error, analyze_certificate, hostnames_from_certificates, parse_certificate
from ...scope import origin
from ..http import Req
from ..model import SEVERITIES, Finding
from ..raw import _Reader, _Refused, make_raw_sender
from ..session import Param, ToolResult

NAME = "tls"
HELP = "TLS versions, weak ciphers, certificate problems and the host names in the certificate"
PARAMS = (
    Param("hosts", "host or host:port, inside the scope (up to 200)", kind="list", required=True),
    Param("port", "port for entries without one", kind="int", default=443),
)
MAX_HOSTS = 200
NOTE = "many bug bounty programs exclude TLS configuration and certificate findings: check before you report"

LEGACY = {"SSLv3": 0x0300, "TLSv1.0": 0x0301, "TLSv1.1": 0x0302}
TLS12 = 0x0303
# IANA cipher suite numbers by family; the weakest families come first.
WEAK = {
    "NULL": (0x0001, 0x0002, 0x003B, 0xC001, 0xC006, 0xC00B, 0xC010, 0xC015),
    "EXPORT": (0x0003, 0x0006, 0x0008, 0x000B, 0x000E, 0x0011, 0x0014, 0x0017, 0x0019),
    "anonymous": (0x0018, 0x001A, 0x001B, 0x0034, 0x003A, 0x006C, 0x006D, 0x00A6, 0x00A7, 0xC016, 0xC017, 0xC018, 0xC019),
    "RC4": (0x0004, 0x0005, 0xC002, 0xC007, 0xC00C, 0xC011),
    "DES": (0x0009, 0x0012, 0x0015),
    "3DES": (0x000A, 0x0013, 0x0016, 0xC003, 0xC008, 0xC00D, 0xC012),
}
WHY = {"NULL": "no encryption at all", "EXPORT": "40-bit keys", "anonymous": "no server authentication, open to interception",
       "RC4": "biased key stream, prohibited by RFC 7465", "DES": "56-bit keys", "3DES": "64-bit blocks (Sweet32)"}
CBC = (0xC009, 0xC00A, 0xC013, 0xC014, 0xC023, 0xC024, 0xC027, 0xC028, 0x0033, 0x0039, 0x0067, 0x006B)
STATIC_RSA = (0x002F, 0x0035, 0x003C, 0x003D, 0x009C, 0x009D)
# What a server that still speaks an old version may pick.
OLD = (0xC009, 0xC00A, 0xC013, 0xC014, 0x0033, 0x0039, 0x0032, 0x0038, 0x002F, 0x0035, 0x0041, 0x0084,
       *WEAK["3DES"], *WEAK["RC4"], *WEAK["DES"])
NONSENSE = (0xFF5A, 0xFF5B)             # private-use numbers: no server may choose them
# Signals of the certificate analyzer that are worth a finding.
CERT_SIGNALS = ("expired", "not-yet-valid", "hostname-mismatch", "self-signed", "weak-signature-hash", "weak-rsa-key",
                "weak-rsa-exponent")


def _vector(data: bytes, size: int = 2) -> bytes:
    return len(data).to_bytes(size, "big") + data


def client_hello(host: str, version: int, suites) -> bytes:
    """A minimal ClientHello record. SSLv3 goes without extensions, which it does not define."""
    body = struct.pack(">H", version) + os.urandom(32) + b"\0"
    body += _vector(b"".join(struct.pack(">H", s) for s in (*suites, 0x00FF))) + b"\x01\x00"     # 0x00FF: RFC 5746 signal
    if version > 0x0300:
        ext = {0x000A: _vector(bytes.fromhex("001d001700180019")), 0x000B: b"\x01\x00"}          # curves, point format
        try:
            ipaddress.ip_address(host)
        except ValueError:
            ext[0x0000] = _vector(b"\0" + _vector(host.encode("ascii")))                         # server name
        if version == TLS12:
            ext[0x000D] = _vector(bytes.fromhex("04030503060308040805080604010501060102030201"))
        body += _vector(b"".join(struct.pack(">H", k) + _vector(v) for k, v in ext.items()))
    return b"\x16" + struct.pack(">H", min(version, 0x0301)) + _vector(b"\x01" + _vector(body, 3))


def read_answer(data: bytes):
    """``("hello", version, suite)``, ``("alert", code)``, ``("other",)``, or None when more bytes are needed."""
    while True:
        if len(data) < 5:
            return None if not data or data[0] in (0x15, 0x16) else ("other",)
        kind, size = data[0], int.from_bytes(data[3:5], "big")
        if kind not in (0x15, 0x16) or data[1] != 3 or not 2 <= size <= 18432:
            return ("other",)
        body = data[5:5 + size]
        if kind == 0x16:
            break
        if len(body) < 2:
            return None
        if body[0] != 1:
            return ("alert", body[1])
        data = data[5 + size:]              # a warning ("unrecognized name") may come before the ServerHello
    need = 39 + (body[38] if len(body) > 38 else 0) + 2
    if len(body) < need:
        return None if len(body) < size else ("other",)
    if body[0] != 2:
        return ("other",)
    return ("hello", int.from_bytes(body[4:6], "big"), int.from_bytes(body[need - 2:need], "big"))


class Probe:
    """Every connection to one host: resolved once, pinned and admitted by the client."""

    def __init__(self, raw, target):
        self.raw, self.t = raw, target
        self.wait = min(raw.timeout, 10.0)

    def _plain(self):
        self.raw.client.admit(self.t.host)
        return self.raw._connect(replace(self.t, scheme="http"), self.wait)     # TCP only, TLS is done here

    def handshake(self, verify: bool, highest=None) -> dict:
        """One normal handshake. ``error`` is empty, ``connect``, ``timeout``, ``verify`` or ``tls``."""
        ctx = ssl.create_default_context()
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        if not verify:
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        # OpenSSL's own list is longer than Python's; level 0 also reads servers with short keys.
        ctx.set_ciphers("DEFAULT" if verify else "DEFAULT:@SECLEVEL=0")
        if highest:
            ctx.maximum_version = highest
        try:
            sock = self._plain()
        except OSError as exc:
            return {"error": "connect", "text": clean(f"{type(exc).__name__}: {exc}", 160)}
        try:
            with sock, ctx.wrap_socket(sock, server_hostname=self.t.host) as tls:
                return {"error": "", "version": tls.version(), "cipher": tls.cipher()[0], "alpn": tls.selected_alpn_protocol() or "",
                        "der": tls.getpeercert(True) or b""}
        except ssl.SSLCertVerificationError as exc:
            return {"error": "verify", "text": clean(exc.verify_message, 160)}
        except TimeoutError:
            return {"error": "timeout", "text": "no answer to the handshake"}
        except (OSError, ValueError) as exc:
            return {"error": "tls", "text": clean(getattr(exc, "reason", "") or type(exc).__name__, 160)}

    def answer(self, version: int, suites) -> tuple:
        """First answer to a hand-built hello (see ``read_answer``), ``("closed",)`` or ``("error",)``.
        Nothing is sent after the hello."""
        try:
            sock = self._plain()
        except OSError:
            return ("error",)
        with sock:
            reader = _Reader(sock, time.monotonic() + self.wait, self.raw.client.stop)
            try:
                sock.sendall(client_hello(self.t.host, version, suites))
                while (got := read_answer(bytes(reader.buf[:20000]))) is None:
                    reader._fill()
                return got
            except (EOFError, ConnectionError):
                return ("closed",)
            except OSError:                     # a timeout included
                return ("error",)

    def ask(self, version: int, suites) -> int:
        """The suite the server picks, or 0 when it does not agree to exactly what was asked."""
        got = self.answer(version, suites)
        if got[0] != "hello" or got[2] not in suites:
            return 0
        same = got[1] == version if version != TLS12 else 0x0300 <= got[1] <= TLS12
        return got[2] if same else 0

    def proven(self, version: int, suites) -> bool:
        """The same weak answer again, and a refusal when only meaningless suites are offered."""
        return bool(self.ask(version, suites)) and self.answer(version, NONSENSE)[0] in ("alert", "closed")


def weak_families(probe: Probe) -> dict:
    """Accepted weak families with the suite the server chose. One hello offers everything, so a
    healthy server needs a single connection."""
    left, found = dict(WEAK), {}
    while left:
        suite = probe.ask(TLS12, [s for suites in left.values() for s in suites])
        if not suite:
            break
        family = next(name for name, suites in left.items() if suite in suites)
        found[family] = f"0x{suite:04X}"
        del left[family]
    return found


def certificate(der: bytes, host: str, trusted: bool, scope) -> dict:
    """Facts, problems and names of a leaf certificate."""
    try:
        cert = parse_certificate(der)
    except X509Error as exc:
        return {"error": clean(exc, 200), "problems": [], "names": {}}
    try:
        by_address = bool(ipaddress.ip_address(host))
    except ValueError:
        by_address = False
    problems = []
    for s in analyze_certificate(cert, hostname=host):
        kind = s.kind.removeprefix("x509.")
        # OpenSSL has the last word on names and trust, and a name mismatch means nothing for a bare address.
        if kind not in CERT_SIGNALS or s.severity == "info" or kind == "hostname-mismatch" and (trusted or by_address) \
                or kind == "self-signed" and trusted:
            continue
        problems.append({"kind": kind, "title": s.title, "severity": min(s.severity, "medium", key=SEVERITIES.index),
                         "evidence": clean(s.evidence, 160)})
    names = hostnames_from_certificates([cert], scope=scope)
    return {"subject": cert.subject, "issuer": cert.issuer, "not_before": cert.not_before, "not_after": cert.not_after,
            "key": f"{cert.public_key_algorithm} {cert.public_key_bits or ''}".strip(), "signature": cert.signature_algorithm,
            "sha256": cert.fingerprint_sha256, "problems": problems,
            "names": {k: names[k][:2000] for k in ("hosts", "wildcards", "ips", "out_of_scope")}}


def examine(session, raw, target) -> dict:
    """Everything about one host. ``versions`` maps a version to True, False or None (could not tell)."""
    probe, url = Probe(raw, target), target.url
    row = {"host": target.host, "port": target.port, "url": url, "ip": target.ip, "ok": False, "error": "", "trusted": None,
           "trust_error": "", "versions": {}, "cipher": "", "alpn": "", "forward_secrecy": None, "weak_ciphers": {},
           "cbc": None, "static_rsa": None, "hsts": None, "certificate": {}, "proven": []}
    shake = probe.handshake(verify=True)
    if shake["error"] == "connect":
        return {**row, "error": shake["text"]}
    row["trusted"] = {"": True, "verify": False}.get(shake["error"])
    if shake["error"] == "verify":
        row["trust_error"] = shake["text"]
    if shake["error"]:
        shake = probe.handshake(verify=False)
    versions = row["versions"]
    if not shake["error"]:
        row.update(ok=True, cipher=shake["cipher"], alpn=shake["alpn"])
        versions[shake["version"]] = True
        row["forward_secrecy"] = shake["version"] == "TLSv1.3" or shake["cipher"].startswith(("ECDHE", "DHE"))
        if shake["version"] == "TLSv1.3":
            old = probe.handshake(verify=False, highest=ssl.TLSVersion.TLSv1_2)
            versions["TLSv1.2"] = None if old["error"] in ("connect", "timeout") else not old["error"]
        else:
            versions["TLSv1.3"] = False         # both sides take the highest version they share
        row["certificate"] = certificate(shake["der"], target.host, bool(row["trusted"]), session.scope)
    for name, number in LEGACY.items():
        versions[name] = bool(probe.ask(number, OLD))
    if not any(versions.values()):
        return {**row, "error": "no TLS handshake possible: " + shake.get("text", "")}
    row["ok"] = True
    if any(versions.get(v) is not False for v in ("TLSv1.2", *LEGACY)):
        row["weak_ciphers"] = weak_families(probe)
        row["cbc"], row["static_rsa"] = bool(probe.ask(TLS12, CBC)), bool(probe.ask(TLS12, STATIC_RSA))
    old = next((v for v in LEGACY if versions[v]), "")
    if old and probe.proven(LEGACY[old], OLD):
        row["proven"].append("protocol")
    worst = next((f for f in WEAK if f in row["weak_ciphers"]), "")
    if worst and probe.proven(TLS12, WEAK[worst]):
        row["proven"].append("cipher")
    if row["trusted"]:
        resp = session.send(Req(url))
        row["hsts"] = clean(resp.header("strict-transport-security"), 200) if resp.ok else None
    return row


def findings(row: dict) -> list:
    where, out = f"{row['host']}:{row['port']}", []

    def add(check_id, title, severity, confidence, evidence, **kw):
        out.append(Finding(check_id=check_id, title=title, severity=severity, confidence=confidence, url=row["url"],
                           evidence=evidence, method="TLS", **kw))
    old = [v for v in LEGACY if row["versions"].get(v)]
    if "protocol" in row["proven"]:
        add("tls.legacy_protocol", "Obsolete TLS versions accepted: " + ", ".join(old), "medium" if "SSLv3" in old else "low",
            "confirmed", f"{where} answered a ClientHello for {' and '.join(old)} with a ServerHello of the same version. {old[0]} was "
            "asked twice, a hello with only a meaningless cipher was refused.", cwe="CWE-327",
            description="Old versions are deprecated (RFC 7568, RFC 8996). Current browsers do not use them, so this needs an old "
                        "client and an attacker on the network path. Note: " + NOTE + ".",
            remediation="Accept TLS 1.2 and TLS 1.3 only.",
            references=("https://www.rfc-editor.org/rfc/rfc8996", "https://www.rfc-editor.org/rfc/rfc7568"),
            detail={"versions": old})
    weak = row["weak_ciphers"]
    if "cipher" in row["proven"]:
        bad = [f for f in ("NULL", "EXPORT", "anonymous") if f in weak]
        add("tls.weak_cipher", "Weak TLS cipher suites accepted: " + ", ".join(weak), "medium" if bad else "low", "confirmed",
            f"{where} chose " + "; ".join(f"{s} ({f}: {WHY[f]})" for f, s in weak.items())
            + " when only weak suites were offered. A hello with only a meaningless cipher was refused.", cwe="CWE-326",
            description="The server agrees to the suite when a client offers nothing better. Normal clients negotiate a strong one. "
                        "Note: " + NOTE + ".",
            remediation="Offer only AEAD suites with ECDHE key exchange.",
            references=("https://www.rfc-editor.org/rfc/rfc9325", "https://www.rfc-editor.org/rfc/rfc7465"), detail={"suites": weak})
    problems = row["certificate"].get("problems", [])
    if problems:
        worst = max(problems, key=lambda p: SEVERITIES.index(p["severity"]))
        add("tls.certificate", "Certificate problem: " + "; ".join(p["title"] for p in problems)[:200], worst["severity"], "firm",
            f"{where}: " + "; ".join(f"{p['kind']} ({p['evidence']})" for p in problems)
            + (f". OpenSSL: {row['trust_error']}" if row["trust_error"] else ""), cwe="CWE-295",
            description="Visitors get a browser warning, or the certificate is weaker than current practice. Note: " + NOTE + ".",
            remediation="Install a current certificate from a public CA that covers this host name, and automate the renewal.",
            references=("https://www.rfc-editor.org/rfc/rfc5280", "https://www.rfc-editor.org/rfc/rfc9525"),
            detail={"problems": problems})
    return out


def _summary(row: dict) -> list:
    where = f"{row['host']}:{row['port']}"
    if not row["ok"]:
        return [f"{where}: {row['error']}"]
    cert, names = row["certificate"], row["certificate"].get("names", {})
    lines = [f"{where}: " + ", ".join(sorted((v for v, on in row["versions"].items() if on), reverse=True))
             + (f" | {row['cipher']}" if row["cipher"] else "") + (f" | ALPN {row['alpn']}" if row["alpn"] else "")
             + ("" if row["forward_secrecy"] is not False else " | no forward secrecy")
             + ("" if row["hsts"] is None else " | HSTS" if row["hsts"] else " | no HSTS")]
    if cert.get("subject") is not None:
        lines.append(f"  certificate: {clean(cert['subject'], 120)}, by {clean(cert['issuer'], 120)}, "
                     f"until {cert['not_after']}, {cert['key']}")
    elif cert:
        lines.append(f"  certificate not readable: {cert['error']}")
    else:
        lines.append("  certificate not read: the server only speaks obsolete versions")
    if row["trust_error"]:
        lines.append(f"  not trusted here: {row['trust_error']}"
                     + (" (a missing intermediate or a private CA)" if "issuer" in row["trust_error"] else ""))
    if row["weak_ciphers"]:
        lines.append("  weak ciphers: " + ", ".join(row["weak_ciphers"]))
    info = [label for key, label in (("cbc", "CBC suites"), ("static_rsa", "static RSA key exchange")) if row[key]]
    if info:
        lines.append("  for information: accepts " + " and ".join(info))
    if names.get("hosts") or names.get("wildcards"):
        lines.append("  in-scope names: " + ", ".join([*names["hosts"], *names["wildcards"]][:40]))
    if names.get("out_of_scope"):
        lines.append(f"  {len(names['out_of_scope'])} more names outside the scope (see data)")
    return lines


def _url(item: str, port: int) -> str:
    """``https://host:port/`` for a host, host:port or URL. Raises ``ValueError``."""
    if item.count(":") > 1 and "[" not in item and "://" not in item:
        return origin(item, "https", port)          # bare IPv6 address
    u = urlsplit(item if "://" in item else "//" + item)
    return origin(u.hostname or "", "https", u.port or port)


def run(session, params) -> ToolResult:
    if not 1 <= params["port"] <= 65535:
        raise ValueError("port must be 1 to 65535")
    raw = session.raw_send or make_raw_sender(session.scope, session.allow_private, 10.0, session.client)
    rows, skipped = [], []

    def result() -> ToolResult:
        found = [f for r in rows for f in findings(r)]
        lines = [ln for r in rows for ln in _summary(r)] + [f"not checked: {s['host']}: {s['reason']}" for s in skipped[:20]]
        return ToolResult(data={"hosts": rows, "skipped": skipped}, lines=lines + (["note: " + NOTE] if found else []), findings=found,
                          urls=[r["url"] for r in rows if r["hsts"] is not None],
                          hosts=sorted({h for r in rows for h in r["certificate"].get("names", {}).get("hosts", ())}
                                       | {r["host"] for r in rows if r["ok"]}))
    session.partial = result
    for item in list(dict.fromkeys(params["hosts"]))[:MAX_HOSTS]:
        try:
            target = raw._target(_url(item, params["port"]))
        except (ValueError, _Refused) as exc:
            skipped.append({"host": clean(item, 200), "reason": clean(exc, 200)})
            continue
        rows.append(examine(session, raw, target))
        session.log(f"{target.host}:{target.port}: " + ("checked" if rows[-1]["ok"] else rows[-1]["error"]))
    return result()
