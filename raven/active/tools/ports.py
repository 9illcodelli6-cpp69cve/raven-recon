"""Which service ports answer on an in-scope host, and which of them are web services.

Port checking is a different activity from web testing, and RAVEN's scope only lists *HTTP* ports.
Read the program's rules first: many programs forbid port scans or allow them only at a low rate.
That is why the tool needs ``intrusive`` and why it says which ports lie outside your scope's list.
Models: naabu, httpx and nmap's service probes, reduced to what can be learned politely.

How it works
------------
* Plain TCP connects (no raw packets, no evasion) to about 150 common service ports or to ``ports``,
  at most 20 at once. Every connection counts against the request budget and the per-host rate.
* The name is resolved once, checked like every other target and pinned (``raven.active.raw``).
* An open port is read for 2 s. A silent one gets a single ``HEAD /`` without credentials, in plain
  HTTP or over TLS. Ports whose usual service does not speak HTTP (databases, RDP, printers ...) are
  left alone: no command of any protocol is sent, so "no password needed" cannot be told.
* Controls: two random high ports. When both are open, or nearly every port is, or the web answers
  come from a CDN, the ports say nothing about the target. The result is marked and nothing reported.

``ports.sensitive_service`` means *reachable*, not vulnerable: ``low``/``firm`` when the service names
itself, ``info``/``tentative`` when only the port number suggests it.

Connections per host: 2 controls + 1 per port + at most 1 more per open port.
"""
from __future__ import annotations

import json
import re
import secrets
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from urllib.parse import urlsplit

from ...analysis import clean
from ...analyzers.waf_detect import detect_waf
from ...scope import hostname, origin
from ..http import Req
from ..model import Finding
from ..raw import _Reader, _Refused, make_raw_sender
from ..session import Param, ToolResult

NAME = "ports"
HELP = "open service ports of in-scope hosts, banners and web services on other ports (intrusive)"
PARAMS = (
    Param("hosts", "host names or addresses, all inside the scope (up to 100)", kind="list", required=True),
    Param("ports", "ports such as 1-1000,8080 (default: about 150 common service ports)"),
    Param("concurrency", "connections at the same time (1 to 20)", kind="int", default=10),
)
MAX_HOSTS, MAX_PORTS, MAX_WORKERS = 100, 5000, 20
CONNECT_WAIT, BANNER_WAIT, PROBE_WAIT = 3.0, 2.0, 5.0

# port service [flags]. q: does not speak HTTP, never probed. t: try TLS first. s: should not be public.
_TABLE = """
21 ftp q|22 ssh q|23 telnet qs|25 smtp q|53 dns q|79 finger q|80 http|81 http|88 kerberos q|110 pop3 q|111 rpcbind qs
135 msrpc qs|139 netbios qs|143 imap q|179 bgp q|389 ldap qs|443 https t|445 smb qs|465 smtps q|512 rexec qs|513 rlogin qs
514 rsh qs|515 printer q|548 afp qs|554 rtsp q|587 smtp q|631 ipp|636 ldaps q|873 rsync qs|902 vmware q|993 imaps q|995 pop3s q
1080 socks qs|1099 java-rmi qs|1414 ibm-mq qs|1433 mssql qs|1521 oracle qs|1723 pptp q|1883 mqtt qs|2049 nfs qs|2082 cpanel
2083 cpanel t|2086 whm|2087 whm t|2095 webmail|2096 webmail t|2181 zookeeper qs|2222 ssh q|2375 docker-api s|2376 docker-api ts
2379 etcd s|2380 etcd s|3000 http|3001 http|3128 http-proxy|3268 ldap qs|3306 mysql qs|3389 rdp qs|4000 http|4040 http
4200 http|4369 epmd qs|4443 https t|4505 saltstack qs|4506 saltstack qs|4567 http|4848 glassfish t|5000 http|5001 http
5044 beats q|5060 sip q|5432 postgresql qs|5555 adb qs|5601 kibana s|5672 amqp qs|5900 vnc qs|5901 vnc qs|5984 couchdb s
5985 winrm s|5986 winrm ts|6000 x11 qs|6060 http|6379 redis qs|6380 redis qs|6443 kubernetes-api ts|6667 irc q|7001 weblogic
7002 weblogic t|7077 spark qs|7199 jmx qs|7474 neo4j s|7687 neo4j qs|8000 http|8001 http|8005 tomcat-shutdown q|8008 http
8009 ajp qs|8020 hdfs qs|8042 yarn|8080 http|8081 http|8082 http|8083 http|8086 influxdb s|8088 yarn|8089 splunkd t|8090 http
8091 couchbase s|8123 clickhouse s|8161 activemq-console|8181 http|8222 nats-monitor|8443 https t|8444 https t|8500 consul s
8761 eureka|8834 nessus t|8848 nacos|8880 http|8888 http|8983 solr|9000 http|9001 http|9042 cassandra qs|9043 websphere t
9080 http|9090 http|9091 http|9092 kafka qs|9093 alertmanager|9100 printer q|9160 cassandra qs|9200 elasticsearch s
9300 elasticsearch qs|9418 git q|9443 https t|9999 http|10000 webmin t|10050 zabbix-agent q|10250 kubelet ts|10255 kubelet s
11211 memcached qs|11434 ollama|15672 rabbitmq-management|16010 hbase|27017 mongodb qs|27018 mongodb qs|50000 db2 qs
50070 hadoop-namenode|61616 activemq qs
"""
SERVICES = {int(p): (name, "".join(flags)) for p, name, *flags in
            (entry.split() for entry in _TABLE.replace("\n", "|").split("|") if entry.strip())}
PRINTERS = range(9100, 9108)        # raw print ports put whatever arrives on paper

SENSITIVE = {name for name, flags in SERVICES.values() if "s" in flags} | {"nats"}
BANNERS = tuple((name, re.compile(rx, re.S | re.I)) for name, rx in (
    ("ssh", rb"SSH-[\d.]+-"), ("ftp", rb"220[ -][^\r\n]{0,200}\bFTP"), ("smtp", rb"220[ -][^\r\n]{0,200}(?:SMTP|Postfix|Exim)"),
    ("pop3", rb"\+OK"), ("imap", rb"\* (?:OK|PREAUTH)"), ("vnc", rb"RFB \d{3}\.\d{3}"), ("rsync", rb"@RSYNCD:"),
    ("mysql", rb".{3}\x00\x0a[\w.:~+-]{3,80}\x00"),
    ("mysql (refuses this address)", rb".{3}\x00\xff..[^\r\n]{0,100}(?:not allowed|blocked)"),
    ("redis (protected mode)", rb"-DENIED Redis"), ("nats", rb"INFO \{"), ("telnet", rb"\xff[\xfb-\xfe]"),
    ("activemq", rb".{4}\x01ActiveMQ"), ("http", rb"HTTP/1\.[01] \d{3}")))
HTTP_MARKS = (                      # service, response header, pattern
    ("docker-api", "server", r"^Docker/"), ("elasticsearch", "x-elastic-product", r"^Elasticsearch"), ("couchdb", "server", r"^CouchDB"),
    ("influxdb", "x-influxdb-version", r"."), ("kibana", "kbn-name", r"."), ("clickhouse", "x-clickhouse-summary", r"."),
    ("consul", "x-consul-default-acl-policy", r"."), ("kubernetes-api", "x-kubernetes-pf-flowschema-uid", r"."))


def parse_ports(text: str) -> list:
    """``1-1000,8080`` as a list. Raises ``ValueError``."""
    found: dict = {}
    for part in filter(None, (p.strip() for p in (text or "").split(","))):
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", part)
        low, high = (int(m[1]), int(m[2] or m[1])) if m else (0, 0)
        if not 1 <= low <= high <= 65535:
            raise ValueError(f"not a port or range: {part[:40]}")
        found.update(dict.fromkeys(range(low, high + 1)))
    if len(found) > MAX_PORTS:
        raise ValueError(f"at most {MAX_PORTS} ports per run")
    return list(found) or list(SERVICES)


def control_ports(used) -> list:
    """Two random high ports that nothing should listen on."""
    taken, out = set(used) | set(SERVICES), []
    while len(out) < 2:
        port = 20000 + secrets.randbelow(12000)         # below the usual ephemeral range
        if port not in taken and port not in out:
            out.append(port)
    return out


def identify(banner: bytes) -> str:
    return next((name for name, rx in BANNERS if rx.match(banner)), "")


def _any_tls():
    """TLS without certificate checks: it only has to tell which service answers, and no
    credential is ever sent over it."""
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


class Prober:
    """All connections of one host: resolved once, pinned, admitted one by one."""

    def __init__(self, raw, target):
        self.raw, self.target, self.tls = raw, target, _any_tls()

    def connect(self, port: int):
        self.raw.client.admit(self.target.host)
        return self.raw._connect(replace(self.target, port=port, scheme="http"), min(CONNECT_WAIT, self.raw.timeout))

    def state(self, port: int):
        """An open socket, or why there is none."""
        try:
            return self.connect(port)
        except ConnectionRefusedError:
            return "closed"
        except OSError:
            return "no answer"

    def banner(self, sock) -> tuple:
        """(first bytes, peer closed the connection)"""
        reader = _Reader(sock, time.monotonic() + BANNER_WAIT, self.raw.client.stop)
        try:
            reader._fill()
        except TimeoutError:
            pass
        except (EOFError, OSError):
            return b"", True
        return bytes(reader.buf[:512]), False

    def head(self, sock, port: int, scheme: str) -> dict:
        """One ``HEAD /`` without credentials on an open socket."""
        url = origin(self.target.host, scheme, port)
        wait = min(PROBE_WAIT, self.raw.timeout)
        tls = False
        try:
            sock.settimeout(wait)
            if scheme == "https":
                sock = self.tls.wrap_socket(sock, server_hostname=self.target.host)
                tls = True
            sock.sendall(self.raw.build(Req(url, "HEAD"), identity=False))
            got = self.raw._read(sock, "HEAD", time.monotonic(), wait)
        except OSError:
            return {"tls": tls}
        finally:
            sock.close()
        if not got.status:
            return {"tls": tls}
        self.raw.client.back_off(self.target.host, got.to_resp())
        return {"tls": tls, "url": url, "status": got.status, "headers": got.headers}

    def web(self, sock, port: int, tls_first: bool) -> dict:
        """The web service behind a silent port. The second scheme needs a second connection."""
        best: dict = {}
        for scheme in (("https", "http") if tls_first else ("http", "https")):
            if sock is None:
                sock = self.state(port)
                if isinstance(sock, str):
                    break
            got, sock = self.head(sock, port, scheme), None
            if got["tls"] or got.get("status", 400) != 400:
                return got
            best = best or got                  # a 400 may mean "this port wants TLS", so try the other one
        return best

    def look(self, port: int) -> dict:
        """What is on one port: ``state`` open, closed or no answer, and for open ports the service."""
        sock = self.state(port)
        if isinstance(sock, str):
            return {"port": port, "state": sock}
        guess, flags = SERVICES.get(port, ("", ""))
        row = {"port": port, "state": "open", "service": guess or "unknown", "basis": "port number", "banner": "", "tls": False}
        with sock:
            banner, closed = self.banner(sock)
            if banner:
                named = identify(banner)
                row.update(banner=clean(banner.decode("latin-1"), 160), service=named or row["service"],
                           basis="banner" if named else "port number")
                if named == "nats":
                    row["auth_required"] = _nats_auth(banner)
                return row
            if closed:
                return {**row, "note": "closes the connection at once"}
            if "q" in flags or port in PRINTERS:
                return row
            got = self.web(sock, port, "t" in flags)
        row["tls"] = bool(got.get("tls"))
        if not got.get("status"):
            return {**row, "service": "tls" if row["tls"] else row["service"]}
        headers = got["headers"]
        named = next((s for s, h, rx in HTTP_MARKS if re.search(rx, headers.get(h, "")[:200])), "")
        # etcd and the kubelet answer "/" with Go's bare 404 and never name themselves
        bare = guess in ("etcd", "kubelet") and got["status"] in (401, 403, 404) and not headers.get("server")
        row.update(url=got["url"], status=got["status"], server=clean(headers.get("server", ""), 120),
                   service=named or (guess if bare else "https" if row["tls"] else "http"),
                   basis="port number" if bare and not named else "HTTP answer",
                   cdn=next((m.label for m in detect_waf(got["status"], headers, "")
                             if m.kind == "cdn" and "Varnish" not in m.product), ""))
        return row


def _nats_auth(banner: bytes):
    """NATS says in its greeting whether it wants credentials. None when it cannot be read."""
    try:
        return bool(json.loads(banner[5:].split(b"\r\n")[0]).get("auth_required"))
    except (ValueError, AttributeError, RecursionError):
        return None


def scan(raw, target, ports, workers: int, row: dict) -> None:
    """Fill ``row`` (kept up to date, so a stopped scan still shows what it found)."""
    prober, lock = Prober(raw, target), threading.Lock()
    controls = 0
    for port in control_ports(ports):
        sock = prober.state(port)
        if not isinstance(sock, str):
            sock.close()
            controls += 1

    def one(port):
        got = prober.look(port)
        with lock:
            row["checked"] += 1
            if got["state"] == "open":
                row["open"].append({k: v for k, v in got.items() if k != "state"})
                row["open"].sort(key=lambda r: r["port"])
            else:
                row["closed" if got["state"] == "closed" else "no_answer"] += 1
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="raven-ports") as pool:
        # After a stop every queued worker ends in client.admit, before it connects.
        list(pool.map(one, ports))
    cdn = next((r["cdn"] for r in row["open"] if r.get("cdn")), "")
    if controls == 2 or len(row["open"]) >= 20 and len(row["open"]) >= 0.8 * row["checked"]:
        row["meaningless"] = "it accepts connections on any port (a CDN edge, a load balancer or a tarpit)"
    elif cdn:
        row["meaningless"] = f"the address belongs to {cdn}: the ports are the edge's, not the target's"
    row["complete"] = True


def findings(row: dict) -> list:
    if row["meaningless"] or not row["complete"]:
        return []
    out = []
    for r in row["open"]:
        named = r["basis"] != "port number"
        if r["service"] not in SENSITIVE or r.get("note") or r.get("auth_required"):
            continue
        where = f"{row['host']}:{r['port']}"
        out.append(Finding(
            check_id="ports.sensitive_service", title=f"Reachable service: {r['service']} on port {r['port']}",
            severity="low" if named else "info", confidence="firm" if named else "tentative", url=f"tcp://{where}",
            method="CONNECT", param=r["service"], point="port", cwe="CWE-668",
            evidence=(f"{where} accepts TCP connections and identifies itself by its {r['basis']}: "
                      f"{r['banner'] or r.get('server') or r['service']}" if named else
                      f"{where} accepts TCP connections; {r['service']} is only a guess from the port number. ")
            + (" Its greeting does not ask for credentials (auth_required is not set)." if r.get("auth_required") is False else ""),
            description="The service is reachable from here. No command was sent, so whether it needs a login was not tested. "
                        "Reachability alone is rarely accepted as a vulnerability: check by hand what an anonymous client may do, "
                        "only if the program allows it.",
            remediation="Bind the service to an internal address or allow only known sources in the firewall, and require authentication.",
            references=("https://cwe.mitre.org/data/definitions/668.html",),
            detail={"port": r["port"], "service": r["service"], "basis": r["basis"]}))
    return out


def _host(item: str) -> str:
    return hostname(urlsplit(item).hostname or "" if "://" in item else item)


def _summary(row: dict, scope_ports) -> list:
    lines = [f"{row['host']} ({row['ip']}): {len(row['open'])} open, {row['closed']} closed, {row['no_answer']} without an answer"]
    if row["meaningless"]:
        lines.append(f"  the open ports mean nothing here: {row['meaningless']}")
    for r in row["open"][:200]:
        text = f"  {r['port']}/tcp {r['service']}" + (" (guess from the port number)" if r["basis"] == "port number" else "")
        text += f" [{r['status']}] {r['url']} {r['server']}".rstrip() if r.get("url") else ""
        lines.append(text + (f" | {r['banner']}" if r["banner"] else "") + (f" | {r['note']}" if r.get("note") else ""))
    extra = [str(r["port"]) for r in row["open"] if r.get("url") and r["port"] not in scope_ports]
    if extra and not row["meaningless"]:
        lines.append("  web services outside your scope's port list: " + ", ".join(extra[:40])
                     + ". Add them to the scope, if the program allows it, before you test them")
    return lines


def run(session, params) -> ToolResult:
    ports, workers = parse_ports(params["ports"]), params["concurrency"]
    if not 1 <= workers <= MAX_WORKERS:
        raise ValueError(f"concurrency must be 1 to {MAX_WORKERS}")
    if not session.allows_risk("intrusive"):
        text = "nothing sent: port checking needs --allow intrusive. Check first that the program's rules allow port scans"
        return ToolResult(data={"ran": False, "reason": text}, lines=[text])
    raw = session.raw_send or make_raw_sender(session.scope, session.allow_private, 10.0, session.client)
    rows, skipped = [], []

    def result() -> ToolResult:
        lines = [ln for row in rows for ln in _summary(row, session.scope.ports)]
        lines += [f"not checked: {s['host']}: {s['reason']}" for s in skipped[:20]]
        alive = [r for r in rows if r["open"]]
        return ToolResult(data={"ran": True, "ports": len(ports), "hosts": rows, "skipped": skipped}, lines=lines,
                          findings=[f for row in rows for f in findings(row)],
                          urls=[r["url"] for row in alive if not row["meaningless"] for r in row["open"] if r.get("url")],
                          hosts=[r["host"] for r in alive])
    session.partial = result
    for item in list(dict.fromkeys(params["hosts"]))[:MAX_HOSTS]:
        try:
            host, port = _host(item), session.scope.ports[0]
            # Checked with a port the scope does list; the address is then reused for the other ports.
            target = raw._target(origin(host, "https" if port == 443 else "http", port))
        except (ValueError, _Refused) as exc:
            skipped.append({"host": clean(item, 200), "reason": clean(exc, 200)})
            continue
        rows.append({"host": host, "ip": target.ip, "checked": 0, "closed": 0, "no_answer": 0, "open": [],
                     "meaningless": "", "complete": False})
        session.log(f"{host}: {len(ports)} ports")
        scan(raw, target, ports, workers, rows[-1])
    return result()
