"""Recon tool output importer: per-tool parsing, scope filtering, redaction, hostile input."""
import json
import time

import pytest

from raven.importers import ImportError_
from raven.importers import tool_output as to
from raven.importers.tool_output import (
    STATUS_CANDIDATE,
    ToolImport,
    detect_tool,
    import_tool_output,
    parse_amass,
    parse_assetfinder,
    parse_dnsx,
    parse_ffuf,
    parse_gau_waybackurls,
    parse_host_list,
    parse_httpx,
    parse_katana,
    parse_naabu,
    parse_nmap_xml,
    parse_nuclei,
    parse_subfinder,
    to_import_items,
)
from raven.scope import Scope, canonical_url, hostname

# Credential-shaped test values are always assembled from pieces.
STRIPE = "sk_" "live_" + "a1B2c3D4" * 3
AWS_ID = "AK" + "IA" + "1234567890ABCDEF"
GH_TOKEN = "gh" + "p_" + "Zz9" * 12
JWT = "ey" + "J" + "hbGciOiJIUzI1NiJ9" + "." + "ey" + "JzdWIiOiIxMjM0NTYifQ" + "." + "s1gnatureValue99"
PASSWORD = "hunter2-very-secret-pass"
SESSION = "5f2c9e7711aa40be93d1c0ffee123456"

GREEN, RESET = "\x1b[32m", "\x1b[0m"


def scope(*include, exclude=(), ports=(80, 443)):
    return Scope(include=list(include or ["example.com", "*.example.com"]),
                 exclude=list(exclude), ports=list(ports))


def jsonl(*records):
    return "\n".join(json.dumps(r) for r in records) + "\n"


def hosts(result):
    return [h["host"] for h in result.hosts]


def urls(result):
    return [u["url"] for u in result.urls]


def reasons(result):
    return dict(result.skip_counts)


def nuclei_record(**over):
    rec = {
        "template-id": "tech-detect",
        "info": {
            "name": "Wappalyzer Technology Detection",
            "severity": "info",
            "tags": ["tech", "discovery"],
            "reference": ["https://docs.example.org/tech"],
            "description": "Identifies technologies from response content.",
        },
        "matcher-name": "nginx",
        "type": "http",
        "host": "https://app.example.com",
        "matched-at": "https://app.example.com/",
        "ip": "93.184.216.34",
        "timestamp": "2026-01-01T00:00:00Z",
    }
    rec.update(over)
    return rec


NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/share/nmap/nmap.xsl" type="text/xsl"?>
<!-- Nmap 7.94 scan initiated -->
<nmaprun scanner="nmap" args="nmap -sV -oX out.xml app.example.com" version="7.94">
<hosthint><status state="up"/><address addr="198.51.100.7" addrtype="ipv4"/>
<hostnames><hostname name="hint.example.com" type="user"/></hostnames></hosthint>
<host starttime="1"><status state="up" reason="syn-ack"/>
<address addr="93.184.216.34" addrtype="ipv4"/>
<address addr="00:11:22:33:44:55" addrtype="mac"/>
<hostnames>
<hostname name="app.example.com" type="user"/>
<hostname name="edge-34.cdn-provider.net" type="PTR"/>
</hostnames>
<ports>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/>
<service name="https" product="nginx" version="1.18.0" extrainfo="Ubuntu" tunnel="ssl"/>
<script id="http-title" output="Welcome"/></port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9p1"/></port>
<port protocol="tcp" portid="25"><state state="filtered"/><service name="smtp"/></port>
<port protocol="tcp" portid="8080"><state state="closed"/></port>
</ports></host>
<host><status state="down"/><address addr="93.184.216.35" addrtype="ipv4"/></host>
<host><status state="up"/><address addr="93.184.216.36" addrtype="ipv4"/>
<ports><port protocol="udp" portid="53"><state state="open"/><service name="domain"/></port></ports></host>
</nmaprun>
"""


# --------------------------------------------------------------------------- #
# Result type
# --------------------------------------------------------------------------- #
def test_result_shape_summary_and_to_dict_are_json_serialisable():
    res = parse_httpx(jsonl({"url": "https://app.example.com", "status_code": 200}))
    assert isinstance(res, ToolImport) and res.tool == "httpx"
    assert res.summary() == {"tool": "httpx", "hosts": 1, "urls": 1, "findings": 0,
                             "skipped": 0, "out_of_scope": 0, "warnings": 0}
    data = res.to_dict()
    assert set(data) >= {"tool", "hosts", "urls", "findings", "skipped", "warnings", "summary"}
    assert json.loads(json.dumps(data)) == data
    assert set(data["hosts"][0]) == {"host", "source", "ips", "cnames", "extra"}
    assert set(data["urls"][0]) == {"url", "status", "title", "tech", "content_length",
                                    "content_type", "source", "extra"}


def test_to_dict_is_a_copy_not_a_view():
    res = parse_subfinder("a.example.com\n")
    data = res.to_dict()
    data["hosts"][0]["ips"].append("203.0.113.1")
    data["hosts"].clear()
    assert res.hosts[0]["ips"] == [] and len(res.hosts) == 1


def test_skip_list_is_capped_but_counts_stay_complete(monkeypatch):
    monkeypatch.setattr(to, "MAX_SKIPPED_RECORDED", 5)
    res = parse_host_list("\n".join(f"bad line {i}" for i in range(40)))
    assert len(res.skipped) == 5
    assert res.skip_counts == {"invalid host": 40} and res.summary()["skipped"] == 40


# --------------------------------------------------------------------------- #
# Host lists: subfinder, assetfinder, amass, dnsx
# --------------------------------------------------------------------------- #
def test_subfinder_plain_lines_tolerate_blank_ansi_and_log_noise():
    text = (
        "\n   \n"
        f"{GREEN}a.example.com{RESET}\r\n"
        "[INF] Enumerating subdomains for example.com\n"
        "B.Example.COM.\n"
        "a.example.com\n"
        "# a comment\n"
        "b.example.com,93.184.216.34,crtsh\n"
    )
    res = parse_subfinder(text)
    assert hosts(res) == ["a.example.com", "b.example.com"]
    assert res.hosts[1]["ips"] == ["93.184.216.34"]
    assert res.hosts[1]["extra"]["sources"] == ["crtsh"]
    assert reasons(res) == {"invalid host": 1}
    assert "\x1b" not in json.dumps(res.to_dict())


def test_subfinder_jsonl_with_source_and_sources_fields():
    res = parse_subfinder(jsonl(
        {"host": "a.example.com", "input": "example.com", "source": "crtsh"},
        {"host": "a.example.com", "input": "example.com", "sources": ["alienvault", "crtsh"]},
        {"host": "b.example.com", "ip": "2001:db8::1", "source": "dnsdumpster"},
        {"input": "example.com"},
    ))
    assert hosts(res) == ["a.example.com", "b.example.com"]
    assert res.hosts[0]["extra"] == {"sources": ["crtsh", "alienvault"], "input": "example.com"}
    assert res.hosts[1]["ips"] == ["2001:db8::1"]
    assert reasons(res) == {"no host field": 1}


def test_wildcard_prefix_is_stripped_and_single_labels_refused():
    res = parse_assetfinder("*.dev.example.com\nlocalhost\ndone\n10.0.0.5\n")
    assert res.tool == "assetfinder"
    assert hosts(res) == ["dev.example.com", "10.0.0.5"]
    assert reasons(res) == {"not a hostname": 2}


def test_host_list_accepts_url_lines_and_rejects_invalid_names():
    res = parse_host_list("a.example.com\nhttps://a.example.com/login\n-bad-.example.com\nex ample.com\n")
    assert hosts(res) == ["a.example.com"]
    assert urls(res) == ["https://a.example.com/login"]
    assert reasons(res) == {"invalid host": 2}


def test_every_host_is_the_scope_module_normal_form():
    res = parse_host_list("WWW.Example.Com.\n2001:0db8:0000:0000:0000:0000:0000:0001\n")
    assert hosts(res) == [hostname("WWW.Example.Com."), "2001:db8::1"]


def test_amass_jsonl_names_and_addresses():
    res = parse_amass(jsonl(
        {"name": "www.example.com", "domain": "example.com", "tag": "cert",
         "addresses": [{"ip": "93.184.216.34", "cidr": "93.184.216.0/24", "asn": 15133},
                       {"ip": "2606:2800:220:1::1"}, {"ip": "not-an-ip"}, "junk"],
         "sources": ["Crtsh"]},
        {"name": "", "domain": "example.com"},
    ))
    assert hosts(res) == ["www.example.com"]
    assert res.hosts[0]["ips"] == ["2606:2800:220:1::1", "93.184.216.34"]
    assert res.hosts[0]["extra"] == {"domain": "example.com", "tag": "cert", "sources": ["Crtsh"]}
    assert reasons(res) == {"no name field": 1}


def test_amass_relation_lines_do_not_promote_third_party_targets():
    text = (
        "example.com (FQDN) --> node --> www.example.com (FQDN)\n"
        "www.example.com (FQDN) --> a_record --> 93.184.216.34 (IPAddress)\n"
        "www.example.com (FQDN) --> cname_record --> edge.cdn-provider.net (FQDN)\n"
        "example.com (FQDN) --> ns_record --> ns1.dns-provider.net (FQDN)\n"
        "93.184.216.0/24 (Netblock) --> contains --> 93.184.216.34 (IPAddress)\n"
    )
    res = parse_amass(text)
    assert hosts(res) == ["example.com", "www.example.com"]
    www = res.hosts[1]
    assert www["ips"] == ["93.184.216.34"] and www["cnames"] == ["edge.cdn-provider.net"]
    assert reasons(res) == {"not a host relation": 1}


def test_dnsx_jsonl_records_and_dropped_txt():
    res = parse_dnsx(jsonl(
        {"host": "www.example.com", "resolver": ["1.1.1.1:53"], "a": ["93.184.216.34"],
         "aaaa": ["2606:2800:220:1::1"], "cname": ["edge.cdn-provider.net", "bad name"],
         "txt": ["verification=" + STRIPE], "ns": ["ns1.example.com"],
         "status_code": "NOERROR"},
        {"a": ["93.184.216.34"]},
    ))
    entry = res.hosts[0]
    assert entry["host"] == "www.example.com"
    assert entry["ips"] == ["2606:2800:220:1::1", "93.184.216.34"]
    assert entry["cnames"] == ["edge.cdn-provider.net"]
    assert entry["extra"] == {"rcode": "NOERROR", "ns": ["ns1.example.com"]}
    assert STRIPE not in json.dumps(res.to_dict())
    assert reasons(res) == {"no host field": 1}


def test_dnsx_plain_response_lines():
    text = (
        "www.example.com [A] [93.184.216.34]\n"
        "www.example.com [CNAME] [edge.cdn-provider.net]\n"
        "api.example.com [93.184.216.40]\n"
        "bare.example.com\n"
        "[INF] Using default resolvers\n"
    )
    res = parse_dnsx(text)
    assert hosts(res) == ["www.example.com", "api.example.com", "bare.example.com"]
    assert res.hosts[0]["ips"] == ["93.184.216.34"]
    assert res.hosts[0]["cnames"] == ["edge.cdn-provider.net"]
    assert res.hosts[1]["ips"] == ["93.184.216.40"]
    assert reasons(res) == {"unrecognised line": 1}


# --------------------------------------------------------------------------- #
# httpx
# --------------------------------------------------------------------------- #
def test_httpx_json_fields():
    res = parse_httpx(jsonl({
        "timestamp": "2026-01-01T00:00:00Z", "port": "443", "url": "https://App.Example.com:443",
        "input": "app.example.com", "title": "Sign in", "scheme": "https",
        "webserver": "nginx/1.18.0", "content_type": "text/html", "method": "GET",
        "host": "93.184.216.34", "path": "/", "a": ["93.184.216.34", "93.184.216.35"],
        "cname": ["edge.cdn-provider.net"], "tech": ["Nginx", "Bootstrap"], "words": 120,
        "lines": 40, "status_code": 200, "content_length": 5120, "failed": False,
    }))
    entry = res.urls[0]
    assert entry["url"] == "https://app.example.com/" == canonical_url("https://App.Example.com:443")
    assert (entry["status"], entry["title"], entry["content_length"]) == (200, "Sign in", 5120)
    assert entry["content_type"] == "text/html" and entry["tech"] == ["Bootstrap", "Nginx"]
    assert entry["extra"] == {"webserver": "nginx/1.18.0", "method": "GET",
                              "input": "app.example.com", "words": 120, "lines": 40}
    host = res.hosts[0]
    assert host["host"] == "app.example.com"
    assert host["ips"] == ["93.184.216.34", "93.184.216.35"]
    assert host["cnames"] == ["edge.cdn-provider.net"]


def test_httpx_json_failed_probe_and_missing_url_are_skipped():
    res = parse_httpx(jsonl(
        {"url": "https://down.example.com", "failed": True, "error": "timeout"},
        {"input": "x.example.com", "status_code": 200},
        {"url": "ftp://files.example.com/", "status_code": 200},
    ))
    assert res.urls == [] and res.hosts == []
    assert reasons(res) == {"probe failed": 1, "no url field": 1, "invalid url": 1}


def test_httpx_json_hostile_field_types_do_not_crash():
    res = parse_httpx(jsonl(
        {"url": "https://a.example.com/", "status_code": "200", "title": ["x"], "tech": "Nginx,PHP",
         "content_length": -5, "a": "93.184.216.34", "cname": {"k": "v"}, "words": True,
         "content_type": 7, "webserver": None},
        {"url": ["https://b.example.com/"]},
        {"url": "https://c.example.com/", "status_code": 99999, "content_length": 1e400},
    ))
    first = res.urls[0]
    assert first["status"] == 200 and first["title"] == "" and first["tech"] == ["Nginx", "PHP"]
    assert first["content_length"] is None and first["content_type"] == "7"
    assert res.hosts[0]["ips"] == ["93.184.216.34"] and res.hosts[0]["cnames"] == []
    assert res.urls[1]["status"] is None and res.urls[1]["content_length"] is None
    assert reasons(res) == {"no url field": 1}


def test_httpx_plain_bracketed_format_with_colours():
    text = (
        f"https://app.example.com {GREEN}[200]{RESET} [5120] [text/html; charset=utf-8] "
        "[Sign in] [nginx/1.18.0] [Nginx,PHP]\n"
        "http://old.example.com [301,200] [Moved]\n"
        "https://bare.example.com\n"
        "[WRN] UI Dashboard is disabled\n"
    )
    res = parse_httpx(text)
    first, second, third = res.urls
    assert first["url"] == "https://app.example.com/"
    assert (first["status"], first["content_length"]) == (200, 5120)
    assert first["content_type"] == "text/html; charset=utf-8" and first["title"] == "Sign in"
    assert first["extra"]["fields"] == ["nginx/1.18.0", "Nginx,PHP"]
    assert second["status"] == 301 and second["title"] == "Moved"
    assert second["extra"]["fields"] == ["301,200"]
    assert third["status"] is None and third["title"] == ""
    assert hosts(res) == ["app.example.com", "old.example.com", "bare.example.com"]
    assert reasons(res) == {"unrecognised line": 1}


def test_httpx_title_and_location_are_redacted():
    res = parse_httpx(jsonl({
        "url": "https://app.example.com/", "status_code": 302,
        "title": "debug password=" + PASSWORD,
        "location": "https://app.example.com/cb?access_token=" + JWT,
        "webserver": "srv " + AWS_ID,
    }))
    dumped = json.dumps(res.to_dict())
    for secret in (PASSWORD, JWT, AWS_ID):
        assert secret not in dumped
    assert "password=" in res.urls[0]["title"] and "redacted" in res.urls[0]["extra"]["location"]


# --------------------------------------------------------------------------- #
# nuclei
# --------------------------------------------------------------------------- #
def test_nuclei_jsonl_candidate_fields():
    res = parse_nuclei(jsonl(nuclei_record(**{"extracted-results": ["nginx/1.18.0"]})))
    finding = res.findings[0]
    assert finding == {
        "template_id": "tech-detect",
        "name": "Wappalyzer Technology Detection",
        "severity": "info",
        "host": "app.example.com",
        "url": "https://app.example.com/",
        "matched_at": "https://app.example.com/",
        "description": "Identifies technologies from response content.",
        "reference": ["https://docs.example.org/tech"],
        "tags": ["tech", "discovery"],
        "extracted_results": ["nginx/1.18.0"],
        "status": STATUS_CANDIDATE,
        "source": "nuclei",
        "extra": {"type": "http", "matcher_name": "nginx", "ip": "93.184.216.34"},
    }
    assert STATUS_CANDIDATE == "candidate-imported"
    assert hosts(res) == ["app.example.com"] and res.urls == []


@pytest.mark.parametrize("raw, mapped, original", [
    ("info", "info", None),
    ("low", "low", None),
    ("medium", "medium", None),
    ("HIGH", "high", None),
    ("critical", "high", "critical"),
    ("unknown", "info", "unknown"),
    ("", "info", "unspecified"),
    (["high"], "info", "unspecified"),
])
def test_nuclei_severity_mapping(raw, mapped, original):
    rec = nuclei_record()
    rec["info"]["severity"] = raw
    finding = parse_nuclei(jsonl(rec)).findings[0]
    assert finding["severity"] == mapped and finding["severity"] in to.SEVERITIES
    assert finding["extra"].get("original_severity") == original


def test_nuclei_drops_curl_command_request_and_response():
    cookie = "session=" + SESSION
    res = parse_nuclei(jsonl(nuclei_record(**{
        "curl-command": f"curl -X 'GET' -H 'Cookie: {cookie}' -H 'Authorization: Bearer {JWT}' "
                        "'https://app.example.com/'",
        "request": f"GET / HTTP/1.1\r\nHost: app.example.com\r\nCookie: {cookie}\r\n\r\n",
        "response": f"HTTP/1.1 200 OK\r\nSet-Cookie: {cookie}\r\n\r\n<html>{STRIPE}</html>",
    })))
    dumped = json.dumps(res.to_dict())
    assert "curl" not in dumped and "Cookie" not in dumped
    for secret in (SESSION, JWT, STRIPE):
        assert secret not in dumped
    assert res.findings[0]["extra"]["raw_exchange"] == "dropped"


def test_nuclei_extracted_results_are_redacted_and_clipped():
    rec = nuclei_record(**{"extracted-results": [
        STRIPE, "aws " + AWS_ID, "Authorization: Custom " + PASSWORD, "v" * 5000,
        "B64" + "Qm9n" * 12, "1.18.0", 42, "1.18.0",
    ] + [f"item-{i}" for i in range(60)]})
    finding = parse_nuclei(jsonl(rec)).findings[0]
    results = finding["extracted_results"]
    dumped = json.dumps(results)
    for secret in (STRIPE, AWS_ID, PASSWORD, "Qm9n" * 12):
        assert secret not in dumped
    assert "1.18.0" in results and results.count("1.18.0") == 1
    assert len(results) <= to.MAX_EXTRACTED and all(len(r) <= 200 for r in results)


def test_nuclei_secret_templates_mask_every_extracted_value():
    value = "plainlookingvalue-0001"
    rec = nuclei_record(**{"template-id": "generic-api-token-exposure",
                           "extracted-results": [value]})
    rec["info"]["tags"] = "exposure,token"
    finding = parse_nuclei(jsonl(rec)).findings[0]
    assert finding["tags"] == ["exposure", "token"]
    assert value not in json.dumps(finding) and "redacted" in finding["extracted_results"][0]


def test_nuclei_matched_at_query_secrets_are_masked():
    matched = f"https://app.example.com/reset?user=bob&token={GH_TOKEN}&api_key={PASSWORD}"
    finding = parse_nuclei(jsonl(nuclei_record(**{"matched-at": matched}))).findings[0]
    dumped = json.dumps(finding)
    assert GH_TOKEN not in dumped and PASSWORD not in dumped
    assert "user=bob" in finding["url"] and finding["url"].startswith("https://app.example.com/reset?")


def test_nuclei_description_is_redacted_single_line_and_clipped():
    rec = nuclei_record()
    rec["info"]["description"] = "line one\nline two secret=" + PASSWORD + "\n" + "x" * 5000
    rec["info"]["reference"] = ["https://ok.example.org/a", "javascript:alert(1)", 5, "see docs"]
    finding = parse_nuclei(jsonl(rec)).findings[0]
    assert PASSWORD not in finding["description"] and "\n" not in finding["description"]
    assert len(finding["description"]) <= to.MAX_DESCRIPTION
    assert finding["reference"] == ["https://ok.example.org/a"]


def test_nuclei_legacy_keys_network_targets_and_json_array_export():
    records = [
        {"templateID": "ssh-detect", "info": {"name": "SSH", "severity": "info"},
         "host": "app.example.com:22", "matched": "app.example.com:22", "type": "network"},
        nuclei_record(),
    ]
    res = parse_nuclei(json.dumps(records, indent=2))
    assert [f["template_id"] for f in res.findings] == ["ssh-detect", "tech-detect"]
    first = res.findings[0]
    assert first["host"] == "app.example.com" and first["url"] == ""
    assert first["matched_at"] == "app.example.com:22"


def test_nuclei_plain_text_lines():
    text = (
        f"[{GREEN}tech-detect:nginx{RESET}] [http] [info] https://app.example.com/\n"
        '[CVE-2021-0000] [http] [critical] https://app.example.com/x ["1.2.3","4.5.6"]\n'
        "[INF] Templates loaded for current scan: 10\n"
    )
    res = parse_nuclei(text)
    first, second = res.findings
    assert first["template_id"] == "tech-detect" and first["extra"]["matcher_name"] == "nginx"
    assert second["severity"] == "high" and second["extra"]["original_severity"] == "critical"
    assert second["extracted_results"] == ["1.2.3", "4.5.6"]
    assert reasons(res) == {"unrecognised line": 1}


def test_nuclei_duplicates_and_records_without_id_or_host():
    res = parse_nuclei(jsonl(
        nuclei_record(), nuclei_record(),
        {"info": {"name": "no id"}, "host": "https://app.example.com"},
        {"template-id": "x-detect", "info": {}, "host": "not a host!"},
        {"template-id": "../../etc/passwd", "host": "https://app.example.com"},
    ))
    assert len(res.findings) == 1
    assert reasons(res) == {"no template id": 2, "no valid host": 1}


def test_nuclei_scope_checks_target_and_matched_hosts():
    res = parse_nuclei(jsonl(
        nuclei_record(),
        nuclei_record(host="https://other.test", **{"matched-at": "https://other.test/"}),
        nuclei_record(**{"template-id": "open-redirect", "matched-at": "https://evil.test/land"}),
    ), scope=scope())
    assert [f["template_id"] for f in res.findings] == ["tech-detect"]
    assert res.out_of_scope == 2 and hosts(res) == ["app.example.com"]


def test_findings_never_use_verdict_wording_of_their_own():
    res = parse_nuclei(jsonl(nuclei_record(**{"template-id": "x-detect"})))
    finding = res.findings[0]
    added = " ".join(str(v) for k, v in finding.items() if k not in ("name", "description"))
    assert "vulnerable" not in added.lower() and finding["status"] == "candidate-imported"


# --------------------------------------------------------------------------- #
# ffuf, gau / waybackurls, katana
# --------------------------------------------------------------------------- #
def ffuf_doc(results):
    return {
        "commandline": f"ffuf -u https://app.example.com/FUZZ -H 'Cookie: session={SESSION}'",
        "time": "2026-01-01T00:00:00Z",
        "results": results,
        "config": {"headers": {"Authorization": "Bearer " + JWT}, "url": "https://app.example.com/FUZZ"},
    }


def test_ffuf_json_report_results_and_dropped_config():
    doc = ffuf_doc([
        {"input": {"FUZZ": "admin"}, "position": 1, "status": 200, "length": 1234, "words": 56,
         "lines": 7, "content-type": "text/html", "redirectlocation": "",
         "url": "https://app.example.com/admin", "host": "app.example.com"},
        {"input": {"FUZZ": "old"}, "status": 301, "length": 0, "words": 1, "lines": 1,
         "redirectlocation": "https://app.example.com/new?sid=" + SESSION,
         "url": "https://app.example.com/old"},
        "junk",
        {"status": 200},
    ])
    for text in (json.dumps(doc), json.dumps(doc, indent=2)):
        res = parse_ffuf(text)
        assert urls(res) == ["https://app.example.com/admin", "https://app.example.com/old"]
        first = res.urls[0]
        assert (first["status"], first["content_length"], first["content_type"]) == (200, 1234, "text/html")
        assert first["extra"] == {"words": 56, "lines": 7, "input": "admin"}
        dumped = json.dumps(res.to_dict())
        assert SESSION not in dumped and JWT not in dumped and "commandline" not in dumped
        assert reasons(res) == {"not a JSON object": 1, "no url field": 1}


def test_ffuf_json_lines():
    res = parse_ffuf(jsonl(
        {"input": {"FUZZ": "a"}, "status": 200, "length": 10, "words": 2, "lines": 1,
         "url": "https://app.example.com/a"},
        {"input": {"FUZZ": "b"}, "status": 403, "length": 20, "words": 3, "lines": 1,
         "url": "https://app.example.com/b"},
    ) + "{broken\n")
    assert [(u["url"], u["status"]) for u in res.urls] == [
        ("https://app.example.com/a", 200), ("https://app.example.com/b", 403)]
    assert reasons(res) == {"malformed JSON line": 1}


def test_ffuf_csv_report():
    text = (
        "FUZZ,url,redirectlocation,position,status_code,content_length,content_words,"
        "content_lines,content_type,duration,resultfile,Ffufhash\n"
        "admin,https://app.example.com/admin,,1,200,1234,56,7,text/html,12ms,,abc1\n"
        '"a,b",https://app.example.com/a%2Cb,https://app.example.com/z,2,302,0,1,1,,3ms,,abc2\n'
        "\n"
        "short,row\n"
    )
    res = parse_ffuf(text)
    first, second = res.urls
    assert (first["url"], first["status"], first["content_length"]) == (
        "https://app.example.com/admin", 200, 1234)
    assert first["extra"] == {"words": 56, "lines": 7, "input": "admin"}
    assert second["status"] == 302 and second["extra"]["redirect"] == "https://app.example.com/z"
    assert second["extra"]["input"] == "a,b"
    assert reasons(res) == {"invalid url": 1}


def test_ffuf_csv_without_header_reads_url_columns_only():
    res = parse_ffuf("admin,https://app.example.com/admin,200\nnothing,here\n")
    assert urls(res) == ["https://app.example.com/admin"] and res.urls[0]["status"] is None
    assert any("header" in w for w in res.warnings)


def test_gau_dedup_canonicalisation_and_invalid_lines():
    text = (
        "https://app.example.com/a?x=1\n"
        "HTTPS://APP.example.com:443/a?x=1#frag\n"
        "http://app.example.com:80/b\n"
        "https://user:pw@app.example.com/c\n"
        "/relative/path\n"
        "https://app.example.com/has space\n"
        '{"url": "https://app.example.com/from-json"}\n'
    )
    res = parse_gau_waybackurls(text)
    assert urls(res) == ["https://app.example.com/a?x=1", "http://app.example.com/b",
                         "https://app.example.com/from-json"]
    assert all(u == canonical_url(u) for u in urls(res))
    assert reasons(res) == {"invalid url": 1, "unrecognised line": 2}
    # The credential-bearing URL is neither imported nor echoed in the skip list.
    assert "pw@" not in json.dumps(res.to_dict())
    assert res.skipped[0]["item"] == "https://[redacted]@app.example.com/c"


def test_gau_static_asset_filter_is_optional_and_counted():
    text = "\n".join([
        "https://app.example.com/logo.PNG",
        "https://app.example.com/css/site.css?v=3",
        "https://app.example.com/app.js",
        "https://app.example.com/report.pdf",
        "https://app.example.com/fonts/a.woff2",
        "https://app.example.com/png",
        "https://app.example.com/dir.png/",
    ])
    assert len(parse_gau_waybackurls(text).urls) == 7
    res = parse_gau_waybackurls(text, drop_static=True, tool="waybackurls")
    assert res.tool == "waybackurls"
    assert urls(res) == ["https://app.example.com/app.js", "https://app.example.com/report.pdf",
                         "https://app.example.com/png", "https://app.example.com/dir.png/"]
    assert reasons(res) == {"static asset": 3}


def test_url_secrets_are_masked_in_to_dict_but_kept_for_reimport():
    raw = f"https://app.example.com/cb?state=ok&access_token={JWT}&key={PASSWORD}"
    res = parse_gau_waybackurls(raw + "\n")
    assert res.urls[0]["url"] == canonical_url(raw)
    shown = res.to_dict()["urls"][0]["url"]
    assert JWT not in shown and PASSWORD not in shown and "state=ok" in shown
    assert res.to_dict(redact=False)["urls"][0]["url"] == canonical_url(raw)
    assert to_import_items(res) == [canonical_url(raw)]


def test_skipped_items_are_redacted_and_clipped():
    res = parse_gau_waybackurls(
        f"https://other.test/x?token={GH_TOKEN}\nftp://app.example.com/?password={PASSWORD}\n"
        + "https://app.example.com/" + "a" * 9000 + "\n",
        scope=scope())
    dumped = json.dumps(res.to_dict())
    assert GH_TOKEN not in dumped and PASSWORD not in dumped
    assert all(len(s["item"]) <= 300 for s in res.skipped)
    assert reasons(res) == {"out of scope": 1, "invalid url": 2}


def test_katana_jsonl_and_plain_lines():
    text = jsonl(
        {"timestamp": "t", "request": {"method": "post", "endpoint": "https://app.example.com/api/login",
                                       "tag": "form", "attribute": "action",
                                       "source": "https://app.example.com/?sid=" + SESSION,
                                       "headers": {"Cookie": "session=" + SESSION},
                                       "body": "password=" + PASSWORD},
         "response": {"status_code": 200, "headers": {"content_type": "application/json",
                                                      "set_cookie": "session=" + SESSION},
                      "body": STRIPE, "technologies": ["Express"], "content_length": 88}},
        {"endpoint": "https://app.example.com/flat", "method": "GET"},
        {"request": {"method": "GET"}},
    ) + "https://app.example.com/plain\n[INF] Started standard crawling\n"
    res = parse_katana(text)
    first = res.urls[0]
    assert first["url"] == "https://app.example.com/api/login" and first["status"] == 200
    assert first["tech"] == ["Express"] and first["content_type"] == "application/json"
    assert first["content_length"] == 88
    assert first["extra"]["method"] == "POST" and first["extra"]["tag"] == "form"
    assert urls(res)[1:] == ["https://app.example.com/flat", "https://app.example.com/plain"]
    dumped = json.dumps(res.to_dict())
    for secret in (SESSION, PASSWORD, STRIPE):
        assert secret not in dumped
    assert reasons(res) == {"no endpoint field": 1, "unrecognised line": 1}


# --------------------------------------------------------------------------- #
# naabu, nmap
# --------------------------------------------------------------------------- #
def test_naabu_plain_host_port_lines():
    text = (
        "app.example.com:443\napp.example.com:80\napp.example.com:443\n"
        "[2001:db8::1]:8443\n93.184.216.34:22\napp.example.com:99999\n"
        "api.example.com\n[INF] Running CONNECT scan\n"
    )
    res = parse_naabu(text)
    assert hosts(res) == ["app.example.com", "2001:db8::1", "93.184.216.34", "api.example.com"]
    assert [p["port"] for p in res.hosts[0]["extra"]["ports"]] == [80, 443]
    assert res.hosts[1]["extra"]["ports"] == [{"port": 8443, "protocol": "tcp", "state": "open"}]
    assert res.hosts[3]["extra"] == {}
    assert reasons(res) == {"invalid port": 1, "not a hostname": 1}
    assert res.urls == []


def test_naabu_jsonl_both_port_shapes():
    res = parse_naabu(jsonl(
        {"host": "app.example.com", "ip": "93.184.216.34", "port": 443, "protocol": "tcp"},
        {"host": "app.example.com", "ip": "93.184.216.34", "port": {"Port": 53, "Protocol": "udp"}},
        {"ip": "93.184.216.40", "port": "8080"},
        {"host": "app.example.com", "port": 0},
        {"port": 80},
    ))
    assert hosts(res) == ["app.example.com", "93.184.216.40"]
    assert res.hosts[0]["ips"] == ["93.184.216.34"]
    assert res.hosts[0]["extra"]["ports"] == [
        {"port": 53, "protocol": "udp", "state": "open"},
        {"port": 443, "protocol": "tcp", "state": "open"},
    ]
    assert reasons(res) == {"invalid port": 1, "no host field": 1}


def test_nmap_xml_hosts_open_ports_and_services():
    res = parse_nmap_xml(NMAP_XML)
    assert hosts(res) == ["app.example.com", "93.184.216.36"]
    app = res.hosts[0]
    assert app["ips"] == ["93.184.216.34"]
    assert app["extra"]["ptr"] == ["edge-34.cdn-provider.net"]
    assert app["extra"]["ports"] == [
        {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh",
         "product": "OpenSSH", "version": "8.9p1"},
        {"port": 443, "protocol": "tcp", "state": "open", "service": "https",
         "product": "nginx", "version": "1.18.0", "extrainfo": "Ubuntu", "tunnel": "ssl"},
    ]
    assert res.hosts[1]["extra"]["ports"] == [
        {"port": 53, "protocol": "udp", "state": "open", "service": "domain"}]
    assert reasons(res) == {"host not up": 1}
    assert res.meta["hosts_in_file"] == 3 and res.warnings == []


def test_nmap_reverse_dns_and_hint_names_are_not_imported_as_hosts():
    res = parse_nmap_xml(NMAP_XML)
    assert "edge-34.cdn-provider.net" not in hosts(res)
    assert "hint.example.com" not in hosts(res)
    assert to_import_items(res) == ["app.example.com", "93.184.216.36"]


def test_nmap_scope_filters_address_only_hosts():
    res = parse_nmap_xml(NMAP_XML, scope=scope())
    assert hosts(res) == ["app.example.com"] and res.out_of_scope == 1


@pytest.mark.parametrize("prolog", [
    '<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>',
    '<!DOCTYPE nmaprun SYSTEM "http://198.51.100.9/evil.dtd">',
    '<!DOCTYPE lolz [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]>',
    '<!doctype nmaprun PUBLIC "-//x//y" "z">',
    "<!DOCTYPE nmaprun><!DOCTYPE nmaprun>",
])
def test_nmap_xml_refuses_dtd_and_entities(prolog):
    doc = f'<?xml version="1.0"?>{prolog}<nmaprun><host><address addr="10.0.0.1" addrtype="ipv4"/></host></nmaprun>'
    with pytest.raises(ImportError_):
        parse_nmap_xml(doc)


def test_nmap_xml_entity_reference_never_expands():
    doc = ('<nmaprun><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/>'
           '<ports><port protocol="tcp" portid="80"><state state="open"/>'
           '<service name="http" product="&xxe;"/></port></ports></host></nmaprun>')
    res = parse_nmap_xml(doc)
    assert all("passwd" not in json.dumps(h) for h in res.hosts)
    assert any("not well formed" in w for w in res.warnings)


@pytest.mark.parametrize("doc", ["", "just text", "<html><body>hi</body></html>", "<nmaprun", "<<<<"])
def test_nmap_xml_rejects_non_nmap_documents(doc):
    with pytest.raises(ImportError_):
        parse_nmap_xml(doc)


def test_nmap_truncated_document_keeps_hosts_read_so_far():
    cut = NMAP_XML[: NMAP_XML.index("<host><status state=\"down\"")] + "<host><status sta"
    res = parse_nmap_xml(cut)
    assert hosts(res) == ["app.example.com"]
    assert any("not well formed" in w for w in res.warnings)


def test_nmap_service_banner_is_redacted_and_clipped():
    doc = ('<nmaprun><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/>'
           '<ports><port protocol="tcp" portid="8080"><state state="open"/>'
           f'<service name="http" product="app token={GH_TOKEN}" version="{"9" * 900}"/>'
           '</port></ports></host></nmaprun>')
    port = parse_nmap_xml(doc).hosts[0]["extra"]["ports"][0]
    assert GH_TOKEN not in json.dumps(port) and len(port["version"]) <= 120


def test_nmap_deeply_nested_xml_is_bounded():
    doc = "<nmaprun>" + "<a>" * 5000 + "</a>" * 5000 + "</nmaprun>"
    res = parse_nmap_xml(doc)
    assert res.hosts == [] and any("limit" in w for w in res.warnings)


# --------------------------------------------------------------------------- #
# Scope
# --------------------------------------------------------------------------- #
def test_scope_filters_hosts_and_counts_them():
    res = parse_subfinder("a.example.com\nb.other.test\nstaging.example.com\nexample.org\n",
                          scope=scope(exclude=["staging.example.com"]))
    assert hosts(res) == ["a.example.com"]
    assert res.out_of_scope == 3 and res.summary()["out_of_scope"] == 3
    assert sorted(s["item"] for s in res.skipped) == ["b.other.test", "example.org", "staging.example.com"]
    assert all(s["reason"] == "out of scope" for s in res.skipped)


def test_scope_filters_urls_by_host_and_port():
    res = parse_httpx(jsonl(
        {"url": "https://app.example.com/", "status_code": 200},
        {"url": "https://app.example.com:8443/", "status_code": 200},
        {"url": "https://cdn.other.test/", "status_code": 200, "a": ["203.0.113.9"]},
    ), scope=scope())
    assert urls(res) == ["https://app.example.com/"]
    assert hosts(res) == ["app.example.com"] and res.out_of_scope == 2


def test_resolved_addresses_and_cnames_never_become_hosts():
    res = parse_dnsx(jsonl({"host": "www.example.com", "a": ["203.0.113.9"],
                            "cname": ["edge.cdn-provider.net"]}), scope=scope())
    assert to_import_items(res) == ["www.example.com"]


def test_scope_object_that_raises_is_treated_as_out_of_scope():
    class Broken:
        def allows_host(self, value):
            raise RuntimeError("boom")

        def allows_url(self, value):
            raise RuntimeError("boom")

    res = parse_host_list("a.example.com\nhttps://a.example.com/\n", scope=Broken())
    assert res.hosts == [] and res.urls == [] and res.out_of_scope == 2


def test_to_import_items_round_trips_through_scope_validation():
    sc = scope()
    res = parse_httpx(jsonl(
        {"url": "https://app.example.com/login?next=%2Fhome", "status_code": 200},
        {"url": "https://api.example.com/v1", "status_code": 401},
        {"url": "https://out.other.test/", "status_code": 200},
    ), scope=sc)
    items = to_import_items(res)
    assert items == ["app.example.com", "api.example.com",
                     "https://app.example.com/login?next=%2Fhome", "https://api.example.com/v1"]
    for item in items:
        assert isinstance(item, str)
        if "://" in item:
            assert canonical_url(item) == item and sc.allows_url(item)
        else:
            assert hostname(item) == item and sc.allows_host(item)


def test_to_import_items_tolerates_a_hand_built_result():
    res = ToolImport(tool="x", hosts=[{"host": "a.example.com"}, {"host": ""}, "junk", {}],
                     urls=[{"url": "https://a.example.com/"}, {"url": None}])
    assert to_import_items(res) == ["a.example.com", "https://a.example.com/"]


# --------------------------------------------------------------------------- #
# Detection and dispatch
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("text, expected", [
    ("a.example.com\nb.example.com\n", "hostlist"),
    (jsonl({"host": "a.example.com", "input": "example.com", "source": "crtsh"}), "subfinder"),
    (jsonl({"name": "a.example.com", "domain": "example.com", "addresses": []}), "amass"),
    ("example.com (FQDN) --> node --> www.example.com (FQDN)\n", "amass"),
    (jsonl({"host": "a.example.com", "a": ["93.184.216.34"], "status_code": "NOERROR"}), "dnsx"),
    ("a.example.com [A] [93.184.216.34]\n", "dnsx"),
    (jsonl({"url": "https://a.example.com", "status_code": 200, "webserver": "nginx"}), "httpx"),
    ("https://a.example.com [200] [Title]\n", "httpx"),
    (jsonl(nuclei_record()), "nuclei"),
    ("[tech-detect:nginx] [http] [info] https://a.example.com/\n", "nuclei"),
    (json.dumps([nuclei_record()], indent=1), "nuclei"),
    (json.dumps({"commandline": "ffuf", "results": [], "config": {}}), "ffuf"),
    ("FUZZ,url,redirectlocation,position,status_code\na,https://a.example.com/a,,1,200\n", "ffuf"),
    (jsonl({"url": "https://a.example.com/a", "status": 200, "length": 3, "words": 1}), "ffuf"),
    ("https://a.example.com/a\nhttps://a.example.com/b\n", "urls"),
    (jsonl({"request": {"method": "GET", "endpoint": "https://a.example.com/"}}), "katana"),
    ("a.example.com:443\na.example.com:80\n", "naabu"),
    (jsonl({"host": "a.example.com", "ip": "93.184.216.34", "port": 443}), "naabu"),
    (NMAP_XML, "nmap"),
    ("\n\n" + GREEN + "a.example.com" + RESET + "\n", "hostlist"),
    (b"\xef\xbb\xbfa.example.com\r\nb.example.com\r\n", "hostlist"),
])
def test_detect_tool(text, expected):
    assert detect_tool(text) == expected
    assert expected in to.TOOLS


@pytest.mark.parametrize("text", [
    "", "   \n\n", "hello world\nthis is prose\n", "<html></html>", "{}", "[1, 2, 3]",
    "\x00\x01\x02", None, "{" * 5000,
])
def test_detect_tool_returns_none_when_unsure(text):
    assert detect_tool(text) is None


def test_detect_tool_uses_the_majority_of_sampled_lines():
    text = "[INF] banner\n" + "https://a.example.com/x\n" * 5 + "a.example.com\n"
    assert detect_tool(text) == "urls"


def test_import_tool_output_auto_detects_each_format():
    cases = {
        "nmap": NMAP_XML,
        "nuclei": jsonl(nuclei_record()),
        "httpx": "https://app.example.com [200] [Home]\n",
        "naabu": "app.example.com:443\n",
        "urls": "https://app.example.com/a\n",
        "hostlist": "app.example.com\n",
    }
    for tool, text in cases.items():
        res = import_tool_output(text, scope=scope())
        assert res.tool == tool, tool
        assert res.hosts or res.urls or res.findings, tool


def test_import_tool_output_explicit_tool_names_and_aliases():
    text = "https://app.example.com/a\n"
    assert import_tool_output(text, tool="waybackurls").tool == "waybackurls"
    assert import_tool_output(text, tool=" GAU ").tool == "gau"
    assert import_tool_output(NMAP_XML, tool="nmap-xml").tool == "nmap"
    assert import_tool_output("a.example.com\n", tool="assetfinder").tool == "assetfinder"
    for tool in to.TOOLS:
        if tool != "nmap":
            assert import_tool_output("", tool=tool).tool == tool


@pytest.mark.parametrize("tool", ["metasploit", "", "nmap; rm -rf /", 7, ["httpx"]])
def test_import_tool_output_rejects_unknown_tool_names(tool):
    with pytest.raises(ValueError):
        import_tool_output("a.example.com\n", tool=tool)


def test_import_tool_output_unrecognised_text_gives_empty_result_with_warning():
    res = import_tool_output("nothing to see here\n")
    assert res.tool == "unknown" and res.summary()["hosts"] == 0
    assert res.warnings and "not recognised" in res.warnings[0]


def test_import_tool_output_propagates_nmap_refusal():
    doc = '<!DOCTYPE nmaprun [<!ENTITY x "y">]><nmaprun></nmaprun>'
    with pytest.raises(ImportError_):
        import_tool_output(doc)


# --------------------------------------------------------------------------- #
# Hostile and malformed input
# --------------------------------------------------------------------------- #
ALL_PARSERS = [parse_subfinder, parse_amass, parse_assetfinder, parse_host_list, parse_dnsx,
               parse_httpx, parse_nuclei, parse_ffuf, parse_gau_waybackurls, parse_katana,
               parse_naabu]

HOSTILE = [
    "", "\n\n\n", "\x00\x00\x00", "\x1b[31m", "\x1b" * 50, "{", "}{", "[", "[{", "[{}]", "null",
    '{"host": null}', '{"url": {"a": 1}}', '{"request": []}', '{"results": "x"}',
    '{"results": [1, null, []]}', "[" * 20000, "{" * 20000, '{"a":' * 5000, "9" * 6000,
    '{"port": ' + "9" * 5000 + ', "host": "a.example.com"}', "a" * 300 + ".example.com",
    "﻿a.example.com", "a.example.com b.example.com", "ｅxample。com", "xn--.example.com",
    ",,,,", '"unterminated,csv\nrow', "[" + "]" * 100, "http://", "https://[::1", "://",
    "%00.example.com", "a.example.com:", ":443", "[]:80", "[::1", "é" * 100,
]


@pytest.mark.parametrize("parser", ALL_PARSERS, ids=lambda p: p.__name__)
def test_parsers_survive_hostile_input(parser):
    for text in HOSTILE + [t.encode() for t in HOSTILE[:10]] + [None, 12345, b"\xff\xfe\x00"]:
        res = parser(text)
        assert isinstance(res, ToolImport)
        json.dumps(res.to_dict())
        for item in to_import_items(res):
            assert (canonical_url(item) if "://" in item else hostname(item)) == item


def test_bytes_input_is_decoded_leniently():
    res = parse_subfinder(b"a.example.com\n\xff\xfe\nb.example.com\n")
    assert hosts(res) == ["a.example.com", "b.example.com"]


def test_partial_json_line_is_skipped_and_the_rest_is_kept():
    text = jsonl({"host": "a.example.com"}) + '{"host": "b.examp' + "\n" + jsonl({"host": "c.example.com"})
    res = parse_subfinder(text)
    assert hosts(res) == ["a.example.com", "c.example.com"]
    assert reasons(res) == {"malformed JSON line": 1}


def test_over_long_lines_are_skipped_without_being_scanned():
    res = parse_host_list("a.example.com\n" + "x" * (to.MAX_PLAIN_LINE_CHARS + 1) + "\nb.example.com\n")
    assert hosts(res) == ["a.example.com", "b.example.com"]
    assert reasons(res) == {"line too long": 1}
    assert len(res.skipped[0]["item"]) <= 300


def test_line_cap_stops_reading_with_a_warning(monkeypatch):
    monkeypatch.setattr(to, "MAX_LINES", 10)
    res = parse_host_list("\n".join(f"h{i}.example.com" for i in range(50)))
    assert len(res.hosts) == 10 and any("lines" in w for w in res.warnings)


def test_item_cap_is_counted_not_silent(monkeypatch):
    monkeypatch.setattr(to, "MAX_ITEMS", 3)
    res = parse_gau_waybackurls("\n".join(f"https://app.example.com/{i}" for i in range(10)))
    assert len(res.urls) == 3 and res.skip_counts["item limit reached"] == 7
    assert any("URLs" in w for w in res.warnings)


def test_size_cap_truncates_and_drops_the_partial_last_line(monkeypatch):
    monkeypatch.setattr(to, "MAX_TOOL_CHARS", 40)
    text = "a.example.com\nb.example.com\nwww.example.community\n"
    res = to._Builder("hostlist", None, text, to.MAX_TOOL_CHARS)
    assert res.text == "a.example.com\nb.example.com\n"
    assert any("truncated" in w for w in res.result.warnings)


def test_idn_hosts_follow_the_scope_module():
    res = parse_host_list("bücher.example.com\n")
    assert hosts(res) == [hostname("bücher.example.com")] == ["xn--bcher-kva.example.com"]


def test_redaction_helper_covers_common_secret_shapes():
    pem = "-----BEGIN" + " RSA PRIVATE" + " KEY-----\nMIIEow" + "Qx" * 40 + "\n-----END" + " RSA PRIVATE" + " KEY-----"
    text = "\n".join([
        "Authorization: Bearer " + JWT,
        "Cookie: session=" + SESSION + "; theme=dark",
        "api_key=" + PASSWORD,
        "aws " + AWS_ID,
        "gh " + GH_TOKEN,
        "stripe " + STRIPE,
        pem,
        "version 1.18.0 on port 443",
    ])
    out = to._scrub(text)
    for secret in (JWT, SESSION, PASSWORD, AWS_ID, GH_TOKEN, STRIPE, "Qx" * 40):
        assert secret not in out
    assert "version 1.18.0 on port 443" in out


def test_output_is_deterministic():
    text = jsonl(
        {"url": "https://b.example.com/", "status_code": 200, "tech": ["Z", "A"], "a": ["10.0.0.2", "10.0.0.1"]},
        {"url": "https://a.example.com/", "status_code": 404},
        {"url": "https://b.example.com/", "status_code": 500, "tech": ["M"]},
    )
    first, second = parse_httpx(text), parse_httpx(text)
    assert json.dumps(first.to_dict(), sort_keys=True) == json.dumps(second.to_dict(), sort_keys=True)
    assert urls(first) == ["https://b.example.com/", "https://a.example.com/"]
    assert first.urls[0]["status"] == 200 and first.urls[0]["tech"] == ["A", "M", "Z"]
    assert first.hosts[0]["ips"] == ["10.0.0.1", "10.0.0.2"]


def test_module_has_no_network_process_or_filesystem_imports():
    with open(to.__file__, encoding="utf-8") as handle:
        source = handle.read()
    for banned in ("import socket", "import subprocess", "import os", "urllib.request",
                   "import requests", "open(", "eval(", "exec(", "pickle", "ElementTree"):
        assert banned not in source, banned
    assert sorted(to.__all__) == sorted(set(to.__all__))
    assert all(hasattr(to, name) for name in to.__all__)


def test_performance_guard_on_hostile_megabyte_inputs():
    units = [
        "[",
        "a" * 60 + ".",
        "password=" * 20 + "\n",
        "https://app.example.com/" + "%41" * 30 + "?token=" + "t" * 40 + "\n",
        "{\"host\": \"" + "a." * 40 + "example.com\", \"a\": [" + "\"1.2.3.4\"," * 50 + "\"x\"]}\n",
        "9;",
        "[" + "a" * 500 + "] ",
        "<host><ports>",
        "x (FQDN) --> " * 30 + "\n",
        "a.example.com:443 [200] [" + "t" * 40 + "]\n",
    ]
    blobs = [unit * (1_000_000 // len(unit) + 1) for unit in units]
    blobs[5] = "\x1b[" + blobs[5]
    blobs[7] = "<nmaprun>" + blobs[7]
    assert all(len(blob) >= 1_000_000 for blob in blobs)
    slowest = 0.0
    for blob in blobs:
        for call in [detect_tool, parse_nmap_xml] + ALL_PARSERS:
            started = time.perf_counter()
            try:
                call(blob)
            except ImportError_:
                pass
            slowest = max(slowest, time.perf_counter() - started)
    assert slowest < 2.0, slowest
