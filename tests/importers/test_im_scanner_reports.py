"""Scanner report importers: ZAP, SARIF, Nikto, WPScan, testssl, Trivy, Semgrep, CSV."""
import copy
import json
import socket
import time
from xml.sax.saxutils import escape

import pytest

from raven.analyzers.base import Signal
from raven.importers import ImportError_, ImportedRequest, ImportResult
from raven.importers import scanner_reports as sr
from raven.importers.scanner_reports import (
    STATUS_UNVERIFIED,
    VERIFY_NOTE,
    ScannerImport,
    dedupe_issues,
    detect_report_format,
    import_generic_csv,
    import_nikto,
    import_sarif,
    import_scanner_report,
    import_semgrep_json,
    import_testssl_json,
    import_trivy_json,
    import_wpscan_json,
    import_zap_report,
    to_signals,
)
from raven.scope import Scope

# Credential-shaped test values are assembled from pieces on purpose.
API_KEY = "sk_" "live_" + "9aB8cD7eF6" * 3
BEARER = "tok-" + "Q7w8E9r0T1y2" * 3
SESSION = "s3ss10n" + "Zx9Kq4" * 4
PASSWORD = "hunter2-very-secret-pass"
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + "." + "sig" + "A1b2C3" * 5
PEM = ("-" * 5 + "BEGIN RSA PRIVATE KEY" + "-" * 5 + "\n" + "MIIEow" + "Qx7" * 30 + "\n"
       + "-" * 5 + "END RSA PRIVATE KEY" + "-" * 5)
SECRETS = (API_KEY, BEARER, SESSION, PASSWORD, JWT, "Qx7Qx7Qx7Qx7")

CANDIDATE_KEYS = {
    "title", "severity", "tool_severity", "confidence", "tool_confidence", "url",
    "location", "host", "parameter", "description", "solution", "evidence", "cwe",
    "references", "tool", "tool_rule_id", "status", "note", "instances", "extra",
}

SCOPE = Scope(["app.example.com"], [], [80, 443])


def assert_no_secret(value):
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    for secret in SECRETS:
        assert secret not in text


# --------------------------------------------------------------------------- #
# Builders
# --------------------------------------------------------------------------- #

def zap_instance(uri, method="GET", param="", attack="", evidence="", otherinfo=None):
    fields = {"uri": uri, "method": method, "param": param, "attack": attack, "evidence": evidence}
    if otherinfo is not None:
        fields["otherinfo"] = otherinfo
    return fields


def zap_alert(**overrides):
    alert = {
        "pluginid": "10020",
        "alertRef": "10020-1",
        "alert": "Missing Anti-clickjacking Header",
        "name": "Missing Anti-clickjacking Header",
        "riskcode": "2",
        "confidence": "2",
        "riskdesc": "Medium (Medium)",
        "desc": "<p>The response does not protect against framing.</p><p>Second paragraph.</p>",
        "instances": [
            zap_instance("https://app.example.com/account/123?view=full", param="x-frame-options"),
            zap_instance("https://app.example.com/account/456", param="x-frame-options"),
            zap_instance("https://other.test/", param="x-frame-options"),
        ],
        "count": "3",
        "solution": "<p>Set the X-Frame-Options header.</p>",
        "otherinfo": "",
        "reference": "<p>https://developer.mozilla.org/docs/X-Frame-Options</p>"
                     "<p>https://owasp.org/www-community/attacks/Clickjacking</p>",
        "cweid": "1021",
        "wascid": "15",
        "sourceid": "1",
    }
    alert.update(overrides)
    return alert


def zap_json(*alerts, site="https://app.example.com"):
    return {
        "@programName": "ZAP",
        "@version": "2.14.0",
        "@generated": "Thu, 1 Jan 2026 10:00:00",
        "site": [{"@name": site, "@host": "app.example.com", "@port": "443", "@ssl": "true",
                  "alerts": list(alerts or [zap_alert()])}],
    }


def zap_xml(*alerts, site="https://app.example.com", prolog='<?xml version="1.0"?>'):
    parts = [prolog, '<OWASPZAPReport version="2.14.0" generated="Thu, 1 Jan 2026 10:00:00">',
             f'<site name="{escape(site)}" host="app.example.com" port="443" ssl="true"><alerts>']
    for alert in alerts or [zap_alert()]:
        parts.append("<alertitem>")
        for key, value in alert.items():
            if key == "instances":
                parts.append("<instances>")
                for instance in value:
                    parts.append("<instance>" + "".join(
                        f"<{name}>{escape(text)}</{name}>" for name, text in instance.items())
                        + "</instance>")
                parts.append("</instances>")
            else:
                parts.append(f"<{key}>{escape(value)}</{key}>")
        parts.append("</alertitem>")
    parts.append("</alerts></site></OWASPZAPReport>")
    return "\n".join(parts)


def sarif_doc(results=None, rules=None, driver="Semgrep OSS", extensions=None, version="2.1.0"):
    if rules is None:
        rules = [{
            "id": "python.flask.security.injection.tainted-sql-string",
            "name": "tainted-sql-string",
            "shortDescription": {"text": "Tainted SQL string"},
            "fullDescription": {"text": "User input flows into a manually built SQL string."},
            "helpUri": "https://semgrep.dev/r/python.flask.security.injection.tainted-sql-string",
            "defaultConfiguration": {"level": "error"},
            "properties": {"precision": "high", "security-severity": "8.8",
                           "tags": ["CWE-89: SQL Injection", "security", "OWASP-A03"]},
        }]
    if results is None:
        results = [sarif_result()]
    tool = {"driver": {"name": driver, "semanticVersion": "1.50.0", "rules": rules}}
    if extensions is not None:
        tool["extensions"] = extensions
    return {"version": version,
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": tool, "results": results}]}


def sarif_result(**overrides):
    result = {
        "ruleId": "python.flask.security.injection.tainted-sql-string",
        "ruleIndex": 0,
        "level": "error",
        "message": {"text": "Detected user input used to build a SQL string."},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "app/views/users.py", "uriBaseId": "%SRCROOT%"},
            "region": {"startLine": 42, "startColumn": 9, "endLine": 42, "endColumn": 60,
                       "snippet": {"text": "cur.execute('SELECT * FROM u WHERE id=' + uid)"}},
        }}],
        "partialFingerprints": {"primaryLocationLineHash": "39fa2ee980eb94b0:1"},
    }
    result.update(overrides)
    return result


NIKTO_JSON = [{
    "host": "app.example.com", "ip": "203.0.113.10", "port": "443", "banner": "nginx",
    "vulnerabilities": [
        {"id": "999957", "references": "https://developer.mozilla.org/docs/X-Frame-Options",
         "method": "GET", "url": "/", "msg": "The anti-clickjacking X-Frame-Options header is not present."},
        {"id": "999986", "OSVDB": "3092", "method": "GET", "url": "/admin/",
         "msg": "/admin/: This might be interesting."},
    ],
}]

NIKTO_XML = """<?xml version="1.0" ?>
<!DOCTYPE niktoscan SYSTEM "docs/nikto.dtd">
<niktoscan hoststest="0" options="-h app.example.com -Format xml" version="2.1.6" nxmlversion="1.2">
<scandetails targetip="203.0.113.10" targethostname="app.example.com" targetport="443" targetbanner="nginx" sitename="https://app.example.com:443/" siteip="https://203.0.113.10:443/" errors="0" checks="6544">
<item id="999957" osvdbid="0" osvdblink="" method="GET">
<description><![CDATA[The anti-clickjacking X-Frame-Options header is not present.]]></description>
<uri><![CDATA[/]]></uri>
<namelink><![CDATA[https://app.example.com:443/]]></namelink>
<iplink><![CDATA[https://203.0.113.10:443/]]></iplink>
</item>
<item id="999986" osvdbid="3092" osvdblink="" method="GET">
<description><![CDATA[/admin/: page quotes <!DOCTYPE html> and <b>markup</b>.]]></description>
<uri><![CDATA[/admin/]]></uri>
<namelink><![CDATA[https://app.example.com:443/admin/]]></namelink>
</item>
<statistics elapsed="12" itemsfound="2" itemstested="6544" />
</scandetails>
</niktoscan>
"""

WPSCAN = {
    "banner": {"version": "3.8.25"},
    "target_url": "https://app.example.com/",
    "effective_url": "https://app.example.com/",
    "interesting_findings": [
        {"url": "https://app.example.com/", "to_s": "Headers", "type": "headers",
         "found_by": "Headers (Passive Detection)", "confidence": 100,
         "references": {}, "interesting_entries": ["Server: Apache/2.4.41", "X-Powered-By: PHP/7.4"]},
        {"url": "https://app.example.com/xmlrpc.php", "to_s": "XML-RPC seems to be enabled: https://app.example.com/xmlrpc.php",
         "type": "xmlrpc", "found_by": "Direct Access (Aggressive Detection)", "confidence": 100,
         "references": {"url": ["http://codex.wordpress.org/XML-RPC_Pingback_API"]},
         "interesting_entries": []},
    ],
    "version": {
        "number": "5.2", "release_date": "2019-05-07", "status": "insecure",
        "found_by": "Rss Generator (Passive Detection)", "confidence": 100,
        "vulnerabilities": [{
            "title": "WordPress <= 5.2.3 - Stored XSS in Customizer", "fixed_in": "5.2.4",
            "references": {"cve": ["2019-17674"], "url": ["https://wordpress.org/news/2019/10/"],
                           "wpvulndb": ["9908"]},
        }],
    },
    "main_theme": {"slug": "twentynineteen", "location": "https://app.example.com/wp-content/themes/twentynineteen/",
                   "version": {"number": "1.4", "confidence": 80}, "vulnerabilities": []},
    "plugins": {
        "contact-form-7": {
            "slug": "contact-form-7",
            "location": "https://app.example.com/wp-content/plugins/contact-form-7/",
            "latest_version": "5.8", "outdated": True,
            "version": {"number": "5.3.1", "confidence": 100},
            "vulnerabilities": [{
                "title": "Contact Form 7 < 5.3.2 - Unrestricted File Upload", "fixed_in": "5.3.2",
                "references": {"cve": ["2020-35489"], "url": ["https://example.org/advisory"]},
            }],
        },
        "mystery-plugin": {
            "slug": "mystery-plugin",
            "location": "https://app.example.com/wp-content/plugins/mystery-plugin/",
            "version": None,
            "vulnerabilities": [{"title": "Mystery Plugin < 2.0 - SQL Injection", "fixed_in": "2.0",
                                 "references": {}}],
        },
    },
    "users": {"admin": {"id": 1, "found_by": "Rss Generator", "confidence": 100}},
}

TESTSSL_FLAT = [
    {"id": "service", "ip": "app.example.com/203.0.113.10", "port": "443", "severity": "INFO", "finding": "HTTP"},
    {"id": "TLS1", "ip": "app.example.com/203.0.113.10", "port": "443", "severity": "LOW", "finding": "offered (deprecated)"},
    {"id": "heartbleed", "ip": "app.example.com/203.0.113.10", "port": "443", "severity": "OK",
     "cve": "CVE-2014-0160", "cwe": "CWE-119", "finding": "not vulnerable, no heartbeat extension"},
    {"id": "BEAST", "ip": "app.example.com/203.0.113.10", "port": "443", "severity": "MEDIUM",
     "cve": "CVE-2011-3389", "cwe": "CWE-20", "finding": "VULNERABLE -- but also supports higher protocols"},
    {"id": "SWEET32", "ip": "mail.other.test/198.51.100.7", "port": "465", "severity": "CRITICAL",
     "cve": "CVE-2016-2183 CVE-2016-6329", "cwe": "CWE-327", "finding": "uses 64 bit block ciphers"},
    {"id": "scanProblem", "ip": "app.example.com/203.0.113.10", "port": "443", "severity": "WARN",
     "finding": "Scan interrupted"},
]

TESTSSL_PRETTY = {
    "Invocation": "testssl.sh --jsonfile-pretty out.json app.example.com",
    "version": "3.0.8",
    "scanResult": [{
        "targetHost": "app.example.com", "ip": "203.0.113.10", "port": "443", "service": "HTTP",
        "pretest": [{"id": "pre_128cipher", "severity": "INFO", "finding": "No 128 cipher limit bug"}],
        "protocols": [{"id": "SSLv3", "severity": "HIGH", "finding": "offered"}],
        "vulnerabilities": [
            {"id": "POODLE_SSL", "severity": "HIGH", "cve": "CVE-2014-3566", "cwe": "CWE-310",
             "finding": "VULNERABLE, uses SSLv3+CBC"},
            {"id": "ROBOT", "severity": "OK", "finding": "not vulnerable"},
        ],
    }],
    "scanTime": 60,
}

TRIVY = {
    "SchemaVersion": 2, "ArtifactName": "registry.example.com/app:1.0", "ArtifactType": "container_image",
    "Results": [
        {"Target": "registry.example.com/app:1.0 (alpine 3.10.2)", "Class": "os-pkgs", "Type": "alpine",
         "Vulnerabilities": [{
             "VulnerabilityID": "CVE-2019-14697", "PkgName": "musl", "InstalledVersion": "1.1.22-r3",
             "FixedVersion": "1.1.22-r4", "Status": "fixed", "Severity": "CRITICAL",
             "Title": "musl libc x87 floating-point stack adjustment imbalance",
             "Description": "musl libc through 1.1.23 has an x87 floating-point stack adjustment imbalance.",
             "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2019-14697",
             "References": ["https://www.openwall.com/lists/musl/2019/08/06/1"],
             "CweIDs": ["CWE-787"]}]},
        {"Target": "Dockerfile", "Class": "config", "Type": "dockerfile",
         "Misconfigurations": [
             {"Type": "Dockerfile Security Check", "ID": "DS002", "AVDID": "AVD-DS-0002",
              "Title": "Image user should not be 'root'", "Description": "Running as root is risky.",
              "Message": "Specify at least 1 USER command in Dockerfile",
              "Resolution": "Add 'USER <non root user name>' line to the Dockerfile",
              "Severity": "HIGH", "PrimaryURL": "https://avd.aquasec.com/misconfig/ds002",
              "Status": "FAIL", "CauseMetadata": {"StartLine": 3, "EndLine": 3}},
             {"ID": "DS005", "Title": "ADD instead of COPY", "Severity": "LOW", "Status": "PASS"}]},
        {"Target": "config/settings.py", "Class": "secret",
         "Secrets": [{"RuleID": "stripe-secret-token", "Category": "Stripe", "Severity": "CRITICAL",
                      "Title": "Stripe Secret Key", "StartLine": 5, "EndLine": 5,
                      "Match": "STRIPE_KEY = '" + API_KEY + "'"}]},
    ],
}

SEMGREP = {
    "version": "1.50.0",
    "results": [
        {"check_id": "python.lang.security.audit.subprocess-shell-true", "path": "app/run.py",
         "start": {"line": 10, "col": 5, "offset": 200}, "end": {"line": 10, "col": 40, "offset": 235},
         "extra": {"message": "Found 'subprocess' call with shell=True.", "severity": "ERROR",
                   "lines": "    subprocess.call(cmd, shell=True)",
                   "fingerprint": "abc123", "is_ignored": False,
                   "metadata": {"cwe": ["CWE-78: OS Command Injection"], "confidence": "HIGH",
                                "category": "security",
                                "references": ["https://docs.python.org/3/library/subprocess.html"],
                                "source": "https://semgrep.dev/r/python.lang.security.audit.subprocess-shell-true"}}},
        {"check_id": "generic.secrets.detected-password", "path": "conf/app.ini",
         "start": {"line": 3, "col": 1}, "end": {"line": 3, "col": 30},
         "extra": {"message": "Hard-coded credential.", "severity": "WARNING",
                   "lines": "password = " + PASSWORD, "is_ignored": True,
                   "metadata": {"cwe": "CWE-798: Use of Hard-coded Credentials", "confidence": "LOW"}}},
        {"check_id": "js.audit.note", "path": "web/a.js", "start": {"line": 1, "col": 1},
         "extra": {"message": "Informational.", "severity": "INFO", "lines": "requires login",
                   "metadata": {}}},
    ],
    "errors": [{"code": 3, "level": "warn", "message": "Syntax error", "type": "Syntax error"}],
    "paths": {"scanned": ["app/run.py"]},
}

CSV_TEXT = (
    "Title,Severity,URL,Description,CWE,Evidence,Owner,Notes\n"
    "Reflected input in search,High,https://app.example.com/search?q=1,Input is echoed,CWE-79,<b>q</b> echoed,alice,retest\n"
    "Missing HSTS,Low,https://app.example.com/,No Strict-Transport-Security,319,,bob,\n"
    "Verbose error,Informational,https://other.test/err,Stack trace shown,209,trace,carol,third party\n"
)


def all_imports():
    """One populated import per format, for cross-cutting assertions."""
    return {
        "zap-xml": import_zap_report(zap_xml()),
        "zap-json": import_zap_report(zap_json()),
        "sarif": import_sarif(sarif_doc()),
        "nikto-json": import_nikto(NIKTO_JSON),
        "nikto-xml": import_nikto(NIKTO_XML),
        "wpscan": import_wpscan_json(WPSCAN),
        "testssl": import_testssl_json(TESTSSL_FLAT),
        "trivy": import_trivy_json(TRIVY),
        "semgrep": import_semgrep_json(SEMGREP),
        "csv": import_generic_csv(CSV_TEXT),
    }


# --------------------------------------------------------------------------- #
# Shared contract
# --------------------------------------------------------------------------- #

def test_every_candidate_has_the_same_keys_status_and_note():
    for name, result in all_imports().items():
        assert isinstance(result, ScannerImport), name
        assert result.issues, name
        for issue in result.issues:
            assert set(issue) == CANDIDATE_KEYS, name
            assert issue["status"] == STATUS_UNVERIFIED == "unverified"
            assert issue["note"] == VERIFY_NOTE
            assert issue["severity"] in ("info", "low", "medium", "high")
            assert 0.0 <= issue["confidence"] <= 1.0
            assert issue["instances"] == 1
            assert "reported" in issue["title"]
            assert "vulnerable to" not in issue["title"].lower()


def test_to_dict_is_json_serialisable_and_deterministic():
    first = {name: result.to_dict() for name, result in all_imports().items()}
    second = {name: result.to_dict() for name, result in all_imports().items()}
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    for data in first.values():
        assert data["note"] == VERIFY_NOTE
        assert set(data["counts"]) == {"high", "medium", "low", "info"}
        assert sum(data["counts"].values()) == len(data["issues"])


def test_to_dict_returns_copies():
    result = import_zap_report(zap_json())
    data = result.to_dict()
    data["issues"][0]["extra"]["method"] = "changed"
    data["issues"][0]["cwe"].append("CWE-0")
    assert result.issues[0]["extra"]["method"] == "GET"
    assert result.issues[0]["cwe"] == ["CWE-1021"]


def test_to_dict_meta_values_are_copies():
    result = import_sarif(sarif_doc())
    data = result.to_dict()
    data["meta"]["drivers"].append("changed")
    assert result.meta["drivers"] == ["Semgrep OSS"]
    flat = import_testssl_json(TESTSSL_FLAT)
    flat.to_dict()["meta"]["not_imported"]["OK"] = 99
    assert flat.meta["not_imported"] == {"INFO": 1, "OK": 1}


def test_importers_do_not_touch_the_network(monkeypatch):
    def refuse(*_args, **_kwargs):
        raise AssertionError("network use is not allowed")
    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    results = all_imports()
    assert all(result.issues for result in results.values())


# --------------------------------------------------------------------------- #
# OWASP ZAP
# --------------------------------------------------------------------------- #

def test_zap_xml_maps_the_alert_fields():
    result = import_zap_report(zap_xml())
    assert result.tool == "zap" and result.format == "zap-xml"
    assert len(result.issues) == 3
    issue = result.issues[0]
    assert issue["title"] == "ZAP reported: Missing Anti-clickjacking Header"
    assert issue["severity"] == "medium" and issue["tool_severity"] == "Medium"
    assert issue["confidence"] == 0.5 and issue["tool_confidence"] == "medium"
    assert issue["url"] == "https://app.example.com/account/123?view=full"
    assert issue["host"] == "app.example.com"
    assert issue["parameter"] == "x-frame-options"
    assert issue["tool"] == "zap" and issue["tool_rule_id"] == "10020"
    assert issue["cwe"] == ["CWE-1021"]
    assert issue["references"] == [
        "https://developer.mozilla.org/docs/X-Frame-Options",
        "https://owasp.org/www-community/attacks/Clickjacking",
    ]
    assert issue["extra"] == {"method": "GET", "alert_ref": "10020-1", "wasc_id": 15}
    assert result.meta["zap_version"] == "2.14.0"
    assert result.meta["alerts"] == 1 and result.meta["instances"] == 3
    assert result.counts == {"high": 0, "medium": 3, "low": 0, "info": 0}


def test_zap_json_gives_the_same_candidates_as_xml():
    from_xml = import_zap_report(zap_xml())
    from_json = import_zap_report(json.dumps(zap_json()))
    from_obj = import_zap_report(zap_json())
    assert from_json.format == "zap-json"
    assert from_xml.issues == from_json.issues == from_obj.issues
    assert [r.url for r in from_xml.requests] == [r.url for r in from_json.requests]


def test_zap_scope_drops_and_counts_out_of_scope_instances():
    result = import_zap_report(zap_xml(), scope=SCOPE)
    assert [issue["host"] for issue in result.issues] == ["app.example.com"] * 2
    assert result.skip_counts == {"out of scope": 1}
    assert result.skipped_total == 1
    assert result.skipped[0]["reason"] == "out of scope"
    assert "other.test" in result.skipped[0]["item"]
    assert all("other.test" not in request.url for request in result.requests)


def test_zap_requests_use_the_shared_import_result_shape():
    result = import_zap_report(zap_xml())
    assert all(isinstance(request, ImportedRequest) for request in result.requests)
    assert [(r.method, r.url) for r in result.requests] == [
        ("GET", "https://app.example.com/account/123?view=full"),
        ("GET", "https://app.example.com/account/456"),
        ("GET", "https://other.test/"),
    ]
    assert result.requests[0].source == "zap"
    assert result.requests[0].tags == ("scanner:zap", "rule:10020")
    shared = result.as_import_result()
    assert isinstance(shared, ImportResult)
    assert shared.source == "zap" and shared.summary()["imported"] == 3


def test_zap_repeated_method_and_url_yield_one_request():
    alert = zap_alert(instances=[
        zap_instance("https://app.example.com/a", param="one"),
        zap_instance("https://app.example.com/a", param="two"),
    ])
    result = import_zap_report(zap_json(alert))
    assert len(result.issues) == 2 and len(result.requests) == 1


def test_zap_html_fields_are_reduced_to_text():
    alert = zap_alert(
        desc="<p>First &amp; foremost.</p><script>steal(document.cookie)</script>"
             "<ul><li>one</li><li>two</li></ul><style>p{color:red}</style><!-- hidden -->"
             "<img src=x onerror=alert(1)>tail",
        solution="<p>Fix <b>it</b>.</p>",
    )
    for result in (import_zap_report(zap_json(alert)), import_zap_report(zap_xml(alert))):
        issue = result.issues[0]
        assert issue["description"] == "First & foremost.\n\n- one\n- two\n\ntail"
        assert issue["solution"] == "Fix it."
        for field in ("description", "solution"):
            assert "<" not in issue[field] and "steal" not in issue[field]
            assert "hidden" not in issue[field] and "onerror" not in issue[field]


@pytest.mark.parametrize("markup, expected", [
    ("<p>one</p><p>two</p>", "one\n\ntwo"),
    ("<p>para</p>tail", "para\n\ntail"),
    ("lead<ul><li>a</li><li>b</li></ul>", "lead\n\n- a\n- b"),
    ("line one<br>line two<br/>line three", "line one\nline two\nline three"),
    ("<div>a</div><div>b</div>", "a\nb"),
    ("x<div>a</div>y<div><div>z</div></div>", "x\na\ny\nz"),
    ("one<br><br>two<hr>three", "one\n\ntwo\nthree"),
    ("<ul><li>a</li><li>b<ul><li>c</li></ul></li></ul>", "- a\n- b\n\n- c"),
    ("<h2>Title</h2>body", "Title\n\nbody"),
    ("<table><tr><td>a</td><td>b</td></tr><tr><td>c</td></tr></table>end", "a b\nc\n\nend"),
    ("a <b>bold</b> and <a href='https://x.example.org/'>link</a>", "a bold and link"),
    ("1 < 2 and 3 > 2", "1 < 2 and 3 > 2"),
    ("<script>never closed", ""),
])
def test_zap_html_block_and_inline_elements(markup, expected):
    issue = import_zap_report(zap_json(zap_alert(desc=markup))).issues[0]
    assert issue["description"] == expected


@pytest.mark.parametrize("name", [
    "<script>alert(1)</script>",
    "&lt;script&gt;alert(1)&lt;/script&gt;",
    "<img src=x onerror=alert(1)>",
    "\"><svg/onload=alert(1)>",
    "&#60;script&#62;alert(1)&#60;/script&#62;",
])
def test_markup_never_survives_into_titles(name):
    results = [
        import_zap_report(zap_json(zap_alert(alert=name, name=name, pluginid="<b>9</b>"))),
        import_sarif(sarif_doc(rules=[{"id": "r1", "shortDescription": {"text": name}}],
                               results=[sarif_result(ruleId="r1")], driver=name)),
        import_generic_csv("title,severity\n" + json.dumps(name) .replace('\\"', '""') + ",low\n"),
        import_semgrep_json({"results": [{"check_id": name, "path": "a.py",
                                          "start": {"line": 1}, "extra": {}}]}),
    ]
    for result in results:
        for issue in result.issues:
            assert "<" not in issue["title"] and ">" not in issue["title"]
            assert "<" not in issue["tool_rule_id"] and ">" not in issue["tool_rule_id"]
        for signal in to_signals(result.issues):
            assert "<" not in signal.title and ">" not in signal.title
            assert "<" not in signal.kind


def test_fallback_names_carry_no_markup_into_titles():
    unnamed = zap_alert(alert="", name="", pluginid="<b>9</b>")
    results = [
        import_zap_report(zap_json(unnamed)),
        import_wpscan_json({"target_url": "https://app.example.com/",
                            "interesting_findings": [{"type": "<script>x</script>", "to_s": ""}]}),
        import_generic_csv("title,id,severity\n,<i>R-1</i>,low\n"),
    ]
    for result in results:
        assert len(result.issues) >= 1
        for issue in result.issues:
            assert "<" not in issue["title"] and ">" not in issue["title"]
            assert "<" not in issue["tool_rule_id"] and ">" not in issue["tool_rule_id"]
    assert results[0].issues[0]["title"] == "ZAP reported: alert \u2039b\u203a9\u2039/b\u203a"


def test_zap_evidence_and_text_are_redacted():
    alert = zap_alert(
        desc="<p>Token " + API_KEY + " seen; password=" + PASSWORD + "</p>",
        instances=[zap_instance(
            "https://app.example.com/login?session_token=" + SESSION,
            param="q", attack="Authorization: Bearer " + BEARER,
            evidence="Set-Cookie: sid=" + SESSION + "; HttpOnly",
            otherinfo="jwt seen " + JWT)],
    )
    for report in (zap_json(alert), zap_xml(alert)):
        result = import_zap_report(report)
        data = result.to_dict()
        assert_no_secret(data)
        assert "redacted" in data["issues"][0]["evidence"]
        assert "redacted" in data["issues"][0]["url"]
        # The request object keeps the exact URL for the researcher; its dict does not.
        assert SESSION in result.requests[0].url
        assert SESSION not in data["requests"][0]["url"]


def test_zap_evidence_is_clipped():
    alert = zap_alert(instances=[zap_instance("https://app.example.com/", evidence="A b " * 5000)])
    issue = import_zap_report(zap_json(alert)).issues[0]
    assert len(issue["evidence"]) <= sr.MAX_EVIDENCE_CHARS
    assert issue["evidence"].endswith("…")
    assert len(issue["description"]) <= sr.MAX_DESCRIPTION_CHARS


def test_zap_old_style_alert_without_instances():
    alert = zap_alert(uri="https://app.example.com/old", method="post", param="id",
                      evidence="x=1")
    del alert["instances"]
    result = import_zap_report(zap_xml(alert))
    assert len(result.issues) == 1
    assert result.issues[0]["url"] == "https://app.example.com/old"
    assert result.issues[0]["extra"]["method"] == "POST"
    assert result.requests[0].method == "POST"


def test_zap_alert_without_any_uri_uses_the_site():
    alert = zap_alert()
    del alert["instances"]
    result = import_zap_report(zap_json(alert))
    assert result.issues[0]["url"] == "https://app.example.com/"
    assert result.requests == []


@pytest.mark.parametrize("riskcode, riskdesc, expected", [
    ("0", "Informational (Low)", "info"),
    ("1", "Low (Medium)", "low"),
    ("3", "High (High)", "high"),
    ("", "High (Medium)", "high"),
    ("", "Informational (High)", "info"),
    ("9", "", "info"),
])
def test_zap_risk_mapping(riskcode, riskdesc, expected):
    alert = zap_alert(riskcode=riskcode, riskdesc=riskdesc)
    assert import_zap_report(zap_json(alert)).issues[0]["severity"] == expected


@pytest.mark.parametrize("code, score, label", [
    ("0", 0.05, "false positive"), ("1", 0.3, "low"), ("3", 0.7, "high"), ("4", 0.9, "confirmed"),
])
def test_zap_confidence_mapping(code, score, label):
    issue = import_zap_report(zap_json(zap_alert(confidence=code))).issues[0]
    assert issue["confidence"] == score and issue["tool_confidence"] == label


def test_zap_unusable_uri_is_skipped_with_a_reason():
    alert = zap_alert(instances=[zap_instance("javascript:alert(1)"),
                                 zap_instance("https://app.example.com/ok"),
                                 "not an object"])
    result = import_zap_report(zap_json(alert))
    assert [issue["url"] for issue in result.issues] == ["https://app.example.com/ok"]
    assert result.skip_counts == {"no usable URL": 1, "instance is not an object": 1}


def test_zap_cwe_placeholders_are_dropped():
    for value in ("-1", "0", "", "abc"):
        assert import_zap_report(zap_json(zap_alert(cweid=value))).issues[0]["cwe"] == []


def test_zap_bytes_with_bom_and_declared_latin1():
    plain = zap_xml()
    assert len(import_zap_report(b"\xef\xbb\xbf" + plain.encode("utf-8")).issues) == 3
    assert len(import_zap_report(plain.encode("utf-16")).issues) == 3
    latin = zap_xml(zap_alert(alert="Café header"),
                    prolog='<?xml version="1.0" encoding="ISO-8859-1"?>').encode("latin-1")
    assert import_zap_report(latin).issues[0]["title"] == "ZAP reported: Café header"
    with pytest.raises(ImportError_, match="unsupported XML encoding"):
        import_zap_report(b'<?xml version="1.0" encoding="EBCDIC-CP-US"?><OWASPZAPReport/>')


def test_zap_xml_alert_outside_a_site_does_not_inherit_the_previous_site():
    report = (
        '<OWASPZAPReport version="2.14.0">'
        '<site name="https://app.example.com"><alerts>'
        '<alertitem><alert>inside</alert><riskcode>1</riskcode></alertitem>'
        '</alerts></site>'
        '<alertitem><alert>outside</alert><riskcode>1</riskcode></alertitem>'
        '</OWASPZAPReport>'
    )
    result = import_zap_report(report)
    assert [(issue["title"], issue["url"]) for issue in result.issues] == [
        ("ZAP reported: inside", "https://app.example.com/"), ("ZAP reported: outside", "")]
    scoped = import_zap_report(report, scope=SCOPE)
    assert [issue["title"] for issue in scoped.issues] == ["ZAP reported: inside"]
    assert scoped.skip_counts == {"no URL or host to check against the scope": 1}


def test_xml_root_attributes_are_redacted():
    zap = zap_xml().replace('version="2.14.0"', f'version="{API_KEY}"').replace(
        'generated="Thu, 1 Jan 2026 10:00:00"', f'generated="token={SESSION}"')
    nikto = NIKTO_XML.replace('version="2.1.6"', f'version="{API_KEY}"').replace(
        'targetbanner="nginx"', f'targetbanner="Cookie: sid={SESSION}"')
    for result in (import_zap_report(zap), import_nikto(nikto)):
        assert result.issues
        assert_no_secret(result.to_dict())
        assert "redacted" in json.dumps(result.meta, ensure_ascii=False)


# --------------------------------------------------------------------------- #
# XML safety
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("prolog", [
    '<!DOCTYPE OWASPZAPReport [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]>',
    '<!DOCTYPE OWASPZAPReport [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>',
    '<!DOCTYPE OWASPZAPReport SYSTEM "http://attacker.test/evil.dtd">',
    '<!DOCTYPE OWASPZAPReport>',
    '<!doctype OWASPZAPReport>',
])
def test_xml_with_a_doctype_or_entities_is_refused(prolog):
    with pytest.raises(ImportError_):
        import_zap_report(zap_xml(prolog=prolog))
    with pytest.raises(ImportError_):
        import_scanner_report(zap_xml(prolog=prolog))


def test_entity_references_are_never_expanded():
    report = zap_xml(zap_alert(alert="PLACEHOLDER")).replace("PLACEHOLDER", "&xxe;")
    with pytest.raises(ImportError_, match="malformed XML"):
        import_zap_report(report)


def test_nikto_doctype_with_internal_subset_is_refused():
    hostile = NIKTO_XML.replace(
        '<!DOCTYPE niktoscan SYSTEM "docs/nikto.dtd">',
        '<!DOCTYPE niktoscan SYSTEM "docs/nikto.dtd" [<!ENTITY x "y">]>')
    with pytest.raises(ImportError_, match="DOCTYPE"):
        import_nikto(hostile)
    with pytest.raises(ImportError_, match="DOCTYPE"):
        import_nikto(NIKTO_XML.replace("DOCTYPE niktoscan", "DOCTYPE other"))


def test_xml_nested_too_deep_is_refused():
    deep = "<OWASPZAPReport>" + "<a>" * 5000 + "</a>" * 5000 + "</OWASPZAPReport>"
    with pytest.raises(ImportError_, match="nested deeper"):
        import_zap_report(deep)


@pytest.mark.parametrize("text, message", [
    ("<OWASPZAPReport><site>", "malformed XML"),
    ("<items><item/></items>", "unexpected root element"),
    ("<", "malformed XML"),
    ("   ", "empty"),
    ("", "empty"),
])
def test_malformed_xml_raises_a_clean_error(text, message):
    with pytest.raises(ImportError_, match=message):
        import_zap_report(text)


def test_oversized_record_is_refused(monkeypatch):
    monkeypatch.setattr(sr, "MAX_RECORD_ELEMENTS", 50)
    alert = zap_alert(instances=[zap_instance(f"https://app.example.com/{i}") for i in range(40)])
    with pytest.raises(ImportError_, match="more than 50 elements"):
        import_zap_report(zap_xml(alert))


# --------------------------------------------------------------------------- #
# SARIF
# --------------------------------------------------------------------------- #

def test_sarif_maps_rule_result_and_location():
    result = import_sarif(json.dumps(sarif_doc()))
    assert result.tool == "sarif" and len(result.issues) == 1
    issue = result.issues[0]
    assert issue["title"] == "Semgrep OSS reported: Tainted SQL string"
    assert issue["tool_rule_id"] == "python.flask.security.injection.tainted-sql-string"
    assert issue["severity"] == "high"
    assert issue["tool_severity"] == "error (security-severity 8.8)"
    assert issue["confidence"] == 0.7 and issue["tool_confidence"] == "high"
    assert issue["url"] == "" and issue["location"] == "app/views/users.py:42:9"
    assert issue["evidence"] == "cur.execute('SELECT * FROM u WHERE id=' + uid)"
    assert issue["cwe"] == ["CWE-89"]
    assert issue["description"].startswith("Detected user input used to build a SQL string.")
    assert "manually built SQL string" in issue["description"]
    assert issue["references"] == [
        "https://semgrep.dev/r/python.flask.security.injection.tainted-sql-string"]
    assert issue["extra"]["driver"] == "Semgrep OSS"
    assert issue["extra"]["fingerprints"] == {"primaryLocationLineHash": "39fa2ee980eb94b0:1"}
    assert result.meta["drivers"] == ["Semgrep OSS"] and result.meta["results"] == 1
    assert result.requests == []


@pytest.mark.parametrize("score, level, expected", [
    ("9.8", "warning", "high"),
    ("7.0", "note", "high"),
    ("6.9", "error", "medium"),
    (4, "error", "medium"),
    ("2.1", "error", "low"),
    ("0.0", "error", "info"),
    (None, "error", "high"),
    (None, "warning", "medium"),
    (None, "note", "low"),
    (None, "none", "info"),
    ("NaN", "note", "low"),
    ("99", "warning", "medium"),
    (True, "warning", "medium"),
])
def test_sarif_severity_from_security_severity_then_level(score, level, expected):
    properties = {} if score is None else {"security-severity": score}
    rules = [{"id": "r1", "properties": properties}]
    doc = sarif_doc(rules=rules, results=[sarif_result(ruleId="r1", level=level)])
    assert import_sarif(doc).issues[0]["severity"] == expected


def test_sarif_level_defaults_come_from_the_rule_then_warning():
    rules = [{"id": "r1", "defaultConfiguration": {"level": "note"}}, {"id": "r2"}]
    results = [sarif_result(ruleId="r1", ruleIndex=0), sarif_result(ruleId="r2", ruleIndex=1),
               sarif_result(ruleId="r2", ruleIndex=1, kind="informational")]
    for result in results:
        del result["level"]
    issues = import_sarif(sarif_doc(rules=rules, results=results)).issues
    assert [issue["severity"] for issue in issues] == ["low", "medium", "info"]
    assert issues[2]["extra"]["kind"] == "informational"


def test_sarif_cwe_from_codeql_tags_properties_and_taxonomies():
    rules = [{
        "id": "js/xss", "name": "js/xss",
        "properties": {"tags": ["security", "external/cwe/cwe-079", "external/cwe/cwe-116"],
                       "cwe": "CWE-80"},
        "relationships": [{"target": {"id": "327", "toolComponent": {"name": "CWE"}}},
                          {"target": {"id": "1234", "toolComponent": {"name": "OWASP"}}}],
    }]
    result = sarif_result(ruleId="js/xss", properties={"tags": ["cwe-20"]},
                          taxa=[{"id": "CWE-22", "toolComponent": {"name": "CWE"}}])
    issue = import_sarif(sarif_doc(rules=rules, results=[result], driver="CodeQL")).issues[0]
    assert issue["cwe"] == ["CWE-20", "CWE-22", "CWE-79", "CWE-80", "CWE-116", "CWE-327"]
    assert issue["title"] == "CodeQL reported: js/xss"


def test_sarif_message_placeholders_and_message_strings():
    rules = [{"id": "r1", "messageStrings": {"default": {"text": "Value {0} reaches {1} ({9})."}}}]
    results = [
        sarif_result(ruleId="r1", message={"id": "default", "arguments": ["uid", "the query"]}),
        sarif_result(ruleId="r1", message={"text": "{0.__class__} and {name}", "arguments": ["x"]}),
    ]
    issues = import_sarif(sarif_doc(rules=rules, results=results)).issues
    assert issues[0]["description"] == "Value uid reaches the query ({9})."
    assert issues[1]["description"] == "{0.__class__} and {name}"


def test_sarif_rule_lookup_by_id_index_mismatch_and_extension():
    rules = [{"id": "a", "shortDescription": {"text": "Rule A"}},
             {"id": "b", "shortDescription": {"text": "Rule B"}}]
    extensions = [{"name": "pack", "rules": [{"id": "ext", "shortDescription": {"text": "Ext"}}]}]
    results = [
        sarif_result(ruleId="b", ruleIndex=0),
        sarif_result(ruleId="a", ruleIndex=500),
        {"rule": {"id": "ext", "index": 0, "toolComponent": {"index": 0}},
         "message": {"text": "m"}},
        sarif_result(ruleId="unknown-rule", ruleIndex=-1),
        {"ruleIndex": 1, "message": {"text": "m"}},
    ]
    issues = import_sarif(sarif_doc(rules=rules, results=results, extensions=extensions)).issues
    assert [issue["title"].split(": ", 1)[1] for issue in issues] == [
        "Rule B", "Rule A", "Ext", "unknown-rule", "Rule B"]
    assert issues[4]["tool_rule_id"] == "b"


def test_sarif_pass_results_are_skipped_and_suppressed_ones_flagged():
    results = [sarif_result(kind="pass"), sarif_result(kind="notApplicable"),
               sarif_result(suppressions=[{"kind": "inSource"}]), "junk"]
    result = import_sarif(sarif_doc(results=results))
    assert len(result.issues) == 1
    assert result.issues[0]["extra"]["suppressed"] is True
    assert result.skip_counts == {"result is not a failure": 2, "result is not an object": 1}


def test_sarif_scope_applies_to_urls_but_not_to_code_locations():
    def at(uri):
        return [{"physicalLocation": {"artifactLocation": {"uri": uri}}}]
    results = [
        sarif_result(),
        sarif_result(locations=at("https://app.example.com/login?next=/")),
        sarif_result(locations=at("https://other.test/login")),
        sarif_result(locations=at("file:///home/dev/src/a.py")),
    ]
    result = import_sarif(sarif_doc(results=results), scope=SCOPE)
    assert [issue["url"] or issue["location"] for issue in result.issues] == [
        "app/views/users.py:42:9", "https://app.example.com/login?next=/", "/home/dev/src/a.py"]
    assert result.skip_counts == {"out of scope": 1}
    assert any("scope was not applied to 2 code" in warning for warning in result.warnings)
    assert import_sarif(sarif_doc(results=results)).warnings == []


def test_sarif_snippet_is_redacted_and_fingerprints_bounded():
    result = sarif_result(partialFingerprints={f"k{i}": "v" * 500 for i in range(40)})
    result["locations"][0]["physicalLocation"]["region"]["snippet"] = {
        "text": "API_KEY = '" + API_KEY + "'\n" + PEM}
    result["message"] = {"text": "db url postgres://admin:" + PASSWORD + "@db.internal/app"}
    imported = import_sarif(sarif_doc(results=[result]))
    assert_no_secret(imported.to_dict())
    issue = imported.issues[0]
    assert "[redacted]@db.internal" in issue["description"]
    assert len(issue["extra"]["fingerprints"]) == 10
    assert all(len(value) <= 100 for value in issue["extra"]["fingerprints"].values())


def test_sarif_fingerprints_and_kind_are_redacted_and_cleaned():
    result = sarif_result(kind="<b>\x1b[31mopen\u202e", partialFingerprints={"hash": API_KEY},
                          fingerprints={JWT: "v1"})
    imported = import_sarif(sarif_doc(results=[result]))
    assert_no_secret(imported.to_dict())
    extra = imported.issues[0]["extra"]
    assert len(extra["fingerprints"]) == 2
    assert "redacted" in extra["fingerprints"]["hash"]
    for char in ("\x1b", "\u202e"):
        assert char not in extra["kind"]


def test_sarif_and_semgrep_locations_must_be_text():
    def at(uri):
        return [{"physicalLocation": {"artifactLocation": {"uri": uri},
                                      "region": {"startLine": 3}}}]
    issues = import_sarif(sarif_doc(results=[
        sarif_result(locations=at(5)), sarif_result(locations=at(1.5)),
        sarif_result(locations=at(True)), sarif_result(locations=at("src/a.py"))])).issues
    assert [issue["location"] for issue in issues] == ["", "", "", "src/a.py:3"]
    semgrep = import_semgrep_json({"results": [
        {"check_id": "x", "path": 7, "start": {"line": 2}},
        {"check_id": "x", "path": "b.py", "start": {"line": 2}}]})
    assert [issue["location"] for issue in semgrep.issues] == ["", "b.py:2"]


@pytest.mark.parametrize("doc", [
    {}, [], {"runs": {}}, {"runs": "x"}, {"version": "2.1.0"}, "[]", "{}", "null", "3", '"runs"',
])
def test_sarif_refuses_documents_without_runs(doc):
    with pytest.raises(ImportError_, match="not a SARIF log"):
        import_sarif(doc)


def test_sarif_tolerates_wrong_types_everywhere():
    doc = {"version": 2.1, "runs": [
        None, 7,
        {"tool": "x", "results": "nope"},
        {"tool": {"driver": {"name": ["x"], "rules": {"id": 5}}},
         "results": [{"ruleId": ["x"], "ruleIndex": "0", "level": 3, "message": "text",
                      "locations": [{"physicalLocation": {"artifactLocation": {"uri": 5},
                                                          "region": {"startLine": "x"}}}],
                      "partialFingerprints": [1, 2], "properties": "p"},
                     {"locations": "x", "message": {"text": 10 ** 5000}}]},
    ]}
    result = import_sarif(doc)
    assert len(result.issues) == 2
    assert result.skip_counts == {"run is not an object": 2}
    assert result.issues[0]["severity"] == "medium"
    json.dumps(result.to_dict())


def test_sarif_other_version_warns():
    result = import_sarif(sarif_doc(version="1.0.0"))
    assert any("not 2.1.x" in warning for warning in result.warnings)


# --------------------------------------------------------------------------- #
# Nikto
# --------------------------------------------------------------------------- #

def test_nikto_json_items_urls_and_requests():
    result = import_nikto(json.dumps(NIKTO_JSON))
    assert result.format == "nikto-json" and len(result.issues) == 2
    first, second = result.issues
    assert first["title"] == ("Nikto reported: The anti-clickjacking X-Frame-Options header "
                              "is not present.")
    assert first["url"] == "https://app.example.com/"
    assert first["severity"] == "info" and first["tool_rule_id"] == "999957"
    assert first["references"] == ["https://developer.mozilla.org/docs/X-Frame-Options"]
    assert second["url"] == "https://app.example.com/admin/"
    assert second["extra"] == {"method": "GET", "osvdb": 3092, "banner": "nginx"}
    assert [(r.method, r.url) for r in result.requests] == [
        ("GET", "https://app.example.com/"), ("GET", "https://app.example.com/admin/")]
    assert result.meta["hosts"] == 1 and result.warnings == []


def test_nikto_json_single_object_and_scheme_by_port():
    entry = dict(NIKTO_JSON[0], port="8080")
    result = import_nikto(entry)
    assert result.issues[0]["url"] == "http://app.example.com:8080/"
    assert any("http was assumed" in warning for warning in result.warnings)
    plain = import_nikto(dict(NIKTO_JSON[0], port=80))
    assert plain.issues[0]["url"] == "http://app.example.com/" and plain.warnings == []


def test_nikto_xml_accepts_its_own_doctype_and_cdata_markup():
    result = import_nikto(NIKTO_XML)
    assert result.format == "nikto-xml" and len(result.issues) == 2
    assert result.issues[0]["url"] == "https://app.example.com/"
    assert result.issues[1]["url"] == "https://app.example.com/admin/"
    assert result.issues[1]["extra"]["osvdb"] == 3092
    assert "<!DOCTYPE html>" in result.issues[1]["description"]
    assert "<" not in result.issues[1]["title"]
    assert result.meta["nikto_version"] == "2.1.6"
    assert len(result.requests) == 2


def test_nikto_scope_filters_by_url_and_host():
    hosts = [NIKTO_JSON[0], dict(NIKTO_JSON[0], host="other.test"),
             dict(NIKTO_JSON[0], port="8443")]
    result = import_nikto(hosts, scope=SCOPE)
    assert len(result.issues) == 2
    assert result.skip_counts == {"out of scope": 4}
    assert {request.url for request in result.requests} == {
        "https://app.example.com/", "https://app.example.com/admin/"}


@pytest.mark.parametrize("doc", [
    {}, [], [{}], {"host": "a.example.com"}, {"vulnerabilities": "x"}, "{", "[1, 2,]",
])
def test_nikto_refuses_other_documents(doc):
    with pytest.raises(ImportError_):
        import_nikto(doc)


def test_nikto_items_without_message_or_of_wrong_type_are_skipped():
    entry = dict(NIKTO_JSON[0], vulnerabilities=[{"id": "1"}, 5, {"id": "2", "msg": "ok", "url": 7}])
    result = import_nikto(entry)
    assert len(result.issues) == 1 and result.issues[0]["url"] == "https://app.example.com/"
    assert result.skip_counts == {"no message": 1, "item is not an object": 1}


@pytest.mark.parametrize("path, expected", [
    (7, "https://app.example.com/"),
    (1.5, "https://app.example.com/"),
    (["/admin/"], "https://app.example.com/"),
    (None, "https://app.example.com/"),
    ("", "https://app.example.com/"),
    ("7", "https://app.example.com/7"),
    ("admin/", "https://app.example.com/admin/"),
])
def test_nikto_path_must_be_text(path, expected):
    entry = dict(NIKTO_JSON[0], vulnerabilities=[
        {"id": "2", "method": "GET", "msg": "ok", "url": path}])
    result = import_nikto(entry)
    assert result.issues[0]["url"] == expected
    assert [request.url for request in result.requests] == [expected]


# --------------------------------------------------------------------------- #
# WPScan
# --------------------------------------------------------------------------- #

def test_wpscan_findings_version_and_component_advisories():
    result = import_wpscan_json(json.dumps(WPSCAN))
    titles = [issue["title"] for issue in result.issues]
    assert titles == [
        "WPScan reported: Headers",
        "WPScan reported: XML-RPC seems to be enabled: https://app.example.com/xmlrpc.php",
        "WPScan reported: WordPress version 5.2 identified (insecure)",
        "WPScan reported: WordPress \u2039= 5.2.3 - Stored XSS in Customizer",
        "WPScan reported: Contact Form 7 \u2039 5.3.2 - Unrestricted File Upload",
        "WPScan reported: Mystery Plugin \u2039 2.0 - SQL Injection",
    ]
    # Titles never hold angle brackets, so the "<" of an advisory name is a look-alike mark.
    assert all("<" not in title and ">" not in title for title in titles)
    headers, xmlrpc, version, core, plugin, mystery = result.issues
    assert headers["severity"] == "info" and headers["confidence"] == 0.9
    assert headers["evidence"] == "Server: Apache/2.4.41; X-Powered-By: PHP/7.4"
    assert xmlrpc["url"] == "https://app.example.com/xmlrpc.php"
    assert xmlrpc["references"] == ["http://codex.wordpress.org/XML-RPC_Pingback_API"]
    assert version["severity"] == "low" and version["tool_severity"] == "insecure"
    assert core["severity"] == "medium" and core["tool_rule_id"] == "wordpress:core"
    assert core["extra"]["installed_version"] == "5.2" and core["extra"]["fixed_in"] == "5.2.4"
    assert core["extra"]["cve"] == ["CVE-2019-17674"]
    assert plugin["url"] == "https://app.example.com/wp-content/plugins/contact-form-7/"
    assert plugin["extra"]["component"] == "contact-form-7" and plugin["confidence"] == 0.5
    assert plugin["extra"]["cve"] == ["CVE-2020-35489"]
    assert mystery["confidence"] == 0.2 and mystery["tool_confidence"] == "version unknown"
    assert "not identified" in mystery["description"]
    assert result.warnings == ["WPScan sections not imported: users"]
    assert "admin" not in json.dumps(result.to_dict()["issues"])


def test_wpscan_cve_ids_are_taken_whole_or_not_at_all():
    doc = copy.deepcopy(WPSCAN)
    doc["plugins"]["contact-form-7"]["vulnerabilities"][0]["references"]["cve"] = [
        "2020-35489", "12019-176749999", "CVE-2021-1234", "20-1", 20201234, "2020-35489"]
    plugin = import_wpscan_json(doc).issues[4]
    assert plugin["extra"]["cve"] == ["CVE-2020-35489", "CVE-2021-1234"]


def test_wpscan_scope_and_aborted_scan():
    doc = copy.deepcopy(WPSCAN)
    doc["plugins"]["contact-form-7"]["location"] = "https://cdn.other.test/plugins/cf7/"
    doc["scan_aborted"] = "The target is responding with a 403"
    result = import_wpscan_json(doc, scope=SCOPE)
    assert len(result.issues) == 5
    assert result.skip_counts == {"out of scope": 1}
    assert any("aborted" in warning for warning in result.warnings)
    outside = import_wpscan_json(WPSCAN, scope=Scope(["elsewhere.test"], [], [443]))
    assert outside.issues == [] and outside.skipped_total == 6


def test_wpscan_refuses_other_documents_and_tolerates_wrong_types():
    for doc in ({}, [], {"results": []}, "[]"):
        with pytest.raises(ImportError_, match="not a WPScan"):
            import_wpscan_json(doc)
    odd = {"target_url": 5, "interesting_findings": [1, {"to_s": None, "type": ["x"]}],
           "version": {"number": None, "vulnerabilities": [3, {"title": ""}, {"title": "T"}]},
           "plugins": [1], "themes": {"t": 5, "u": {"vulnerabilities": {"title": "One"}}}}
    result = import_wpscan_json(odd)
    assert [issue["title"] for issue in result.issues] == [
        "WPScan reported an unnamed issue", "WPScan reported: T", "WPScan reported: One"]
    assert result.skipped_total == 3


# --------------------------------------------------------------------------- #
# testssl.sh
# --------------------------------------------------------------------------- #

def test_testssl_flat_imports_rated_entries_and_counts_the_rest():
    result = import_testssl_json(json.dumps(TESTSSL_FLAT))
    assert result.format == "testssl-json-flat"
    assert [(i["tool_rule_id"], i["severity"], i["location"]) for i in result.issues] == [
        ("TLS1", "low", "app.example.com:443"),
        ("BEAST", "medium", "app.example.com:443"),
        ("SWEET32", "high", "mail.other.test:465"),
    ]
    beast = result.issues[1]
    assert beast["title"] == ("testssl reported: BEAST: VULNERABLE -- but also supports "
                              "higher protocols")
    assert beast["cwe"] == ["CWE-20"] and beast["host"] == "app.example.com"
    assert beast["extra"] == {"ip": "203.0.113.10", "port": 443, "cve": ["CVE-2011-3389"]}
    assert result.issues[2]["tool_severity"] == "CRITICAL"
    assert result.issues[2]["extra"]["cve"] == ["CVE-2016-2183", "CVE-2016-6329"]
    assert result.meta["not_imported"] == {"INFO": 1, "OK": 1}
    assert len(result.warnings) == 1 and "scanProblem" in result.warnings[0]
    assert result.requests == []


def test_testssl_include_info_and_scope_by_host_and_port():
    with_info = import_testssl_json(TESTSSL_FLAT, include_info=True)
    assert [i["tool_rule_id"] for i in with_info.issues] == ["service", "TLS1", "BEAST", "SWEET32"]
    assert with_info.meta["not_imported"] == {"OK": 1}
    scoped = import_testssl_json(TESTSSL_FLAT, scope=SCOPE)
    assert [i["tool_rule_id"] for i in scoped.issues] == ["TLS1", "BEAST"]
    assert scoped.skip_counts == {"out of scope": 1}
    wrong_port = import_testssl_json(TESTSSL_FLAT, scope=Scope(["app.example.com"], [], [8443]))
    assert wrong_port.issues == []


def test_testssl_pretty_sections():
    result = import_testssl_json(TESTSSL_PRETTY)
    assert result.format == "testssl-json-pretty"
    assert [(i["tool_rule_id"], i["severity"], i["location"]) for i in result.issues] == [
        ("SSLv3", "high", "app.example.com:443"), ("POODLE_SSL", "high", "app.example.com:443")]
    assert result.issues[1]["extra"]["cve"] == ["CVE-2014-3566"]
    assert result.meta["not_imported"] == {"INFO": 1, "OK": 1}


def test_testssl_refuses_other_documents_and_skips_odd_entries():
    for doc in ({}, [], [1, 2], {"scanResult": {}}, [{"id": "x"}]):
        with pytest.raises(ImportError_, match="not a testssl"):
            import_testssl_json(doc)
    odd = [{"id": "a", "severity": "HIGH", "finding": "f"}, 5,
           {"id": "b", "severity": "PURPLE", "finding": "f"}, {"id": "", "finding": "f"},
           {"id": "c", "severity": ["HIGH"], "finding": {"x": 1}}]
    result = import_testssl_json(odd)
    assert len(result.issues) == 1 and result.issues[0]["location"] == ""
    assert result.skipped_total == 4
    scoped = import_testssl_json(odd, scope=SCOPE)
    assert scoped.issues == []
    assert scoped.skip_counts["no URL or host to check against the scope"] == 1


# --------------------------------------------------------------------------- #
# Trivy and Semgrep
# --------------------------------------------------------------------------- #

def test_trivy_vulnerabilities_misconfigurations_and_secrets():
    result = import_trivy_json(json.dumps(TRIVY))
    vuln, misconfig, secret = result.issues
    assert vuln["title"] == "Trivy reported: CVE-2019-14697 in musl 1.1.22-r3"
    assert vuln["severity"] == "high" and vuln["tool_severity"] == "CRITICAL"
    assert vuln["location"] == "registry.example.com/app:1.0 (alpine 3.10.2)"
    assert vuln["cwe"] == ["CWE-787"] and vuln["tool_rule_id"] == "CVE-2019-14697"
    assert vuln["references"] == ["https://avd.aquasec.com/nvd/cve-2019-14697",
                                  "https://www.openwall.com/lists/musl/2019/08/06/1"]
    assert vuln["extra"]["fixed_version"] == "1.1.22-r4" and vuln["extra"]["cve"] == ["CVE-2019-14697"]
    assert misconfig["title"] == "Trivy reported: DS002 Image user should not be 'root'"
    assert misconfig["location"] == "Dockerfile:3" and misconfig["severity"] == "high"
    assert misconfig["solution"].startswith("Add 'USER <non root user name>'")
    assert secret["title"] == "Trivy reported: secret pattern matched: Stripe Secret Key"
    assert secret["location"] == "config/settings.py:5" and secret["evidence"] == ""
    assert result.meta["passed_checks"] == 1
    assert result.meta["artifact"] == "registry.example.com/app:1.0"
    assert_no_secret(result.to_dict())
    assert "STRIPE_KEY" not in json.dumps(result.to_dict())


def test_trivy_refuses_other_documents_and_tolerates_wrong_types():
    for doc in ({}, [], {"results": []}, {"Results": {}}):
        with pytest.raises(ImportError_, match="not a Trivy"):
            import_trivy_json(doc)
    assert import_trivy_json({"SchemaVersion": 2, "ArtifactName": "x"}).issues == []
    odd = {"Results": [3, {"Target": ["t"], "Vulnerabilities": [1, {}, {"PkgName": "p", "Severity": 7}],
                           "Misconfigurations": "x", "Secrets": [None, {"RuleID": "r"}]}]}
    result = import_trivy_json(odd)
    assert [issue["severity"] for issue in result.issues] == ["info", "info"]
    assert result.skipped_total == 4


def test_semgrep_results_severity_confidence_and_redaction():
    result = import_semgrep_json(json.dumps(SEMGREP))
    first, second, third = result.issues
    assert first["title"] == "Semgrep reported: python.lang.security.audit.subprocess-shell-true"
    assert first["severity"] == "high" and first["tool_severity"] == "ERROR"
    assert first["confidence"] == 0.7 and first["location"] == "app/run.py:10:5"
    assert first["cwe"] == ["CWE-78"]
    assert first["evidence"] == "subprocess.call(cmd, shell=True)"
    assert first["references"] == [
        "https://docs.python.org/3/library/subprocess.html",
        "https://semgrep.dev/r/python.lang.security.audit.subprocess-shell-true"]
    assert second["severity"] == "medium" and second["cwe"] == ["CWE-798"]
    assert second["extra"]["suppressed"] is True and second["confidence"] == 0.3
    assert PASSWORD not in second["evidence"] and "redacted" in second["evidence"]
    assert third["severity"] == "low" and third["evidence"] == "" and third["confidence"] == 0.4
    assert any("1 errors" in warning for warning in result.warnings)
    assert result.meta["semgrep_version"] == "1.50.0"


def test_semgrep_refuses_other_documents_and_skips_odd_results():
    for doc in ({}, [], {"Results": []}, {"results": {}}):
        with pytest.raises(ImportError_, match="not a Semgrep"):
            import_semgrep_json(doc)
    result = import_semgrep_json({"results": [1, {"path": "a"}, {"check_id": "x", "start": 5,
                                                              "extra": "e"}]})
    assert len(result.issues) == 1 and result.issues[0]["location"] == ""
    assert result.skip_counts == {"result is not an object": 1, "no check_id": 1}


def test_semgrep_unknown_severity_label_is_cleaned_and_redacted():
    def with_severity(value):
        return import_semgrep_json({"results": [
            {"check_id": "x", "path": "a.py", "start": {"line": 1},
             "extra": {"severity": value}}]}).issues[0]
    odd = with_severity("\x1b[31m\u202eodd")
    assert odd["severity"] == "info"
    for char in ("\x1b", "\u202e"):
        assert char not in odd["tool_severity"]
    assert with_severity("pwd=" + "Zx9Kq4Zx9Kq4")["tool_severity"].startswith("PWD=\u2026[redacted")
    assert with_severity(" warning ")["tool_severity"] == "WARNING"


# --------------------------------------------------------------------------- #
# Generic CSV
# --------------------------------------------------------------------------- #

def test_csv_automatic_mapping_and_extra_columns():
    result = import_generic_csv(CSV_TEXT)
    assert len(result.issues) == 3
    first, second, third = result.issues
    assert first["title"] == "CSV reported: Reflected input in search"
    assert first["severity"] == "high" and first["tool_severity"] == "High"
    assert first["url"] == "https://app.example.com/search?q=1"
    assert first["description"] == "Input is echoed" and first["cwe"] == ["CWE-79"]
    assert first["evidence"] == "<b>q</b> echoed"
    assert first["extra"] == {"Owner": "alice", "Notes": "retest"}
    assert second["cwe"] == ["CWE-319"] and second["extra"] == {"Owner": "bob"}
    assert third["severity"] == "info"
    assert result.meta["columns"] == {
        "cwe": "CWE", "description": "Description", "evidence": "Evidence",
        "severity": "Severity", "title": "Title", "url": "URL"}
    assert result.meta["rows"] == 3 and result.meta["delimiter"] == ","
    assert result.meta["neutralised_cells"] == 0


def test_csv_explicit_mapping_by_header_and_index():
    text = "Vuln Name;Rating;Where;Blob\nOpen redirect;Moderate;app.example.com;x\n"
    result = import_generic_csv(text, mapping={"title": "vuln name", "severity": 1, "host": "WHERE"})
    issue = result.issues[0]
    assert issue["title"] == "CSV reported: Open redirect" and issue["severity"] == "medium"
    assert issue["host"] == "app.example.com" and issue["url"] == ""
    assert issue["extra"] == {"Blob": "x"}
    assert result.meta["delimiter"] == ";"


def test_csv_mapping_errors():
    with pytest.raises(ImportError_, match="no column"):
        import_generic_csv(CSV_TEXT, mapping={"title": "Missing"})
    with pytest.raises(ImportError_, match="no column"):
        import_generic_csv(CSV_TEXT, mapping={"title": 99})
    with pytest.raises(ValueError, match="unknown mapping field"):
        import_generic_csv(CSV_TEXT, mapping={"bogus": "Title"})
    with pytest.raises(ValueError, match="mapping must be a dict"):
        import_generic_csv(CSV_TEXT, mapping=["Title"])
    with pytest.raises(ImportError_, match="no recognisable title column"):
        import_generic_csv("alpha,beta\n1,2\n")
    with pytest.raises(ImportError_, match="empty"):
        import_generic_csv("\n\n")
    with pytest.raises(ImportError_, match="CSV text"):
        import_generic_csv({"a": 1})


@pytest.mark.parametrize("cell", [
    "=HYPERLINK(\"http://evil.test\",\"click\")",
    "+cmd|' /C calc'!A0",
    "-2+3+cmd|' /C calc'!A0",
    "@SUM(1+1)*cmd|' /C calc'!A0",
    "\t=1+1",
    "\r=1+1",
    "  =1+1",
])
def test_csv_formula_prefixes_are_neutralised(cell):
    quoted = '"' + cell.replace('"', '""') + '"'
    text = f"title,severity,parameter,evidence,notes\n{quoted},low,{quoted},{quoted},{quoted}\n"
    result = import_generic_csv(text)
    issue = result.issues[0]
    values = [issue["title"].split(": ", 1)[1], issue["parameter"], issue["evidence"],
              issue["extra"]["notes"]]
    for value in values:
        assert value.startswith("'") and value[1] in "=+-@"
    assert result.meta["neutralised_cells"] == 4


@pytest.mark.parametrize("prefix", [
    "\x01", "\x0b", "\x1f", "\x7f", "\u00a0", "\u200b", "\u202e", "\ufeff", " \u00a0 \x01",
])
def test_csv_formula_prefix_behind_invisible_characters_is_neutralised(prefix):
    for formula in ("=1+1", "@SUM(1)", "+cmd|' /C calc'!A0", "-2+3"):
        cell = '"' + prefix + formula + '"'
        text = f"title,severity,parameter,evidence,notes\nname,low,{cell},{cell},{cell}\n"
        result = import_generic_csv(text)
        issue = result.issues[0]
        for value in (issue["parameter"], issue["evidence"], issue["extra"]["notes"]):
            assert value == "'" + formula
        assert result.meta["neutralised_cells"] == 3


def test_csv_invisible_characters_alone_do_not_trigger_neutralising():
    text = "title,severity,evidence,notes\nname,low,\"\u00a0plain text\",\"\u200b-12.5\"\n"
    result = import_generic_csv(text)
    assert result.issues[0]["evidence"] == "plain text"
    assert result.issues[0]["extra"]["notes"] == "-12.5"
    assert result.meta["neutralised_cells"] == 0


def test_csv_confidence_label_is_redacted_and_neutralised():
    text = ("title,confidence\n"
            "a,high password=" + PASSWORD + "\n"
            "b,\"=cmd|' /C calc'!A0\"\n"
            "c,Firm\n")
    result = import_generic_csv(text)
    first, second, third = result.issues
    assert first["confidence"] == 0.7 and "redacted" in first["tool_confidence"]
    assert second["confidence"] == 0.3 and second["tool_confidence"].startswith("'=")
    assert third["confidence"] == 0.7 and third["tool_confidence"] == "firm"
    assert result.meta["neutralised_cells"] == 1
    assert_no_secret(result.to_dict())


def test_csv_plain_numbers_and_formula_headers():
    text = "title,severity,=cmd,delta\nName,low,-12.5,+3\n"
    issue = import_generic_csv(text).issues[0]
    assert issue["extra"] == {"'=cmd": "-12.5", "delta": "+3"}


def test_csv_scope_by_url_host_and_missing_location():
    text = (
        "name,risk,asset\n"
        "In scope URL,high,https://app.example.com/a\n"
        "Out of scope URL,high,https://other.test/a\n"
        "In scope host,low,app.example.com\n"
        "Out of scope host,low,other.test\n"
        "No asset,low,\n"
        "Free text asset,low,the mobile app\n"
    )
    scoped = import_generic_csv(text, scope=SCOPE)
    assert [issue["title"] for issue in scoped.issues] == [
        "CSV reported: In scope URL", "CSV reported: In scope host"]
    assert scoped.skip_counts == {
        "out of scope": 2, "no URL or host to check against the scope": 2}
    unscoped = import_generic_csv(text)
    assert len(unscoped.issues) == 6
    assert unscoped.issues[5]["location"] == "the mobile app"


def test_csv_severity_labels_scores_and_unknown_values():
    rows = [("Critical", "high"), ("warning", "medium"), ("7.5", "high"), ("4.0 (CVSS)", "medium"),
            ("0.0", "info"), ("3", "info"), ("purple", "info"), ("", "info"), ("P1 - High", "high")]
    text = "title,severity\n" + "".join(f"row{i},{value}\n" for i, (value, _) in enumerate(rows))
    result = import_generic_csv(text)
    assert [issue["severity"] for issue in result.issues] == [expected for _, expected in rows]
    assert any("2 rows had a severity value" in warning for warning in result.warnings)


def test_csv_quoted_multiline_cells_bom_tabs_and_blank_rows():
    text = ("﻿Title\tDescription\tConfidence\n\n"
            "\"Multi\nline\"\t\"first line\nsecond line\"\t80%\n\t\t\n"
            "Second\tplain\tFirm\n")
    result = import_generic_csv(text.encode("utf-8"))
    assert result.meta["delimiter"] == "tab" and len(result.issues) == 2
    assert result.issues[0]["title"] == "CSV reported: Multi line"
    assert result.issues[0]["description"] == "first line\nsecond line"
    assert result.issues[0]["confidence"] == 0.8 and result.issues[1]["confidence"] == 0.7


def test_csv_rows_without_title_fall_back_or_are_skipped():
    text = "title,id,description\n,R-1,\n,,Only a description here\n,,\nok,,\n,x,\n"
    result = import_generic_csv(text.replace(",x,", ",,").replace("\n,,\n", "\n , , \n", 1))
    assert [issue["title"] for issue in result.issues] == [
        "CSV reported: R-1", "CSV reported: Only a description here", "CSV reported: ok"]


def test_csv_redacts_cells_and_stops_cleanly_on_oversized_fields():
    text = ("title,evidence,notes\n"
            "Leak,Authorization: Bearer " + BEARER + ",api_key=" + API_KEY + "\n"
            "Big,\"" + "x" * 200_000 + "\",n\n"
            "After,e,n\n")
    result = import_generic_csv(text)
    assert_no_secret(result.to_dict())
    assert result.issues[0]["title"] == "CSV reported: Leak"
    assert any("CSV parsing stopped" in warning for warning in result.warnings) or len(result.issues) == 3


def test_csv_row_and_column_limits(monkeypatch):
    monkeypatch.setattr(sr, "MAX_CSV_ROWS", 5)
    text = "title,severity\n" + "".join(f"row{i},low\n" for i in range(20))
    result = import_generic_csv(text)
    assert len(result.issues) == 5 and result.truncated
    assert any("row limit" in warning for warning in result.warnings)
    wide = "title," + ",".join(f"c{i}" for i in range(300)) + "\n" + "t," + ",".join("v" * 300) + "\n"
    issue = import_generic_csv(wide).issues[0]
    assert len(issue["extra"]) <= sr.MAX_EXTRA_KEYS


# --------------------------------------------------------------------------- #
# Detection and dispatch
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("build, expected", [
    (lambda: zap_xml(), "zap"),
    (lambda: zap_json(), "zap"),
    (lambda: json.dumps(zap_json()), "zap"),
    (lambda: sarif_doc(), "sarif"),
    (lambda: json.dumps(sarif_doc()).encode("utf-8"), "sarif"),
    (lambda: NIKTO_JSON, "nikto"),
    (lambda: NIKTO_JSON[0], "nikto"),
    (lambda: NIKTO_XML, "nikto"),
    (lambda: WPSCAN, "wpscan"),
    (lambda: TESTSSL_FLAT, "testssl"),
    (lambda: json.dumps(TESTSSL_PRETTY), "testssl"),
    (lambda: TRIVY, "trivy"),
    (lambda: SEMGREP, "semgrep"),
    (lambda: CSV_TEXT, "csv"),
    (lambda: "name;risk;host\nx;low;a.example.com\n", "csv"),
])
def test_detect_report_format(build, expected):
    report = build()
    assert detect_report_format(report) == expected
    assert expected in sr.SUPPORTED_TOOLS
    result = import_scanner_report(report)
    assert result.tool == expected and result.issues


@pytest.mark.parametrize("junk", [
    None, 5, 1.5, object(), "", "   ", b"", "<", "<<<<", "{", "[", "{}", "[]", "null", "true",
    "<items><item/></items>", "<?xml version='1.0'?>", "<!-- only a comment", "<!DOCTYPE x [",
    "hello world", "a,b\n1,2\n", "title\nonly one column\n", {"results": []}, {"site": 5},
    [1, 2, 3], [[]], {"runs": []}, b"\xff\xfe\x00", "\x00\x01\x02", "[" * 5000, "{\"a\":" * 3000,
])
def test_detect_never_raises_and_auto_import_fails_cleanly(junk):
    assert detect_report_format(junk) is None
    with pytest.raises(ImportError_):
        import_scanner_report(junk)


def test_import_scanner_report_with_a_named_tool():
    assert import_scanner_report(zap_xml(), tool="OWASP-ZAP").tool == "zap"
    assert import_scanner_report(zap_json(), tool="auto").tool == "zap"
    assert import_scanner_report(sarif_doc(), tool=" SARIF ").tool == "sarif"
    assert import_scanner_report(CSV_TEXT, tool="csv", scope=SCOPE).skip_counts == {"out of scope": 1}
    with pytest.raises(ImportError_, match="unknown tool"):
        import_scanner_report(zap_xml(), tool="nessus")
    with pytest.raises(ImportError_, match="unknown tool"):
        import_scanner_report(zap_xml(), tool=5)
    with pytest.raises(ImportError_, match="not a SARIF log"):
        import_scanner_report(zap_json(), tool="sarif")
    with pytest.raises(ImportError_, match="malformed JSON"):
        import_scanner_report("{not json}")


def test_scope_on_code_only_formats_warns_instead_of_dropping():
    for report in (TRIVY, SEMGREP):
        result = import_scanner_report(report, scope=SCOPE)
        assert len(result.issues) == 3 and result.skipped_total == 0
        assert any("scope was not applied to 3 code" in warning for warning in result.warnings)
        assert import_scanner_report(report).warnings == [
            warning for warning in result.warnings if "scope was not applied" not in warning]


def test_scope_object_that_raises_fails_closed():
    class Broken:
        def allows_url(self, _url):
            raise RuntimeError("boom")

        def allows_host(self, _host):
            raise RuntimeError("boom")

    assert import_zap_report(zap_json(), scope=Broken()).issues == []
    assert import_generic_csv("title,host\nx,app.example.com\n", scope=Broken()).issues == []
    assert import_testssl_json(TESTSSL_FLAT, scope=Broken()).issues == []


# --------------------------------------------------------------------------- #
# Deduplication and signals
# --------------------------------------------------------------------------- #

def test_dedupe_collapses_same_rule_url_family_and_parameter():
    uuid_a = "0f8fad5b-d9cb-469f-a165-70867728950e"
    uuid_b = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
    alert = zap_alert(instances=[
        zap_instance("https://app.example.com/account/123?view=full", param="id"),
        zap_instance("https://app.example.com/account/456", param="id"),
        zap_instance(f"https://app.example.com/doc/{uuid_a}/edit", param="id"),
        zap_instance(f"https://app.example.com/doc/{uuid_b}/edit", param="id"),
        zap_instance("https://app.example.com/account/789", param="other"),
        zap_instance("https://app.example.com/accounts/789", param="id"),
    ])
    issues = import_zap_report(zap_json(alert)).issues
    before = copy.deepcopy(issues)
    merged = dedupe_issues(issues)
    assert issues == before
    assert [(issue["url"], issue["parameter"], issue["instances"]) for issue in merged] == [
        ("https://app.example.com/account/123?view=full", "id", 2),
        (f"https://app.example.com/doc/{uuid_a}/edit", "id", 2),
        ("https://app.example.com/account/789", "other", 1),
        ("https://app.example.com/accounts/789", "id", 1),
    ]
    assert merged[0]["extra"]["instance_locations"] == [
        "https://app.example.com/account/123?view=full", "https://app.example.com/account/456"]
    assert "instance_locations" not in merged[2]["extra"]
    again = dedupe_issues(merged)
    assert [issue["instances"] for issue in again] == [2, 2, 1, 1]


def test_dedupe_keeps_rules_and_tools_apart_and_takes_the_highest_rating():
    base = import_zap_report(zap_json(zap_alert(instances=[
        zap_instance("https://app.example.com/a/1")]))).issues[0]
    other_rule = dict(base, tool_rule_id="10021")
    other_tool = dict(base, tool="csv")
    higher = dict(base, url="https://app.example.com/a/2", severity="high", confidence=0.9)
    lower = dict(base, url="https://app.example.com/a/3", severity="low", confidence=0.1)
    merged = dedupe_issues([base, other_rule, other_tool, higher, lower, "junk", None, 7])
    assert len(merged) == 3
    assert merged[0]["instances"] == 3 and merged[0]["severity"] == "high"
    assert merged[0]["confidence"] == 0.9
    assert base["severity"] == "medium" and base["instances"] == 1


def test_dedupe_code_locations_by_file_and_odd_input():
    results = [sarif_result(), sarif_result(), sarif_result()]
    results[1]["locations"][0]["physicalLocation"]["region"]["startLine"] = 99
    results[2]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = "app/other.py"
    merged = dedupe_issues(import_sarif(sarif_doc(results=results)).issues)
    assert [(issue["location"], issue["instances"]) for issue in merged] == [
        ("app/views/users.py:42:9", 2), ("app/other.py:42:9", 1)]
    assert merged[0]["extra"]["instance_locations"] == [
        "app/views/users.py:42:9", "app/views/users.py:99:9"]
    assert dedupe_issues(None) == [] and dedupe_issues(5) == [] and dedupe_issues([]) == []
    odd = dedupe_issues([{"severity": ["x"], "instances": "many", "extra": 5, "url": 7},
                         {"severity": {}, "instances": -3, "confidence": "high"}])
    assert len(odd) == 1 and odd[0]["instances"] == 2 and odd[0]["severity"] == "info"


def test_dedupe_and_signals_ignore_locations_that_are_not_text():
    base = {"tool": "csv", "tool_rule_id": "r1", "title": "CSV reported: t", "severity": "low"}
    merged = dedupe_issues([dict(base, url=7), dict(base, url=None), dict(base, location=3.5),
                            dict(base, url="7"), dict(base, location=["a.py"])])
    assert [issue["instances"] for issue in merged] == [4, 1]
    assert "instance_locations" not in merged[0].get("extra", {})
    signals = to_signals([dict(base, url=7), dict(base, url="https://app.example.com/a")])
    assert sorted(signal.location for signal in signals) == ["", "https://app.example.com/a"]


def test_to_signals_are_sorted_review_priorities():
    issues = import_testssl_json(TESTSSL_FLAT).issues + import_zap_report(zap_json()).issues[:1]
    signals = to_signals(issues)
    assert all(isinstance(signal, Signal) for signal in signals)
    assert [signal.severity for signal in signals] == ["high", "medium", "medium", "low"]
    top = signals[0]
    assert top.analyzer == "scanner_reports" and top.kind == "scanner.testssl.sweet32"
    assert top.location == "mail.other.test:465"
    assert top.detail["status"] == "unverified" and top.detail["note"] == VERIFY_NOTE
    assert top.detail["tool"] == "testssl" and top.detail["cwe"] == ["CWE-327"]
    zap_signal = [signal for signal in signals if signal.kind == "scanner.zap.10020"][0]
    assert zap_signal.title == "ZAP reported: Missing Anti-clickjacking Header"
    assert zap_signal.references == (
        "https://developer.mozilla.org/docs/X-Frame-Options",
        "https://owasp.org/www-community/attacks/Clickjacking")
    assert zap_signal.detail["parameter"] == "x-frame-options"
    for signal in signals:
        assert "vulnerable to" not in signal.title.lower()
        json.dumps(signal.to_dict())


def test_to_signals_accepts_an_import_and_carries_instance_counts():
    result = import_zap_report(zap_json())
    assert len(to_signals(result)) == 3
    merged = dedupe_issues(result.issues)
    signals = to_signals(merged)
    assert sorted(signal.detail["instances"] for signal in signals) == [1, 2]
    assert to_signals(result.issues + result.issues) == to_signals(result.issues)


def test_to_signals_sanitises_foreign_dicts_and_ignores_junk():
    foreign = {
        "title": "<script>alert(1)</script> &lt;b&gt;", "severity": "catastrophic",
        "confidence": float("nan"), "url": "https://app.example.com/?token=" + SESSION,
        "evidence": "Cookie: sid=" + SESSION, "tool": "My Tool!", "tool_rule_id": "<x>",
        "cwe": "CWE-79", "references": ["javascript:alert(1)", "https://ok.example.org/a"],
        "instances": True, "parameter": ["p"],
    }
    signals = to_signals([foreign, {"title": ""}, {}, None, "x", 5, {"title": ["t"]}])
    assert len(signals) == 1
    signal = signals[0]
    assert "<" not in signal.title and ">" not in signal.title and "alert(1)" in signal.title
    assert signal.severity == "info" and signal.confidence == 0.3
    assert signal.kind == "scanner.my-tool.x"
    assert signal.references == ("https://ok.example.org/a",)
    assert signal.detail["instances"] == 1 and signal.detail["cwe"] == []
    assert_no_secret(signal.to_dict())
    assert to_signals(None) == [] and to_signals(7) == []


# --------------------------------------------------------------------------- #
# Redaction
# --------------------------------------------------------------------------- #

def test_no_secret_survives_in_any_format():
    leak = ("Authorization: Bearer " + BEARER + "\nCookie: session=" + SESSION
            + "\n{\"password\": \"" + PASSWORD + "\"} key " + API_KEY + " jwt " + JWT + "\n" + PEM)
    nikto = [dict(NIKTO_JSON[0], banner=leak, vulnerabilities=[
        {"id": "1", "method": "GET", "url": "/?api_key=" + API_KEY, "msg": leak}])]
    wpscan = copy.deepcopy(WPSCAN)
    wpscan["interesting_findings"][0]["interesting_entries"] = [leak]
    wpscan["plugins"]["contact-form-7"]["vulnerabilities"][0]["title"] = leak
    testssl = [{"id": "x", "ip": "app.example.com/203.0.113.10", "port": "443",
                "severity": "HIGH", "finding": leak},
               {"id": "w", "ip": "app.example.com/203.0.113.10", "port": "443",
                "severity": "WARN", "finding": leak}]
    trivy = copy.deepcopy(TRIVY)
    trivy["Results"][0]["Vulnerabilities"][0]["Description"] = leak
    trivy["Results"][1]["Misconfigurations"][0]["Message"] = leak
    semgrep = copy.deepcopy(SEMGREP)
    semgrep["results"][0]["extra"]["message"] = leak
    semgrep["results"][0]["extra"]["lines"] = leak
    csv_text = "title,description,evidence,notes\nt,\"" + leak.replace('"', '""') + "\",\"" \
        + leak.replace('"', '""') + "\",\"" + leak.replace('"', '""') + "\"\n"
    results = [
        import_zap_report(zap_xml(zap_alert(desc=escape(leak), otherinfo=escape(leak),
                                            solution=escape(leak), alert=leak))),
        import_sarif(sarif_doc(results=[sarif_result(message={"text": leak})])),
        import_nikto(nikto),
        import_wpscan_json(wpscan),
        import_testssl_json(testssl),
        import_trivy_json(trivy),
        import_semgrep_json(semgrep),
        import_generic_csv(csv_text),
    ]
    for result in results:
        assert result.issues
        data = result.to_dict()
        assert_no_secret(data)
        assert "redacted" in json.dumps(data, ensure_ascii=False)
        for signal in to_signals(dedupe_issues(result.issues)):
            assert_no_secret(signal.to_dict())


def test_skip_labels_are_redacted():
    alert = zap_alert(instances=[zap_instance("https://other.test/?access_token=" + SESSION)])
    result = import_zap_report(zap_json(alert), scope=SCOPE)
    assert result.skipped_total == 1
    assert_no_secret(result.to_dict())


def test_masking_is_idempotent_and_cannot_be_bypassed_with_a_fake_marker():
    text = "token=" + SESSION + " Cookie: a=" + SESSION
    once = sr._mask_text(text)
    assert sr._mask_text(once) == once and SESSION not in once
    forged = "password=…[redacted" + PASSWORD
    assert PASSWORD not in sr._mask_text(forged)
    forged_header = "Cookie: …[redacted 5 chars] sid=" + SESSION
    assert SESSION not in sr._mask_text(forged_header)


# --------------------------------------------------------------------------- #
# Limits and hostile input
# --------------------------------------------------------------------------- #

def test_oversized_reports_are_refused(monkeypatch):
    monkeypatch.setattr(sr, "MAX_REPORT_CHARS", 1000)
    for call in (lambda: import_zap_report("<a>" + "x" * 2000 + "</a>"),
                 lambda: import_sarif(b"{" + b" " * 2000 + b"}"),
                 lambda: import_generic_csv("title\n" + "x" * 2000),
                 lambda: import_scanner_report("y" * 2000)):
        with pytest.raises(ImportError_, match="larger than 1000"):
            call()
    assert detect_report_format("z" * 2000) is None


def test_issue_and_request_caps(monkeypatch):
    monkeypatch.setattr(sr, "MAX_ISSUES", 4)
    monkeypatch.setattr(sr, "MAX_REQUESTS", 2)
    alert = zap_alert(instances=[zap_instance(f"https://app.example.com/p{i}") for i in range(30)])
    for report in (zap_json(alert, alert), zap_xml(alert, alert)):
        result = import_zap_report(report)
        assert len(result.issues) == 4 and result.truncated and result.meta["truncated"]
        assert len(result.requests) == 2
        assert any("issue limit of 4" in warning for warning in result.warnings)
        assert any("request limit of 2" in warning for warning in result.warnings)
        assert result.summary()["truncated"] is True


def test_skipped_list_is_capped_but_counts_stay_exact(monkeypatch):
    monkeypatch.setattr(sr, "MAX_SKIPPED_RECORDED", 3)
    alert = zap_alert(instances=[zap_instance(f"https://other.test/{i}") for i in range(25)])
    result = import_zap_report(zap_json(alert), scope=SCOPE)
    assert len(result.skipped) == 3
    assert result.skipped_total == 25 and result.skip_counts == {"out of scope": 25}
    assert result.to_dict()["skipped_total"] == 25


def test_instances_per_alert_are_capped(monkeypatch):
    monkeypatch.setattr(sr, "MAX_INSTANCES_PER_ALERT", 5)
    alert = zap_alert(instances=[zap_instance(f"https://app.example.com/p{i}") for i in range(9)])
    for report in (zap_json(alert), zap_xml(alert)):
        result = import_zap_report(report)
        assert len(result.issues) == 5
        assert any("more than 5 instances" in warning for warning in result.warnings)


def test_deeply_nested_json_is_refused_cleanly():
    for text in ("[" * 200_000, "{\"a\":" * 100_000 + "1" + "}" * 100_000):
        with pytest.raises(ImportError_, match="nested too deeply|malformed JSON"):
            import_sarif(text)
        assert detect_report_format(text) is None


def test_huge_numbers_and_non_finite_values_do_not_crash():
    with pytest.raises(ImportError_, match="malformed JSON|not a SARIF"):
        import_sarif("{\"runs\": " + "9" * 6000 + "}")
    alert = zap_alert(riskcode=10 ** 5000, confidence=float("inf"), cweid=float("nan"),
                      wascid=10 ** 50, pluginid=3.5, instances=[zap_instance("https://app.example.com/")])
    issue = import_zap_report(zap_json(alert)).issues[0]
    assert issue["severity"] == "medium" and issue["cwe"] == []
    assert issue["tool_rule_id"] == "3.5"
    json.dumps(issue)


@pytest.mark.parametrize("replacement", [None, 5, 1.5, True, [], {}, [["x"]], {"k": {"k": []}}, "s", b"b"])
def test_json_importers_tolerate_any_value_type(replacement):
    def mangle(value, depth=0):
        if isinstance(value, dict):
            return {key: (mangle(item, depth + 1) if isinstance(item, (dict, list)) and depth < 2
                          else replacement) for key, item in value.items()}
        if isinstance(value, list):
            return [mangle(item, depth + 1) for item in value]
        return replacement

    calls = [
        (import_zap_report, zap_json()), (import_sarif, sarif_doc()), (import_nikto, NIKTO_JSON),
        (import_wpscan_json, WPSCAN), (import_testssl_json, TESTSSL_FLAT),
        (import_testssl_json, TESTSSL_PRETTY), (import_trivy_json, TRIVY),
        (import_semgrep_json, SEMGREP),
    ]
    for importer, doc in calls:
        try:
            result = importer(mangle(copy.deepcopy(doc)))
        except ImportError_:
            continue
        json.dumps(result.to_dict())
        to_signals(dedupe_issues(result.issues))


def test_hostile_megabyte_inputs_finish_quickly():
    junk = [
        "<" * 1_000_000,
        "<OWASPZAPReport>" + "<a x='1'>" * 60_000,
        "<OWASPZAPReport><site><alerts><alertitem><desc>" + "&lt;p " * 150_000
        + "</desc></alertitem></alerts></site></OWASPZAPReport>",
        "[" * 1_000_000,
        "{\"runs\": [" + "{\"results\": [{}]}," * 50_000 + "{}]}",
        "title,severity\n" + "=" * 1_000_000,
        "title,severity\n" + ("\"" + "a,b\n" * 10) * 20_000,
        "password=" * 110_000,
        "a" * 1_000_000,
        ("Cookie: " + "x" * 50 + " token=" + "y" * 50 + " <script>" + "\n") * 8_000,
    ]
    pem_head = "-" * 5 + "BEGIN PRIVATE KEY" + "-" * 5 + " "
    big_html = "<p " * 30_000 + "<script>" * 10_000 + "&#" + "9" * 5000 + ";" + "&amp;" * 10_000
    secrets = pem_head * 2_000 + "eyJ" * 50_000
    # The URL stays under the 8192 character URL limit, so every instance is imported and
    # its hostile fields are really processed.
    instance = zap_instance("https://app.example.com/?" + "a=b&" * 1_500,
                            evidence=pem_head * 200 + "eyJ" * 3_000,
                            attack="<p " * 2_000 + "<script>" * 500 + "&amp;" * 500)
    hostile_alert = zap_alert(desc=big_html, solution=secrets, alert=big_html, otherinfo=secrets,
                              instances=[instance] * 20)
    # About 1.5 MB as JSON and 2.5 MB as XML: hostile, but inside the documented size limit.
    reports = (zap_json(hostile_alert), zap_xml(hostile_alert))
    assert 1_000_000 < len(reports[1]) < 4_000_000 < sr.MAX_REPORT_CHARS

    def run():
        start = time.perf_counter()
        for text in junk:
            assert detect_report_format(text) in (None, "csv", "zap", "sarif")
            try:
                result = import_scanner_report(text)
            except ImportError_:
                continue
            to_signals(dedupe_issues(result.issues))
        for report in reports:
            result = import_zap_report(report)
            assert len(result.issues) == 20
            for issue in result.issues:
                assert "<" not in issue["title"]
                assert len(issue["description"]) <= sr.MAX_DESCRIPTION_CHARS
                assert len(issue["evidence"]) <= sr.MAX_EVIDENCE_CHARS
            json.dumps(result.to_dict())
            assert len(to_signals(dedupe_issues(result.issues))) == 1
        return time.perf_counter() - start

    elapsed = run()
    if elapsed >= 2.0:
        # One slow run can be machine noise: measure again and keep the faster of the two.
        elapsed = min(elapsed, run())
    assert elapsed < 2.0


def test_report_larger_than_the_size_limit_is_refused_before_parsing():
    # A hostile alert repeated until the XML passes the real limit is refused, not parsed.
    padding = "<alertitem><desc>" + "&lt;p " * 100_000 + "</desc></alertitem>"
    copies = sr.MAX_REPORT_CHARS // len(padding) + 1
    report = "<OWASPZAPReport><site><alerts>" + padding * copies + "</alerts></site></OWASPZAPReport>"
    assert len(report) > sr.MAX_REPORT_CHARS
    start = time.perf_counter()
    with pytest.raises(ImportError_, match="larger than"):
        import_zap_report(report)
    assert detect_report_format(report) is None
    assert time.perf_counter() - start < 2.0


def test_control_characters_and_bidi_marks_are_cleaned():
    name = "Clean\x00 \x1b[31mred\x1b[0m ‮title\r\nsecond"
    issue = import_zap_report(zap_json(zap_alert(alert=name, desc="a\x00b\x07c‮d"))).issues[0]
    for char in ("\x00", "\x1b", "‮", "\r", "\n", "\x07"):
        assert char not in issue["title"]
        assert char not in issue["description"].replace("\n", "")
    assert issue["title"].startswith("ZAP reported: Clean")


def test_module_exports_and_supported_tools():
    for name in sr.__all__:
        assert hasattr(sr, name), name
    assert sr.SUPPORTED_TOOLS == ("zap", "sarif", "nikto", "wpscan", "testssl", "trivy",
                                  "semgrep", "csv")
    assert not hasattr(sr, "import_nuclei_json")
