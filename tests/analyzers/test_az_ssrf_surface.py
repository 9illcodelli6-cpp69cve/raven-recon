"""SSRF surface map: URL-bearing inputs, internal-host classes, redaction, caps.

Every signal is a REVIEW PRIORITY, never a verdict: these tests check that the
analyzer flags the researcher's own captured inputs (names/values that look like
request targets) without inventing payloads, and that it stays quiet on clean
input, bounds hostile input, and never leaks a credential.
"""
import ast
import json
import time

import pytest

from raven.analyzers import ssrf_surface
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.ssrf_surface import (
    ANALYZER,
    KINDS,
    MAX_REQUESTS,
    MAX_SIGNALS,
    URL_NAME_KEYWORDS,
    CapturedRequest,
    analyze_ssrf_surface,
)

BASE = "https://app.example.com"
# Fake secrets assembled from pieces so no credential-shaped literal exists here.
SECRET = "S3cr" + "etSessionValue" + "9" * 10
TOKEN = "QUERYTOKEN" + "1234567890"
FAKE_JWT = "ey" + "J" + "a" * 20 + "." + "b" * 24 + "." + "c" * 24
FAKE_KEY = "sk_" + "live_" + "a" * 24


def req(url=None, **kw):
    return CapturedRequest(url=url, **kw)


def kinds(signals):
    return [s.kind for s in signals]


def by_kind(signals, kind):
    full = kind if kind.startswith(ANALYZER) else f"{ANALYZER}.{kind}"
    found = [s for s in signals if s.kind == full]
    assert found, f"{full} not in {kinds(signals)}"
    return found[0]


def dump(signals):
    return json.dumps([s.to_dict() for s in signals], sort_keys=True)


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from strings(key)
            yield from strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from strings(item)


# ----------------------------------------------------------------- URL values

def test_external_url_in_query_is_a_low_review_candidate():
    sig = by_kind(analyze_ssrf_surface(req(f"{BASE}/fetch?url=https://cdn.partner.io/a.png")),
                  "url-value")
    assert sig.severity == "low"
    assert sig.detail["host"] == "cdn.partner.io" and sig.detail["host_class"] == "public"
    assert sig.detail["source"] == "query" and sig.detail["field"] == "url"
    assert "cdn.partner.io" in sig.evidence


def test_scheme_relative_url_is_classified():
    sig = by_kind(analyze_ssrf_surface(req(f"{BASE}/go?redirect=//cdn.partner.io/x")),
                  "url-value")
    assert sig.detail["value_kind"] == "scheme-relative"
    assert sig.detail["host"] == "cdn.partner.io"


def test_title_and_contract_are_neutral():
    sig = analyze_ssrf_surface(req(f"{BASE}/f?url=https://x.io/a"))[0]
    assert sig.analyzer == ANALYZER and sig.kind in KINDS
    assert "review candidate" in sig.title.lower()
    for word in ("vulnerable", "exploitable", "payload", "confirmed"):
        assert word not in dump([sig]).lower()


# ---------------------------------------------------------------- metadata

@pytest.mark.parametrize("host", [
    "169.254.169.254", "100.100.100.200", "192.0.0.192", "[fd00:ec2::254]",
    "metadata.google.internal", "metadata.goog",
])
def test_cloud_metadata_hosts_are_high(host):
    sig = by_kind(analyze_ssrf_surface(req(f"{BASE}/img?image=http://{host}/latest/")),
                  "cloud-metadata-host")
    assert sig.severity == "high" and sig.confidence == pytest.approx(0.8)
    assert sig.detail["host_class"] == "cloud-metadata"


def test_metadata_host_as_bare_value_in_named_field():
    sig = by_kind(analyze_ssrf_surface(req(f"{BASE}/p?host=169.254.169.254")),
                  "cloud-metadata-host")
    assert sig.severity == "high"


# ---------------------------------------------------------------- internal

@pytest.mark.parametrize("host, klass", [
    ("127.0.0.1", "loopback"),
    ("127.5.5.5", "loopback"),
    ("10.1.2.3", "private"),
    ("172.16.0.9", "private"),
    ("172.31.255.1", "private"),
    ("192.168.0.5", "private"),
    ("169.254.5.5", "link-local"),
    ("0.0.0.0", "private"),
    ("[::1]", "loopback"),
    ("[fc00::1]", "private"),
    ("100.64.1.1", "shared-address"),
    ("localhost", "loopback"),
    ("db.internal", "internal-tld"),
    ("printer.local", "internal-tld"),
])
def test_internal_hosts_are_medium(host, klass):
    sig = by_kind(analyze_ssrf_surface(req(f"{BASE}/x?dest=http://{host}/a")), "internal-host")
    assert sig.severity == "medium" and sig.confidence == pytest.approx(0.7)
    assert sig.detail["host_class"] == klass


def test_internal_bare_host_flagged_without_a_url_scheme():
    sig = by_kind(analyze_ssrf_surface(req(f"{BASE}/p?host=10.0.0.5")), "internal-host")
    assert sig.detail["value_kind"] == "ip" and sig.detail["host_class"] == "private"


@pytest.mark.parametrize("host", ["8.8.8.8", "172.32.0.1", "11.0.0.1", "example.com"])
def test_public_hosts_are_not_internal(host):
    signals = analyze_ssrf_surface(req(f"{BASE}/x?url=http://{host}/a"))
    assert "ssrf_surface.internal-host" not in kinds(signals)
    assert "ssrf_surface.cloud-metadata-host" not in kinds(signals)
    assert by_kind(signals, "url-value").detail["host_class"] == "public"


# -------------------------------------------------------------- non-http scheme

@pytest.mark.parametrize("value, scheme", [
    ("file:///etc/passwd", "file"),
    ("gopher://127.0.0.1:70/_x", "gopher"),
    ("dict://attacker.example:11211/", "dict"),
    ("ftp://files.example/x", "ftp"),
    ("ldap://ldap.example/x", "ldap"),
])
def test_non_http_schemes_are_medium(value, scheme):
    signals = analyze_ssrf_surface(req(f"{BASE}/x?feed={value}"))
    # An internal/metadata host still wins; here hosts are loopback or public.
    sig = next(s for s in signals if s.kind in (
        "ssrf_surface.non-http-scheme-url", "ssrf_surface.internal-host"))
    assert sig.severity == "medium"
    if sig.kind == "ssrf_surface.non-http-scheme-url":
        assert sig.detail["scheme"] == scheme


def test_file_scheme_without_host_is_still_flagged():
    sig = by_kind(analyze_ssrf_surface(req(f"{BASE}/x?feed=file:///etc/passwd")),
                  "non-http-scheme-url")
    assert sig.detail["scheme"] == "file" and sig.detail["host"] == ""


def test_harmless_non_authority_schemes_are_not_flagged_by_value():
    # mailto:/data:/javascript: carry no host and are not SSRF schemes; only a
    # matching field name produces an (info) signal, never the value alone.
    assert analyze_ssrf_surface(req(f"{BASE}/x?note=mailto:a@b.com")) == []
    assert analyze_ssrf_surface(req(f"{BASE}/x?q=data:text/plain,hello")) == []


# -------------------------------------------------------------- name matching

@pytest.mark.parametrize("name", sorted({
    "url", "uri", "callback", "webhook", "dest", "redirect", "image", "feed",
    "proxy", "host", "next", "return", "target", "imageUrl", "redirect_uri",
    "callbackURL", "returnUrl", "webhook_endpoint",
}))
def test_url_suggestive_names_produce_at_least_an_info_signal(name):
    signals = analyze_ssrf_surface(req(f"{BASE}/go?{name}=plainvalue123"))
    assert signals, name
    assert signals[0].detail["source"] == "query"
    assert signals[0].detail["name_keywords"], name


def test_name_only_match_is_info_and_lists_keywords():
    sig = by_kind(analyze_ssrf_surface(req(f"{BASE}/go?callback=12345")), "url-named-field")
    assert sig.severity == "info" and sig.confidence == pytest.approx(0.4)
    assert "callback" in sig.detail["name_keywords"]


def test_every_name_keyword_is_lowercase_wordlike():
    for kw in URL_NAME_KEYWORDS:
        assert kw == kw.lower() and kw.isalnum()


@pytest.mark.parametrize("name", ["q", "page", "sort", "id", "comment", "qty", "color"])
def test_ordinary_names_with_plain_values_make_no_signal(name):
    assert analyze_ssrf_surface(req(f"{BASE}/list?{name}=blue")) == []


def test_hostname_like_word_does_not_trigger_the_host_keyword():
    # "hostile" / "ghost" must not match the short word "host".
    assert analyze_ssrf_surface(req(f"{BASE}/x?hostile=yes&ghost=boo")) == []


# -------------------------------------------------------------- input sources

def test_path_segments_and_matrix_parameters():
    signals = analyze_ssrf_surface(req(f"{BASE}/proxy;dest=console.internal/view"))
    sig = by_kind(signals, "internal-host")
    assert sig.detail["source"] == "path-param" and sig.detail["host"] == "console.internal"


def test_query_values_are_url_decoded():
    sig = by_kind(analyze_ssrf_surface(req(f"{BASE}/x?url=http%3A%2F%2F127.0.0.1%2Fadmin")),
                  "internal-host")
    assert sig.detail["host"] == "127.0.0.1"


def test_form_body_fields_are_read():
    sig = by_kind(analyze_ssrf_surface(req(f"{BASE}/submit", method="POST",
                  body="callback=http%3A%2F%2F192.168.1.1%2Fx&name=ok",
                  content_type="application/x-www-form-urlencoded")), "internal-host")
    assert sig.detail["source"] == "form" and sig.detail["host"] == "192.168.1.1"


def test_json_body_is_flattened_with_paths():
    body = {"webhook": "https://hooks.partner.io/x",
            "cfg": {"proxy": "http://127.0.0.1:9000"}, "name": "fine",
            "targets": ["http://10.0.0.9/a"]}
    signals = analyze_ssrf_surface(req(f"{BASE}/w", method="POST", body=body,
                                       content_type="application/json"))
    fields = {s.detail["field"] for s in signals}
    assert {"webhook", "cfg.proxy", "targets[0]"} <= fields
    assert by_kind(signals, "url-value").detail["source"] == "json"


def test_sniffed_json_body_without_content_type():
    body = '{"redirect": "http://169.254.169.254/"}'
    sig = by_kind(analyze_ssrf_surface(req(f"{BASE}/w", method="POST", body=body)),
                  "cloud-metadata-host")
    assert sig.detail["source"] == "json"


def test_multipart_body_is_not_parsed():
    assert analyze_ssrf_surface(req(f"{BASE}/u", method="POST", body="--x\r\nurl=http://10.0.0.1/",
                                    content_type="multipart/form-data; boundary=x")) == []


# ------------------------------------------------------------------- headers

def test_internal_host_header_is_medium():
    sig = by_kind(analyze_ssrf_surface(req(BASE + "/", headers={"Host": "127.0.0.1:8080"})),
                  "internal-host")
    assert sig.detail["source"] == "header" and sig.detail["host"] == "127.0.0.1"


def test_override_headers_flag_external_values_but_host_header_does_not():
    override = analyze_ssrf_surface(req(BASE + "/", headers={
        "X-Original-URL": "http://partner.example/admin"}))
    assert by_kind(override, "url-value").detail["source"] == "header"
    # A plain public Host/Referer/Origin header is normal traffic -> no signal.
    assert analyze_ssrf_surface(req(BASE + "/", headers={
        "Host": "app.example.com", "Referer": "https://app.example.com/a",
        "Origin": "https://app.example.com"})) == []


def test_forwarded_host_internal_is_flagged():
    sig = by_kind(analyze_ssrf_surface(req(BASE + "/", headers={
        "X-Forwarded-Host": "console.internal"})), "internal-host")
    assert sig.detail["host"] == "console.internal"


def test_non_ssrf_headers_are_ignored_even_when_internal():
    # X-Forwarded-For / X-Real-IP are client-IP headers, not request routing.
    assert analyze_ssrf_surface(req(BASE + "/", headers={
        "X-Forwarded-For": "10.0.0.1", "X-Real-IP": "192.168.0.1",
        "User-Agent": "scanner/1.0", "Accept": "*/*"})) == []


def test_credential_headers_are_never_read():
    signals = analyze_ssrf_surface(req(BASE + "/", headers={
        "Authorization": "Bearer " + SECRET, "Cookie": "sid=" + SECRET,
        "X-Api-Key": SECRET}))
    assert signals == []
    assert SECRET not in dump(signals)


def test_raw_header_block_is_accepted():
    block = "GET / HTTP/1.1\r\nHost: 10.0.0.1\r\nAccept: */*\r\n\r\n"
    sig = by_kind(analyze_ssrf_surface(req(headers=block)), "internal-host")
    assert sig.detail["host"] == "10.0.0.1"


# ----------------------------------------------------------- credential safety

@pytest.mark.parametrize("name", ["token", "access_token", "password", "api_key",
                                  "sessionid", "client_secret", "csrfToken"])
def test_credential_named_fields_are_never_emitted(name):
    signals = analyze_ssrf_surface(req(f"{BASE}/x?{name}=http://127.0.0.1/a"))
    assert signals == []
    assert "127.0.0.1" not in dump(signals)


@pytest.mark.parametrize("value", [FAKE_JWT, FAKE_KEY, "Bearer " + SECRET])
def test_credential_shaped_values_are_skipped(value):
    from urllib.parse import quote
    signals = analyze_ssrf_surface(req(f"{BASE}/x?url=" + quote(value)))
    assert signals == []
    assert value not in dump(signals)


def test_userinfo_and_token_query_params_in_a_value_are_redacted():
    url = f"{BASE}/f?url=https://user:{SECRET}@x.io/cb?access_token={TOKEN}"
    signals = analyze_ssrf_surface(req(url))
    text = dump(signals)
    assert signals and SECRET not in text and TOKEN not in text
    assert by_kind(signals, "url-value").detail["host"] == "x.io"


def test_request_url_userinfo_never_reaches_location():
    url = f"https://admin:{SECRET}@app.example.com/f?url=http://10.0.0.1/"
    signals = analyze_ssrf_surface(req(url))
    assert signals and SECRET not in dump(signals)
    assert all("admin:" not in s.location for s in signals)


def test_evidence_is_clipped_and_single_line():
    long_url = "https://host.example/" + "a" * 500
    sig = analyze_ssrf_surface(req(f"{BASE}/f?url={long_url}"))[0]
    assert len(sig.evidence) <= 120 and "\n" not in sig.evidence


# ------------------------------------------------------ ordering / determinism

def _mixed():
    return [
        req(f"{BASE}/a?image=http://169.254.169.254/latest/"),
        req(f"{BASE}/b?dest=http://10.0.0.1/x"),
        req(f"{BASE}/c?url=https://partner.io/a"),
        req(f"{BASE}/d?callback=12345"),
        req(f"{BASE}/e?feed=file:///etc/passwd"),
    ]


def test_signals_sorted_by_review_priority_highest_first():
    signals = analyze_ssrf_surface(_mixed())
    assert signals == sort_signals(signals)
    assert [s.rank for s in signals] == sorted((s.rank for s in signals), reverse=True)
    assert signals[0].kind == "ssrf_surface.cloud-metadata-host"
    assert signals[0].severity == "high"


def test_output_is_deterministic_and_order_independent():
    forward = dump(analyze_ssrf_surface(_mixed()))
    assert forward == dump(analyze_ssrf_surface(_mixed()))
    assert forward == dump(analyze_ssrf_surface(list(reversed(_mixed()))))


def test_identical_field_across_requests_is_deduplicated():
    one = analyze_ssrf_surface([req(f"{BASE}/x?url=http://10.0.0.1/a")])
    many = analyze_ssrf_surface([req(f"{BASE}/x?url=http://10.0.0.1/a")] * 5)
    assert kinds(one) == kinds(many) == ["ssrf_surface.internal-host"]


def test_distinct_hosts_on_the_same_field_each_get_a_signal():
    signals = analyze_ssrf_surface([
        req(f"{BASE}/x?url=http://10.0.0.1/a"),
        req(f"{BASE}/x?url=http://10.0.0.2/a"),
    ])
    assert len(signals) == 2 and set(kinds(signals)) == {"ssrf_surface.internal-host"}


def test_inputs_are_not_mutated():
    headers = {"X-Forwarded-Host": "10.0.0.1"}
    body = {"url": "http://127.0.0.1/x"}
    snapshot = json.dumps([headers, body], sort_keys=True)
    analyze_ssrf_surface(req(BASE + "/", headers=headers, body=body,
                             content_type="application/json"))
    assert json.dumps([headers, body], sort_keys=True) == snapshot


# ------------------------------------------------------------- input handling

def test_accepts_single_request_iterable_and_none():
    one = req(f"{BASE}/x?url=http://10.0.0.1/a")
    assert kinds(analyze_ssrf_surface(one)) == kinds(analyze_ssrf_surface([one])) \
        == kinds(analyze_ssrf_surface(iter((one,))))
    assert analyze_ssrf_surface(None) == [] and analyze_ssrf_surface([]) == []


@pytest.mark.parametrize("bad", ["https://x", b"raw", {"url": "x"}, 42, [object()], [None]])
def test_wrong_types_raise_type_error(bad):
    with pytest.raises(TypeError):
        analyze_ssrf_surface(bad)


def test_request_without_url_body_or_headers_is_empty():
    assert analyze_ssrf_surface(req()) == []
    assert analyze_ssrf_surface(req(url="")) == []


@pytest.mark.parametrize("url", [
    "not a url", "ftp://[::1", "//evil.example/x", "/relative/path?url=http://10.0.0.1/a",
    "https://" + "a" * 20000 + "/x",
])
def test_odd_urls_never_crash(url):
    signals = analyze_ssrf_surface(req(url))
    for sig in signals:
        assert isinstance(sig, Signal) and len(sig.location) <= 300
    json.loads(dump(signals))


def test_path_only_url_still_reads_query_targets():
    sig = by_kind(analyze_ssrf_surface(req("/relative/path?url=http://10.0.0.1/a")),
                  "internal-host")
    assert sig.detail["host"] == "10.0.0.1"


# ------------------------------------------------------------------- caps

def test_request_cap_is_reported():
    # Clean requests (no URL-bearing field) so the request cap, not the signal
    # cap, is the one that trips.
    many = [req(f"{BASE}/list?page={i}") for i in range(MAX_REQUESTS + 3)]
    signals = analyze_ssrf_surface(many)
    trunc = by_kind(signals, "input-truncated")
    assert trunc.detail["dropped_requests"] == 3


def test_signal_cap_bounds_output():
    many = [req(f"{BASE}/x?url=http://{i}.{i}.{i}.{i % 255 + 1}/a") for i in range(MAX_SIGNALS + 50)]
    signals = analyze_ssrf_surface(many)
    assert len(signals) <= MAX_SIGNALS + 1  # +1 for the input-truncated signal
    assert "ssrf_surface.input-truncated" in kinds(signals)


def test_huge_body_and_many_fields_do_not_blow_up():
    body = "&".join(f"p{i}=http://10.0.0.{i % 255}/a" for i in range(50_000))
    signals = analyze_ssrf_surface(req(f"{BASE}/x", method="POST", body=body,
                                       content_type="application/x-www-form-urlencoded"))
    assert isinstance(signals, list)
    assert all(isinstance(s, Signal) for s in signals)


def test_one_megabyte_of_hostile_input_is_quick():
    blob = "http://" + ("a." * 200_000) + "10.0.0.1"
    hostile = req("https://app.example.com/" + "p" * 500_000 + "?url=" + blob,
                  headers=[(f"x-{i}", "v") for i in range(5_000)],
                  body="x=" + "<" * 500_000, content_type="application/x-www-form-urlencoded")
    start = time.perf_counter()
    signals = analyze_ssrf_surface([hostile] + [req(f"{BASE}/q?url=http://pub{i}.io/a")
                                                for i in range(100)])
    assert time.perf_counter() - start < 2.0
    assert isinstance(signals, list) and len(dump(signals)) < 400_000


# ------------------------------------------------------------- hostile content

@pytest.mark.parametrize("value", [
    "http://10.0.0.1\r\nX-Injected: 1", "http://a\x00b/", "javascript:alert(1)",
    "\u202ehttp://evil", "http://[::1", "http://" + "x" * 5000, "http://例え.テスト/",
])
def test_hostile_values_never_crash_and_stay_printable(value):
    from urllib.parse import quote
    signals = analyze_ssrf_surface(req(f"{BASE}/x?url=" + quote(value, safe=":/@?=&") + "&dest=" + value))
    for sig in signals:
        for text in strings(sig.to_dict()):
            assert text.isprintable() and len(text) <= 400, repr(text[:80])
    json.loads(dump(signals))


def test_no_signal_output_claims_a_verdict():
    signals = analyze_ssrf_surface(_mixed())
    text = dump(signals).lower()
    for word in ("vulnerable", "exploitable", "payload", "0wn", "confirmed vuln"):
        assert word not in text
    for sig in signals:
        for key in ("observed", "inferred", "not_established", "next_steps"):
            assert key in sig.detail
        assert any("review priority only" in line for line in sig.detail["not_established"])


def test_next_steps_do_not_emit_internal_urls_to_try():
    sig = by_kind(analyze_ssrf_surface(req(f"{BASE}/x?image=http://169.254.169.254/")),
                  "cloud-metadata-host")
    joined = " ".join(sig.detail["next_steps"])
    assert "169.254.169.254" not in joined   # evidence shows the capture; next_steps never do
    assert "http://" not in joined and "https://" not in joined


# ------------------------------------------------------------- module contract

def test_module_docstring_states_the_golden_rule():
    assert "Signals are review priorities, never verdicts" in (ssrf_surface.__doc__ or "")


def test_module_is_offline_and_standard_library_only():
    with open(ssrf_surface.__file__, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "ipaddress", "json", "re", "dataclasses",
                        "typing", "urllib", "raven"}
    for banned in ("socket", "subprocess", "os", "requests", "http", "pickle",
                   "ctypes", "urllib.request"):
        assert banned.split(".")[0] not in imported or banned.split(".")[0] in {"urllib"}
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"eval", "exec", "open", "compile", "__import__"}
    # open() is used only in this test file, never in the module.
    with open(ssrf_surface.__file__, encoding="utf-8") as handle:
        source = handle.read()
    for forbidden in ("eval(", "exec(", "open(", "subprocess", "socket.", "urlopen"):
        assert forbidden not in source
    assert set(ssrf_surface.__all__) <= set(dir(ssrf_surface))


def test_all_emitted_kinds_are_declared():
    produced = set(kinds(analyze_ssrf_surface(_mixed())))
    produced.add("ssrf_surface.input-truncated")
    assert produced <= set(KINDS)
