"""Passive WAF / CDN / bot-management identification and block classification."""
import ast
import json
import time
from datetime import datetime, timezone

import pytest

from raven.analyzers import waf_detect
from raven.analyzers.base import Signal
from raven.analyzers.waf_detect import (
    KINDS,
    VERDICTS,
    BlockVerdict,
    WafMatch,
    classify_block,
    detect_waf,
    known_products,
    parse_retry_after,
    suggest_pacing,
    to_signals,
)

COOKIE_SECRET = "s3cr3tCookieValue_9f8e7d6c5b4a39281706"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJyZXNlYXJjaGVyIn0.c2lnbmF0dXJlLXZhbHVl"

CF_BLOCK = (
    "<html><head><title>Attention Required! | Cloudflare</title></head><body>"
    "<h1>Sorry, you have been blocked</h1>"
    "<span>Cloudflare Ray ID: <strong class=\"font-semibold\">7d1e2f3a4b5c6d7e</strong></span>"
    "</body></html>"
)
CF_CHALLENGE = (
    "<html><head><title>Just a moment...</title></head><body>"
    "<script>window._cf_chl_opt={cvId:'3'};</script></body></html>"
)
AKAMAI_DENIED = (
    "<HTML><HEAD>\n<TITLE>Access Denied</TITLE>\n</HEAD><BODY>\n<H1>Access Denied</H1>\n"
    "You don't have permission to access \"http&#58;&#47;&#47;shop&#46;example&#47;\" on this server.<P>\n"
    "Reference&#32;&#35;18&#46;2d351ab8&#46;1557333295&#46;a4e16ab\n</BODY>\n</HTML>"
)
INCAPSULA_BLOCK = (
    "<html><body><iframe src=\"/_Incapsula_Resource?CWUDNSAI=9\">"
    "Request unsuccessful. Incapsula incident ID: 1234000560012345678-123456789012345678"
    "</iframe></body></html>"
)
F5_REJECTED = (
    "<html><head><title>Request Rejected</title></head><body>The requested URL was rejected. "
    "Please consult with your administrator.<br><br>Your support ID is: 4081526273094857261"
    "<br><br><a href='javascript:history.back();'>[Go Back]</a></body></html>"
)


def _names(matches):
    return [m.product for m in matches]


def _by_product(matches, product):
    found = [m for m in matches if m.product == product]
    assert found, f"{product} not in {_names(matches)}"
    return found[0]


def _dump(*objects):
    """Everything the module emitted, as one string, for leak assertions."""
    parts = []
    for obj in objects:
        if isinstance(obj, (list, tuple)):
            parts.extend(json.dumps(item.to_dict(), ensure_ascii=False) for item in obj)
        elif isinstance(obj, dict):
            parts.append(json.dumps(obj, ensure_ascii=False))
        else:
            parts.append(json.dumps(obj.to_dict(), ensure_ascii=False))
    return "\n".join(parts)


# ---------------------------------------------------------------- signature table

def test_signature_table_covers_at_least_thirty_products_with_valid_kinds():
    products = known_products()
    assert len(products) >= 30
    assert len({(vendor, product) for vendor, product, _kind in products}) == len(products)
    assert all(kind in KINDS for _vendor, _product, kind in products)
    assert products == sorted(products)


def test_signature_table_names_the_expected_vendors():
    vendors = {vendor for vendor, _product, _kind in known_products()}
    expected = {
        "Cloudflare", "Akamai", "Amazon Web Services", "Microsoft", "Google", "Fastly", "Imperva",
        "F5", "Sucuri", "Barracuda", "Fortinet", "Citrix", "Radware", "ModSecurity", "Defiant",
        "Wallarm", "DataDome", "HUMAN", "Kasada", "Reblaze", "StackPath", "Varnish Software",
        "Vercel", "Netlify", "DDoS-Guard", "Qrator", "Alibaba Cloud", "Tencent Cloud",
        "Palo Alto Networks", "Sophos",
    }
    assert expected <= vendors


def test_signature_data_is_well_formed():
    sources = {"header", "header-value", "cookie", "cookie-prefix", "cookie-re", "body"}
    for product in waf_detect._PRODUCTS:
        assert product.sigs, product.product
        for sig in product.sigs:
            assert sig.source in sources
            assert sig.role in waf_detect._ROLES
            assert 0.0 < sig.weight <= 1.0
            if sig.source != "cookie-re":
                assert sig.key == sig.key.lower() and sig.key.strip() == sig.key
            if sig.source == "header-value":
                assert sig.value and sig.value == sig.value.lower()
            if sig.soft:
                assert sig.source == "body" and sig.role != "id"
        for label, source, key in product.ids:
            assert label and source in ("header", "body")
            if source == "body":
                waf_detect._compiled(key)   # every id pattern compiles
        for other in product.yields_to:
            assert any(p.product == other for p in waf_detect._PRODUCTS)


def test_module_is_offline_and_exposes_no_evasion_api():
    with open(waf_detect.__file__, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {"__future__", "html", "math", "re", "dataclasses", "datetime", "email",
                        "itertools", "typing", "raven"}
    assert sorted(waf_detect.__all__) == sorted([
        "ANALYZER", "BlockVerdict", "KINDS", "MAX_BODY_CHARS", "MAX_COOKIES", "MAX_HEADERS",
        "MAX_HEADER_VALUE_CHARS", "VERDICTS", "WafMatch", "classify_block", "detect_waf",
        "known_products", "parse_retry_after", "suggest_pacing", "to_signals",
    ])
    for name in waf_detect.__all__:
        assert not any(word in name.lower() for word in ("bypass", "evade", "evasion", "mutate", "solve"))


# ---------------------------------------------------------------- detection

@pytest.mark.parametrize("headers, cookies, body, product, kind", [
    ({"Server": "cloudflare", "CF-RAY": "7d1e2f3a4b5c6d7e-FRA"}, None, "", "Cloudflare CDN", "cdn"),
    ({}, {"__cf_bm": COOKIE_SECRET}, "", "Cloudflare Bot Management", "bot-management"),
    ({"Server": "AkamaiGHost"}, None, "", "Akamai Edge Platform", "cdn"),
    ({}, ["_abck", "bm_sz"], "", "Akamai Bot Manager", "bot-management"),
    ({"x-amzn-waf-action": "captcha"}, None, "", "AWS WAF", "waf"),
    ({"X-Amz-Cf-Id": "abcDEF123_-abcDEF123_-abcDEF123_-abcDEF123_-abcDEF12==",
      "Via": "1.1 abc.cloudfront.net (CloudFront)"}, None, "", "Amazon CloudFront", "cdn"),
    ({"Server": "awselb/2.0"}, None, "", "Elastic Load Balancing", "load-balancer"),
    ({"X-Azure-Ref": "0abcDEF123"}, None, "", "Azure Front Door", "cdn"),
    ({"Server": "Microsoft-Azure-Application-Gateway/v2"}, None, "", "Azure Application Gateway",
     "load-balancer"),
    ({"Via": "1.1 google"}, None, "", "Google Cloud Load Balancing", "load-balancer"),
    ({"X-Served-By": "cache-fra-eddf8230043-FRA", "X-Timer": "S1,VS0,VE1"}, None, "", "Fastly CDN", "cdn"),
    ({"X-SigSci-RequestID": "65a1b2c3d4e5f60718293a4b"}, None, "",
     "Fastly Next-Gen WAF (Signal Sciences)", "waf"),
    ({"X-Iinfo": "9-1234-0 0NNN RT(1 2) q(0 -1 -1 -1) r(0 -1)"}, None, "",
     "Imperva Cloud WAF (Incapsula)", "waf"),
    ({}, "visid_incap_123456=abc; incap_ses_1_123456=def", "", "Imperva Cloud WAF (Incapsula)", "waf"),
    ({}, ["BIGipServer~prod~pool_web"], "", "BIG-IP Local Traffic Manager", "load-balancer"),
    ({}, ["TS01a2b3c4"], "", "BIG-IP ASM / Advanced WAF", "waf"),
    ({"Server": "Sucuri/Cloudproxy", "X-Sucuri-ID": "14013"}, None, "", "Sucuri Website Firewall", "waf"),
    ({}, ["barra_counter_session"], "", "Barracuda Web Application Firewall", "waf"),
    ({}, ["FORTIWAFSID"], "", "FortiWeb", "waf"),
    ({"Via": "NS-CACHE-10.0: 1"}, None, "", "NetScaler ADC", "load-balancer"),
    ({}, ["__uzma", "__uzmb"], "", "Radware Bot Manager (ShieldSquare)", "bot-management"),
    ({"Server": "Apache mod_security"}, None, "", "ModSecurity / OWASP CRS", "waf"),
    ({}, ["wfvt_1234567890"], "", "Wordfence", "waf"),
    ({"Server": "nginx-wallarm"}, None, "", "Wallarm", "waf"),
    ({"X-DataDome": "protected"}, ["datadome"], "", "DataDome", "bot-management"),
    ({}, ["_px3", "_pxvid"], "", "PerimeterX Bot Defender", "bot-management"),
    ({"x-kpsdk-ct": "0abc"}, None, "", "Kasada", "bot-management"),
    ({"Server": "Reblaze Secure Web Gateway"}, ["rbzid"], "", "Reblaze", "waf"),
    ({"X-SP-URL": "abc"}, None, "", "StackPath Edge (CDN / WAF)", "cdn"),
    ({"X-Varnish": "32770 3", "Via": "1.1 varnish (Varnish/6.0)"}, None, "", "Varnish Cache", "cdn"),
    ({"Server": "Vercel", "X-Vercel-Id": "fra1::iad1::abcde-1700000000000-0123456789ab"}, None, "",
     "Vercel Edge Network", "cdn"),
    ({"Server": "Netlify", "X-NF-Request-ID": "01HABCDEFGHJKMNPQRSTVWXYZ0"}, None, "", "Netlify Edge", "cdn"),
    ({"Server": "ddos-guard"}, ["__ddg1_"], "", "DDoS-Guard", "ddos-protection"),
    ({"Server": "QRATOR"}, None, "", "Qrator", "ddos-protection"),
    ({}, ["acw_tc"], "", "Alibaba Cloud WAF", "waf"),
    ({}, None, "<a href='https://waf.tencent-cloud.com/'>details</a>", "Tencent Cloud WAF", "waf"),
    ({}, None, "<p>This page has been blocked in accordance with company policy</p>",
     "Palo Alto Next-Generation Firewall", "waf"),
    ({}, None, "<div>Powered by UTM Web Protection</div>", "Sophos UTM / Firewall Web Protection", "waf"),
    ({"Server": "ECS (dca/24A0)"}, None, "", "Edgecast CDN", "cdn"),
    ({"Server": "BunnyCDN-DE1-1047", "CDN-PullZone": "12345"}, None, "", "Bunny CDN", "cdn"),
    ({"Server": "istio-envoy"}, None, "", "Envoy / Istio", "load-balancer"),
])
def test_detects_product_from_passive_fingerprints(headers, cookies, body, product, kind):
    match = _by_product(detect_waf(200, headers, body, cookies=cookies), product)
    assert match.kind == kind
    assert 0.45 <= match.confidence <= 0.99
    assert match.evidence and all(isinstance(item, str) for item in match.evidence)


def test_plain_response_has_no_matches():
    headers = {"Server": "nginx", "Content-Type": "text/html", "X-Request-Id": "abc12345"}
    assert detect_waf(200, headers, "<html><body>Hello</body></html>") == []


def test_weak_marker_alone_is_not_reported():
    # Tengine is an ordinary web server; alone it does not imply Alibaba Cloud CDN.
    assert detect_waf(200, {"Server": "Tengine"}, "") == []
    assert detect_waf(200, {"X-Timer": "S1,VS0,VE1"}, "") == []


def test_evidence_accumulates_and_raises_confidence():
    one = _by_product(detect_waf(200, {"CF-Cache-Status": "HIT"}, ""), "Cloudflare CDN")
    two = _by_product(detect_waf(200, {"CF-Cache-Status": "HIT", "CF-RAY": "7d1e2f3a4b5c6d7e-FRA"}, ""),
                      "Cloudflare CDN")
    assert two.confidence > one.confidence
    assert len(two.evidence) == 2


def test_block_page_flag_is_set_only_for_the_blocking_product():
    headers = {"Server": "cloudflare", "CF-RAY": "7d1e2f3a4b5c6d7e-FRA"}
    matches = detect_waf(403, headers, CF_BLOCK)
    assert _by_product(matches, "Cloudflare WAF").is_block_page is True
    assert _by_product(matches, "Cloudflare CDN").is_block_page is False
    assert all(m.is_block_page is False for m in detect_waf(200, headers, "<p>ok</p>"))


def test_fastly_response_is_not_also_reported_as_plain_varnish():
    headers = {"Via": "1.1 varnish", "X-Served-By": "cache-lhr7321-LHR", "X-Fastly-Request-ID": "a1b2c3d4e5f6"}
    names = _names(detect_waf(200, headers, ""))
    assert "Fastly CDN" in names and "Varnish Cache" not in names


def test_set_cookie_names_are_read_from_headers_including_folded_values():
    headers = [
        ("Set-Cookie", f"__cf_bm={COOKIE_SECRET}; path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT; HttpOnly"),
        ("Set-Cookie", f"AWSALB={COOKIE_SECRET}; Path=/, AWSALBCORS={COOKIE_SECRET}; Path=/; SameSite=None"),
    ]
    matches = detect_waf(200, headers, "")
    assert "Cloudflare Bot Management" in _names(matches)
    elb = _by_product(matches, "Elastic Load Balancing")
    assert "cookie AWSALB set" in elb.evidence and "cookie AWSALBCORS set" in elb.evidence


@pytest.mark.parametrize("cookies", [
    {"visid_incap_99": COOKIE_SECRET},
    ["visid_incap_99"],
    [("visid_incap_99", COOKIE_SECRET)],
    f"other=1; visid_incap_99={COOKIE_SECRET}",
    (name for name in ["visid_incap_99"]),
])
def test_cookie_argument_accepts_common_shapes(cookies):
    match = _by_product(detect_waf(200, {}, "", cookies=cookies), "Imperva Cloud WAF (Incapsula)")
    assert match.evidence == ("cookie visid_incap_99 set",)


def test_headers_accept_mapping_pairs_bytes_and_raw_block():
    raw = "HTTP/1.1 200 OK\r\nServer: cloudflare\r\nCF-RAY: 7d1e2f3a4b5c6d7e-FRA\r\n\r\n"
    shapes = [
        {"server": "cloudflare", "cf-ray": "7d1e2f3a4b5c6d7e-FRA"},
        [("Server", "cloudflare"), ("CF-RAY", "7d1e2f3a4b5c6d7e-FRA")],
        {b"Server": b"cloudflare", b"CF-RAY": [b"7d1e2f3a4b5c6d7e-FRA"]},
        raw,
        raw.encode(),
    ]
    results = [[m.to_dict() for m in detect_waf(200, shape, "")] for shape in shapes]
    assert results[0] and all(result == results[0] for result in results)


def test_bytes_body_is_decoded_leniently():
    matches = detect_waf(403, {}, CF_BLOCK.encode() + b"\xff\xfe")
    assert "Cloudflare WAF" in _names(matches)


# ---------------------------------------------------------------- block classification

def test_cloudflare_block_page_is_blocked_with_ray_id():
    verdict = classify_block(403, {"Server": "cloudflare", "CF-RAY": "7d1e2f3a4b5c6d7e-FRA"}, CF_BLOCK)
    assert verdict.verdict == "blocked" and verdict.is_blocking
    assert (verdict.vendor, verdict.product) == ("Cloudflare", "Cloudflare WAF")
    assert verdict.request_id == "7d1e2f3a4b5c6d7e-FRA" and verdict.request_id_label == "ray id"
    assert "not an application response" in verdict.reason


def test_cloudflare_ray_id_is_read_from_body_when_header_is_absent():
    verdict = classify_block(403, {}, CF_BLOCK)
    assert verdict.verdict == "blocked" and verdict.request_id == "7d1e2f3a4b5c6d7e"


@pytest.mark.parametrize("status, headers, body", [
    (403, {"cf-mitigated": "challenge"}, ""),
    (503, {"Server": "cloudflare"}, CF_CHALLENGE),
    (200, {}, CF_CHALLENGE),
])
def test_cloudflare_challenge_is_recognised(status, headers, body):
    verdict = classify_block(status, headers, body)
    assert verdict.verdict == "challenge" and verdict.product == "Cloudflare WAF"


def test_cloudflare_rate_limit_error_page_is_rate_limited():
    verdict = classify_block(429, {"Server": "cloudflare", "Retry-After": "17"}, "error code: 1015")
    assert verdict.verdict == "rate-limited" and verdict.vendor == "Cloudflare"
    assert verdict.retry_after_seconds == 17


def test_akamai_denied_page_reference_is_entity_decoded():
    verdict = classify_block(403, {"Server": "AkamaiGHost"}, AKAMAI_DENIED)
    assert verdict.verdict == "blocked" and verdict.vendor == "Akamai"
    assert verdict.request_id == "18.2d351ab8.1557333295.a4e16ab"
    assert verdict.request_id_label == "reference"


@pytest.mark.parametrize("status, action", [(405, "captcha"), (202, "challenge")])
def test_aws_waf_action_header_is_a_challenge(status, action):
    headers = {"x-amzn-waf-action": action, "x-amzn-RequestId": "0f1e2d3c-4b5a-6978-8695-a4b3c2d1e0f9"}
    verdict = classify_block(status, headers, "")
    assert verdict.verdict == "challenge" and verdict.product == "AWS WAF"
    assert verdict.request_id == "0f1e2d3c-4b5a-6978-8695-a4b3c2d1e0f9"


def test_cloudfront_block_page_request_id_is_extracted():
    body = (
        "<H1>403 ERROR</H1><H2>The request could not be satisfied.</H2>Request blocked. We can't connect "
        "to the server for this app or website at this time.<PRE>Generated by cloudfront (CloudFront)\n"
        "Request ID: Zx9aB8cD7eF6gH5iJ4kL3mN2oP1qR0sT-uVwXyZ_0123456789ab==</PRE>"
    )
    verdict = classify_block(403, {}, body)
    assert verdict.verdict == "blocked" and verdict.product == "Amazon CloudFront"
    assert verdict.request_id == "Zx9aB8cD7eF6gH5iJ4kL3mN2oP1qR0sT-uVwXyZ_0123456789ab=="


@pytest.mark.parametrize("status, headers, body, product, request_id, label", [
    (403, {}, INCAPSULA_BLOCK, "Imperva Cloud WAF (Incapsula)",
     "1234000560012345678-123456789012345678", "incident id"),
    (200, {}, F5_REJECTED, "BIG-IP ASM / Advanced WAF", "4081526273094857261", "support id"),
    (403, {"X-Azure-Ref": "20240101T000000Z-abc"},
     "<html><body>The request is blocked.<br/><br/>Ref A: 0A1B2C3D4E5F6071 Ref B: X Ref C: Y</body></html>",
     "Azure Front Door WAF", "20240101T000000Z-abc", "azure ref"),
    (403, {"Server": "Sucuri/Cloudproxy"},
     "<title>Sucuri WebSite Firewall - Access Denied</title><td>Block ID:</td><td>XSS016</td>",
     "Sucuri Website Firewall", "XSS016", "block id"),
    (403, {}, "<h1>Application Firewall Block Page</h1>NS Transaction id: 1a2b3c4d5e",
     "NetScaler AppFirewall", "1a2b3c4d5e", "ns transaction id"),
    (403, {}, "Unauthorized Activity Has Been Detected. Case Number: 12345678-abcd",
     "Radware AppWall / Cloud WAF", "12345678-abcd", "case number"),
    (403, {}, "<html>window._pxAppId = 'PXabc12345'; window._pxUuid = '3c1d0a52-7f1b-11ee-9d1e-0242ac120002';"
              "<div id=\"px-captcha\"></div></html>",
     "PerimeterX Bot Defender", "3c1d0a52-7f1b-11ee-9d1e-0242ac120002", "reference id"),
    (405, {}, "Sorry, your request has been blocked as it may cause potential threats to the server's "
              "security. Your request ID is: 7b1a2c3d4e5f60718293a4b5c6d7e8f9 errors.aliyun.com",
     "Alibaba Cloud WAF", "7b1a2c3d4e5f60718293a4b5c6d7e8f9", "request id"),
    (403, {}, "<p class=\"fgd_icon\">.fgd_icon</p>Web Page Blocked! Attack ID: 20000051 Message ID: 000004529",
     "FortiWeb", "20000051", "attack id"),
])
def test_vendor_block_pages_yield_request_ids(status, headers, body, product, request_id, label):
    verdict = classify_block(status, headers, body)
    assert verdict.is_blocking and verdict.product == product
    assert (verdict.request_id, verdict.request_id_label) == (request_id, label)


@pytest.mark.parametrize("status, headers, body, product, expected", [
    (406, {"X-SigSci-RequestID": "65a1b2c3d4e5f60718293a4b"}, "", "Fastly Next-Gen WAF (Signal Sciences)",
     "blocked"),
    (406, {}, "Not Acceptable! This error was generated by Mod_Security.", "ModSecurity / OWASP CRS", "blocked"),
    (403, {}, "<p>Generated by Wordfence at Mon, 1 Jan 2026 00:00:00 GMT</p>", "Wordfence", "blocked"),
    (403, {"X-Vercel-Mitigated": "deny"}, "", "Vercel Firewall", "blocked"),
    (429, {"X-Vercel-Mitigated": "challenge"}, "<title>Vercel Security Checkpoint</title>", "Vercel Firewall",
     "challenge"),
    (403, {"X-DataDome": "protected"}, "<script src='https://geo.captcha-delivery.com/captcha/'></script>",
     "DataDome", "challenge"),
    (429, {"x-kpsdk-ct": "0abc"}, "", "Kasada", "challenge"),
    (302, {"Location": "https://validate.perfdrive.com/?ssa=1"}, "", "Radware Bot Manager (ShieldSquare)",
     "challenge"),
    (403, {"Server": "ddos-guard"}, "<title>DDoS-Guard</title>", "DDoS-Guard", "challenge"),
    (202, {"SG-Captcha": "challenge"}, "", "SiteGround Security", "challenge"),
    (403, {"X-Sucuri-Block": "1"}, "", "Sucuri Website Firewall", "blocked"),
    (429, {"x-envoy-ratelimited": "true"}, "", "Envoy / Istio", "rate-limited"),
])
def test_vendor_pages_are_classified(status, headers, body, product, expected):
    verdict = classify_block(status, headers, body)
    assert (verdict.verdict, verdict.product) == (expected, product)


def test_plain_success_is_not_blocked_and_has_no_request_id():
    verdict = classify_block(200, {"X-Request-Id": "abc12345"}, "<html>welcome</html>")
    assert verdict.verdict == "not-blocked" and not verdict.is_blocking
    assert verdict.request_id == "" and verdict.vendor == ""


@pytest.mark.parametrize("status", [301, 400, 401, 404, 405, 500, 502])
def test_ordinary_statuses_without_markers_are_application_responses(status):
    assert classify_block(status, {"Server": "nginx"}, "plain error").verdict == "not-blocked"


@pytest.mark.parametrize("status", [403, 406, 451, 503])
def test_ambiguous_statuses_without_markers_are_unknown(status):
    verdict = classify_block(status, {"Server": "nginx"}, "<h1>Forbidden</h1>Access denied")
    assert verdict.verdict == "unknown" and verdict.confidence <= 0.3


def test_application_403_behind_a_cdn_stays_unknown_but_keeps_the_ray_id():
    headers = {"Server": "cloudflare", "CF-RAY": "8a9b0c1d2e3f4a5b-AMS"}
    verdict = classify_block(403, headers, '{"error":"forbidden"}')
    assert verdict.verdict == "unknown" and verdict.vendor == ""
    assert verdict.request_id == "8a9b0c1d2e3f4a5b-AMS"
    assert "Cloudflare CDN" in verdict.reason


def test_captcha_widget_on_a_successful_page_is_not_a_challenge():
    body = "<form><div class=\"g-recaptcha\" data-sitekey=\"x\"></div></form>"
    verdict = classify_block(200, {}, body)
    assert verdict.verdict == "not-blocked" and "form protection" in verdict.reason


def test_captcha_widget_on_a_blocking_status_is_a_heuristic_challenge():
    body = "<html><p>Please verify you are human</p><div class=\"h-captcha\"></div></html>"
    verdict = classify_block(403, {}, body)
    assert verdict.verdict == "challenge" and verdict.vendor == ""
    assert verdict.confidence <= 0.5 and "heuristic" in verdict.reason


def test_generic_block_wording_is_blocked_with_low_confidence():
    verdict = classify_block(403, {}, "<h1>Request blocked</h1>Your request was blocked by our firewall.")
    assert verdict.verdict == "blocked" and verdict.product == "" and verdict.confidence == 0.5


def test_generic_rate_limit_headers_on_403_are_rate_limited():
    headers = {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "45"}
    verdict = classify_block(403, headers, '{"message":"API rate limit exceeded"}')
    assert verdict.verdict == "rate-limited" and verdict.retry_after_seconds == 45


def test_quoted_block_page_inside_a_large_article_is_not_a_block():
    article = "<p>lorem ipsum dolor sit amet</p>" * 4000 + CF_BLOCK
    assert len(article) > 100_000
    assert classify_block(200, {}, article).verdict == "not-blocked"
    assert all(not m.is_block_page for m in detect_waf(200, {}, article))


def test_status_dependent_marker_does_not_count_without_a_blocking_status():
    body = "<html><title>Error</title>error code: 1020</html>"
    assert classify_block(200, {}, body).verdict == "not-blocked"
    assert classify_block(403, {}, body).verdict == "blocked"
    assert "Cloudflare WAF" not in _names(detect_waf(200, {}, body))


# ---------------------------------------------------------------- Retry-After

@pytest.mark.parametrize("value, expected", [
    ("120", 120), (" 7 ", 7), ("0", 0), ("1.2", 2), ("3.0", 3), (30, 30), (2.5, 3), (b"15", 15),
    ("999999999999", 31_536_000),
])
def test_retry_after_delay_seconds(value, expected):
    assert parse_retry_after(value) == expected


@pytest.mark.parametrize("value", [None, "", "-5", "soon", "1e9", "12abc", True, float("nan"),
                                   float("inf"), -1, [], {}, "9" * 500])
def test_retry_after_rejects_garbage(value):
    assert parse_retry_after(value) is None


def test_retry_after_http_date_needs_injected_now():
    now = datetime(2026, 10, 21, 7, 27, 0, tzinfo=timezone.utc)
    date = "Wed, 21 Oct 2026 07:28:00 GMT"
    assert parse_retry_after(date) is None
    assert parse_retry_after(date, now=now) == 60
    assert parse_retry_after(date, now=now.replace(tzinfo=None)) == 60
    assert parse_retry_after("Wed, 21 Oct 2026 07:00:00 GMT", now=now) == 0
    assert parse_retry_after("Wed, 99 Foo 2026 99:99:99 GMT", now=now) is None


def test_rate_limited_verdict_carries_retry_after_from_date_and_seconds():
    now = datetime(2026, 10, 21, 7, 27, 30, tzinfo=timezone.utc)
    by_date = classify_block(429, {"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"}, "", now=now)
    assert (by_date.verdict, by_date.retry_after_seconds) == ("rate-limited", 30)
    by_seconds = classify_block("429", [("retry-after", "90")], "Too Many Requests")
    assert (by_seconds.verdict, by_seconds.retry_after_seconds, by_seconds.status) == ("rate-limited", 90, 429)
    without = classify_block(429, {}, "")
    assert without.retry_after_seconds is None and "No usable Retry-After" in without.reason


def test_503_with_retry_after_is_unknown_but_keeps_the_hint():
    verdict = classify_block(503, {"Retry-After": "300"}, "<h1>Service Unavailable</h1>")
    assert verdict.verdict == "unknown" and verdict.retry_after_seconds == 300


def test_rate_limit_reset_header_on_a_normal_response_is_not_a_wait_hint():
    assert classify_block(200, {"X-RateLimit-Reset": "30"}, "ok").retry_after_seconds is None


# ---------------------------------------------------------------- malformed and hostile input

@pytest.mark.parametrize("status", [None, True, "abc", "", 0, 99, 600, 9999, -403, 403.0, [], "4o3"])
def test_unreadable_status_never_crashes(status):
    assert detect_waf(status, {}, "") == []
    verdict = classify_block(status, {}, "")
    assert verdict.verdict == "unknown" and verdict.status is None
    assert classify_block(status, {}, CF_BLOCK).verdict == "blocked"   # strong markers still count


@pytest.mark.parametrize("headers", [
    None, 42, object(), "", b"", "no colon here", [1, 2, 3], [("only-one",)], [(None, None)],
    {"Server": None}, {"Server": object()}, {None: "x", 5: "y"}, {"Set-Cookie": [None, 7, "a=b"]},
    [("Server", ["cloud", "flare"])], {"": "empty-name"},
])
def test_malformed_headers_give_clean_results(headers):
    assert isinstance(detect_waf(200, headers, ""), list)
    assert classify_block(200, headers, "").verdict == "not-blocked"


@pytest.mark.parametrize("cookies", [42, object(), [None, 5, object()], {None: 1}, "", ";;;=;", [()]])
def test_malformed_cookies_give_clean_results(cookies):
    assert detect_waf(200, {}, "", cookies=cookies) == []


@pytest.mark.parametrize("body", [None, 12345, b"\xff\xfe\x00", "\x00" * 100, "\ud800 lone surrogate"])
def test_malformed_body_gives_clean_results(body):
    assert detect_waf(200, {}, body) == []
    assert classify_block(200, {}, body).verdict == "not-blocked"


def test_header_and_cookie_counts_are_bounded():
    headers = [(f"x-noise-{i}", "v") for i in range(50_000)] + [("Server", "cloudflare")]
    assert detect_waf(200, headers, "") == []          # the fingerprint lies beyond MAX_HEADERS
    cookies = [f"noise{i}" for i in range(50_000)] + ["__cf_bm"]
    assert detect_waf(200, {}, "", cookies=cookies) == []


def test_hostile_cookie_name_is_clipped_and_single_line():
    name = "BIGipServer" + "A" * 5000 + "\r\nInjected: header\x00"
    match = _by_product(detect_waf(200, {}, "", cookies=[name]), "BIG-IP Local Traffic Manager")
    assert all(len(item) <= 80 and "\n" not in item and "\x00" not in item for item in match.evidence)


def test_spoofed_id_with_markup_is_not_echoed():
    headers = {"CF-RAY": "<script>alert(1)</script>", "Server": "cloudflare"}
    verdict = classify_block(403, headers, "Sorry, you have been blocked")
    assert verdict.verdict == "blocked" and verdict.request_id == ""
    assert "<script>" not in _dump(verdict, to_signals(detect_waf(403, headers, ""), verdict))


@pytest.mark.parametrize("body", [
    "<" * 1_000_000,
    "Ray ID:" * 150_000,
    "&#32;" * 200_000,
    "Reference #" * 90_000,
    "support ID is: <" * 60_000,
    "<title>just a moment..." * 40_000,
    ("Request ID: " + "A" * 127 + " ") * 7_000,
])
def test_hostile_megabyte_body_is_fast(body):
    headers = {"Server": "cloudflare", "Set-Cookie": "a=b, " * 1500}
    started = time.perf_counter()
    detect_waf(403, headers, body)
    classify_block(403, headers, body)
    assert time.perf_counter() - started < 1.5


def test_body_beyond_the_bound_is_ignored():
    body = "a" * waf_detect.MAX_BODY_CHARS + CF_BLOCK
    assert classify_block(403, {}, body).verdict == "unknown"


# ---------------------------------------------------------------- redaction

def test_cookie_values_never_reach_any_output():
    headers = {
        "Server": "cloudflare",
        "CF-RAY": "7d1e2f3a4b5c6d7e-FRA",
        "Set-Cookie": [f"__cf_bm={COOKIE_SECRET}; path=/", f"cf_clearance={COOKIE_SECRET}; Secure"],
    }
    jar = {"_abck": COOKIE_SECRET, "datadome": COOKIE_SECRET, "aws-waf-token": COOKIE_SECRET}
    matches = detect_waf(403, headers, CF_BLOCK, cookies=jar)
    verdict = classify_block(403, headers, CF_BLOCK, cookies=jar)
    out = _dump(matches, verdict, to_signals(matches, verdict), suggest_pacing(verdict, current_rps=3))
    assert len(matches) >= 4
    assert COOKIE_SECRET not in out and COOKIE_SECRET[:12] not in out


def test_credential_shaped_request_id_is_redacted():
    headers = {"X-Request-Id": JWT}
    verdict = classify_block(403, headers, "<h1>Request blocked</h1> by the web application firewall")
    assert verdict.verdict == "blocked" and "redacted" in verdict.request_id
    out = _dump(verdict, to_signals([], verdict))
    assert JWT not in out and JWT[:20] not in out


def test_token_parameter_in_an_id_header_is_redacted():
    secret = "session_token=AbCdEf0123456789AbCdEf0123456789"
    verdict = classify_block(429, {"X-Correlation-Id": secret}, "")
    assert verdict.verdict == "rate-limited"
    assert secret not in _dump(verdict) and "0123456789AbCdEf" not in _dump(verdict)


# ---------------------------------------------------------------- determinism and serialisation

def test_output_is_deterministic_and_independent_of_header_order():
    pairs = [
        ("Server", "cloudflare"), ("CF-RAY", "7d1e2f3a4b5c6d7e-FRA"), ("Via", "1.1 varnish"),
        ("X-Varnish", "1 2"), ("Set-Cookie", "__cf_bm=x; path=/"), ("Set-Cookie", "_abck=y"),
        ("X-Iinfo", "1-2-3"), ("Retry-After", "5"),
    ]
    first = _dump(detect_waf(403, pairs, CF_BLOCK), classify_block(403, pairs, CF_BLOCK))
    again = _dump(detect_waf(403, pairs, CF_BLOCK), classify_block(403, pairs, CF_BLOCK))
    reordered = list(reversed(pairs))
    reordered.sort(key=lambda pair: pair[0] != "Set-Cookie")
    other = _dump(detect_waf(403, reordered, CF_BLOCK), classify_block(403, reordered, CF_BLOCK))
    assert first == again
    assert [m["product"] for m in map(json.loads, first.splitlines()[:-1])] == \
           [m["product"] for m in map(json.loads, other.splitlines()[:-1])]


def test_matches_are_sorted_by_confidence_then_name():
    headers = {"Server": "cloudflare", "CF-RAY": "7d1e2f3a4b5c6d7e-FRA", "X-Timer": "S1", "X-Served-By": "cache-x"}
    matches = detect_waf(200, headers, "", cookies=["__cf_bm", "nlbi_1"])
    keys = [(-m.confidence, m.vendor, m.product) for m in matches]
    assert keys == sorted(keys) and len(matches) >= 3


def test_results_serialise_to_json():
    headers = {"Server": "cloudflare", "Retry-After": "9"}
    matches = detect_waf(429, headers, "error code: 1015")
    verdict = classify_block(429, headers, "error code: 1015")
    payload = json.loads(json.dumps({
        "matches": [m.to_dict() for m in matches],
        "verdict": verdict.to_dict(),
        "signals": [s.to_dict() for s in to_signals(matches, verdict)],
        "pacing": suggest_pacing(verdict, current_rps=2),
    }))
    assert payload["verdict"]["verdict"] == "rate-limited"
    assert set(payload["matches"][0]) == {"vendor", "product", "kind", "confidence", "evidence", "is_block_page"}
    assert isinstance(payload["matches"][0]["evidence"], list)


def test_result_types_validate_their_fields():
    with pytest.raises(ValueError):
        WafMatch("V", "P", "firewall", 0.5)
    with pytest.raises(ValueError):
        WafMatch("V", "P", "waf", 1.5)
    with pytest.raises(ValueError):
        BlockVerdict("maybe", "reason")
    assert WafMatch("Acme", "Acme Shield", "waf", 0.5).label == "Acme Shield"
    assert WafMatch("Acme", "Shield", "waf", 0.5, ["a"]).evidence == ("a",)
    assert set(VERDICTS) == {"blocked", "challenge", "rate-limited", "not-blocked", "unknown"}


# ---------------------------------------------------------------- signals

def test_signals_describe_layers_and_verdict_without_verdict_wording():
    headers = {"Server": "cloudflare", "CF-RAY": "7d1e2f3a4b5c6d7e-FRA"}
    matches = detect_waf(403, headers, CF_BLOCK)
    signals = to_signals(matches, classify_block(403, headers, CF_BLOCK))
    assert all(isinstance(s, Signal) and s.analyzer == "waf_detect" for s in signals)
    assert signals[0].kind == "waf.block.blocked" and signals[0].severity == "low"
    assert "7d1e2f3a4b5c6d7e-FRA" in signals[0].evidence
    assert {s.kind for s in signals[1:]} == {"waf.layer.cdn", "waf.layer.waf"}
    assert all(s.severity == "info" for s in signals[1:])
    assert not any("vulnerab" in s.title.lower() or "bypass" in s.title.lower() for s in signals)


@pytest.mark.parametrize("verdict_kind, signal_kind, severity", [
    ("challenge", "waf.block.challenge", "low"),
    ("rate-limited", "waf.block.rate-limited", "medium"),
    ("unknown", "waf.block.unknown", "info"),
])
def test_signal_severity_follows_the_verdict(verdict_kind, signal_kind, severity):
    signals = to_signals([], BlockVerdict(verdict_kind, "because"))
    assert [(s.kind, s.severity) for s in signals] == [(signal_kind, severity)]


def test_not_blocked_and_empty_input_produce_no_signals():
    assert to_signals([], classify_block(200, {}, "ok")) == []
    assert to_signals([]) == [] and to_signals(None, None) == []


def test_duplicate_matches_collapse_and_wrong_types_are_rejected():
    match = WafMatch("Acme", "Shield", "waf", 0.8, ("header x-acme present",))
    assert len(to_signals([match, match])) == 1
    with pytest.raises(TypeError):
        to_signals([{"vendor": "Acme"}])
    with pytest.raises(TypeError):
        to_signals([], {"verdict": "blocked"})


# ---------------------------------------------------------------- pacing

@pytest.mark.parametrize("kind", VERDICTS)
@pytest.mark.parametrize("rps", [0, 0.0001, 0.3, 1, 2.5, 7, 50, 1e6])
@pytest.mark.parametrize("retry", [None, 0, 12, 10**9])
def test_pacing_never_recommends_a_higher_rate(kind, rps, retry):
    plan = suggest_pacing(BlockVerdict(kind, "r", retry_after_seconds=retry), current_rps=rps)
    assert 0 <= plan["recommended_rps"] <= rps
    assert 0 <= plan["pause_seconds"] <= 86_400
    assert plan["action"] in ("continue", "slow-down", "pause")
    if kind in ("rate-limited", "challenge"):
        assert plan["action"] == "pause" and plan["pause_seconds"] > 0
        assert plan["recommended_rps"] < rps or rps == 0
    if kind == "not-blocked":
        assert plan["action"] == "continue" and plan["recommended_rps"] == rps and plan["pause_seconds"] == 0


def test_rate_limited_pacing_honours_retry_after():
    plan = suggest_pacing(classify_block(429, {"Retry-After": "120"}, ""), current_rps=10)
    assert (plan["action"], plan["pause_seconds"], plan["recommended_rps"]) == ("pause", 120, 5.0)
    default = suggest_pacing(classify_block(429, {}, ""), current_rps=10)
    assert default["pause_seconds"] == 30
    floor = suggest_pacing(classify_block(429, {"Retry-After": "0"}, ""), current_rps=10)
    assert floor["pause_seconds"] == 5


def test_oversized_retry_after_is_capped_and_flagged_for_review():
    plan = suggest_pacing(classify_block(429, {"Retry-After": "99999999"}, ""), current_rps=4)
    assert plan["pause_seconds"] == 86_400 and plan["pause_capped"] and plan["resume_requires_review"]


def test_challenge_pacing_pauses_and_requires_review():
    plan = suggest_pacing(classify_block(403, {"cf-mitigated": "challenge"}, ""), current_rps=8)
    assert plan["action"] == "pause" and plan["pause_seconds"] == 60
    assert plan["recommended_rps"] == 2.0 and plan["resume_requires_review"] is True


def test_blocked_pacing_slows_down_and_unknown_keeps_rate():
    blocked = suggest_pacing(classify_block(403, {}, CF_BLOCK), current_rps=6)
    assert (blocked["action"], blocked["recommended_rps"], blocked["pause_seconds"]) == ("slow-down", 3.0, 0)
    unknown = suggest_pacing(classify_block(403, {}, ""), current_rps=6)
    assert (unknown["action"], unknown["recommended_rps"]) == ("continue", 6.0)
    hinted = suggest_pacing(classify_block(503, {"Retry-After": "40"}, ""), current_rps=6)
    assert (hinted["action"], hinted["pause_seconds"], hinted["recommended_rps"]) == ("pause", 40, 6.0)


@pytest.mark.parametrize("rps", [-1, float("nan"), float("inf"), "5", None, True, [1]])
def test_pacing_rejects_invalid_rates(rps):
    with pytest.raises(ValueError):
        suggest_pacing(BlockVerdict("not-blocked", "r"), current_rps=rps)


def test_pacing_rejects_non_verdicts():
    with pytest.raises(TypeError):
        suggest_pacing({"verdict": "blocked"}, current_rps=1)
