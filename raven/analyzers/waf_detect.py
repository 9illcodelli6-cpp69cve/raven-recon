"""Passive WAF, CDN and bot-management identification.

Works on a response RAVEN has already captured (status, headers, body and the
cookie names it set) and answers two questions for the researcher:

* *What sits in front of the target?* :func:`detect_waf` names the WAF, CDN,
  bot-management, DDoS-protection and load-balancer products whose fingerprints
  appear in the response.
* *Is this response the application talking, or the protection layer?*
  :func:`classify_block` tells a vendor block page, a challenge / CAPTCHA
  interstitial and a rate-limit answer apart from an ordinary application
  response, parses ``Retry-After`` into seconds and extracts the vendor's
  request / ray / incident id so it can go into the researcher's notes.

:func:`suggest_pacing` turns a verdict into a pacing recommendation. It only
ever recommends the same or a lower request rate, and a pause when the target
rate-limits or challenges. The purpose is to *respect* the protection layer:
this module classifies and nothing else. It contains no bypass or evasion
technique, mutates no payload and solves no challenge.

Limits
------
* The signature table is hand-written from publicly documented vendor behaviour
  (header names, cookie names, block-page wording). It has not been validated
  against live traffic from every product, vendors change their pages, and
  operators customise them. Treat every match as a hint with a confidence, not
  as proof; absence of a match does not mean there is no WAF.
* Fingerprints can be spoofed by the target. Nothing here is a security
  decision.
* Some products cannot be told apart passively (for example an AWS WAF block
  served through an ALB is a bare ``403 Forbidden``). Those cases are returned
  as ``unknown`` rather than guessed.
* Generic markers (a CAPTCHA widget on a 403 page, "request blocked" wording)
  are heuristics and carry low confidence. A CAPTCHA widget on a 2xx page is
  treated as ordinary form protection, not as an interstitial.
* Only cookie *names* are ever read or reported. Cookie values, and anything
  credential-shaped in an id header, never reach ``evidence`` or ``detail``.
* Input is bounded: ``MAX_HEADERS`` headers, ``MAX_HEADER_VALUE_CHARS`` per
  value, ``MAX_COOKIES`` cookie names and ``MAX_BODY_CHARS`` of body.
* ``Retry-After`` given as an HTTP date needs an injected ``now``; without it
  the date is not converted and ``retry_after_seconds`` stays ``None``.
"""
from __future__ import annotations

import html
import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from itertools import islice
from typing import Any, Iterable, Mapping

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "BlockVerdict",
    "KINDS",
    "MAX_BODY_CHARS",
    "MAX_COOKIES",
    "MAX_HEADERS",
    "MAX_HEADER_VALUE_CHARS",
    "VERDICTS",
    "WafMatch",
    "classify_block",
    "detect_waf",
    "known_products",
    "parse_retry_after",
    "suggest_pacing",
    "to_signals",
]

ANALYZER = "waf_detect"

KINDS = ("waf", "cdn", "bot-management", "ddos-protection", "load-balancer")
VERDICTS = ("blocked", "challenge", "rate-limited", "not-blocked", "unknown")

MAX_HEADERS = 256
MAX_HEADER_VALUE_CHARS = 8192
MAX_COOKIES = 256
MAX_BODY_CHARS = 512_000

_MAX_NAME_CHARS = 256
_MAX_RAW_HEADER_CHARS = 65_536
_MAX_EVIDENCE_ITEMS = 8
_MAX_ID_CHARS = 160
# Block pages are small; ids are looked for in the head of the body only.
_ID_SCAN_CHARS = 200_000
# A body marker on a large 2xx/3xx page is far more likely an article that
# quotes a block page than a block page itself.
_SMALL_PAGE_CHARS = 100_000
# Below this a lone weak marker (a product name in an article) is not reported.
_MIN_CONFIDENCE = 0.45
# A status-dependent marker seen without a blocking status says little by itself.
_SOFT_DOWNGRADE = 0.35
_MAX_RETRY_AFTER = 31_536_000

# Statuses at which "soft" vendor wording is accepted as a block page.
_BLOCK_STATUSES = frozenset({400, 401, 403, 405, 406, 409, 418, 429, 444, 451, 501, 503})
# Statuses at which vendor-neutral wording is accepted (narrower on purpose:
# a login page answering 401 with a CAPTCHA widget is not an interstitial).
_GENERIC_STATUSES = frozenset({403, 405, 406, 418, 429, 451, 503})
# Without any marker these could be either the application or a silent block.
_AMBIGUOUS_STATUSES = frozenset({403, 406, 418, 444, 451, 503})

_ROLES = ("id", "block", "challenge", "rate")

_REF_429 = "https://www.rfc-editor.org/rfc/rfc6585#section-4"
_REF_RETRY_AFTER = "https://www.rfc-editor.org/rfc/rfc9110#field.retry-after"


# --------------------------------------------------------------------------
# Result types
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class WafMatch:
    """One product observed in front of the target."""

    vendor: str
    product: str
    kind: str                      # one of KINDS
    confidence: float              # 0.0 - 1.0
    evidence: tuple = ()           # short factual strings, never cookie values
    is_block_page: bool = False    # the response is this product's block/challenge page

    def __post_init__(self):
        if self.kind not in KINDS:
            raise ValueError(f"kind must be one of {KINDS}")
        if not 0.0 <= float(self.confidence) <= 1.0:
            raise ValueError("confidence must be between 0.0 and 1.0")
        object.__setattr__(self, "confidence", float(self.confidence))
        object.__setattr__(self, "evidence", tuple(self.evidence))

    @property
    def label(self) -> str:
        return _label(self.vendor, self.product)

    def to_dict(self) -> dict:
        return {
            "vendor": self.vendor,
            "product": self.product,
            "kind": self.kind,
            "confidence": round(self.confidence, 3),
            "evidence": list(self.evidence),
            "is_block_page": self.is_block_page,
        }


@dataclass(frozen=True)
class BlockVerdict:
    """Whether a response is a block, a challenge, a rate limit or the application."""

    verdict: str                   # one of VERDICTS
    reason: str
    status: int | None = None
    vendor: str = ""               # who served the block page, when recognised
    product: str = ""
    confidence: float = 0.5
    request_id: str = ""           # vendor request / ray / incident id for the notes
    request_id_label: str = ""     # e.g. "ray id", "incident id", "support id"
    retry_after_seconds: int | None = None
    evidence: tuple = ()

    def __post_init__(self):
        if self.verdict not in VERDICTS:
            raise ValueError(f"verdict must be one of {VERDICTS}")
        if not 0.0 <= float(self.confidence) <= 1.0:
            raise ValueError("confidence must be between 0.0 and 1.0")
        object.__setattr__(self, "confidence", float(self.confidence))
        object.__setattr__(self, "evidence", tuple(self.evidence))

    @property
    def is_blocking(self) -> bool:
        """True when the protection layer, not the application, answered."""
        return self.verdict in ("blocked", "challenge", "rate-limited")

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "reason": self.reason,
            "status": self.status,
            "vendor": self.vendor,
            "product": self.product,
            "confidence": round(self.confidence, 3),
            "request_id": self.request_id,
            "request_id_label": self.request_id_label,
            "retry_after_seconds": self.retry_after_seconds,
            "evidence": list(self.evidence),
        }


# --------------------------------------------------------------------------
# Signature data
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class _Sig:
    source: str        # header | header-value | cookie | cookie-prefix | cookie-re | body
    key: str           # header name, cookie name / prefix / pattern, or body marker
    weight: float      # how distinctive the marker is on its own
    role: str = "id"   # id: presence only; block / challenge / rate: page type
    value: str = ""    # header-value: lowercase substring ("^" prefix = startswith)
    soft: bool = False  # page-type role only counts together with a blocking status


@dataclass(frozen=True)
class _Product:
    vendor: str
    product: str
    kind: str
    sigs: tuple
    ids: tuple = ()           # (label, "header" | "body", header name | regex)
    status_roles: tuple = ()  # (status, role): status plus any hit implies the role
    yields_to: tuple = ()     # product names that make this match redundant


def _h(name: str, weight: float, role: str = "id") -> _Sig:
    return _Sig("header", name, weight, role)


def _hv(name: str, value: str, weight: float, role: str = "id") -> _Sig:
    return _Sig("header-value", name, weight, role, value)


def _c(name: str, weight: float, role: str = "id") -> _Sig:
    return _Sig("cookie", name, weight, role)


def _cp(prefix: str, weight: float, role: str = "id") -> _Sig:
    return _Sig("cookie-prefix", prefix, weight, role)


def _cr(pattern: str, weight: float) -> _Sig:
    return _Sig("cookie-re", pattern, weight)


def _b(marker: str, weight: float, role: str = "id", soft: bool = False) -> _Sig:
    return _Sig("body", marker, weight, role, soft=soft)


# Up to three short tags between a label and its value ("ID: <strong>123</strong>").
_TAGS = r"(?:<[^>]{0,80}>\s{0,8}){0,3}"

_RE_CF_RAY = r"Ray ID:\s{0,8}" + _TAGS + r"([0-9a-f]{12,32})"
_RE_AKAMAI_REF = r"Reference\s{0,3}#\s{0,3}([0-9a-f]{1,10}(?:\.[0-9a-f]{1,16}){2,6})"
_RE_CLOUDFRONT_ID = r"Request ID:\s{0,8}([A-Za-z0-9_=\-]{16,128})"
_RE_AZURE_REF = r"Ref A:\s{0,8}([0-9A-Za-z]{8,64})"
_RE_INCAPSULA_ID = r"incident ID:\s{0,8}([0-9]{4,40}(?:-[0-9]{4,40}){0,3})"
_RE_F5_SUPPORT = r"support ID is:?\s{0,8}" + _TAGS + r"([0-9a-f][0-9a-f\-]{5,39})"
_RE_SUCURI_BLOCK = r"Block ID:\s{0,8}" + _TAGS + r"([A-Z0-9]{3,32})"
_RE_FORTI_ATTACK = r"Attack ID:?\s{0,8}" + _TAGS + r"([0-9]{4,20})"
_RE_FORTI_MESSAGE = r"Message ID:?\s{0,8}" + _TAGS + r"([0-9]{4,24})"
_RE_NS_TXN = r"NS Transaction id:\s{0,8}([0-9a-f]{4,64})"
_RE_NS_APPFW = r"AppFW Session id:\s{0,8}([0-9a-f]{4,64})"
_RE_RADWARE_CASE = r"Case Number:?\s{0,8}" + _TAGS + r"([0-9A-Za-z\-]{4,64})"
# "Your request ID is: ..." and its Chinese form used by Alibaba and Tencent pages.
_RE_CN_REQUEST = (
    r"(?:request ID is|\u8bf7\u6c42ID\u662f?)[:\uff1a]?\s{0,8}" + _TAGS + r"([0-9a-f][0-9a-f\-]{11,63})"
)
_RE_PX_UUID = r"_pxUuid\s{0,4}=\s{0,4}[\"']([0-9a-f\-]{16,64})"
_RE_VARNISH_XID = r"XID:\s{0,8}([0-9]{2,20})"

_TENCENT_WAF_TITLE = "\u817e\u8baf\u4e91web\u5e94\u7528\u9632\u706b\u5899"

_PRODUCTS: tuple = (
    # ---- Cloudflare -------------------------------------------------------
    _Product("Cloudflare", "Cloudflare CDN", "cdn", (
        _h("cf-ray", 0.9), _hv("server", "cloudflare", 0.9), _h("cf-cache-status", 0.8),
        _h("cf-request-id", 0.7), _hv("report-to", "nel.cloudflare.com", 0.6),
        _c("__cfduid", 0.7), _c("_cfuvid", 0.6), _c("__cflb", 0.6),
        _b("cloudflare ray id:", 0.6), _b("cf-error-details", 0.5),
    ), ids=(("ray id", "header", "cf-ray"), ("ray id", "body", _RE_CF_RAY))),
    _Product("Cloudflare", "Cloudflare WAF", "waf", (
        _hv("cf-mitigated", "challenge", 0.95, "challenge"), _h("cf-chl-bypass", 0.6),
        _b("attention required! | cloudflare", 0.9, "block"),
        _b("sorry, you have been blocked", 0.6, "block"),
        _b("error code: 1020", 0.8, "block", soft=True),
        _b("error code: 1010", 0.75, "block", soft=True),
        _b("error code: 1012", 0.75, "block", soft=True),
        _b("error code: 1006", 0.75, "block", soft=True),
        _b("error code: 1007", 0.75, "block", soft=True),
        _b("error code: 1008", 0.75, "block", soft=True),
        _b("error code: 1009", 0.75, "block", soft=True),
        _b("error code: 1015", 0.85, "rate", soft=True),
        _b("you are being rate limited", 0.6, "rate", soft=True),
        _b("<title>just a moment...</title>", 0.85, "challenge"),
        _b("_cf_chl_opt", 0.9, "challenge"),
        _b("cf-browser-verification", 0.8, "challenge"),
        _b("cf-captcha-container", 0.8, "challenge"),
        _b("checking your browser before accessing", 0.7, "challenge"),
    ), ids=(("ray id", "header", "cf-ray"), ("ray id", "body", _RE_CF_RAY))),
    _Product("Cloudflare", "Cloudflare Bot Management", "bot-management", (
        _c("__cf_bm", 0.85), _c("cf_clearance", 0.7), _cp("cf_chl_", 0.6),
    )),
    _Product("Cloudflare", "Cloudflare Turnstile", "bot-management", (
        _b("challenges.cloudflare.com/turnstile", 0.85), _b("cf-turnstile", 0.6),
    )),
    # ---- Akamai -----------------------------------------------------------
    _Product("Akamai", "Akamai Edge Platform", "cdn", (
        _hv("server", "akamaighost", 0.9), _hv("server", "akamainetstorage", 0.85),
        _h("akamai-grn", 0.9), _h("x-akamai-transformed", 0.85), _h("x-akamai-request-id", 0.85),
        _h("x-akamai-staging", 0.8), _h("akamai-cache-status", 0.85),
        _h("x-akamai-session-info", 0.8), _hv("server-timing", "ak_p", 0.7),
        _h("x-edgeconnect-midmile-rtt", 0.7), _h("x-edgeconnect-origin-mex-latency", 0.7),
        _h("x-check-cacheable", 0.6), _cp("akacd_", 0.7), _c("aka_a2", 0.6),
    ), ids=(("reference", "header", "akamai-grn"), ("request id", "header", "x-akamai-request-id"))),
    _Product("Akamai", "Kona Site Defender", "waf", (
        _b("errors.edgesuite.net", 0.9, "block"),
        _b("errors&#46;edgesuite&#46;net", 0.9, "block"),
        _b("reference&#32;&#35;", 0.8, "block"),
        _b("reference #", 0.2),
    ), ids=(("reference", "body", _RE_AKAMAI_REF),)),
    _Product("Akamai", "Akamai Bot Manager", "bot-management", (
        _c("_abck", 0.9), _c("bm_sz", 0.85), _c("ak_bmsc", 0.85), _c("bm_sv", 0.85),
        _c("bm_mi", 0.8), _c("bm_so", 0.7), _c("bm_s", 0.6), _c("sec_cpt", 0.7),
        _b("sec-if-cpt-container", 0.8, "challenge"), _b("sec-cpt-if", 0.7, "challenge"),
    ), ids=(("reference", "body", _RE_AKAMAI_REF),)),
    # ---- Amazon Web Services ----------------------------------------------
    _Product("Amazon Web Services", "AWS WAF", "waf", (
        _hv("x-amzn-waf-action", "challenge", 0.95, "challenge"),
        _hv("x-amzn-waf-action", "captcha", 0.95, "challenge"),
        _h("x-amzn-waf-action", 0.9), _c("aws-waf-token", 0.9),
        _b("captcha.awswaf.com", 0.9, "challenge"), _b("window.gokuprops", 0.85, "challenge"),
        _b("token.awswaf.com", 0.85), _b("awswafintegration", 0.8),
    ), ids=(("request id", "header", "x-amzn-requestid"), ("trace id", "header", "x-amzn-trace-id"))),
    _Product("Amazon Web Services", "Amazon CloudFront", "cdn", (
        _h("x-amz-cf-id", 0.9), _h("x-amz-cf-pop", 0.9), _hv("via", "cloudfront", 0.85),
        _hv("x-cache", "cloudfront", 0.85), _hv("server", "cloudfront", 0.9),
        _b("generated by cloudfront", 0.85), _cp("cloudfront-", 0.6),
        # CloudFront's own 403 page; usually an attached AWS WAF or a geo restriction.
        _b("request blocked. we can't connect to the server for this app or website", 0.7, "block"),
    ), ids=(("request id", "header", "x-amz-cf-id"), ("request id", "body", _RE_CLOUDFRONT_ID))),
    _Product("Amazon Web Services", "Elastic Load Balancing", "load-balancer", (
        _hv("server", "awselb", 0.9), _c("awsalb", 0.85), _c("awsalbcors", 0.85),
        _c("awsalbtg", 0.8), _c("awsalbtgcors", 0.8), _c("awselb", 0.85), _c("awselbcors", 0.8),
        _cp("awsalbapp-", 0.8), _h("x-amzn-trace-id", 0.5),
    ), ids=(("trace id", "header", "x-amzn-trace-id"),)),
    _Product("Amazon Web Services", "Amazon API Gateway", "load-balancer", (
        _h("x-amz-apigw-id", 0.9), _h("x-amzn-errortype", 0.5),
    ), ids=(("request id", "header", "x-amzn-requestid"),)),
    # ---- Microsoft Azure --------------------------------------------------
    _Product("Microsoft", "Azure Front Door", "cdn", (
        _h("x-azure-ref", 0.85), _h("x-fd-healthprobe", 0.8), _h("x-azure-fdid", 0.8),
        _h("x-azure-originstatuscode", 0.7), _h("x-fd-int-roxy-purgeid", 0.7),
        _h("x-msedge-ref", 0.6), _c("aslbsa", 0.7), _c("aslbsacors", 0.7),
    ), ids=(("azure ref", "header", "x-azure-ref"),)),
    _Product("Microsoft", "Azure Front Door WAF", "waf", (
        _b("the request is blocked.", 0.6, "block", soft=True), _b("ref a:", 0.2),
    ), ids=(("azure ref", "header", "x-azure-ref"), ("azure ref", "body", _RE_AZURE_REF))),
    _Product("Microsoft", "Azure Application Gateway", "load-balancer", (
        _hv("server", "microsoft-azure-application-gateway", 0.95),
        _c("applicationgatewayaffinity", 0.9), _c("applicationgatewayaffinitycors", 0.9),
        _b("microsoft-azure-application-gateway", 0.8),
    )),
    _Product("Microsoft", "Azure Application Gateway WAF", "waf", (
        _b("<center>microsoft-azure-application-gateway", 0.75, "block", soft=True),
    )),
    # ---- Google Cloud -----------------------------------------------------
    _Product("Google", "Google Cloud Load Balancing", "load-balancer", (
        _hv("via", "1.1 google", 0.8), _hv("server", "google frontend", 0.8),
        _h("x-cloud-trace-context", 0.6), _c("gclb", 0.8),
    ), ids=(("trace id", "header", "x-cloud-trace-context"),)),
    # Cloud Armor adds no header of its own; only its default deny bodies are known.
    _Product("Google", "Google Cloud Armor", "waf", (
        _b("<title>403</title>403 forbidden", 0.5, "block", soft=True),
        _b("<title>429</title>429 too many requests", 0.5, "rate", soft=True),
    )),
    # ---- Fastly -----------------------------------------------------------
    _Product("Fastly", "Fastly CDN", "cdn", (
        _h("x-fastly-request-id", 0.9), _h("fastly-debug-digest", 0.85),
        _h("fastly-debug-path", 0.85), _h("fastly-debug-ttl", 0.85), _h("fastly-restarts", 0.8),
        _h("fastly-io-info", 0.8), _hv("x-served-by", "cache-", 0.8), _hv("server", "fastly", 0.8),
        _h("x-timer", 0.4), _b("fastly error: unknown domain", 0.9), _b("<title>fastly error", 0.8),
    ), ids=(("request id", "header", "x-fastly-request-id"),)),
    _Product("Fastly", "Fastly Next-Gen WAF (Signal Sciences)", "waf", (
        _h("x-sigsci-requestid", 0.9), _h("x-sigsci-tags", 0.9), _h("x-sigsci-agentresponse", 0.9),
        _h("x-sigsci-decision-ms", 0.85), _hv("server", "sigsci-nginx", 0.8),
    ), ids=(("request id", "header", "x-sigsci-requestid"),), status_roles=((406, "block"),)),
    # ---- Imperva ----------------------------------------------------------
    _Product("Imperva", "Imperva Cloud WAF (Incapsula)", "waf", (
        _h("x-iinfo", 0.9), _hv("x-cdn", "incapsula", 0.9), _hv("x-cdn", "imperva", 0.9),
        _cp("visid_incap_", 0.9), _cp("incap_ses_", 0.9), _cp("nlbi_", 0.7),
        _b("_incapsula_resource", 0.8),
        _b("request unsuccessful. incapsula incident id", 0.95, "block"),
        _b("incapsula incident id", 0.85, "block"),
        _b("this request was blocked by the security rules", 0.7, "block", soft=True),
    ), ids=(("incident id", "body", _RE_INCAPSULA_ID),)),
    _Product("Imperva", "Imperva Advanced Bot Protection", "bot-management", (
        _c("reese84", 0.85), _h("x-distil-cs", 0.85),
        _b("distil_r_captcha", 0.8, "challenge"),
        _b("<title>pardon our interruption", 0.8, "challenge"),
    )),
    # ---- F5 ---------------------------------------------------------------
    _Product("F5", "BIG-IP Local Traffic Manager", "load-balancer", (
        _hv("server", "bigip", 0.9), _hv("server", "big-ip", 0.9), _cp("bigipserver", 0.9),
        _c("mrhsession", 0.8), _c("lastmrh_session", 0.8), _c("f5_st", 0.7),
        _c("f5_fullwt", 0.7), _c("f5_ht_shrinked", 0.7), _h("x-wa-info", 0.7),
    )),
    _Product("F5", "BIG-IP ASM / Advanced WAF", "waf", (
        _cr(r"TS[0-9a-fA-F]{6,8}(?:[0-9]{3})?(?:_[0-9A-Za-z]{1,4})?", 0.6), _cp("tspd_101", 0.75),
        _b("the requested url was rejected. please consult with your administrator", 0.9, "block"),
        _b("your support id is", 0.7, "block"),
        _b("/tspd/", 0.7), _b("bobcmn", 0.7, "challenge"),
    ), ids=(("support id", "body", _RE_F5_SUPPORT),)),
    _Product("F5", "F5 Distributed Cloud", "load-balancer", (
        _hv("server", "volt-adc", 0.9),
    ), ids=(("support id", "body", _RE_F5_SUPPORT),)),
    # ---- Appliance and cloud WAFs -----------------------------------------
    _Product("Sucuri", "Sucuri Website Firewall", "waf", (
        _hv("server", "sucuri", 0.95), _h("x-sucuri-id", 0.95), _h("x-sucuri-cache", 0.9),
        _h("x-sucuri-block", 0.95, "block"),
        _b("access denied - sucuri website firewall", 0.95, "block"),
        _b("sucuri website firewall - access denied", 0.9, "block"),
        _b("cloudproxy@sucuri.net", 0.8, "block"), _b("sucuri cloudproxy", 0.7),
        _cp("sucuri_cloudproxy_uuid_", 0.85), _b("sucuri_cloudproxy_js", 0.9, "challenge"),
    ), ids=(("block id", "body", _RE_SUCURI_BLOCK), ("sucuri id", "header", "x-sucuri-id"))),
    _Product("Barracuda", "Barracuda Web Application Firewall", "waf", (
        _c("barra_counter_session", 0.9), _cp("bni__barracuda_lb_cookie", 0.9),
        _c("bni_persistence", 0.8), _cp("bnes_", 0.7), _cp("bnis_", 0.6),
        _hv("server", "barracuda", 0.9), _b("barracuda web application firewall", 0.7),
        _b("barracuda networks", 0.5),
    )),
    _Product("Fortinet", "FortiWeb", "waf", (
        _c("fortiwafsid", 0.95), _hv("server", "fortiweb", 0.95), _c("cookiesession1", 0.6),
        _b(".fgd_icon", 0.85, "block"), _b("web page blocked!", 0.5, "block", soft=True),
        _b("attack id:", 0.5, "block", soft=True), _b("fortiweb", 0.5),
    ), ids=(("attack id", "body", _RE_FORTI_ATTACK), ("message id", "body", _RE_FORTI_MESSAGE))),
    _Product("Citrix", "NetScaler ADC", "load-balancer", (
        _hv("via", "ns-cache", 0.9), _h("cneonction", 0.8), _h("nncoection", 0.8),
        _cp("nsc_", 0.85), _cp("citrix_ns_id", 0.9),
    )),
    _Product("Citrix", "NetScaler AppFirewall", "waf", (
        _c("ns_af", 0.8), _b("ns transaction id:", 0.85, "block"),
        _b("application firewall block page", 0.9, "block"),
        _b("violation category: appfw_", 0.9, "block"), _b("appfw session id:", 0.85, "block"),
    ), ids=(("ns transaction id", "body", _RE_NS_TXN), ("appfw session id", "body", _RE_NS_APPFW))),
    _Product("Radware", "Radware AppWall / Cloud WAF", "waf", (
        _h("x-sl-compstate", 0.8),
        _b("unauthorized activity has been detected", 0.85, "block"),
        _b("cloudwebsec", 0.8, "block"),
        _b("with the above case number", 0.6, "block", soft=True),
    ), ids=(("case number", "body", _RE_RADWARE_CASE),)),
    _Product("Radware", "Radware Bot Manager (ShieldSquare)", "bot-management", (
        _c("__uzma", 0.85), _c("__uzmb", 0.85), _c("__uzmc", 0.85), _c("__uzmd", 0.85),
        _c("__uzme", 0.8), _hv("location", "validate.perfdrive.com", 0.95, "challenge"),
        _b("validate.perfdrive.com", 0.9, "challenge"), _b("shieldsquare", 0.7),
    )),
    _Product("ModSecurity", "ModSecurity / OWASP CRS", "waf", (
        _hv("server", "mod_security", 0.9), _hv("server", "modsecurity", 0.9),
        _hv("server", "noyb", 0.5),
        _b("this error was generated by mod_security", 0.95, "block"),
        _b("rules of the mod_security module", 0.8, "block"),
        _b("mod_security", 0.7), _b("modsecurity", 0.6), _b("owasp_crs", 0.6),
    ), status_roles=((406, "block"),)),
    _Product("Defiant", "Wordfence", "waf", (
        _b("generated by wordfence", 0.95, "block"),
        _b("a potentially unsafe operation has been detected in your request to this site", 0.9, "block"),
        _b("your access to this site has been limited", 0.8, "block"),
        _b("wordfence", 0.4), _cp("wfvt_", 0.8), _c("wordfence_verifiedhuman", 0.9),
        _cp("wfwaf-authcookie", 0.9), _cp("wf_loginalerted_", 0.7),
    )),
    _Product("Wallarm", "Wallarm", "waf", (
        _hv("server", "nginx-wallarm", 0.95),
    )),
    _Product("Reblaze", "Reblaze", "waf", (
        _c("rbzid", 0.9), _c("rbzsessionid", 0.9), _hv("server", "reblaze", 0.95), _b("rbzns", 0.7),
    )),
    _Product("StackPath", "StackPath Edge (CDN / WAF)", "cdn", (
        _h("x-sp-url", 0.8), _hv("server", "stackpath", 0.9), _h("x-hw", 0.7), _b("stackpath", 0.4),
    )),
    _Product("Alibaba Cloud", "Alibaba Cloud WAF", "waf", (
        _c("acw_tc", 0.8), _c("acw_sc__v2", 0.85), _c("acw_sc__v3", 0.85), _c("aliyungf_tc", 0.7),
        _b("errors.aliyun.com", 0.9, "block"),
        _b("your request has been blocked as it may cause potential threats to the server's security",
           0.9, "block"),
        _b("acw_sc__v2", 0.8, "challenge"), _b("aliyun_waf_", 0.6),
    ), ids=(("request id", "body", _RE_CN_REQUEST), ("eagle id", "header", "eagleid"))),
    _Product("Alibaba Cloud", "Alibaba Cloud CDN", "cdn", (
        _h("eagleid", 0.85), _h("x-swift-savetime", 0.85), _h("x-swift-cachetime", 0.85),
        _h("ali-swift-global-savetime", 0.9), _hv("via", "kunlun", 0.8), _hv("server", "tengine", 0.4),
    ), ids=(("eagle id", "header", "eagleid"),)),
    _Product("Tencent Cloud", "Tencent Cloud WAF", "waf", (
        _b("waf.tencent-cloud.com", 0.95, "block"), _b(_TENCENT_WAF_TITLE, 0.9, "block"),
    ), ids=(("request id", "body", _RE_CN_REQUEST),)),
    _Product("Tencent Cloud", "Tencent Cloud CDN / EdgeOne", "cdn", (
        _h("x-nws-log-uuid", 0.9), _h("eo-log-uuid", 0.9), _h("eo-cache-status", 0.9),
        _hv("server", "edgeone", 0.8), _hv("server", "^nws_", 0.7), _h("x-cache-lookup", 0.4),
    ), ids=(("log uuid", "header", "eo-log-uuid"), ("log uuid", "header", "x-nws-log-uuid"))),
    _Product("Huawei Cloud", "Huawei Cloud WAF", "waf", (
        _hv("server", "huaweicloudwaf", 0.95), _c("hwwafsesid", 0.9), _c("hwwafsestime", 0.9),
    )),
    _Product("Palo Alto Networks", "Palo Alto Next-Generation Firewall", "waf", (
        _b("has been blocked in accordance with company policy", 0.8, "block"),
        _b("virus/spyware download blocked", 0.8, "block"), _b("palo alto networks", 0.4),
    )),
    _Product("Sophos", "Sophos UTM / Firewall Web Protection", "waf", (
        _b("powered by utm web protection", 0.9, "block"), _hv("server", "sophos", 0.7),
        _b("sophos", 0.4),
    )),
    _Product("Imunify360", "Imunify360 WebShield", "waf", (
        _hv("server", "imunify360-webshield", 0.95), _b("powered by imunify360", 0.8, "block"),
    )),
    _Product("BitNinja", "BitNinja", "waf", (
        _b("security check by bitninja", 0.95, "challenge"),
        _b("visitor anti-robot validation", 0.8, "challenge"), _b("bitninja", 0.4),
    )),
    _Product("Comodo", "Comodo WAF", "waf", (
        _hv("server", "protected by comodo waf", 0.95), _b("protected by comodo waf", 0.7),
    )),
    _Product("Indusface", "AppTrana", "waf", (
        _b("this website is secured against online attacks. your request was blocked", 0.9, "block"),
        _b("indusface", 0.6),
    )),
    _Product("WatchGuard", "WatchGuard Firebox", "waf", (
        _hv("server", "watchguard", 0.9),
        _b("request denied by watchguard firewall", 0.95, "block"),
    )),
    _Product("SonicWall", "SonicWall", "waf", (
        _hv("server", "sonicwall", 0.9), _b("this request is blocked by the sonicwall", 0.95, "block"),
    )),
    _Product("NAXSI", "NAXSI", "waf", (
        _hv("x-data-origin", "naxsi", 0.9), _hv("server", "naxsi", 0.9),
        _b("blocked by naxsi", 0.9, "block"),
    )),
    _Product("Safedog", "Safedog", "waf", (
        _hv("server", "safedog", 0.9), _hv("x-powered-by", "waf/2.0", 0.7),
        _c("safedog-flow-item", 0.9), _b("www.safedog.cn", 0.7),
    )),
    _Product("Yundun", "Yundun", "waf", (
        _hv("server", "yundun", 0.9), _hv("x-cache", "yundun", 0.85), _c("yd_cookie", 0.8),
    )),
    _Product("NSFOCUS", "NSFOCUS WAF", "waf", (
        _hv("server", "nsfocus", 0.9),
    )),
    _Product("Qihoo 360", "360 Website Guard", "waf", (
        _h("x-powered-by-360wzb", 0.9), _b("wzws-waf-cgi", 0.9, "block"),
    )),
    _Product("Knownsec", "Jiasule", "waf", (
        _hv("server", "jiasule-waf", 0.95), _cp("__jsluid", 0.85), _c("__jsl_clearance", 0.9),
        _b("notice-jiasule", 0.9, "block"),
    )),
    _Product("Anquanbao", "Anquanbao", "waf", (
        _h("x-powered-by-anquanbao", 0.95),
    )),
    _Product("Yunsuo", "Yunsuo", "waf", (
        _cp("yunsuo_session", 0.9), _b("yunsuologo", 0.8),
    )),
    # ---- Bot management ---------------------------------------------------
    _Product("DataDome", "DataDome", "bot-management", (
        _c("datadome", 0.9), _h("x-datadome", 0.9), _h("x-datadome-cid", 0.9), _h("x-dd-b", 0.85),
        _h("x-dd-type", 0.8), _hv("server", "datadome", 0.95),
        _b("captcha-delivery.com", 0.9, "challenge"), _b("js.datadome.co", 0.7),
    )),
    _Product("HUMAN", "PerimeterX Bot Defender", "bot-management", (
        _c("_px", 0.8), _c("_px2", 0.85), _c("_px3", 0.9), _c("_pxhd", 0.9), _c("_pxvid", 0.9),
        _c("pxcts", 0.85), _c("_pxde", 0.85), _cp("_pxff_", 0.7),
        _b("px-captcha", 0.9, "challenge"), _b("captcha.px-cdn.net", 0.9, "challenge"),
        _b("access to this page has been denied", 0.6, "block", soft=True),
        _b("_pxappid", 0.85), _b("client.perimeterx.net", 0.8), _b("px-cloud.net", 0.7),
        _b("perimeterx", 0.5),
    ), ids=(("reference id", "body", _RE_PX_UUID),)),
    _Product("Kasada", "Kasada", "bot-management", (
        _h("x-kpsdk-ct", 0.95), _h("x-kpsdk-cd", 0.9), _h("x-kpsdk-r", 0.9), _h("x-kpsdk-h", 0.85),
        _c("kp_uidz", 0.9), _c("kp_uidz-ssn", 0.9), _b("kpsdk", 0.6),
    ), status_roles=((429, "challenge"),)),
    _Product("SiteGround", "SiteGround Security", "bot-management", (
        _hv("sg-captcha", "challenge", 0.95, "challenge"), _h("sg-captcha", 0.9),
        _hv("location", "/.well-known/sgcaptcha/", 0.95, "challenge"),
        _b("/.well-known/sgcaptcha/", 0.9, "challenge"),
    )),
    _Product("Arkose Labs", "Arkose Labs", "bot-management", (
        _b("arkoselabs.com", 0.8), _b("funcaptcha", 0.7),
    )),
    # ---- DDoS protection --------------------------------------------------
    _Product("DDoS-Guard", "DDoS-Guard", "ddos-protection", (
        _hv("server", "ddos-guard", 0.95), _cp("__ddg", 0.85),
        _b("check.ddos-guard.net", 0.9, "challenge"),
        _b("<title>ddos-guard</title>", 0.85, "challenge"), _b("ddos-guard", 0.6),
    )),
    _Product("Qrator", "Qrator", "ddos-protection", (
        _hv("server", "qrator", 0.95), _c("qrator_jsid", 0.9), _c("qrator_ssid", 0.9),
        _c("qrator_jsr", 0.9), _b("/__qrator/", 0.7, "challenge"),
    )),
    _Product("Myra Security", "Myra", "ddos-protection", (
        _hv("server", "myracloud", 0.95),
    )),
    # ---- CDNs, edges and gateways -----------------------------------------
    _Product("Varnish Software", "Varnish Cache", "cdn", (
        _h("x-varnish", 0.9), _hv("via", "varnish", 0.85), _hv("server", "varnish", 0.9),
        _h("x-varnish-cache", 0.8), _b("varnish cache server", 0.9), _b("guru meditation", 0.8),
    ), ids=(("xid", "body", _RE_VARNISH_XID), ("xid", "header", "x-varnish")),
        yields_to=("Fastly CDN",)),
    _Product("Vercel", "Vercel Edge Network", "cdn", (
        _hv("server", "vercel", 0.95), _h("x-vercel-id", 0.95), _h("x-vercel-cache", 0.9),
        _c("_vercel_jwt", 0.7),
    ), ids=(("vercel id", "header", "x-vercel-id"),)),
    _Product("Vercel", "Vercel Firewall", "waf", (
        _hv("x-vercel-mitigated", "challenge", 0.95, "challenge"),
        _hv("x-vercel-mitigated", "deny", 0.95, "block"), _h("x-vercel-mitigated", 0.9),
        _h("x-vercel-challenge-token", 0.8, "challenge"),
        _b("vercel security checkpoint", 0.9, "challenge"), _c("_vcrcs", 0.8),
    ), ids=(("vercel id", "header", "x-vercel-id"),)),
    _Product("Netlify", "Netlify Edge", "cdn", (
        _hv("server", "netlify", 0.95), _h("x-nf-request-id", 0.95), _h("x-nf-render-mode", 0.7),
        _h("netlify-vary", 0.7),
    ), ids=(("request id", "header", "x-nf-request-id"),)),
    _Product("Edgio", "Edgecast CDN", "cdn", (
        _hv("server", "^ecacc (", 0.9), _hv("server", "^ecs (", 0.9), _hv("server", "^ecd (", 0.85),
        _h("x-ec-custom-error", 0.85),
    )),
    _Product("bunny.net", "Bunny CDN", "cdn", (
        _hv("server", "bunnycdn", 0.95), _h("cdn-pullzone", 0.9), _h("cdn-requestid", 0.9),
        _h("cdn-uid", 0.85), _h("cdn-requestpullsuccess", 0.85), _h("cdn-cache", 0.6),
    ), ids=(("request id", "header", "cdn-requestid"),)),
    _Product("KeyCDN", "KeyCDN", "cdn", (
        _hv("server", "keycdn", 0.95), _h("x-edge-location", 0.4),
    )),
    _Product("CDN77", "CDN77", "cdn", (
        _h("x-77-pop", 0.9), _h("x-77-cache", 0.9), _h("x-77-nzt", 0.85), _hv("server", "cdn77", 0.9),
    )),
    _Product("ArvanCloud", "ArvanCloud CDN", "cdn", (
        _hv("server", "arvancloud", 0.95), _h("ar-poweredby", 0.8), _h("ar-sid", 0.8),
    )),
    _Product("Baidu", "Baidu Yunjiasu", "cdn", (
        _hv("server", "yunjiasu", 0.9),
    )),
    _Product("Fly.io", "Fly Proxy", "load-balancer", (
        _hv("server", "^fly/", 0.9), _h("fly-request-id", 0.9),
    ), ids=(("request id", "header", "fly-request-id"),)),
    _Product("Kong", "Kong Gateway", "load-balancer", (
        _hv("via", "kong/", 0.9), _h("x-kong-upstream-latency", 0.9), _h("x-kong-proxy-latency", 0.9),
        _h("x-kong-request-id", 0.9),
    ), ids=(("request id", "header", "x-kong-request-id"),)),
    _Product("Envoy", "Envoy / Istio", "load-balancer", (
        _hv("server", "istio-envoy", 0.9), _hv("server", "envoy", 0.8),
        _h("x-envoy-upstream-service-time", 0.8), _h("x-envoy-decorator-operation", 0.8),
        _h("x-envoy-ratelimited", 0.9, "rate"),
    )),
)

# Vendor-neutral wording. Only consulted together with a blocking status.
_GENERIC_CAPTCHA = (
    "g-recaptcha", "recaptcha/api.js", "recaptcha/enterprise.js", "h-captcha",
    "hcaptcha.com/1/api.js", "cf-turnstile", "challenges.cloudflare.com/turnstile",
    "funcaptcha", "arkoselabs.com", "captcha",
)
_GENERIC_CHALLENGE = (
    "verify you are human", "verify you are a human", "verify that you are human",
    "verifying you are human", "prove you are human", "are you a robot", "are you human",
    "not a robot", "complete the security check", "enable javascript and cookies to continue",
    "checking your browser", "human verification", "bot verification",
    "unusual traffic from your computer network",
)
_GENERIC_BLOCK = (
    "web application firewall", "your request has been blocked", "your request was blocked",
    "this request was blocked", "request blocked", "ip address has been blocked",
    "your ip has been", "has been blocked", "blocked by", "security policy", "security rules",
    "suspicious activity", "malicious request", "automated access", "automated requests",
    "unusual traffic",
)
_GENERIC_RATE = ("rate limit", "too many requests", "ratelimit", "throttl", "slow down")

# Used for the notes when no vendor-specific id was found.
_GENERIC_ID_HEADERS = ("x-request-id", "request-id", "x-correlation-id", "x-amzn-requestid", "x-trace-id")

_ID_SAFE_RE = re.compile(r"[A-Za-z0-9._:;=|/+,\- ]{4,160}")
_CREDENTIAL_LIKE_RE = re.compile(
    r"eyJ[A-Za-z0-9_\-]{8,}\.|\b(?:bearer|basic)\s"
    r"|(?:token|secret|passw|session|api_?key|auth|sig)[a-z_\-]{0,12}=",
    re.IGNORECASE,
)
_SET_COOKIE_NAME_RE = re.compile(r"(?:^|[,\n])\s{0,8}([!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128})=")
_RETRY_NUMBER_RE = re.compile(r"([0-9]{1,12})(\.[0-9]{1,6})?")

_COMPILED: dict = {}


def _compiled(pattern: str, flags: int = re.IGNORECASE) -> re.Pattern:
    key = (pattern, flags)
    found = _COMPILED.get(key)
    if found is None:
        found = _COMPILED[key] = re.compile(pattern, flags)
    return found


def known_products() -> list[tuple[str, str, str]]:
    """``(vendor, product, kind)`` for every product in the signature table, sorted."""
    return sorted((p.vendor, p.product, p.kind) for p in _PRODUCTS)


# --------------------------------------------------------------------------
# Input normalisation
# --------------------------------------------------------------------------

class _Ctx:
    """Bounded, lower-cased view of one captured response."""

    def __init__(self, status: Any, headers: Any, body: Any, cookies: Any):
        self.status = _status(status)
        self.headers = _headers(headers)                    # name -> [values]
        self.values_low = {n: [v.lower() for v in vs] for n, vs in self.headers.items()}
        self.joined_low = {n: "\n".join(vs) for n, vs in self.values_low.items()}
        self.cookies = _cookie_names(self.headers.get("set-cookie", ()), cookies)  # lower -> seen
        self.body = bound(body if body is not None else "", MAX_BODY_CHARS)
        self.body_low = self.body.lower()
        self._id_text: str | None = None

    @property
    def id_text(self) -> str:
        if self._id_text is None:
            self._id_text = html.unescape(self.body[:_ID_SCAN_CHARS])
        return self._id_text

    @property
    def page_markers_apply(self) -> bool:
        """Body page-type markers are ignored on large successful pages."""
        if self.status is not None and 200 <= self.status < 400:
            return len(self.body) <= _SMALL_PAGE_CHARS
        return True


def _status(status: Any) -> int | None:
    if isinstance(status, bool):
        return None
    if isinstance(status, int):
        code = status
    elif isinstance(status, (str, bytes, bytearray)):
        text = bound(status, 8).strip()
        if not (text.isascii() and text.isdigit()):
            return None
        code = int(text)
    else:
        return None
    return code if 100 <= code <= 599 else None


def _text_values(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        out: list[str] = []
        for item in islice(value, 32):
            if isinstance(item, (str, bytes, bytearray, int, float)):
                out.append(bound(item, MAX_HEADER_VALUE_CHARS).strip())
        return out
    if isinstance(value, (str, bytes, bytearray, int, float)):
        return [bound(value, MAX_HEADER_VALUE_CHARS).strip()]
    return []


def _header_pairs(headers: Any) -> Iterable[tuple[Any, Any]]:
    if headers is None:
        return ()
    if isinstance(headers, (str, bytes, bytearray)):
        pairs = []
        for line in bound(headers, _MAX_RAW_HEADER_CHARS).splitlines()[: MAX_HEADERS * 2]:
            name, sep, value = line.partition(":")
            if sep and name.strip() and " " not in name.strip():
                pairs.append((name, value))
        return pairs
    if isinstance(headers, Mapping):
        try:
            return list(islice(headers.items(), MAX_HEADERS))
        except (TypeError, ValueError, RuntimeError):
            return ()
    try:
        iterator = iter(headers)
    except TypeError:
        return ()
    pairs = []
    for item in islice(iterator, MAX_HEADERS):
        if isinstance(item, (list, tuple)) and len(item) == 2:
            pairs.append((item[0], item[1]))
    return pairs


def _headers(headers: Any) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for name, value in islice(_header_pairs(headers), MAX_HEADERS):
        if not isinstance(name, (str, bytes, bytearray)):
            continue
        key = bound(name, _MAX_NAME_CHARS).strip().lower()
        if not key:
            continue
        values = _text_values(value)
        if values or key not in out:
            out.setdefault(key, []).extend(values)
    return out


def _cookie_names(set_cookie_values: Iterable[str], cookies: Any) -> dict[str, str]:
    """Cookie names only (lower-cased -> as seen). Values are never retained."""
    names: list[str] = []
    for value in set_cookie_values:
        for match in islice(_SET_COOKIE_NAME_RE.finditer(value), MAX_COOKIES):
            names.append(match.group(1))
    if isinstance(cookies, (str, bytes, bytearray)):
        for part in bound(cookies, MAX_HEADER_VALUE_CHARS * 2).split(";")[:MAX_COOKIES]:
            names.append(part.partition("=")[0])
    elif isinstance(cookies, Mapping):
        try:
            names.extend(k for k in islice(cookies.keys(), MAX_COOKIES) if isinstance(k, (str, bytes)))
        except (TypeError, ValueError, RuntimeError):
            pass
    elif cookies is not None:
        try:
            iterator = iter(cookies)
        except TypeError:
            iterator = iter(())
        for item in islice(iterator, MAX_COOKIES):
            if isinstance(item, (str, bytes, bytearray)):
                names.append(bound(item, _MAX_NAME_CHARS).partition("=")[0])
            elif isinstance(item, (list, tuple)) and item and isinstance(item[0], (str, bytes)):
                names.append(item[0])
            else:
                name = getattr(item, "name", None)  # http.cookiejar.Cookie and similar
                if isinstance(name, str):
                    names.append(name)
    out: dict[str, str] = {}
    for raw in names:
        name = bound(raw, _MAX_NAME_CHARS).strip()
        if name and len(out) < MAX_COOKIES:
            out.setdefault(name.lower(), name)
    return out


# --------------------------------------------------------------------------
# Matching
# --------------------------------------------------------------------------

def _match_sig(sig: _Sig, ctx: _Ctx) -> str:
    """Evidence text when ``sig`` matches, else an empty string."""
    if sig.source == "header":
        return f"header {sig.key} present" if sig.key in ctx.headers else ""
    if sig.source == "header-value":
        if sig.value.startswith("^"):
            needle = sig.value[1:]
            hit = any(v.startswith(needle) for v in ctx.values_low.get(sig.key, ()))
        else:
            needle = sig.value
            hit = needle in ctx.joined_low.get(sig.key, "")
        return f"header {sig.key} contains '{needle}'" if hit else ""
    if sig.source == "cookie":
        seen = ctx.cookies.get(sig.key)
        return f"cookie {clip(seen, 64)} set" if seen else ""
    if sig.source == "cookie-prefix":
        for low in sorted(ctx.cookies):
            if low.startswith(sig.key):
                return f"cookie {clip(ctx.cookies[low], 64)} set"
        return ""
    if sig.source == "cookie-re":
        pattern = _compiled(sig.key, 0)
        for low in sorted(ctx.cookies):
            seen = ctx.cookies[low]
            if len(seen) <= 32 and pattern.fullmatch(seen):
                return f"cookie {clip(seen, 64)} set"
        return ""
    if sig.source == "body":
        return f"body contains '{sig.key}'" if sig.key in ctx.body_low else ""
    return ""


def _effective_role(sig: _Sig, ctx: _Ctx) -> str:
    if sig.role == "id":
        return "id"
    if sig.soft and ctx.status not in _BLOCK_STATUSES:
        return "id"
    if sig.source == "body" and not ctx.page_markers_apply:
        return "id"
    return sig.role


def _noisy_or(weights: Iterable[float]) -> float:
    miss = 1.0
    for weight in weights:
        miss *= 1.0 - weight
    return min(1.0 - miss, 0.99)


class _Hits:
    """Everything one product's signatures matched in one response."""

    def __init__(self, product: _Product):
        self.product = product
        self.items: list[tuple[float, str, str]] = []   # (weight, role, evidence)

    @property
    def confidence(self) -> float:
        return _noisy_or(weight for weight, _role, _text in self.items)

    def role_score(self, role: str) -> float:
        return _noisy_or(weight for weight, hit_role, _text in self.items if hit_role == role)

    def role_evidence(self, role: str) -> list[str]:
        return [text for _weight, hit_role, text in self.items if hit_role == role]

    @property
    def is_block_page(self) -> bool:
        return any(role != "id" for _weight, role, _text in self.items)

    @property
    def evidence(self) -> tuple:
        # Page-type evidence first: it is what the researcher needs to see.
        ordered = [t for _w, r, t in self.items if r != "id"] + [t for _w, r, t in self.items if r == "id"]
        return tuple(dict.fromkeys(ordered))[:_MAX_EVIDENCE_ITEMS]


def _scan(ctx: _Ctx) -> list[_Hits]:
    found: list[_Hits] = []
    for product in _PRODUCTS:
        hits = _Hits(product)
        for sig in product.sigs:
            text = _match_sig(sig, ctx)
            if not text:
                continue
            role = _effective_role(sig, ctx)
            downgraded = sig.soft and role == "id"
            hits.items.append((sig.weight * _SOFT_DOWNGRADE if downgraded else sig.weight, role, text))
        if not hits.items:
            continue
        for status, role in product.status_roles:
            if ctx.status == status:
                hits.items.append((0.5, role, f"status {status} is typical of a {product.product} {role}"))
        found.append(hits)
    by_name = {h.product.product: h for h in found}
    kept = []
    for hits in found:
        if hits.confidence < _MIN_CONFIDENCE:
            continue
        if any(o in by_name and by_name[o].confidence >= 0.6 for o in hits.product.yields_to):
            continue
        kept.append(hits)
    kept.sort(key=lambda h: (-round(h.confidence, 6), h.product.vendor, h.product.product))
    return kept


def detect_waf(status: Any, headers: Any, body: Any = "", *, cookies: Any = None) -> list[WafMatch]:
    """Name the WAF / CDN / bot-management layers whose fingerprints appear in a response.

    ``headers`` may be a mapping, an iterable of ``(name, value)`` pairs or a raw
    header block. ``cookies`` optionally adds cookie names RAVEN already holds
    for the host (mapping, iterable of names or pairs, or a ``Cookie`` header
    string); names from ``Set-Cookie`` are always used. Malformed input yields
    an empty list, never an exception. Highest confidence first.
    """
    return [_to_match(hits) for hits in _scan(_Ctx(status, headers, body, cookies))]


def _to_match(hits: _Hits) -> WafMatch:
    product = hits.product
    return WafMatch(
        vendor=product.vendor,
        product=product.product,
        kind=product.kind,
        confidence=round(hits.confidence, 3),
        evidence=hits.evidence,
        is_block_page=hits.is_block_page,
    )


def _label(vendor: str, product: str) -> str:
    if not vendor or product.lower().startswith(vendor.lower()):
        return product
    return f"{vendor} {product}"


# --------------------------------------------------------------------------
# Retry-After and request ids
# --------------------------------------------------------------------------

def parse_retry_after(value: Any, *, now: datetime | None = None) -> int | None:
    """Seconds to wait from a ``Retry-After`` value, or ``None`` when unusable.

    Accepts delay seconds (fractions are rounded up) and HTTP dates. A date is
    only converted when ``now`` is supplied (naive values are read as UTC); a
    date in the past gives ``0``. The result is capped at one year.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            return None
        return None if value < 0 else min(math.ceil(value), _MAX_RETRY_AFTER)
    if not isinstance(value, (str, bytes, bytearray)):
        return None
    text = bound(value, 64).strip()
    number = _RETRY_NUMBER_RE.fullmatch(text)
    if number:
        seconds = int(number.group(1))
        if number.group(2) and number.group(2).strip(".0"):
            seconds += 1
        return min(seconds, _MAX_RETRY_AFTER)
    if now is None or not isinstance(now, datetime):
        return None
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if when is None:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    try:
        delta = (when - now).total_seconds()
    except (OverflowError, ValueError):
        return None
    return min(max(math.ceil(delta), 0), _MAX_RETRY_AFTER)


def _retry_after(ctx: _Ctx, now: datetime | None) -> tuple[int | None, str]:
    """``(seconds, header used)`` from Retry-After or a rate-limit reset header."""
    for value in ctx.headers.get("retry-after", ())[:4]:
        seconds = parse_retry_after(value, now=now)
        if seconds is not None:
            return seconds, "retry-after"
    if ctx.status not in (403, 429, 503):
        return None, ""   # a reset time on an ordinary response is not a request to wait
    for name in ("ratelimit-reset", "x-ratelimit-reset", "x-rate-limit-reset"):
        for value in ctx.headers.get(name, ())[:4]:
            if not (value.isascii() and value.isdigit() and len(value) <= 12):
                continue
            number = int(value)
            if number < 1_000_000_000:
                return min(number, _MAX_RETRY_AFTER), name   # delta seconds
            if isinstance(now, datetime):                      # epoch seconds
                moment = now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
                return min(max(number - math.floor(moment.timestamp()), 0), _MAX_RETRY_AFTER), name
    return None, ""


def _ratelimit_exhausted(ctx: _Ctx) -> bool:
    for name in ("ratelimit-remaining", "x-ratelimit-remaining", "x-rate-limit-remaining"):
        if any(value == "0" for value in ctx.headers.get(name, ())):
            return True
    return False


def _safe_id(value: str) -> str:
    """An id fit for notes: bounded, plain characters, credential shapes redacted."""
    text = value.strip()[:_MAX_ID_CHARS]
    if not text or not _ID_SAFE_RE.fullmatch(text):
        return ""
    if _CREDENTIAL_LIKE_RE.search(text):
        return redact(text)
    return text


def _product_id(product: _Product, ctx: _Ctx) -> tuple[str, str]:
    for label, source, key in product.ids:
        if source == "header":
            for value in ctx.headers.get(key, ())[:2]:
                found = _safe_id(value)
                if found:
                    return found, label
        else:
            match = _compiled(key).search(ctx.id_text)
            if match:
                found = _safe_id(match.group(1))
                if found:
                    return found, label
    return "", ""


def _request_id(preferred: _Hits | None, scanned: list[_Hits], ctx: _Ctx) -> tuple[str, str]:
    ordered = ([preferred] if preferred is not None else []) + [h for h in scanned if h is not preferred]
    for hits in ordered:
        found, label = _product_id(hits.product, ctx)
        if found:
            return found, label
    for name in _GENERIC_ID_HEADERS:
        for value in ctx.headers.get(name, ())[:2]:
            found = _safe_id(value)
            if found:
                return found, f"request id ({name})"
    return "", ""


# --------------------------------------------------------------------------
# Block classification
# --------------------------------------------------------------------------

def _first_marker(markers: tuple, text: str) -> str:
    for marker in markers:
        if marker in text:
            return marker
    return ""


def _best(scanned: list[_Hits], role: str) -> tuple[float, _Hits | None]:
    best_score, best_hits = 0.0, None
    for hits in scanned:   # already in a stable order
        score = hits.role_score(role)
        if score > best_score:
            best_score, best_hits = score, hits
    return best_score, best_hits


def _layers_note(scanned: list[_Hits]) -> str:
    names = [_label(h.product.vendor, h.product.product) for h in scanned[:3]]
    return f" Layers observed: {', '.join(names)}." if names else ""


def classify_block(
    status: Any,
    headers: Any,
    body: Any = "",
    *,
    cookies: Any = None,
    now: datetime | None = None,
) -> BlockVerdict:
    """Decide whether a response is a block, a challenge, a rate limit or the application.

    Order of precedence: vendor challenge page, generic CAPTCHA / verification
    wording on a blocking status, rate limiting (429, vendor rate page, or
    exhausted rate-limit headers on 403/503), vendor block page, generic block
    wording on a blocking status. A 403/406/503 without any marker is
    ``unknown`` because it may equally be the application. ``now`` is only
    needed to convert a ``Retry-After`` HTTP date. Never raises on malformed
    input.
    """
    ctx = _Ctx(status, headers, body, cookies)
    scanned = _scan(ctx)
    code = ctx.status
    retry_seconds, retry_source = _retry_after(ctx, now)
    status_text = f"HTTP {code}" if code is not None else "an unreadable status"

    def verdict(kind: str, reason: str, confidence: float, hits: _Hits | None = None,
                evidence: Iterable[str] = (), with_id: bool = True) -> BlockVerdict:
        request_id, id_label = _request_id(hits, scanned, ctx) if with_id else ("", "")
        notes = list(evidence)
        if code is not None:
            notes.append(f"status {code}")
        if retry_seconds is not None:
            notes.append(f"{retry_source} asks for {retry_seconds}s")
        return BlockVerdict(
            verdict=kind,
            reason=reason,
            status=code,
            vendor=hits.product.vendor if hits is not None else "",
            product=hits.product.product if hits is not None else "",
            confidence=round(min(max(confidence, 0.0), 0.99), 3),
            request_id=request_id,
            request_id_label=id_label,
            retry_after_seconds=retry_seconds,
            evidence=tuple(dict.fromkeys(notes))[:_MAX_EVIDENCE_ITEMS],
        )

    challenge_score, challenge_hits = _best(scanned, "challenge")
    rate_score, rate_hits = _best(scanned, "rate")
    block_score, block_hits = _best(scanned, "block")
    generic_ok = code in _GENERIC_STATUSES and ctx.page_markers_apply
    captcha = _first_marker(_GENERIC_CAPTCHA, ctx.body_low)
    challenge_phrase = _first_marker(_GENERIC_CHALLENGE, ctx.body_low)

    if challenge_hits is not None:
        name = _label(challenge_hits.product.vendor, challenge_hits.product.product)
        return verdict(
            "challenge", f"{name} challenge or CAPTCHA interstitial served with {status_text}.",
            challenge_score, challenge_hits, challenge_hits.role_evidence("challenge"),
        )
    if generic_ok and (captcha or challenge_phrase):
        marker = challenge_phrase or captcha
        return verdict(
            "challenge",
            f"{status_text} page carries CAPTCHA / verification wording ('{marker}'); heuristic match.",
            0.6 if block_hits is not None else 0.45, block_hits, [f"body contains '{marker}'"],
        )
    if code == 429 or rate_hits is not None:
        if rate_hits is not None:
            name = _label(rate_hits.product.vendor, rate_hits.product.product)
            reason = f"{name} rate-limit response served with {status_text}."
        else:
            reason = "HTTP 429 Too Many Requests." + _layers_note(scanned)
        if retry_seconds is None:
            reason += " No usable Retry-After was sent."
        return verdict(
            "rate-limited", reason, max(rate_score, 0.9 if code == 429 else 0.0), rate_hits,
            rate_hits.role_evidence("rate") if rate_hits is not None else (),
        )
    if code in (403, 503):
        rate_phrase = _first_marker(_GENERIC_RATE, ctx.body_low) if ctx.page_markers_apply else ""
        if _ratelimit_exhausted(ctx) or (rate_phrase and block_hits is None):
            what = f"rate-limit wording ('{rate_phrase}')" if rate_phrase else "an exhausted rate-limit header"
            return verdict(
                "rate-limited", f"{status_text} with {what}; heuristic match." + _layers_note(scanned),
                0.6 if _ratelimit_exhausted(ctx) else 0.45, None,
                [f"body contains '{rate_phrase}'"] if rate_phrase else ["rate-limit remaining is 0"],
            )
    if block_hits is not None:
        name = _label(block_hits.product.vendor, block_hits.product.product)
        return verdict(
            "blocked", f"{name} block page served with {status_text}; not an application response.",
            block_score, block_hits, block_hits.role_evidence("block"),
        )
    if generic_ok:
        block_phrase = _first_marker(_GENERIC_BLOCK, ctx.body_low)
        if block_phrase:
            return verdict(
                "blocked",
                f"{status_text} page carries block wording ('{block_phrase}') from an unrecognised product; "
                "heuristic match." + _layers_note(scanned),
                0.5, None, [f"body contains '{block_phrase}'"],
            )
    if code is None:
        return verdict("unknown", "Status is missing or unreadable and no block-page marker was found.", 0.2)
    if code in _AMBIGUOUS_STATUSES:
        extra = ""
        if retry_seconds is not None:
            extra = " A wait hint was sent, so this may be throttling or maintenance."
        return verdict(
            "unknown",
            f"{status_text} without a recognisable block-page marker; it may be the application's own "
            "answer or a silent block." + extra + _layers_note(scanned),
            0.3,
        )
    reason = f"{status_text} without block-page markers; treated as an application response."
    if captcha and 200 <= code < 400:
        reason += " A CAPTCHA widget is present, which on a successful page is ordinary form protection."
    return verdict("not-blocked", reason, 0.7 if 200 <= code < 400 else 0.5, with_id=False)


# --------------------------------------------------------------------------
# Signals and pacing
# --------------------------------------------------------------------------

_VERDICT_SIGNALS = {
    "blocked": (
        "waf.block.blocked", "low",
        "Response is a protection-layer block page, not an application response",
    ),
    "challenge": (
        "waf.block.challenge", "low",
        "Challenge or CAPTCHA interstitial observed instead of the application",
    ),
    "rate-limited": (
        "waf.block.rate-limited", "medium",
        "Rate limiting observed; the request rate should be lowered",
    ),
    "unknown": (
        "waf.block.unknown", "info",
        "Response could not be classified as block page or application response",
    ),
}


def to_signals(matches: Iterable[WafMatch], verdict: BlockVerdict | None = None) -> list[Signal]:
    """Review signals for the observed layers and the block verdict.

    These describe the environment so the researcher can pace and interpret
    responses; none of them is a finding. A ``not-blocked`` verdict produces no
    signal. Raises ``TypeError`` when given objects of the wrong type.
    """
    signals: list[Signal] = []
    seen: set = set()
    for match in matches or ():
        if not isinstance(match, WafMatch):
            raise TypeError("matches must contain WafMatch objects")
        key = (match.vendor, match.product)
        if key in seen:
            continue
        seen.add(key)
        signals.append(Signal(
            analyzer=ANALYZER,
            kind=f"waf.layer.{match.kind}",
            title=f"{match.label} observed in front of the target ({match.kind})",
            severity="info",
            confidence=match.confidence,
            evidence="; ".join(match.evidence),
            location=f"{match.vendor} / {match.product}",
            detail=match.to_dict(),
        ))
    if verdict is not None:
        if not isinstance(verdict, BlockVerdict):
            raise TypeError("verdict must be a BlockVerdict or None")
        spec = _VERDICT_SIGNALS.get(verdict.verdict)
        if spec is not None:
            kind, severity, title = spec
            evidence = verdict.reason
            if verdict.request_id:
                evidence += f" [{verdict.request_id_label}: {verdict.request_id}]"
            references = (_REF_429, _REF_RETRY_AFTER) if verdict.verdict == "rate-limited" else ()
            signals.append(Signal(
                analyzer=ANALYZER,
                kind=kind,
                title=title,
                severity=severity,
                confidence=verdict.confidence,
                evidence=evidence,
                location="response",
                detail=verdict.to_dict(),
                references=references,
            ))
    return sort_signals(signals)


_DEFAULT_RATE_LIMIT_PAUSE = 30
_DEFAULT_CHALLENGE_PAUSE = 60
_MIN_PAUSE = 5
_MAX_PAUSE = 86_400
_RATE_FACTORS = {"blocked": 0.5, "rate-limited": 0.5, "challenge": 0.25}


def _lower_rate(current: float, factor: float) -> float:
    # Rounded down so the recommendation can never exceed the current rate.
    return min(math.floor(current * factor * 10_000) / 10_000, current)


def suggest_pacing(verdict: BlockVerdict, *, current_rps: float) -> dict:
    """Pacing advice for a verdict. Never recommends a rate above ``current_rps``.

    * ``not-blocked`` / ``unknown``: keep the current rate (an ``unknown`` that
      carries a wait hint still pauses for it).
    * ``blocked``: halve the rate and review before continuing.
    * ``rate-limited``: pause for ``Retry-After`` (30 s when absent), then halve.
    * ``challenge``: pause (60 s by default), quarter the rate, and resume only
      after a human has looked. Challenges are not solved or worked around here.

    Raises ``TypeError`` for a non-``BlockVerdict`` and ``ValueError`` when
    ``current_rps`` is not a finite, non-negative number.
    """
    if not isinstance(verdict, BlockVerdict):
        raise TypeError("verdict must be a BlockVerdict")
    if isinstance(current_rps, bool) or not isinstance(current_rps, (int, float)):
        raise ValueError("current_rps must be a finite, non-negative number")
    current = float(current_rps)
    if not math.isfinite(current) or current < 0:
        raise ValueError("current_rps must be a finite, non-negative number")

    kind = verdict.verdict
    hint = verdict.retry_after_seconds
    recommended = current
    pause = 0
    capped = False
    review = False
    if kind == "rate-limited":
        pause = max(hint, _MIN_PAUSE) if hint is not None else _DEFAULT_RATE_LIMIT_PAUSE
        recommended = _lower_rate(current, _RATE_FACTORS[kind])
        reason = "The target is rate limiting; wait, then continue at a lower rate."
    elif kind == "challenge":
        pause = max(hint if hint is not None else 0, _DEFAULT_CHALLENGE_PAUSE)
        recommended = _lower_rate(current, _RATE_FACTORS[kind])
        review = True
        reason = ("A challenge was served; stop automated requests, wait, and resume at a much lower "
                  "rate only after reviewing the programme rules.")
    elif kind == "blocked":
        recommended = _lower_rate(current, _RATE_FACTORS[kind])
        review = True
        reason = "A block page was served; lower the rate and review what triggered it before continuing."
    elif kind == "unknown":
        if hint is not None:
            pause = max(hint, _MIN_PAUSE)
            reason = "The response is unclassified but carries a wait hint; honour it before continuing."
        else:
            reason = "The response is unclassified; keep the current rate and review it by hand."
    else:
        reason = "No sign of blocking; the current rate can be kept."
    if pause > _MAX_PAUSE:
        pause, capped, review = _MAX_PAUSE, True, True
    if pause > 0:
        action = "pause"
    elif kind == "blocked":
        action = "slow-down"
    else:
        action = "continue"
    return {
        "action": action,
        "verdict": kind,
        "current_rps": current,
        "recommended_rps": recommended,
        "pause_seconds": int(pause),
        "pause_capped": capped,
        "resume_requires_review": review,
        "reason": reason,
    }
