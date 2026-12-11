"""Passive subdomain-takeover *indicator* matching.

Purpose
-------
Given data RAVEN already holds for a hostname -- the CNAME chain supplied by the
caller and, optionally, the status, headers and body of a response that was
already captured -- report whether the combination resembles a publicly
documented "dangling DNS" pattern for a hosted service.

Limits
------
* **No lookups, no requests.** This module never resolves a name and never
  contacts a host. ``nxdomain`` is a fact supplied by the caller, not something
  measured here.
* **No claiming.** Nothing here registers, claims or configures a resource on
  any provider, and no instructions for doing so are included. Whether a
  claim-based proof is allowed is decided by the rules of the programme being
  tested; the default safe proof is DNS plus response evidence only.
* **Indicators, not verdicts.** A CNAME to a hosting provider is the normal
  state of every working site on that provider. A candidate is a review
  priority that a person confirms by hand.
* **The catalogue ages.** ``FINGERPRINTS`` is a snapshot of vendor
  documentation and community fingerprint lists. Providers change error pages
  and add ownership verification; statuses and markers must be re-checked
  against the linked documentation before anything is reported.
* CNAME targets are validated with :func:`raven.scope.hostname`; entries that
  are not valid hostnames (including names with underscores) are ignored.
* Evidence is built only from validated hostnames and from this module's own
  static marker strings. Captured header values and body text are never echoed,
  so credentials in a captured response cannot leak through a result.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from itertools import islice
from typing import Any, Iterable, Mapping

from ..scope import hostname as _scope_hostname
from .base import SEVERITIES, Signal, bound, clip, sort_signals

__all__ = [
    "ANALYZER",
    "FINGERPRINTS",
    "Fingerprint",
    "INDICATORS",
    "PROOF_GUIDANCE",
    "STATUSES",
    "TakeoverCandidate",
    "TakeoverSummary",
    "match_takeover",
    "summarize",
    "to_signals",
]

ANALYZER = "takeover"

KNOWN = "vulnerable-pattern-known"
EDGE = "edge-case"
SAFE = "not-vulnerable"
STATUSES = (KNOWN, EDGE, SAFE)

# Reported in this fixed order so output is stable.
INDICATORS = ("cname", "body", "status", "header", "nxdomain")

PROOF_GUIDANCE = (
    "This is a passive indicator, not a confirmed finding. The program's rules "
    "decide whether a claim-based proof is allowed; without explicit permission "
    "do not register or claim the resource. The default safe proof is DNS + "
    "response evidence only (the DNS record and the captured response)."
)

MAX_HOSTNAME_CHARS = 1024
MAX_CNAMES = 32
MAX_HEADERS = 256
MAX_HEADER_NAME_CHARS = 128
MAX_HEADER_VALUE_CHARS = 2048
# Provider error pages are small; scanning more of a hostile body buys nothing.
MAX_BODY_CHARS = 512_000
MAX_BATCH_HOSTS = 5000

_SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}
_APOSTROPHES = ("&#39;", "&#x27;", "&apos;", "&rsquo;", "&#8217;", "\u2019")

_LIST_REF = "https://github.com/EdOverflow/can-i-take-over-xyz"
_OWASP_REF = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/"
    "10-Test_for_Subdomain_Takeover"
)
_AZURE_REF = "https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover"

_DEFAULT_NOTES = {
    KNOWN: "Listed as claimable in community fingerprint lists; re-check current provider behaviour.",
    EDGE: "Claimability depends on provider-side conditions; reports differ, so review by hand.",
    SAFE: "Widely reported as not claimable (ownership verification or non-reusable names).",
}


def _norm_text(value: str) -> str:
    """Lower-case, straighten apostrophes and collapse whitespace (linear time, no regex)."""
    text = value.lower()
    for token in _APOSTROPHES:
        text = text.replace(token, "'")
    return " ".join(text.split())


@dataclass(frozen=True)
class Fingerprint:
    """One hosted service and the passive indicators publicly associated with it.

    ``cname_suffixes`` are matched label-wise against the end of a CNAME target;
    a label may contain one ``*`` that stands for part of that label only
    (``s3-website-*.amazonaws.com``). ``body_markers`` are matched
    case-insensitively as plain substrings. ``header_markers`` are
    ``(header name, value substring)`` pairs for *error-specific* headers.
    """

    service: str
    cname_suffixes: tuple
    body_markers: tuple = ()
    status_codes: tuple = ()
    header_markers: tuple = ()
    status: str = EDGE
    note: str = ""
    documentation: str = _LIST_REF
    # The commonly reported indicator is the CNAME target not resolving.
    nxdomain: bool = False
    # Markers are specific enough to report without a matching CNAME.
    distinctive_body: bool = False

    def __post_init__(self):
        if not self.service or not isinstance(self.service, str):
            raise ValueError("service is required")
        if self.status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}")
        suffixes = tuple(str(s).strip().strip(".").lower() for s in self.cname_suffixes)
        if not suffixes or not all(suffixes):
            raise ValueError("at least one non-empty cname suffix is required")
        if any(label.count("*") > 1 or not label for s in suffixes for label in s.split(".")):
            raise ValueError("a suffix label may contain at most one '*' and must not be empty")
        markers = tuple(_norm_text(str(m)) for m in self.body_markers)
        if not all(markers):
            raise ValueError("body markers must not be empty")
        codes = tuple(int(c) for c in self.status_codes)
        if any(not 100 <= c <= 599 for c in codes):
            raise ValueError("status codes must be between 100 and 599")
        headers = tuple((str(n).strip().lower(), str(v).strip().lower()) for n, v in self.header_markers)
        if any(not n for n, _ in headers):
            raise ValueError("header marker names must not be empty")
        if not str(self.documentation).startswith("https://"):
            raise ValueError("documentation must be an https URL")
        object.__setattr__(self, "cname_suffixes", suffixes)
        object.__setattr__(self, "body_markers", markers)
        object.__setattr__(self, "status_codes", codes)
        object.__setattr__(self, "header_markers", headers)
        object.__setattr__(self, "note", self.note or _DEFAULT_NOTES[self.status])
        object.__setattr__(self, "nxdomain", bool(self.nxdomain))
        object.__setattr__(self, "distinctive_body", bool(self.distinctive_body))
        object.__setattr__(
            self, "_patterns", tuple(tuple(s.split(".")) for s in suffixes)
        )

    def to_dict(self) -> dict:
        return {
            "service": self.service,
            "cname_suffixes": list(self.cname_suffixes),
            "body_markers": list(self.body_markers),
            "status_codes": list(self.status_codes),
            "header_markers": [list(pair) for pair in self.header_markers],
            "status": self.status,
            "note": self.note,
            "documentation": self.documentation,
            "nxdomain": self.nxdomain,
            "distinctive_body": self.distinctive_body,
        }


def _fp(service: str, cnames: Iterable[str], body: Iterable[str] = (), status: str = EDGE, *,
        codes: Iterable[int] = (), headers: Iterable[tuple] = (), note: str = "",
        doc: str = _LIST_REF, nxdomain: bool = False, distinctive: bool = False) -> Fingerprint:
    return Fingerprint(
        service=service, cname_suffixes=tuple(cnames), body_markers=tuple(body),
        status_codes=tuple(codes), header_markers=tuple(headers), status=status, note=note,
        documentation=doc, nxdomain=nxdomain, distinctive_body=distinctive,
    )


FINGERPRINTS: tuple = (
    # --- source hosting / static sites -------------------------------------------------
    _fp("GitHub Pages", ["github.io"], ["there isn't a github pages site here"], KNOWN,
        codes=[404], distinctive=True,
        note="Custom domain with no Pages site behind it. Domains verified at account or "
             "organisation level cannot be added by another account.",
        doc="https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/"
            "verifying-your-custom-domain-for-github-pages"),
    _fp("GitLab Pages", ["gitlab.io"], [], SAFE,
        note="Custom domains require DNS ownership verification."),
    _fp("Bitbucket", ["bitbucket.io"], ["repository not found"], KNOWN, codes=[404]),
    _fp("Surge.sh", ["surge.sh"], ["project not found"], KNOWN, codes=[404]),
    _fp("Netlify", ["netlify.app", "netlify.com", "netlifyglobalcdn.com"],
        ["not found - request id:"], EDGE, codes=[404],
        note="Depends on whether the domain is still attached to an account; review by hand.",
        doc="https://docs.netlify.com/domains-https/custom-domains/"),
    _fp("Vercel", ["vercel.app", "vercel-dns.com", "now.sh"],
        ["deployment_not_found", "the deployment could not be found on vercel"], EDGE,
        codes=[404], headers=[("x-vercel-error", "deployment_not_found")],
        note="A domain already assigned to another account needs DNS verification to move.",
        doc="https://vercel.com/docs/projects/domains"),
    _fp("Read the Docs", ["readthedocs.io", "readthedocs.org", "readthedocs-hosted.com"],
        ["unknown to read the docs",
         "the link you have followed or the url that you entered does not exist."], EDGE,
        codes=[404]),
    _fp("Readme.io", ["readme.io", "readmessl.com"],
        ["project doesnt exist... yet!",
         "the creators of this project are still working on making everything perfect!"], KNOWN),
    _fp("GitBook", ["gitbook.io"], [], EDGE),
    _fp("Render", ["onrender.com"], [], EDGE, codes=[404],
        headers=[("x-render-routing", "no-server")],
        note="Indicator is the routing header for a missing service; custom domains may "
             "require verification."),
    _fp("Fly.io", ["fly.dev", "edgeapp.net"], [], EDGE, nxdomain=True,
        note="Indicator is an app hostname that no longer resolves; app names may be reusable."),
    _fp("Heroku", ["herokuapp.com", "herokudns.com", "herokussl.com"],
        ["herokucdn.com/error-pages/no-such-app.html", "no such app"], EDGE, codes=[404],
        note="Per-domain DNS targets (herokudns.com) are not reusable; legacy herokuapp.com "
             "targets depend on the app name being free.",
        doc="https://devcenter.heroku.com/articles/custom-domains"),
    _fp("Pantheon", ["pantheonsite.io"],
        ["404 error unknown site!",
         "the gods are wise, but do not know of the site which you seek"], KNOWN,
        codes=[404], distinctive=True),
    _fp("Acquia", ["acquia-sites.com"],
        ["if you are an acquia cloud customer and expect to see your site at this address",
         "web site not found"], EDGE,
        note="Community lists currently record this service as not claimable; reports differ."),
    _fp("Kinsta", ["kinsta.cloud"], ["no site for domain"], SAFE),
    _fp("WP Engine", ["wpengine.com", "wpenginepowered.com"],
        ["the site you were looking for couldn't be found."], SAFE),
    _fp("Ngrok", ["ngrok.io", "ngrok.app", "ngrok.dev", "ngrok-free.app", "ngrok-cname.com"],
        ["err_ngrok_3200", "ngrok.io not found"], EDGE, codes=[404],
        note="Legacy shared targets were reusable; current per-domain CNAME targets are unique."),
    # --- AWS ---------------------------------------------------------------------------
    _fp("AWS S3 website endpoint",
        ["s3-website-*.amazonaws.com", "s3-website.*.amazonaws.com", "s3.amazonaws.com",
         "s3.*.amazonaws.com", "s3-*.amazonaws.com"],
        ["the specified bucket does not exist", "<code>nosuchbucket</code>"], KNOWN,
        codes=[404], headers=[("x-amz-error-code", "nosuchbucket")], distinctive=True,
        note="Bucket named by the record does not exist. Other S3-compatible stores return "
             "the same error text, so confirm the endpoint and region from DNS.",
        doc="https://docs.aws.amazon.com/AmazonS3/latest/userguide/WebsiteEndpoints.html"),
    _fp("AWS Elastic Beanstalk", ["elasticbeanstalk.com"], [], KNOWN, nxdomain=True,
        note="Indicator is an environment hostname that no longer resolves. Only "
             "region-qualified, customer-chosen prefixes are reusable."),
    _fp("AWS CloudFront", ["cloudfront.net"],
        ["the request could not be satisfied", "viewercertificateexception"], SAFE,
        codes=[403],
        note="Alternate domain names require a validated certificate; widely reported as "
             "not claimable.",
        doc="https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/CNAMEs.html"),
    _fp("AWS Elastic Load Balancing", ["elb.amazonaws.com"], [], SAFE, nxdomain=True,
        note="Load balancer hostnames contain a generated component and are not reusable."),
    # --- Microsoft Azure ---------------------------------------------------------------
    _fp("Azure App Service", ["azurewebsites.net"], ["404 web site not found"], KNOWN,
        codes=[404], nxdomain=True, doc=_AZURE_REF,
        note="Indicator is an app hostname that no longer resolves. Custom domain "
             "verification IDs can prevent reuse."),
    _fp("Azure Traffic Manager", ["trafficmanager.net"], [], KNOWN, nxdomain=True, doc=_AZURE_REF,
        note="Indicator is a profile hostname that no longer resolves."),
    _fp("Azure CDN", ["azureedge.net"], [], KNOWN, nxdomain=True, doc=_AZURE_REF,
        note="Indicator is an endpoint hostname that no longer resolves."),
    _fp("Azure Front Door", ["azurefd.net"], [], EDGE, nxdomain=True, doc=_AZURE_REF,
        note="Newer endpoint hostnames include a generated component and are not reusable."),
    _fp("Azure Blob Storage / static website", ["blob.core.windows.net", "web.core.windows.net"],
        [], KNOWN, nxdomain=True, doc=_AZURE_REF,
        note="Indicator is a storage account hostname that no longer resolves."),
    _fp("Azure Cloud Services", ["cloudapp.net", "cloudapp.azure.com"], [], KNOWN,
        nxdomain=True, doc=_AZURE_REF,
        note="Indicator is a cloud service or DNS label hostname that no longer resolves."),
    _fp("Azure API Management", ["azure-api.net"], [], KNOWN, nxdomain=True, doc=_AZURE_REF,
        note="Indicator is a service hostname that no longer resolves."),
    _fp("Azure Container Instances", ["azurecontainer.io"], [], KNOWN, nxdomain=True,
        doc=_AZURE_REF, note="Indicator is a DNS label hostname that no longer resolves."),
    # --- Google ------------------------------------------------------------------------
    _fp("Google Cloud Storage", ["storage.googleapis.com"],
        ["the specified bucket does not exist"], SAFE, codes=[404],
        note="Domain-named buckets require domain ownership verification."),
    _fp("Firebase Hosting", ["firebaseapp.com", "web.app"], [], SAFE,
        note="Custom domains require DNS ownership verification."),
    _fp("Google hosted services", ["ghs.googlehosted.com", "appspot.com"], [], SAFE,
        note="Custom domain mappings require domain ownership verification."),
    # --- CDNs --------------------------------------------------------------------------
    _fp("Fastly", ["fastly.net", "fastlylb.net"], ["fastly error: unknown domain"], EDGE,
        codes=[500], distinctive=True,
        note="Depends on whether the domain is still held by another Fastly account.",
        doc="https://docs.fastly.com/en/guides/working-with-domains"),
    _fp("Akamai", ["edgekey.net", "edgesuite.net", "akamaiedge.net", "akamaized.net"], [], SAFE),
    _fp("KeyCDN", ["kxcdn.com"], [], SAFE),
    # --- commerce, sites and landing pages ---------------------------------------------
    _fp("Shopify", ["myshopify.com"],
        ["sorry, this shop is currently unavailable", "only one step left!"], EDGE, codes=[404],
        note="Depends on whether the domain is still connected to a shop; review by hand."),
    _fp("Tumblr", ["domains.tumblr.com"],
        ["whatever you were looking for doesn't currently exist at this address",
         "there's nothing here."], EDGE, codes=[404]),
    _fp("WordPress.com", ["wordpress.com"], ["do you want to register"], EDGE,
        note="Mapping a custom domain needs a provider-side domain connection step."),
    _fp("Ghost", ["ghost.io"],
        ["failed to resolve dns path for this host",
         "the thing you were looking for is no longer here, or never was",
         "site unavailable"], KNOWN, codes=[404]),
    _fp("Webflow", ["proxy.webflow.com", "proxy-ssl.webflow.com", "webflow.io"],
        ["the page you are looking for doesn't exist or has been moved."], EDGE, codes=[404]),
    _fp("Squarespace", ["squarespace.com"], ["no such account"], SAFE),
    _fp("Wix", ["wixdns.net", "wixsite.com"],
        ["looks like this domain isn't connected to a website yet!"], EDGE),
    _fp("Cargo", ["cargocollective.com"],
        ["if you're moving your domain away from cargo you must make this configuration "
         "through your registrar's dns control panel."], KNOWN, codes=[404]),
    _fp("Strikingly", ["strikinglydns.com"],
        ["but if you're looking to build your own website, you've come to the right place."],
        KNOWN, codes=[404]),
    _fp("Tilda", ["tilda.ws"], ["please renew your subscription"], EDGE),
    _fp("Launchrock", ["launchrock.com"],
        ["it looks like you may have taken a wrong turn somewhere. don't worry...it happens "
         "to all of us."], KNOWN),
    _fp("Unbounce", ["unbouncepages.com"],
        ["the requested url was not found on this server."], SAFE, codes=[404],
        note="Domains require ownership verification; widely reported as not claimable."),
    _fp("Instapage", ["pageserve.co"], [], SAFE),
    _fp("Landingi", ["cname.landingi.com"], ["it looks like you're lost"], EDGE),
    _fp("GetResponse", ["gr8.com"],
        ["with getresponse landing pages, lead generation has never been easier"], KNOWN),
    _fp("Anima", ["animaapp.io"],
        ["if this is your website and you've just created it, try refreshing in a minute"], KNOWN),
    _fp("Worksites", ["worksites.net"],
        ["hello! sorry, but the website you're looking for doesn't exist."], KNOWN),
    _fp("HubSpot", ["hubspot.net", "hs-sites.com", "hubspotpagebuilder.com"],
        ["this page isn't available"], SAFE),
    _fp("Big Cartel", ["bigcartel.com"], ["oops! we couldn't find that page"], EDGE),
    _fp("Vend", ["vendecommerce.com"],
        ["looks like you've traveled too far into cyberspace."], EDGE),
    _fp("Kajabi", ["endpoint.mykajabi.com"],
        ["the page you were looking for doesn't exist."], EDGE),
    _fp("Thinkific", ["thinkific.com"],
        ["you may have mistyped the address or the page may have moved."], EDGE),
    _fp("Wishpond", ["wishpond.com"], ["https://www.wishpond.com/404?campaign=true"], EDGE),
    _fp("Smugmug", ["domains.smugmug.com"], ['{"text":"page not found"'], EDGE),
    _fp("HatenaBlog", ["hatenablog.com"], ["404 blog is not found"], KNOWN),
    _fp("Airee.ru", ["airee.ru"],
        ["\u043e\u0448\u0438\u0431\u043a\u0430 402. \u0441\u0435\u0440\u0432\u0438\u0441 "
         "\u0430\u0439\u0440\u0438.\u0440\u0444 \u043d\u0435 \u043e\u043f\u043b\u0430\u0447\u0435\u043d"],
        KNOWN),
    _fp("Brightcove", ["bcvp0rtal.com", "brightcovegallery.com", "gallery.video"],
        ["bc-gallery-error-code"], EDGE),
    # --- support, feedback and status pages --------------------------------------------
    _fp("Zendesk", ["zendesk.com"], ["help center closed"], SAFE,
        note="Host mapping is tied to the account; widely reported as not claimable."),
    _fp("Freshdesk", ["freshdesk.com"],
        ["there is no helpdesk here!", "may be this is still fresh!"], EDGE),
    _fp("Desk", ["desk.com"],
        ["please try again or try desk.com free for 14 days.",
         "sorry, we couldn't find that page"], SAFE,
        note="Service has been retired; new accounts cannot be created."),
    _fp("Help Scout", ["helpscoutdocs.com"], ["no settings were found for this company:"],
        KNOWN, codes=[404], distinctive=True),
    _fp("Helpjuice", ["helpjuice.com"], ["we could not find what you're looking for."], KNOWN),
    _fp("Helprace", ["helprace.com"],
        ["admin of this helprace account needs to set up domain alias",
         "alias not configured!"], KNOWN),
    _fp("Intercom", ["custom.intercom.help", "intercom.help"],
        ["this page is reserved for artistic dogs", "uh oh. that page doesn't exist."], EDGE,
        codes=[404]),
    _fp("UserVoice", ["uservoice.com"], ["this uservoice subdomain is currently available!"],
        KNOWN, distinctive=True),
    _fp("Canny", ["canny.io"],
        ["there is no such company. did you enter the right url?", "company not found"], KNOWN),
    _fp("Aha", ["aha.io"], ["there is no portal here ... sending you back to aha!"], KNOWN,
        distinctive=True),
    _fp("Statuspage", ["statuspage.io", "stspg-customer.com"],
        ['you are being <a href="https://www.statuspage.io">redirected'], SAFE,
        note="DNS verification was introduced for custom domains; widely reported as not "
             "claimable."),
    _fp("Pingdom", ["stats.pingdom.com"],
        ["sorry, couldn't find the status page",
         "this public report page has not been activated by the user"], KNOWN),
    _fp("UptimeRobot", ["stats.uptimerobot.com"], ["page not found"], KNOWN),
    _fp("Uberflip", ["uberflip.com"], ["the url you've accessed does not provide a hub."], KNOWN),
    _fp("Teamwork", ["teamwork.com"], ["oops - we didn't find your site."], EDGE),
    _fp("JetBrains YouTrack", ["myjetbrains.com", "youtrack.cloud"],
        ["is not a registered incloud youtrack"], KNOWN),
    _fp("JazzHR", ["applytojob.com"], ["this account no longer active"], KNOWN),
    _fp("SmartJobBoard", ["mysmartjobboard.com"],
        ["this job board website is either expired or its domain name is invalid."], KNOWN),
    _fp("SurveySparrow", ["surveysparrow.com"], ["account not found."], KNOWN),
    # --- marketing, CRM and misc -------------------------------------------------------
    _fp("Campaign Monitor", ["createsend.com"],
        ["trying to access your account?",
         'double check the url or <a href="mailto:help@createsend.com'], KNOWN),
    _fp("Agile CRM", ["agilecrm.com"], ["sorry, this page is no longer available."], KNOWN),
    _fp("SendGrid", ["sendgrid.net"], [], SAFE),
    _fp("Mashery", ["mashery.com"], ["unrecognized domain"], EDGE),
    _fp("Short.io", ["cname.short.io"], ["link does not exist"], KNOWN),
    _fp("Gemfury", ["furyns.com"], ["404: this page could not be found."], KNOWN),
    _fp("FeedPress", ["redirect.feedpress.me"], ["the feed has not been found."], EDGE),
)

# Used when the caller reports NXDOMAIN for a chain that matches no known service.
_UNRECOGNISED_SERVICE = "unrecognised CNAME target"
_UNRECOGNISED_NOTE = (
    "The supplied CNAME target was reported as not resolving and matches no service in the "
    "catalogue. Whether the target's parent domain is registered needs a separate manual check."
)


@dataclass(frozen=True)
class TakeoverCandidate:
    """One hostname/service pairing whose captured data resembles a dangling-DNS pattern."""

    hostname: str
    service: str
    fingerprint_status: str            # one of STATUSES
    confidence: float                  # 0.0 - 1.0
    indicators: tuple = ()             # subset of INDICATORS, in that order
    severity: str = "info"             # review priority, never a verdict
    matched_cname: str = ""
    matched_marker: str = ""           # this module's own static marker text
    reason: str = ""
    note: str = ""
    documentation: str = ""

    def __post_init__(self):
        if self.severity not in _SEVERITY_RANK:
            raise ValueError(f"severity must be one of {SEVERITIES}")
        if self.fingerprint_status not in STATUSES:
            raise ValueError(f"fingerprint_status must be one of {STATUSES}")
        if isinstance(self.confidence, bool) or not isinstance(self.confidence, (int, float)) \
                or not 0.0 <= float(self.confidence) <= 1.0:
            raise ValueError("confidence must be between 0.0 and 1.0")
        unknown = [name for name in self.indicators if name not in INDICATORS]
        if unknown:
            raise ValueError(f"indicators must be drawn from {INDICATORS}")
        object.__setattr__(self, "confidence", float(self.confidence))
        object.__setattr__(
            self, "indicators", tuple(n for n in INDICATORS if n in self.indicators)
        )

    def to_dict(self) -> dict:
        return {
            "hostname": self.hostname,
            "service": self.service,
            "fingerprint_status": self.fingerprint_status,
            "confidence": round(self.confidence, 3),
            "indicators": list(self.indicators),
            "severity": self.severity,
            "matched_cname": self.matched_cname,
            "matched_marker": self.matched_marker,
            "reason": self.reason,
            "note": self.note,
            "documentation": self.documentation,
        }


@dataclass(frozen=True)
class TakeoverSummary:
    """Batch result of :func:`summarize`."""

    hosts_checked: int = 0
    hosts_skipped: int = 0             # entries with an invalid hostname or shape
    hosts_with_candidates: int = 0
    truncated: bool = False            # more than MAX_BATCH_HOSTS entries were supplied
    candidates: tuple = ()
    by_service: tuple = ()             # sorted (service, count) pairs
    by_severity: tuple = ()            # (severity, count) pairs, highest first
    by_fingerprint_status: tuple = ()  # (status, count) pairs in STATUSES order

    def to_dict(self) -> dict:
        return {
            "hosts_checked": self.hosts_checked,
            "hosts_skipped": self.hosts_skipped,
            "hosts_with_candidates": self.hosts_with_candidates,
            "truncated": self.truncated,
            "candidates": [c.to_dict() for c in self.candidates],
            "by_service": {name: count for name, count in self.by_service},
            "by_severity": {name: count for name, count in self.by_severity},
            "by_fingerprint_status": {name: count for name, count in self.by_fingerprint_status},
            "proof_guidance": PROOF_GUIDANCE,
        }


# --------------------------------------------------------------------------- input cleaning

def _clean_host(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("hostname must be a string")
    if len(value) > MAX_HOSTNAME_CHARS:
        raise ValueError("hostname is too long")
    try:
        return _scope_hostname(value)
    except UnicodeError as exc:
        raise ValueError(f"Invalid hostname: {exc}") from None


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _clean_chain(cnames: Any, host: str) -> list:
    """Validated, de-duplicated CNAME targets in caller order; hostile entries are dropped."""
    if cnames is None or isinstance(cnames, (bytes, bytearray, Mapping)):
        return []
    if isinstance(cnames, str):
        cnames = (cnames,)
    try:
        iterator = iter(cnames)
    except TypeError:
        return []
    chain: list = []
    for entry in islice(iterator, MAX_CNAMES):
        try:
            name = _clean_host(entry)
        except ValueError:
            continue
        if name == host or name in chain or _is_ip(name):
            continue
        chain.append(name)
    return chain


def _clean_body(body: Any) -> str:
    if body is None:
        return ""
    return _norm_text(bound(body, MAX_BODY_CHARS))


def _clean_status(status: Any) -> int | None:
    if isinstance(status, bool):
        return None
    if isinstance(status, str):
        text = status.strip()
        if len(text) != 3 or not (text.isascii() and text.isdigit()):
            return None
        status = int(text)
    if isinstance(status, int) and 100 <= status <= 599:
        return status
    return None


def _clean_headers(headers: Any) -> dict:
    """Lower-cased ``name -> [values]``; anything malformed is ignored."""
    if headers is None or isinstance(headers, (str, bytes, bytearray)):
        return {}
    try:
        pairs = iter(headers.items()) if isinstance(headers, Mapping) else iter(headers)
    except TypeError:
        return {}
    cleaned: dict = {}
    for pair in islice(pairs, MAX_HEADERS):
        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
            continue
        name, value = pair
        if not isinstance(name, (str, bytes, bytearray)):
            continue
        if not isinstance(value, (str, bytes, bytearray, int, float)):
            continue
        key = bound(name, MAX_HEADER_NAME_CHARS).strip().lower()
        if key:
            cleaned.setdefault(key, []).append(bound(value, MAX_HEADER_VALUE_CHARS).lower())
    return cleaned


# --------------------------------------------------------------------------- matching

def _label_match(label: str, pattern: str) -> bool:
    if "*" not in pattern:
        return label == pattern
    prefix, _, suffix = pattern.partition("*")
    return (len(label) >= len(prefix) + len(suffix)
            and label.startswith(prefix) and label.endswith(suffix))


def _suffix_match(labels: tuple, fingerprint: Fingerprint) -> bool:
    for pattern in fingerprint._patterns:
        size = len(pattern)
        if len(labels) >= size and all(
            _label_match(label, want) for label, want in zip(labels[-size:], pattern)
        ):
            return True
    return False


def _header_hit(headers: dict, fingerprint: Fingerprint) -> bool:
    for name, needle in fingerprint.header_markers:
        if any(needle in value for value in headers.get(name, ())):
            return True
    return False


def _confidence(fp: Fingerprint, found: set, contradicted: bool) -> float:
    if contradicted:
        score = 0.1
    elif "cname" in found and "body" in found:
        score = 0.75 + (0.1 if "status" in found else 0.0) + (0.05 if "header" in found else 0.0)
    elif "cname" in found and "nxdomain" in found:
        score = 0.6 if fp.nxdomain else 0.4
    elif "cname" in found and "header" in found:
        score = 0.55 + (0.05 if "status" in found else 0.0)
    elif "body" in found:
        score = 0.3 + (0.05 if "status" in found else 0.0) + (0.05 if "header" in found else 0.0)
    else:
        score = 0.2 + (0.05 if "status" in found else 0.0)
    if fp.status == EDGE:
        score = min(score, 0.6)
    elif fp.status == SAFE:
        score = min(score, 0.1)
    return round(score, 2)


def _severity(fp: Fingerprint, found: set, contradicted: bool) -> str:
    if fp.status == SAFE or contradicted:
        return "info"
    known = fp.status == KNOWN
    if "cname" in found and "body" in found:
        return "high" if known else "medium"
    if "cname" in found and "nxdomain" in found:
        return "medium" if known and fp.nxdomain else "low"
    if "cname" in found and "header" in found:
        return "medium" if known else "low"
    if "body" in found:
        return "low"
    if "status" in found and known:
        return "low"
    return "info"


def _reason(fp: Fingerprint, found: set, contradicted: bool) -> str:
    parts = []
    if "cname" in found:
        parts.append("a supplied CNAME target matches the service")
    if "body" in found:
        parts.append("the captured body contains the service's unclaimed-resource marker")
    if "header" in found:
        parts.append("a captured header carries the service's missing-resource marker")
    if "status" in found:
        parts.append("the captured status code is one the service uses for a missing resource")
    if "nxdomain" in found:
        parts.append("the caller reported the CNAME target as NXDOMAIN")
    if "cname" not in found:
        parts.append("no supplied CNAME target matches the service")
    if contradicted:
        parts.append("the captured data does not show the service's missing-resource indicator")
    if fp.status == SAFE:
        parts.append("the service is reported as not claimable")
    text = "; ".join(parts)
    return text[:1].upper() + text[1:] + "."


def _sort_key(candidate: TakeoverCandidate) -> tuple:
    return (-_SEVERITY_RANK[candidate.severity], -candidate.confidence,
            candidate.service.lower(), candidate.hostname, candidate.matched_cname)


def match_takeover(hostname: str, *, cnames: Iterable[str] = (), status: int | None = None,
                   headers: Any = None, body: Any = "",
                   nxdomain: bool | None = None) -> list[TakeoverCandidate]:
    """Match already-captured data for ``hostname`` against the fingerprint catalogue.

    ``cnames`` is the CNAME chain as resolved by the caller, ``status`` / ``headers`` /
    ``body`` describe a response the caller already captured, and ``nxdomain`` is ``True``
    when the caller observed that the final CNAME target does not resolve (``False`` when
    it does, ``None`` when unknown). Nothing is looked up or requested here.

    Raises ``ValueError`` when ``hostname`` is not a valid hostname. An IP address yields
    an empty list. Malformed CNAME entries, headers, status or body are ignored.

    A CNAME match alone is low confidence. Severity ``"high"`` is produced only when a
    CNAME match and a body marker are both present for a service whose pattern is known.
    """
    host = _clean_host(hostname)
    if _is_ip(host):
        return []
    host_labels = tuple(host.split("."))
    chain = _clean_chain(cnames, host)
    chain_labels = [(name, tuple(name.split("."))) for name in chain]
    text = _clean_body(body)
    code = _clean_status(status)
    header_map = _clean_headers(headers)
    nx = nxdomain if isinstance(nxdomain, bool) else None

    hits = []
    for fp in FINGERPRINTS:
        # A name inside the provider's own namespace is not a customer record pointing at it.
        if _suffix_match(host_labels, fp):
            continue
        target = next((name for name, labels in chain_labels if _suffix_match(labels, fp)), "")
        marker = next((m for m in fp.body_markers if m in text), "") if text else ""
        if target or (marker and fp.distinctive_body):
            hits.append((fp, target, marker))
    cname_matched = any(target for _, target, _ in hits)
    # Several providers share an error text; the one named by the CNAME chain explains it.
    explained = {marker for _, target, marker in hits if target and marker}

    candidates: list[TakeoverCandidate] = []
    for fp, target, marker in hits:
        if not target and marker in explained:
            continue
        found = set()
        if target:
            found.add("cname")
        if marker:
            found.add("body")
        if code is not None and code in fp.status_codes:
            found.add("status")
        if _header_hit(header_map, fp):
            found.add("header")
        if target and nx is True:
            found.add("nxdomain")
        # Captured data that lacks the service's own missing-resource indicator argues
        # against a dangling record, so a bare CNAME match is ranked below "unknown".
        contradicted = bool(target) and not (found & {"body", "header", "nxdomain"}) and (
            (bool(text) and bool(fp.body_markers)) or (fp.nxdomain and nx is False)
        )
        candidates.append(TakeoverCandidate(
            hostname=host,
            service=fp.service,
            fingerprint_status=fp.status,
            confidence=_confidence(fp, found, contradicted),
            indicators=tuple(found),
            severity=_severity(fp, found, contradicted),
            matched_cname=target,
            matched_marker=marker,
            reason=_reason(fp, found, contradicted),
            note=fp.note,
            documentation=fp.documentation,
        ))

    if nx is True and chain and not cname_matched:
        candidates.append(TakeoverCandidate(
            hostname=host,
            service=_UNRECOGNISED_SERVICE,
            fingerprint_status=EDGE,
            confidence=0.3,
            indicators=("nxdomain",),
            severity="low",
            matched_cname=chain[-1],
            reason="The caller reported the CNAME target as NXDOMAIN; no catalogue service matches.",
            note=_UNRECOGNISED_NOTE,
            documentation=_OWASP_REF,
        ))
    return sorted(candidates, key=_sort_key)


# --------------------------------------------------------------------------- signals

def _kind(candidate: TakeoverCandidate) -> str:
    found = candidate.indicators
    if candidate.fingerprint_status == SAFE:
        return "takeover.service-not-claimable"
    if "cname" in found and "body" in found:
        return "takeover.cname-and-body-marker"
    if "cname" in found and "nxdomain" in found:
        return "takeover.cname-target-nxdomain"
    if "cname" in found and "header" in found:
        return "takeover.cname-and-header-marker"
    if "cname" in found:
        return "takeover.cname-only"
    if "body" in found:
        return "takeover.body-marker-only"
    return "takeover.unrecognised-target-nxdomain"


def _title(candidate: TakeoverCandidate) -> str:
    host, service, found = candidate.hostname, candidate.service, candidate.indicators
    if candidate.fingerprint_status == SAFE:
        return f"CNAME to {service} observed for {host}; service is reported as not claimable"
    if "cname" in found and "body" in found:
        return f"Dangling CNAME indicator: {host} points to {service} and the body marker was observed"
    if "cname" in found and "nxdomain" in found:
        return f"Dangling CNAME indicator: {host} points to {service}; target reported as NXDOMAIN"
    if "cname" in found and "header" in found:
        return f"Dangling CNAME indicator: {host} points to {service} and the header marker was observed"
    if "cname" in found:
        return f"CNAME to {service} observed for {host}; no dangling CNAME indicator in captured data"
    if "body" in found:
        return f"{service} unclaimed-resource marker observed for {host} without a matching CNAME"
    return f"Dangling CNAME indicator: {host} points to an unrecognised target reported as NXDOMAIN"


def _evidence(candidate: TakeoverCandidate) -> str:
    parts = []
    if candidate.matched_cname:
        parts.append(f"{candidate.hostname} CNAME {candidate.matched_cname}")
    if candidate.matched_marker:
        parts.append(f"body marker: {candidate.matched_marker}")
    if "header" in candidate.indicators:
        parts.append("header marker present")
    if "status" in candidate.indicators:
        parts.append("status code matches")
    if "nxdomain" in candidate.indicators:
        parts.append("target reported NXDOMAIN")
    return "; ".join(parts)


def to_signals(candidates: Iterable[TakeoverCandidate]) -> list[Signal]:
    """Convert candidates into review signals (highest review priority first).

    Severity ``"high"`` is never emitted unless both the ``cname`` and ``body``
    indicators are present, even for a candidate constructed elsewhere. Every
    signal carries ``detail["proof_guidance"]``: the program's rules decide
    whether a claim-based proof is allowed, and the default safe proof is DNS
    plus response evidence only. Items that are not candidates are ignored.
    """
    signals: list[Signal] = []
    seen: set = set()
    try:
        iterator = iter(candidates)
    except TypeError:
        return []
    for candidate in iterator:
        if not isinstance(candidate, TakeoverCandidate):
            continue
        key = (candidate.hostname, candidate.service, candidate.indicators, candidate.matched_cname)
        if key in seen:
            continue
        seen.add(key)
        severity = candidate.severity
        if severity == "high" and not {"cname", "body"} <= set(candidate.indicators):
            severity = "medium"
        references = tuple(dict.fromkeys(
            ref for ref in (candidate.documentation, _OWASP_REF) if ref
        ))
        signals.append(Signal(
            analyzer=ANALYZER,
            kind=_kind(candidate),
            title=clip(_title(candidate), 240),
            severity=severity,
            confidence=candidate.confidence,
            evidence=_evidence(candidate),
            location=candidate.hostname,
            detail={
                "hostname": candidate.hostname,
                "service": candidate.service,
                "fingerprint_status": candidate.fingerprint_status,
                "indicators": list(candidate.indicators),
                "matched_cname": candidate.matched_cname,
                "matched_marker": candidate.matched_marker,
                "reason": candidate.reason,
                "note": candidate.note,
                "proof_guidance": PROOF_GUIDANCE,
            },
            references=references,
        ))
    return sort_signals(signals)


# --------------------------------------------------------------------------- batch

def _entries(data: Any) -> Iterable[tuple]:
    """Yield ``(hostname, data)`` pairs from the accepted batch shapes."""
    if isinstance(data, Mapping):
        yield from data.items()
        return
    if data is None or isinstance(data, (str, bytes, bytearray)):
        return
    try:
        iterator = iter(data)
    except TypeError:
        return
    for item in iterator:
        if isinstance(item, Mapping):
            yield item.get("hostname", item.get("host")), item
        elif isinstance(item, (tuple, list)) and len(item) == 2:
            yield item[0], item[1]
        elif isinstance(item, str):
            yield item, {}
        else:
            yield None, None


def _match_entry(host: Any, data: Any) -> list[TakeoverCandidate]:
    if isinstance(data, Mapping):
        return match_takeover(
            host,
            cnames=data.get("cnames", data.get("cname", ())),
            status=data.get("status"),
            headers=data.get("headers"),
            body=data.get("body", ""),
            nxdomain=data.get("nxdomain"),
        )
    if isinstance(data, (list, tuple, str)):
        # ``hostname -> CNAME chain`` is the smallest useful shape.
        return match_takeover(host, cnames=data)
    if data is None:
        return match_takeover(host)
    raise ValueError("unsupported entry data")


def summarize(hostnames_with_data: Any) -> TakeoverSummary:
    """Run :func:`match_takeover` over a batch and aggregate the result.

    Accepted shapes: a mapping ``hostname -> data``, an iterable of
    ``(hostname, data)`` pairs, or an iterable of mappings that carry a
    ``"hostname"`` key. ``data`` is a mapping with any of ``cnames``, ``status``,
    ``headers``, ``body`` and ``nxdomain`` (or just a CNAME list). Entries with an
    invalid hostname or shape are counted in ``hosts_skipped`` and never raise.
    At most ``MAX_BATCH_HOSTS`` entries are read; ``truncated`` reports the rest.
    """
    best: dict = {}
    checked = skipped = 0
    truncated = False
    for index, (host, data) in enumerate(islice(_entries(hostnames_with_data), MAX_BATCH_HOSTS + 1)):
        if index >= MAX_BATCH_HOSTS:
            truncated = True
            break
        try:
            found = _match_entry(host, data)
        except ValueError:
            skipped += 1
            continue
        checked += 1
        for candidate in found:
            key = (candidate.hostname, candidate.service)
            current = best.get(key)
            if current is None or _sort_key(candidate) < _sort_key(current):
                best[key] = candidate

    candidates = tuple(sorted(best.values(), key=_sort_key))
    services: dict = {}
    severities: dict = {}
    statuses: dict = {}
    for candidate in candidates:
        services[candidate.service] = services.get(candidate.service, 0) + 1
        severities[candidate.severity] = severities.get(candidate.severity, 0) + 1
        statuses[candidate.fingerprint_status] = statuses.get(candidate.fingerprint_status, 0) + 1
    return TakeoverSummary(
        hosts_checked=checked,
        hosts_skipped=skipped,
        hosts_with_candidates=len({c.hostname for c in candidates}),
        truncated=truncated,
        candidates=candidates,
        by_service=tuple(sorted(services.items(), key=lambda kv: (kv[0].lower(), kv[0]))),
        by_severity=tuple((s, severities[s]) for s in reversed(SEVERITIES) if s in severities),
        by_fingerprint_status=tuple((s, statuses[s]) for s in STATUSES if s in statuses),
    )
