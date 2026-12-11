"""Passive identification of cloud-hosted asset references and of captured storage responses.

Purpose
-------
``find_cloud_assets`` reads text RAVEN has already captured (JavaScript, HTML,
JSON, headers, configuration) and reports references to resources hosted on
public cloud platforms: storage buckets and accounts, function and application
hosts, CDN distributions, queue and topic identifiers, identity pool ids.
``classify_storage_response`` looks at one response RAVEN already holds for such
an asset and describes what the response shows: a listing, an access-denied
answer, a "name does not exist" answer, a region redirect, a website index or a
Firebase ``.json`` answer.

Limits
------
* **Nothing is sent.** No request, no DNS lookup, no file access. The module
  never guesses a bucket name and never generates name permutations; it only
  reports names that are literally present in the supplied text.
* **A name is not ownership.** Anyone can create a bucket or an app with any
  free name, so a name that resembles the organisation proves nothing. Every
  signal carries :data:`OWNERSHIP_NOTICE`: the researcher confirms that the
  asset belongs to the program before any testing. ``filter_first_party`` is a
  string heuristic and says so in its result.
* **Signals, not verdicts.** A reference is an inventory item. A classified
  response describes one captured answer; whether it matters is decided by a
  person. ``classify_storage_response`` sees only the URL, status, response
  headers and body. It cannot see whether the captured request carried an
  ``Authorization`` header or cookie; only signatures present in the URL are
  detected, and a listing returned to a signed URL is reported as inconclusive.
* **Shapes, not existence.** Hosts and identifiers are matched by their
  documented shape. A match does not show that the resource exists. Templated
  hosts (``${bucket}.s3.amazonaws.com``) and names built at runtime are not
  found. Custom domains that point at a cloud service are not recognised here
  (see ``raven.analyzers.takeover`` for CNAME based review).
* **Heuristic services.** ``*.appspot.com`` is reported as an App Engine host
  unless the preceding text mentions a bucket; Azure Function apps share
  ``*.azurewebsites.net`` with Web Apps and are told apart only by a ``code``
  query parameter or a runtime path; Cloud Run, Vercel and Netlify labels are
  reported whole because the generated part cannot be split off reliably.
* **Redaction.** Query and fragment parameters that carry signatures, tokens,
  keys or credentials are masked with ``redact`` in every reported URL. The
  presence of a signature, its scheme and a readable expiry parameter are kept
  because a signed URL in captured content is itself a review signal. A
  ``user:password@`` part is never copied. Other secrets placed in a URL
  *path* are not recognised, apart from JWT-shaped segments.
  Object key names from a listing are clipped, not redacted.
* **Bounds.** Only the first ``MAX_INPUT_CHARS`` characters are scanned, at
  most ``MAX_CANDIDATES`` candidate matches are examined and at most
  ``MAX_ASSETS`` distinct assets are returned. At most 4096 characters of path
  and query are read after a host, and two million in total per call; past
  that total a host is still reported but its path is not read, so path-style
  buckets after that point are missed. Repeated references to the same asset
  are folded into the first occurrence (``occurrences`` counts them).
* **Catalogue ages.** Endpoint shapes and provider error codes are a snapshot
  of vendor documentation. Reference links are not checked at runtime.
"""
from __future__ import annotations

import json
import re
from bisect import bisect_right
from dataclasses import dataclass
from itertools import islice
from typing import Any, Callable, Iterable, Mapping, NamedTuple, Optional
from urllib.parse import unquote
from xml.parsers import expat

from .base import MAX_INPUT_CHARS, Signal, bound, clip, redact, sort_signals

# The takeover analyzer owns the claim-proof wording. It is a sibling module
# that may be absent or mid-edit, so any failure to import falls back to a
# local sentence with the same meaning.
try:  # pragma: no cover - exercised by whichever branch the tree provides
    from .takeover import PROOF_GUIDANCE as _TAKEOVER_GUIDANCE
except Exception:  # noqa: BLE001 - an optional sibling must never break this module
    _TAKEOVER_GUIDANCE = ""

__all__ = [
    "ANALYZER",
    "CloudAsset",
    "DANGLING_NOTE",
    "FirstPartySplit",
    "MAX_ASSETS",
    "MAX_BODY_CHARS",
    "MAX_CANDIDATES",
    "MAX_SAMPLE_KEYS",
    "OWNERSHIP_NOTICE",
    "PROOF_GUIDANCE",
    "PROVIDERS",
    "RELATION_NOTICE",
    "STATES",
    "StorageVerdict",
    "classify_storage_response",
    "filter_first_party",
    "find_cloud_assets",
    "summarize_assets",
    "to_signals",
]

ANALYZER = "cloud_assets"

PROVIDERS = (
    "aws", "gcp", "firebase", "azure", "digitalocean", "alibaba", "backblaze",
    "cloudflare", "supabase", "heroku", "netlify", "vercel",
)

LISTING = "public-listing"
DENIED = "access-denied"
NOT_FOUND = "not-found"
REDIRECT = "region-redirect"
WEBSITE = "website-index"
FIREBASE_READABLE = "firebase-readable"
FIREBASE_DENIED = "firebase-denied"
OBJECT_MISSING = "object-missing"
INCONCLUSIVE = "inconclusive"
STATES = (
    LISTING, DENIED, NOT_FOUND, REDIRECT, WEBSITE, FIREBASE_READABLE,
    FIREBASE_DENIED, OBJECT_MISSING, INCONCLUSIVE,
)

OWNERSHIP_NOTICE = (
    "Ownership of a cloud resource cannot be established from its name. Confirm that "
    "this asset belongs to the program (scope page or written confirmation from the "
    "program) before any testing."
)
RELATION_NOTICE = (
    "Name relation is a heuristic: it compares asset names with scope host labels and "
    "caller-supplied names as plain strings. A related name is not proof of ownership "
    "and an unrelated name is not proof of a third party."
)
DANGLING_NOTE = (
    "Dangling reference indicator: the name does not currently exist. Review candidate only."
)
PROOF_GUIDANCE = _TAKEOVER_GUIDANCE or (
    "This is a passive indicator, not a confirmed finding. The program's rules "
    "decide whether a claim-based proof is allowed; without explicit permission "
    "do not register or claim the resource. The default safe proof is DNS + "
    "response evidence only (the DNS record and the captured response)."
)

MAX_ASSETS = 1000
MAX_CANDIDATES = 50_000
MAX_URL_CHARS = 2048
MAX_URL_INPUT_CHARS = 8192
MAX_BODY_CHARS = 1_000_000
MAX_SAMPLE_KEYS = 5
MAX_KEY_CHARS = 120
MAX_XML_DEPTH = 64
MAX_HEADERS = 256
MAX_HEADER_VALUE_CHARS = 2048
MAX_NAME_TOKENS = 64
# A related-name token shorter than this must equal a whole name component.
MIN_SUBSTRING_TOKEN = 5

_MAX_HOST_CHARS = 253
_MAX_TAIL_CHARS = 4096
# Total path/query characters read after hosts in one call. Without it a text made
# of back-to-back URLs would have every URL re-read the 4096 characters after it.
_MAX_TAIL_BUDGET = 2_000_000
_MAX_PARAMS = 64

_WSTG_REF = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/"
    "11-Test_Cloud_Storage"
)
_REFERENCES = {
    "aws": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html",
    "gcp": "https://cloud.google.com/storage/docs/request-endpoints",
    "firebase": "https://firebase.google.com/docs/database/security",
    "azure": "https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-prevent",
}
_SIGNED_REFERENCES = {
    "aws": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/ShareObjectPreSignedURL.html",
    "azure": "https://learn.microsoft.com/en-us/azure/storage/common/storage-sas-overview",
    "gcp": "https://cloud.google.com/storage/docs/access-control/signed-urls",
}

# (provider, service) -> human label used in titles.
_LABELS = {
    ("aws", "s3"): "AWS S3 bucket",
    ("aws", "s3-website"): "AWS S3 website endpoint",
    ("aws", "s3-accesspoint"): "AWS S3 access point",
    ("aws", "cloudfront"): "AWS CloudFront distribution",
    ("aws", "api-gateway"): "AWS API Gateway API",
    ("aws", "lambda-url"): "AWS Lambda function URL",
    ("aws", "lambda"): "AWS Lambda function",
    ("aws", "elastic-beanstalk"): "AWS Elastic Beanstalk environment",
    ("aws", "cognito-identity-pool"): "AWS Cognito identity pool",
    ("aws", "cognito-user-pool"): "AWS Cognito user pool",
    ("aws", "cognito-hosted-ui"): "AWS Cognito hosted UI domain",
    ("aws", "appsync"): "AWS AppSync API",
    ("aws", "sqs"): "AWS SQS queue",
    ("aws", "sns"): "AWS SNS topic",
    ("gcp", "storage"): "Google Cloud Storage bucket",
    ("gcp", "cloud-functions"): "Google Cloud Functions project",
    ("gcp", "cloud-run"): "Google Cloud Run service",
    ("gcp", "app-engine"): "Google App Engine application",
    ("firebase", "realtime-database"): "Firebase Realtime Database",
    ("firebase", "storage"): "Firebase Storage bucket",
    ("azure", "blob-storage"): "Azure Blob storage account",
    ("azure", "file-storage"): "Azure File storage account",
    ("azure", "queue-storage"): "Azure Queue storage account",
    ("azure", "table-storage"): "Azure Table storage account",
    ("azure", "data-lake-storage"): "Azure Data Lake storage account",
    ("azure", "static-website"): "Azure Storage static website",
    ("azure", "app-service"): "Azure Web App",
    ("azure", "functions"): "Azure Function app",
    ("azure", "front-door"): "Azure Front Door endpoint",
    ("azure", "cdn"): "Azure CDN endpoint",
    ("azure", "api-management"): "Azure API Management service",
    ("azure", "key-vault"): "Azure Key Vault",
    ("digitalocean", "spaces"): "DigitalOcean Space",
    ("alibaba", "oss"): "Alibaba Cloud OSS bucket",
    ("backblaze", "b2"): "Backblaze B2 bucket",
    ("cloudflare", "r2-public-bucket"): "Cloudflare R2 public bucket",
    ("cloudflare", "r2"): "Cloudflare R2 bucket",
    ("cloudflare", "workers"): "Cloudflare Worker",
    ("cloudflare", "pages"): "Cloudflare Pages project",
    ("supabase", "project"): "Supabase project",
    ("supabase", "storage"): "Supabase Storage bucket",
    ("heroku", "app"): "Heroku app",
    ("netlify", "site"): "Netlify site",
    ("vercel", "deployment"): "Vercel deployment",
}

# Services whose response can be classified as bucket-style object storage.
_STORAGE_SERVICES = frozenset({
    ("aws", "s3"), ("aws", "s3-website"), ("gcp", "storage"), ("firebase", "storage"),
    ("azure", "blob-storage"), ("azure", "file-storage"), ("azure", "queue-storage"),
    ("azure", "table-storage"), ("azure", "data-lake-storage"), ("azure", "static-website"),
    ("digitalocean", "spaces"), ("alibaba", "oss"), ("backblaze", "b2"),
    ("cloudflare", "r2"), ("cloudflare", "r2-public-bucket"),
})
_WEBSITE_SERVICES = frozenset({("aws", "s3-website"), ("azure", "static-website")})


# --------------------------------------------------------------------------- result types

@dataclass(frozen=True)
class CloudAsset:
    """One cloud resource reference found in captured text.

    ``identifier`` is the bucket, account, app, pool or project name as written.
    ``resource`` is a sub-resource named by the same URL when there is one (an
    Azure container, share, queue or table, a Cloud Function name, a Supabase
    bucket, a Netlify deploy prefix). ``url`` is the reference as found, with
    signature and token parameters masked. ``line`` and ``column`` are 1-based
    and point at the first occurrence.
    """

    provider: str
    service: str
    identifier: str
    region: str = ""
    url: str = ""
    line: int = 0
    column: int = 0
    source: str = ""
    style: str = "host"            # virtual-hosted | path | uri | arn | host | id
    resource: str = ""
    account: str = ""              # account id when the reference itself contains one
    signed: bool = False           # a signature or access token was present in the URL
    signature_scheme: str = ""
    expires: str = ""              # readable expiry parameter(s), e.g. "X-Amz-Expires=3600"
    permissions: str = ""          # Azure SAS ``sp`` value when readable
    occurrences: int = 1

    def to_dict(self) -> dict:
        return {
            "provider": self.provider,
            "service": self.service,
            "identifier": self.identifier,
            "region": self.region,
            "url": self.url,
            "line": self.line,
            "column": self.column,
            "source": self.source,
            "style": self.style,
            "resource": self.resource,
            "account": self.account,
            "signed": self.signed,
            "signature_scheme": self.signature_scheme,
            "expires": self.expires,
            "permissions": self.permissions,
            "occurrences": self.occurrences,
        }


@dataclass(frozen=True)
class StorageVerdict:
    """What one captured response from a cloud storage asset shows.

    ``state`` is one of :data:`STATES`. ``severity`` is a review priority.
    ``reason`` is this module's own wording; captured body text is never echoed
    apart from clipped object key names in ``sample_keys`` and validated
    provider error codes.
    """

    url: str
    state: str = INCONCLUSIVE
    provider: str = ""
    service: str = ""
    identifier: str = ""
    resource: str = ""
    status: Optional[int] = None
    severity: str = "info"
    confidence: float = 0.3
    reason: str = ""
    error_code: str = ""
    object_count: int = 0
    listing_kind: str = ""          # "objects" or "containers" for a listing
    listing_truncated: bool = False
    sample_keys: tuple = ()
    listed_name: str = ""           # bucket or container name stated by the listing itself
    redirect_region: str = ""
    redirect_endpoint: str = ""
    signed_request: bool = False    # the captured URL carried a signature or token
    missing_kind: str = ""          # what was reported missing: bucket, container, database ...
    guidance: str = ""              # claim-proof caution for the not-found state

    def __post_init__(self):
        if self.state not in STATES:
            raise ValueError(f"state must be one of {STATES}")
        if self.severity not in ("info", "low", "medium", "high"):
            raise ValueError("severity must be info, low, medium or high")
        if isinstance(self.confidence, bool) or not isinstance(self.confidence, (int, float)) \
                or not 0.0 <= float(self.confidence) <= 1.0:
            raise ValueError("confidence must be between 0.0 and 1.0")
        object.__setattr__(self, "confidence", float(self.confidence))
        object.__setattr__(self, "sample_keys", tuple(self.sample_keys))

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "state": self.state,
            "provider": self.provider,
            "service": self.service,
            "identifier": self.identifier,
            "resource": self.resource,
            "status": self.status,
            "severity": self.severity,
            "confidence": round(self.confidence, 3),
            "reason": self.reason,
            "error_code": self.error_code,
            "object_count": self.object_count,
            "listing_kind": self.listing_kind,
            "listing_truncated": self.listing_truncated,
            "sample_keys": list(self.sample_keys),
            "listed_name": self.listed_name,
            "redirect_region": self.redirect_region,
            "redirect_endpoint": self.redirect_endpoint,
            "signed_request": self.signed_request,
            "missing_kind": self.missing_kind,
            "guidance": self.guidance,
            "ownership_notice": OWNERSHIP_NOTICE,
        }


@dataclass(frozen=True)
class FirstPartySplit:
    """Result of :func:`filter_first_party`.

    ``reasons`` is aligned with ``related``: one short explanation per asset.
    ``tokens`` are the name tokens that were compared. ``note`` always states
    that the relation is a heuristic.
    """

    related: tuple = ()
    unrelated: tuple = ()
    reasons: tuple = ()
    tokens: tuple = ()
    note: str = RELATION_NOTICE

    def to_dict(self) -> dict:
        return {
            "related": [a.to_dict() for a in self.related],
            "unrelated": [a.to_dict() for a in self.unrelated],
            "reasons": list(self.reasons),
            "tokens": list(self.tokens),
            "note": self.note,
            "ownership_notice": OWNERSHIP_NOTICE,
        }


class _Hit(NamedTuple):
    provider: str
    service: str
    identifier: str
    region: str = ""
    style: str = "host"
    resource: str = ""
    account: str = ""


# --------------------------------------------------------------------------- name shapes

_AWS_REGION = (
    r"(?:us|eu|ap|sa|ca|me|af|il|cn|mx)-(?:gov-|iso[a-z]?-)?"
    r"(?:north|south|east|west|central|northeast|northwest|southeast|southwest)-\d{1,2}"
)
_GCP_REGION = (
    r"(?:us|europe|asia|australia|northamerica|southamerica|me|africa)-[a-z]{4,12}\d{1,2}"
)
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_S3_BUCKET = r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]"
_GCP_PROJECT = r"[a-z][a-z0-9-]{4,28}[a-z0-9]"

_AWS_REGION_RE = re.compile(_AWS_REGION)
_S3_BUCKET_RE = re.compile(_S3_BUCKET)
_IPV4_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_GCS_BUCKET_RE = re.compile(r"[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]")
_GCP_PROJECT_RE = re.compile(_GCP_PROJECT)
_AZURE_CONTAINER_RE = re.compile(r"\$web|\$root|\$logs|[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])")
_AZURE_TABLE_RE = re.compile(r"[A-Za-z][A-Za-z0-9]{2,62}")
_OSS_BUCKET_RE = re.compile(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]")
_B2_BUCKET_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{4,48}[A-Za-z0-9]")
_SQS_QUEUE_RE = re.compile(r"[A-Za-z0-9_-]{1,80}(?:\.fifo)?")
_SNS_TOPIC_RE = re.compile(r"[A-Za-z0-9_-]{1,256}(?:\.fifo)?")
_FUNCTION_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,62}")
_LAMBDA_NAME_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_SUPABASE_BUCKET_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}")

_S3_HOST_RE = re.compile(
    r"(?:(?P<bucket>" + _S3_BUCKET + r")\.)?"
    r"s3(?P<kind>-website|-accelerate|-fips)?(?:\.dualstack)?"
    r"(?:[.-](?P<region>" + _AWS_REGION + r"))?"
    r"\.amazonaws\.com(?:\.cn)?"
)
_APIGW_HOST_RE = re.compile(
    r"(?P<id>[a-z0-9]{10})(?:-vpce-[a-z0-9-]{8,40})?\.execute-api\."
    r"(?P<region>" + _AWS_REGION + r")\.amazonaws\.com(?:\.cn)?"
)
_APPSYNC_HOST_RE = re.compile(
    r"(?P<id>[a-z0-9]{26})\.appsync-(?:realtime-)?api\."
    r"(?P<region>" + _AWS_REGION + r")\.amazonaws\.com(?:\.cn)?"
)
_SQS_HOST_RE = re.compile(
    r"(?:sqs\.(?P<region>" + _AWS_REGION + r")|(?P<legacy>" + _AWS_REGION + r")\.queue|queue)"
    r"\.amazonaws\.com(?:\.cn)?"
)
_LAMBDA_URL_HOST_RE = re.compile(
    r"(?P<id>[a-z0-9]{32})\.lambda-url\.(?P<region>" + _AWS_REGION + r")\.on\.aws"
)
_CLOUDFRONT_HOST_RE = re.compile(r"(?P<id>d[a-z0-9]{12,13})\.cloudfront\.net")
_COGNITO_UI_HOST_RE = re.compile(
    r"(?P<prefix>" + _LABEL + r")\.auth(?:-fips)?\.(?P<region>" + _AWS_REGION + r")\.amazoncognito\.com"
)
_BEANSTALK_HOST_RE = re.compile(
    r"(?P<name>" + _LABEL + r"(?:\." + _LABEL + r")?)"
    r"(?:\.(?P<region>" + _AWS_REGION + r"))?\.elasticbeanstalk\.com"
)

_FIREBASEIO_HOST_RE = re.compile(r"(?P<db>[a-z0-9][a-z0-9-]{1,61}[a-z0-9])\.firebaseio\.com")
# Internal shard hosts seen in redirects (s-usc1c-nss-123.firebaseio.com) are not databases.
_FIREBASE_SHARD_RE = re.compile(r"s-[a-z0-9]{2,12}-nss-\d{1,6}")
_FIREBASEDB_HOST_RE = re.compile(
    r"(?P<db>[a-z0-9][a-z0-9-]{1,61}[a-z0-9])\.(?P<region>" + _GCP_REGION + r")\.firebasedatabase\.app"
)
_FIREBASESTORAGE_APP_RE = re.compile(r"(?P<project>" + _GCP_PROJECT + r")\.firebasestorage\.app")
_CLOUDFUNCTIONS_HOST_RE = re.compile(
    r"(?P<region>" + _GCP_REGION + r")-(?P<project>" + _GCP_PROJECT + r")\.cloudfunctions\.net"
)
_CLOUDRUN_HOST_RE = re.compile(
    r"(?P<name>" + _LABEL + r")\.(?:a|(?P<region>" + _GCP_REGION + r"))\.run\.app"
)

_AZURE_STORAGE_HOST_RE = re.compile(
    r"(?P<account>[a-z0-9]{3,24})(?:-secondary)?\."
    r"(?:(?P<svc>blob|file|queue|table|dfs)|(?P<zone>z\d{1,2})\.web)"
    r"\.core\.(?:windows\.net|chinacloudapi\.cn|usgovcloudapi\.net)"
)
_AZURE_WEBAPP_HOST_RE = re.compile(
    r"(?P<app>[a-z0-9][a-z0-9-]{0,58}[a-z0-9])(?:\.scm)?"
    r"(?:\.(?P<region>[a-z]{4,24}-\d{2}))?\.azurewebsites\.net"
)
_AZURE_FD_HOST_RE = re.compile(r"(?P<name>" + _LABEL + r")(?:\.z\d{1,2})?\.azurefd\.net")
_AZURE_CDN_HOST_RE = re.compile(r"(?P<name>" + _LABEL + r")\.azureedge\.net")
_AZURE_APIM_HOST_RE = re.compile(
    r"(?P<name>[a-z][a-z0-9-]{0,48}[a-z0-9])"
    r"(?:\.(?:management|developer|portal|scm|regional))?\.azure-api\.net"
)
_AZURE_VAULT_HOST_RE = re.compile(
    r"(?P<name>[a-z][a-z0-9-]{1,22}[a-z0-9])\."
    r"(?:vault\.azure\.net|vault\.azure\.cn|vault\.usgovcloudapi\.net|managedhsm\.azure\.net)"
)

_DO_SPACES_HOST_RE = re.compile(
    r"(?:(?P<space>" + _S3_BUCKET + r")\.)?(?P<region>[a-z]{3}\d)(?:\.cdn)?\.digitaloceanspaces\.com"
)
_OSS_HOST_RE = re.compile(
    r"(?:(?P<bucket>[a-z0-9][a-z0-9-]{1,61}[a-z0-9])\.)?"
    r"oss-(?:accelerate(?:-overseas)?|(?P<region>[a-z]{2}-[a-z0-9]{2,14}(?:-[a-z0-9]{1,14}){0,3}?))"
    r"(?:-internal)?\.aliyuncs\.com"
)
_B2_FRIENDLY_HOST_RE = re.compile(r"f\d{3}\.backblazeb2\.com")
_B2_S3_HOST_RE = re.compile(
    r"(?:(?P<bucket>[a-z0-9][a-z0-9-]{4,48}[a-z0-9])\.)?"
    r"s3\.(?P<region>[a-z]{2}-[a-z]{4,10}-\d{3})\.backblazeb2\.com"
)
_R2_DEV_HOST_RE = re.compile(r"(?P<id>pub-[0-9a-f]{32})\.r2\.dev")
_R2_API_HOST_RE = re.compile(
    r"(?:(?P<bucket>[a-z0-9][a-z0-9-]{1,61}[a-z0-9])\.)?(?P<account>[0-9a-f]{32})"
    r"(?:\.(?:eu|fedramp))?\.r2\.cloudflarestorage\.com"
)
_WORKERS_HOST_RE = re.compile(r"(?P<name>" + _LABEL + r"\." + _LABEL + r")\.workers\.dev")
_PAGES_HOST_RE = re.compile(
    r"(?:(?P<alias>" + _LABEL + r")\.)?(?P<project>" + _LABEL + r")\.pages\.dev"
)
_SUPABASE_HOST_RE = re.compile(
    r"(?P<ref>[a-z]{20})(?:\.(?:functions|storage))?\.supabase\.(?:co|in)"
)
_HEROKU_HOST_RE = re.compile(r"(?P<app>[a-z][a-z0-9-]{1,61}[a-z0-9])\.herokuapp\.com")
_NETLIFY_HOST_RE = re.compile(
    r"(?:(?P<prefix>[a-z0-9][a-z0-9-]{0,60}?)--)?(?P<site>" + _LABEL + r")\.netlify\.app"
)
_VERCEL_HOST_RE = re.compile(r"(?P<name>" + _LABEL + r")\.(?:vercel\.app|now\.sh)")


def _valid_s3_bucket(name: str) -> bool:
    return bool(
        _S3_BUCKET_RE.fullmatch(name)
        and ".." not in name and ".-" not in name and "-." not in name
        and not _IPV4_RE.fullmatch(name)
    )


def _valid_gcs_bucket(name: str) -> bool:
    if not _GCS_BUCKET_RE.fullmatch(name) or ".." in name:
        return False
    return all(len(part) <= 63 for part in name.split("."))


# --------------------------------------------------------------------------- host handlers
# Each handler receives the lower-cased host and the first decoded path segments
# and returns a _Hit or None. Patterns are applied with ``fullmatch`` on a host
# of at most 253 characters, so every quantifier works on a small bounded input.

def _aws_amazonaws(host: str, segs: list) -> Optional[_Hit]:
    m = _S3_HOST_RE.fullmatch(host)
    if m:
        kind = m.group("kind") or ""
        region = m.group("region") or ""
        service = "s3-website" if kind == "-website" else "s3"
        bucket = m.group("bucket")
        if bucket:
            if not _valid_s3_bucket(bucket):
                return None
            return _Hit("aws", service, bucket, region, "virtual-hosted")
        # Website and accelerate endpoints have no path style.
        if kind in ("-website", "-accelerate") or not segs or not _valid_s3_bucket(segs[0]):
            return None
        return _Hit("aws", "s3", segs[0], region, "path")
    m = _APIGW_HOST_RE.fullmatch(host)
    if m:
        return _Hit("aws", "api-gateway", m.group("id"), m.group("region"))
    m = _APPSYNC_HOST_RE.fullmatch(host)
    if m:
        return _Hit("aws", "appsync", m.group("id"), m.group("region"))
    m = _SQS_HOST_RE.fullmatch(host)
    if m and len(segs) >= 2 and len(segs[0]) == 12 and segs[0].isascii() and segs[0].isdigit() \
            and _SQS_QUEUE_RE.fullmatch(segs[1]):
        region = m.group("region") or m.group("legacy") or ""
        return _Hit("aws", "sqs", segs[1], region, "path", account=segs[0])
    return None


def _aws_on_aws(host: str, segs: list) -> Optional[_Hit]:
    m = _LAMBDA_URL_HOST_RE.fullmatch(host)
    return _Hit("aws", "lambda-url", m.group("id"), m.group("region")) if m else None


def _aws_cloudfront(host: str, segs: list) -> Optional[_Hit]:
    m = _CLOUDFRONT_HOST_RE.fullmatch(host)
    return _Hit("aws", "cloudfront", m.group("id")) if m else None


def _aws_cognito_ui(host: str, segs: list) -> Optional[_Hit]:
    m = _COGNITO_UI_HOST_RE.fullmatch(host)
    return _Hit("aws", "cognito-hosted-ui", m.group("prefix"), m.group("region")) if m else None


def _aws_beanstalk(host: str, segs: list) -> Optional[_Hit]:
    m = _BEANSTALK_HOST_RE.fullmatch(host)
    return _Hit("aws", "elastic-beanstalk", m.group("name"), m.group("region") or "") if m else None


def _gcs_json_api_bucket(segs: list) -> str:
    """Bucket from ``/storage/v1/b/<bucket>`` (optionally under /download or /upload)."""
    rest = segs[1:] if segs[:1] and segs[0] in ("download", "upload") else segs
    if len(rest) >= 4 and rest[0] == "storage" and rest[1] == "v1" and rest[2] == "b" \
            and _valid_gcs_bucket(rest[3]):
        return rest[3]
    return ""


def _gcp_googleapis(host: str, segs: list) -> Optional[_Hit]:
    if host == "firebasestorage.googleapis.com":
        if len(segs) >= 3 and segs[0] == "v0" and segs[1] == "b" and _valid_gcs_bucket(segs[2]):
            return _Hit("firebase", "storage", segs[2], style="path")
        return None
    if host in ("storage.googleapis.com", "commondatastorage.googleapis.com", "www.googleapis.com"):
        bucket = _gcs_json_api_bucket(segs)
        if bucket:
            return _Hit("gcp", "storage", bucket, style="path")
        if host == "www.googleapis.com" or not segs or not _valid_gcs_bucket(segs[0]):
            return None
        return _Hit("gcp", "storage", segs[0], style="path")
    for suffix in (".storage.googleapis.com", ".commondatastorage.googleapis.com"):
        if host.endswith(suffix):
            bucket = host[: -len(suffix)]
            if _valid_gcs_bucket(bucket):
                return _Hit("gcp", "storage", bucket, style="virtual-hosted")
    return None


def _gcp_storage_browser(host: str, segs: list) -> Optional[_Hit]:
    if host == "storage.cloud.google.com" and segs and _valid_gcs_bucket(segs[0]):
        return _Hit("gcp", "storage", segs[0], style="path")
    return None


def _firebase_io(host: str, segs: list) -> Optional[_Hit]:
    m = _FIREBASEIO_HOST_RE.fullmatch(host)
    if m and not _FIREBASE_SHARD_RE.fullmatch(m.group("db")):
        return _Hit("firebase", "realtime-database", m.group("db"))
    return None


def _firebase_database_app(host: str, segs: list) -> Optional[_Hit]:
    m = _FIREBASEDB_HOST_RE.fullmatch(host)
    return _Hit("firebase", "realtime-database", m.group("db"), m.group("region")) if m else None


def _firebase_storage_app(host: str, segs: list) -> Optional[_Hit]:
    if _FIREBASESTORAGE_APP_RE.fullmatch(host):
        return _Hit("firebase", "storage", host, style="virtual-hosted")
    return None


def _gcp_appspot(host: str, segs: list) -> Optional[_Hit]:
    labels = host[: -len(".appspot.com")].split(".")
    if len(labels) >= 3 and labels[-1] == "r":        # <project>.<region id>.r.appspot.com
        labels = labels[:-2]
    if not 1 <= len(labels) <= 3:
        return None
    project = labels[-1].rsplit("-dot-", 1)[-1]
    if not _GCP_PROJECT_RE.fullmatch(project):
        return None
    return _Hit("gcp", "app-engine", project)


def _gcp_cloudfunctions(host: str, segs: list) -> Optional[_Hit]:
    m = _CLOUDFUNCTIONS_HOST_RE.fullmatch(host)
    if not m:
        return None
    function = segs[0] if segs and _FUNCTION_NAME_RE.fullmatch(segs[0]) else ""
    return _Hit("gcp", "cloud-functions", m.group("project"), m.group("region"), resource=function)


def _gcp_cloudrun(host: str, segs: list) -> Optional[_Hit]:
    m = _CLOUDRUN_HOST_RE.fullmatch(host)
    return _Hit("gcp", "cloud-run", m.group("name"), m.group("region") or "") if m else None


_AZURE_SERVICES = {
    "blob": "blob-storage", "file": "file-storage", "queue": "queue-storage",
    "table": "table-storage", "dfs": "data-lake-storage",
}


def _azure_storage(host: str, segs: list) -> Optional[_Hit]:
    m = _AZURE_STORAGE_HOST_RE.fullmatch(host)
    if not m:
        return None
    svc = m.group("svc")
    if svc is None:
        return _Hit("azure", "static-website", m.group("account"))
    resource = ""
    if segs:
        first = segs[0]
        if svc == "table":
            name = first.split("(", 1)[0]
            resource = name if _AZURE_TABLE_RE.fullmatch(name) else ""
        elif _AZURE_CONTAINER_RE.fullmatch(first):
            resource = first
    return _Hit("azure", _AZURE_SERVICES[svc], m.group("account"), resource=resource)


def _azure_webapp(host: str, segs: list) -> Optional[_Hit]:
    m = _AZURE_WEBAPP_HOST_RE.fullmatch(host)
    if not m:
        return None
    runtime = segs[:2] == ["runtime", "webhooks"] or segs[:2] == ["admin", "functions"]
    return _Hit("azure", "functions" if runtime else "app-service", m.group("app"),
                m.group("region") or "")


def _simple(pattern: "re.Pattern", provider: str, service: str, group: str) -> Callable:
    def handler(host: str, segs: list) -> Optional[_Hit]:
        m = pattern.fullmatch(host)
        return _Hit(provider, service, m.group(group)) if m else None
    return handler


def _do_spaces(host: str, segs: list) -> Optional[_Hit]:
    m = _DO_SPACES_HOST_RE.fullmatch(host)
    if not m:
        return None
    space = m.group("space")
    if space:
        return _Hit("digitalocean", "spaces", space, m.group("region"), "virtual-hosted") \
            if _valid_s3_bucket(space) else None
    if segs and _valid_s3_bucket(segs[0]):
        return _Hit("digitalocean", "spaces", segs[0], m.group("region"), "path")
    return None


def _alibaba_oss(host: str, segs: list) -> Optional[_Hit]:
    m = _OSS_HOST_RE.fullmatch(host)
    if not m:
        return None
    region = m.group("region") or ""
    if m.group("bucket"):
        return _Hit("alibaba", "oss", m.group("bucket"), region, "virtual-hosted")
    if segs and _OSS_BUCKET_RE.fullmatch(segs[0]):
        return _Hit("alibaba", "oss", segs[0], region, "path")
    return None


def _backblaze(host: str, segs: list) -> Optional[_Hit]:
    if _B2_FRIENDLY_HOST_RE.fullmatch(host):
        if len(segs) >= 2 and segs[0] == "file" and _B2_BUCKET_RE.fullmatch(segs[1]):
            return _Hit("backblaze", "b2", segs[1], style="path")
        return None
    m = _B2_S3_HOST_RE.fullmatch(host)
    if not m:
        return None
    if m.group("bucket"):
        return _Hit("backblaze", "b2", m.group("bucket"), m.group("region"), "virtual-hosted")
    if segs and _B2_BUCKET_RE.fullmatch(segs[0]):
        return _Hit("backblaze", "b2", segs[0], m.group("region"), "path")
    return None


def _cloudflare_r2_api(host: str, segs: list) -> Optional[_Hit]:
    m = _R2_API_HOST_RE.fullmatch(host)
    if not m:
        return None
    if m.group("bucket"):
        return _Hit("cloudflare", "r2", m.group("bucket"), style="virtual-hosted",
                    account=m.group("account"))
    if segs and _valid_s3_bucket(segs[0]):
        return _Hit("cloudflare", "r2", segs[0], style="path", account=m.group("account"))
    return None


def _cloudflare_pages(host: str, segs: list) -> Optional[_Hit]:
    m = _PAGES_HOST_RE.fullmatch(host)
    return _Hit("cloudflare", "pages", m.group("project"), resource=m.group("alias") or "") \
        if m else None


def _supabase(host: str, segs: list) -> Optional[_Hit]:
    m = _SUPABASE_HOST_RE.fullmatch(host)
    if not m:
        return None
    ref = m.group("ref")
    # /storage/v1/object/[public|sign|authenticated/]<bucket>/<path>
    if segs[:3] == ["storage", "v1", "object"] and len(segs) >= 4:
        idx = 4 if segs[3] in ("public", "sign", "authenticated", "info") else 3
        if len(segs) > idx and _SUPABASE_BUCKET_RE.fullmatch(segs[idx]):
            return _Hit("supabase", "storage", ref, style="path", resource=segs[idx])
    return _Hit("supabase", "project", ref)


def _netlify(host: str, segs: list) -> Optional[_Hit]:
    m = _NETLIFY_HOST_RE.fullmatch(host)
    return _Hit("netlify", "site", m.group("site"), resource=m.group("prefix") or "") if m else None


# Suffix -> handler. A candidate host must end with one of these suffixes after
# a label boundary; the handler then applies the exact shape.
_HOST_RULES: tuple = (
    (".amazonaws.com", _aws_amazonaws),
    (".amazonaws.com.cn", _aws_amazonaws),
    (".on.aws", _aws_on_aws),
    (".cloudfront.net", _aws_cloudfront),
    (".amazoncognito.com", _aws_cognito_ui),
    (".elasticbeanstalk.com", _aws_beanstalk),
    (".googleapis.com", _gcp_googleapis),
    (".cloud.google.com", _gcp_storage_browser),
    (".firebaseio.com", _firebase_io),
    (".firebasedatabase.app", _firebase_database_app),
    (".firebasestorage.app", _firebase_storage_app),
    (".appspot.com", _gcp_appspot),
    (".cloudfunctions.net", _gcp_cloudfunctions),
    (".run.app", _gcp_cloudrun),
    (".core.windows.net", _azure_storage),
    (".core.chinacloudapi.cn", _azure_storage),
    (".core.usgovcloudapi.net", _azure_storage),
    (".azurewebsites.net", _azure_webapp),
    (".azurefd.net", _simple(_AZURE_FD_HOST_RE, "azure", "front-door", "name")),
    (".azureedge.net", _simple(_AZURE_CDN_HOST_RE, "azure", "cdn", "name")),
    (".azure-api.net", _simple(_AZURE_APIM_HOST_RE, "azure", "api-management", "name")),
    (".vault.azure.net", _simple(_AZURE_VAULT_HOST_RE, "azure", "key-vault", "name")),
    (".vault.azure.cn", _simple(_AZURE_VAULT_HOST_RE, "azure", "key-vault", "name")),
    (".vault.usgovcloudapi.net", _simple(_AZURE_VAULT_HOST_RE, "azure", "key-vault", "name")),
    (".managedhsm.azure.net", _simple(_AZURE_VAULT_HOST_RE, "azure", "key-vault", "name")),
    (".digitaloceanspaces.com", _do_spaces),
    (".aliyuncs.com", _alibaba_oss),
    (".backblazeb2.com", _backblaze),
    (".r2.dev", _simple(_R2_DEV_HOST_RE, "cloudflare", "r2-public-bucket", "id")),
    (".r2.cloudflarestorage.com", _cloudflare_r2_api),
    (".workers.dev", _simple(_WORKERS_HOST_RE, "cloudflare", "workers", "name")),
    (".pages.dev", _cloudflare_pages),
    (".supabase.co", _supabase),
    (".supabase.in", _supabase),
    (".herokuapp.com", _simple(_HEROKU_HOST_RE, "heroku", "app", "app")),
    (".netlify.app", _netlify),
    (".vercel.app", _simple(_VERCEL_HOST_RE, "vercel", "deployment", "name")),
    (".now.sh", _simple(_VERCEL_HOST_RE, "vercel", "deployment", "name")),
)
_HOST_SUFFIXES = tuple(suffix for suffix, _ in _HOST_RULES)
# Rules indexed by their last two labels, so a candidate is matched against the
# one or two rules that can apply instead of the whole table.
_RULES_BY_TAIL: dict = {}
for _suffix, _handler in _HOST_RULES:
    _RULES_BY_TAIL.setdefault(".".join(_suffix.rsplit(".", 2)[-2:]), []).append((_suffix, _handler))
del _suffix, _handler


# --------------------------------------------------------------------------- text scanning

# A run of host characters. One character class with one quantifier: linear, and
# matches never overlap, so the scan is linear in the size of the text.
_TOKEN_RE = re.compile(r"[A-Za-z0-9._-]{4,}")
_SCHEME_BEFORE_RE = re.compile(
    r"(?:(?P<scheme>[A-Za-z][A-Za-z0-9+.-]{0,11})(?::|%3[aA]))?(?:(?:\\?/){2}|%2[fF]%2[fF])\Z"
)
# Optional port, then a path/query/fragment that may use JSON (\/, &) or
# percent (%2F) escaping. Each alternative in the repeated group starts with a
# different character, so there is no backtracking between them.
_TAIL_RE = re.compile(
    r"(?::\d{1,5})?"
    r"(?P<rest>(?:[/?#]|\\/|\\u002[fF]|%2[fF])"
    r"(?:\\/|\\u00[0-9a-fA-F]{2}|[^\s\"'<>`\\]){0," + str(_MAX_TAIL_CHARS) + r"})?"
)
_TRAILING_PUNCTUATION = ".,;:!*"
_CLOSERS = {")": "(", "]": "[", "}": "{"}
_UNICODE_ESCAPE_RE = re.compile(r"\\u00([2-7][0-9a-fA-F])")
_HEX2 = frozenset("0123456789abcdefABCDEF")

_URI_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])(?P<scheme>s3[an]?|gs)(?::|%3[aA])(?://|\\/\\/|%2[fF]%2[fF])"
    r"(?P<bucket>[a-z0-9][a-z0-9._-]{1,221})(?![A-Za-z0-9_-])"
)
_ARN_SEP = r"(?::|%3[aA])"
_ARN_RE = re.compile(
    r"(?<![A-Za-z0-9])arn" + _ARN_SEP + r"aws(?:-cn|-us-gov|-iso(?:-[a-z])?)?" + _ARN_SEP
    + r"(?P<svc>s3|sqs|sns|lambda|cognito-idp|cognito-identity|appsync|execute-api|cloudfront)"
    + _ARN_SEP + r"(?P<region>[a-z0-9-]{0,24})" + _ARN_SEP + r"(?P<account>\d{12}|)" + _ARN_SEP
    + r"(?P<res>[A-Za-z0-9_.$*/:=+@,%-]{1,256})"
)
_ARN_STOP_RE = re.compile(r"%26|%3[fF]|%23|%3[dD]")
_COGNITO_IDENTITY_RE = re.compile(
    r"(?<![A-Za-z0-9-])(?P<region>" + _AWS_REGION + r")(?::|%3[aA])"
    r"(?P<uuid>[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?![0-9A-Za-z-])"
)
_COGNITO_USERPOOL_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<region>" + _AWS_REGION + r")_(?P<id>[A-Za-z0-9]{9})(?![A-Za-z0-9_])"
)
_COGNITO_POOL_ID_RE = re.compile(_AWS_REGION + r"_[A-Za-z0-9]{9}")
_COGNITO_IDENTITY_ID_RE = re.compile(
    _AWS_REGION + r":[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)
_APPSYNC_ID_RE = re.compile(r"[a-z0-9]{26}")
_APIGW_ID_RE = re.compile(r"[a-z0-9]{10}")
_CLOUDFRONT_DIST_RE = re.compile(r"E[A-Z0-9]{10,16}")
_ACCESSPOINT_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{1,48}[a-z0-9])")


def _deescape(text: str) -> str:
    """Undo the JSON escapes that commonly wrap URLs in captured text."""
    if "\\" not in text:
        return text
    text = text.replace("\\/", "/")
    return _UNICODE_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), text)


def _plain(value: str) -> str:
    return unquote(_deescape(value))


def _segments(path: str) -> list:
    """First decoded path segments (empty segments from a leading slash removed)."""
    parts = path.split("/", 8)[:8]
    return [unquote(p) for p in parts if p]


# Query/fragment handling. Delimiters and separators are accepted in plain,
# JSON-escaped, HTML-escaped and percent-encoded form, so a URL nested inside
# another URL's query string is redacted as well. Treating an encoded delimiter
# as a delimiter can only mask more, never less.
_QUERY_START_RE = re.compile(r"[?#]|%3[fF]|%23|\\u003[fF]")
_QUERY_DELIM_RE = re.compile(r"(&amp;|[&?#]|\\u0026|%26|%3[fF]|%23)")
_QUERY_SEP_RE = re.compile(r"=|%3[dD]|\\u003[dD]")
# Anchored at a token start and possessive, so a long run of base64url characters is
# walked once instead of once per "eyJ" inside it (possessive quantifiers: Python 3.11+).
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,2048}+(?:\.[A-Za-z0-9_-]{4,2048}+){1,2}"
)

_SENSITIVE_EXACT = frozenset({
    "sig", "code", "key", "auth", "authorization", "jwt", "pwd", "pass",
    "awsaccesskeyid", "ossaccesskeyid", "googleaccessid",
})
_SENSITIVE_PARTS = (
    "signature", "token", "secret", "passw", "credential", "apikey", "api_key", "api-key",
    "accesskey", "access_key", "session",
)


_SENSITIVE_NAME_RE = re.compile("|".join(re.escape(part) for part in _SENSITIVE_PARTS))
# A value that itself carries a signed URL or a credential-looking parameter name.
_NESTED_SECRET_RE = re.compile(
    "|".join(re.escape(part) for part in _SENSITIVE_PARTS) + r"|sig%3d|sig%253d", re.IGNORECASE
)


_AUTHORITY_END_RE = re.compile(r"[/?#\\\s]")


def _strip_userinfo(text: str) -> str:
    """Remove ``user:password@`` from every URL authority inside ``text`` (linear)."""
    if "@" not in text:
        return text
    out: list = []
    pos = 0
    while True:
        at = text.find("@", pos)
        if at == -1:
            break
        mark = text.rfind("://", max(pos, at - 512), at)
        if mark != -1 and _AUTHORITY_END_RE.search(text, mark + 3, at) is None:
            out.append(text[pos:mark + 3])
        else:
            out.append(text[pos:at + 1])
        pos = at + 1
    out.append(text[pos:])
    return "".join(out)


def _embeds_credentials(value: str) -> bool:
    """A parameter value that holds a URL with a userinfo part, plain or percent-encoded."""
    if "@" not in value and "%40" not in value:
        return False
    return "//" in value or "%2f%2f" in value.lower()


def _is_sensitive(name: str) -> bool:
    return name in _SENSITIVE_EXACT or _SENSITIVE_NAME_RE.search(name) is not None


def _redact_rest(raw: str) -> tuple:
    """Mask sensitive parameter values in a raw URL tail.

    Returns ``(redacted text, {lower-cased name: decoded value})``. The values in
    the mapping are used only to read validated, non-secret facts (expiry,
    permissions); they are never placed in output as they are.
    """
    start = _QUERY_START_RE.search(raw)
    if start is None:
        shown, params = _strip_userinfo(raw), {}
    else:
        out = [_strip_userinfo(raw[: start.start()])]
        params: dict = {}
        for index, piece in enumerate(_QUERY_DELIM_RE.split(raw[start.start():])):
            if index % 2:
                out.append(piece)
                continue
            sep = _QUERY_SEP_RE.search(piece)
            if sep is None:
                out.append(piece)
                continue
            name, value = piece[: sep.start()], piece[sep.end():]
            key = name[:128]
            if "%" in key or "\\" in key:
                key = _plain(key)
            key = key.strip().lower()
            if value and (_is_sensitive(key) or _NESTED_SECRET_RE.search(value)
                          or _embeds_credentials(value)):
                out.append(name + sep.group() + redact(value))
            else:
                out.append(piece)
            if key and key not in params and len(params) < _MAX_PARAMS:
                params[key] = _plain(value[:512])
        shown = "".join(out)
    if "eyJ" in shown:
        shown = _JWT_RE.sub(lambda m: redact(m.group()), shown)
    return shown, params


_SAFE_VALUE_RE = re.compile(r"[0-9A-Za-z:.+_-]{1,40}")
_DISPLAY = {
    "x-amz-expires": "X-Amz-Expires", "x-amz-date": "X-Amz-Date",
    "x-goog-expires": "X-Goog-Expires", "x-goog-date": "X-Goog-Date",
    "x-oss-expires": "X-Oss-Expires", "x-oss-date": "X-Oss-Date",
    "expires": "Expires", "se": "se", "st": "st",
}


def _safe_value(value: Any) -> str:
    text = unquote(str(value)).strip()
    return text if _SAFE_VALUE_RE.fullmatch(text) else ""


def _expiry(params: Mapping, names: Iterable[str]) -> str:
    found = []
    for name in names:
        value = _safe_value(params.get(name, ""))
        if value:
            found.append(f"{_DISPLAY.get(name, name)}={value}")
    return ", ".join(found)


def _signing(params: Mapping, hit: _Hit, segs: list) -> tuple:
    """``(signed, scheme, expires, permissions)`` from URL parameters."""
    if not params:
        return False, "", "", ""
    if "x-amz-signature" in params:
        return True, "aws-sigv4", _expiry(params, ("x-amz-expires", "x-amz-date")), ""
    if "x-goog-signature" in params:
        return True, "gcs-v4", _expiry(params, ("x-goog-expires", "x-goog-date")), ""
    if "x-oss-signature" in params:
        return True, "alibaba-oss-v4", _expiry(params, ("x-oss-expires", "x-oss-date")), ""
    if "sig" in params and any(name in params for name in ("sv", "se", "sp", "sr")):
        return True, "azure-sas", _expiry(params, ("se", "st")), _safe_value(params.get("sp", ""))
    if "signature" in params:
        if "key-pair-id" in params:
            scheme = "cloudfront-signed-url"
        elif "ossaccesskeyid" in params:
            scheme = "alibaba-oss-v1"
        elif "googleaccessid" in params:
            scheme = "gcs-v2"
        elif "awsaccesskeyid" in params:
            scheme = "aws-sigv2"
        else:
            scheme = "signed-url"
        return True, scheme, _expiry(params, ("expires",)), ""
    if "token" in params:
        if hit.provider == "firebase" and hit.service == "storage":
            return True, "firebase-download-token", "", ""
        if hit.provider == "supabase" and "sign" in segs[:5]:
            return True, "supabase-signed-url", "", ""
    if hit.provider == "firebase" and hit.service == "realtime-database" \
            and ("auth" in params or "access_token" in params):
        return True, "firebase-auth-token", "", ""
    if "authorization" in params and hit.provider == "backblaze":
        return True, "b2-download-authorization", "", ""
    if "code" in params and hit.provider == "azure" and hit.service in ("app-service", "functions"):
        return True, "azure-function-key", "", ""
    if "sig" in params:
        return True, "signed-url", _expiry(params, ("se", "expires")), ""
    return False, "", "", ""


def _cut_url(url: str) -> str:
    return url if len(url) <= MAX_URL_CHARS else url[: MAX_URL_CHARS - 1] + "\u2026"


def _trim_tail(rest: str) -> str:
    """Drop sentence punctuation and unbalanced closing brackets from the end of a URL."""
    rest = rest.rstrip(_TRAILING_PUNCTUATION)
    if not rest or rest[-1] not in _CLOSERS:
        return rest
    surplus = {close: rest.count(close) - rest.count(opener) for close, opener in _CLOSERS.items()}
    end = len(rest)
    while end:
        char = rest[end - 1]
        if surplus.get(char, 0) > 0:
            surplus[char] -= 1
        elif char not in _TRAILING_PUNCTUATION:
            break
        end -= 1
    return rest[:end]


def _tail_at(text: str, pos: int, budget: list) -> tuple:
    """``(raw port, raw rest)`` of a URL whose host ends at ``pos``."""
    if budget[1] <= 0:
        return "", ""
    m = _TAIL_RE.match(text, pos)
    rest = m.group("rest") or ""
    budget[1] -= len(rest) + 1
    port = m.group()[: len(m.group()) - len(rest)]
    if rest[:3].lower() == "%2f":
        # A percent-encoded URL is a parameter value of an outer URL; a literal
        # ampersand belongs to the outer one.
        rest = rest.split("&", 1)[0]
    return port, _trim_tail(rest)


def _path_of(rest: str) -> str:
    plain = _deescape(rest)
    if plain[:3].lower() == "%2f":
        plain = unquote(plain)
    plain = plain.replace("&amp;", "&")
    for mark in ("?", "#"):
        cut = plain.find(mark)
        if cut != -1:
            plain = plain[:cut]
    return plain


class _Found(NamedTuple):
    offset: int
    order: int
    hit: _Hit
    url: str
    signed: bool
    scheme: str
    expires: str
    permissions: str


def _scan_hosts(text: str, budget: list, found: list) -> None:
    covered = 0                        # end of the last reported URL
    for m in _TOKEN_RE.finditer(text):
        raw = m.group()
        if len(raw) > _MAX_HOST_CHARS + 8:
            continue
        token = raw.rstrip("._-")
        low = token.lower()
        if not low.endswith(_HOST_SUFFIXES):
            continue
        if budget[0] <= 0:
            return
        budget[0] -= 1
        start = m.start()
        # Characters of an escape sequence that the host run swallowed.
        skip = 0
        if start > 0:
            before = text[start - 1]
            if before == "%" and len(token) > 2 and token[0] in _HEX2 and token[1] in _HEX2:
                skip = 2
            elif before == "\\":
                if token[0] in "uU" and len(token) > 5 and all(c in _HEX2 for c in token[1:5]):
                    skip = 5
                elif token[0] in "xX" and len(token) > 3 and token[1] in _HEX2 and token[2] in _HEX2:
                    skip = 3
                elif token[0] in "nrt":
                    skip = 1
        skip += len(token) - skip - len(token[skip:].lstrip("._-"))
        host = low[skip:]
        start += skip
        if not host or len(host) > _MAX_HOST_CHARS:
            continue
        handler = None
        for suffix, candidate in _RULES_BY_TAIL.get(".".join(host.rsplit(".", 2)[-2:]), ()):
            if host.endswith(suffix):
                handler = candidate
                break
        if handler is None:
            continue
        prefix = _SCHEME_BEFORE_RE.search(text, max(0, start - 24), start)
        scheme = (prefix.group("scheme") or "").lower() if prefix else ""
        if scheme in ("s3", "s3a", "s3n", "gs"):
            continue                       # reported by the URI pass
        if start < covered and not prefix:
            # A host-shaped path segment of a URL already reported (for example the
            # bucket name inside a Firebase Storage URL), not a host of its own.
            continue
        port, rest = ("", "")
        if len(token) == len(raw):
            port, rest = _tail_at(text, m.end(), budget)
        segs = _segments(_path_of(rest)) if rest else []
        hit = handler(host, segs)
        if hit is None:
            continue
        if hit.service == "app-engine" and not prefix and not rest \
                and "bucket" in text[max(0, start - 40):start].lower():
            hit = _Hit("firebase", "storage", host, style="virtual-hosted")
        shown, params = _redact_rest(rest) if rest else ("", {})
        signed, sig_scheme, expires, permissions = _signing(params, hit, segs)
        if hit.service == "app-service" and sig_scheme == "azure-function-key":
            hit = hit._replace(service="functions")
        lead = prefix.group() if prefix else ""
        url = _cut_url(lead + text[start:start + len(host)] + port + shown)
        covered = start + len(host) + len(port) + len(rest)
        found.append(_Found(start - len(lead), 0, hit, url, signed, sig_scheme, expires, permissions))


def _scan_uris(text: str, budget: list, found: list) -> None:
    for m in _URI_RE.finditer(text):
        if budget[0] <= 0:
            return
        budget[0] -= 1
        bucket = m.group("bucket").rstrip("._-")
        scheme = m.group("scheme").lower()
        if scheme == "gs":
            if not _valid_gcs_bucket(bucket):
                continue
            hit = _Hit("gcp", "storage", bucket, style="uri")
        else:
            if not _valid_s3_bucket(bucket):
                continue
            hit = _Hit("aws", "s3", bucket, style="uri")
        end = m.start("bucket") + len(bucket)
        rest = ""
        if end == m.end():
            rest = _tail_at(text, end, budget)[1]
        shown, params = _redact_rest(rest) if rest else ("", {})
        signed, sig_scheme, expires, permissions = _signing(params, hit, [])
        url = _cut_url(text[m.start():end] + shown)
        found.append(_Found(m.start(), 1, hit, url, signed, sig_scheme, expires, permissions))


def _arn_hit(service: str, region: str, account: str, resource: str) -> Optional[_Hit]:
    if region and not _AWS_REGION_RE.fullmatch(region):
        return None
    if service == "s3":
        if resource.startswith("accesspoint/") and region and account:
            name = resource.split("/", 2)[1]
            if _ACCESSPOINT_RE.fullmatch(name):
                return _Hit("aws", "s3-accesspoint", name, region, "arn", account=account)
            return None
        bucket = resource.split("/", 1)[0]
        if region or account or not _valid_s3_bucket(bucket):
            return None
        return _Hit("aws", "s3", bucket, style="arn")
    if not region and service != "cloudfront":
        return None
    if service == "sqs":
        return _Hit("aws", "sqs", resource, region, "arn", account=account) \
            if _SQS_QUEUE_RE.fullmatch(resource) else None
    if service == "sns":
        topic = resource.split(":", 1)[0]
        return _Hit("aws", "sns", topic, region, "arn", account=account) \
            if _SNS_TOPIC_RE.fullmatch(topic) else None
    if service == "lambda":
        parts = resource.split(":")
        if len(parts) >= 2 and parts[0] == "function" and _LAMBDA_NAME_RE.fullmatch(parts[1]):
            return _Hit("aws", "lambda", parts[1], region, "arn", account=account)
        return None
    if service == "cognito-idp":
        pool = resource[len("userpool/"):] if resource.startswith("userpool/") else ""
        return _Hit("aws", "cognito-user-pool", pool, region, "arn", account=account) \
            if _COGNITO_POOL_ID_RE.fullmatch(pool) else None
    if service == "cognito-identity":
        pool = resource[len("identitypool/"):] if resource.startswith("identitypool/") else ""
        return _Hit("aws", "cognito-identity-pool", pool, region, "arn", account=account) \
            if _COGNITO_IDENTITY_ID_RE.fullmatch(pool) else None
    if service == "appsync":
        parts = resource.split("/")
        if len(parts) >= 2 and parts[0] == "apis" and _APPSYNC_ID_RE.fullmatch(parts[1]):
            return _Hit("aws", "appsync", parts[1], region, "arn", account=account)
        return None
    if service == "execute-api":
        api = resource.split("/", 1)[0]
        return _Hit("aws", "api-gateway", api, region, "arn", account=account) \
            if _APIGW_ID_RE.fullmatch(api) else None
    if service == "cloudfront":
        parts = resource.split("/")
        if len(parts) == 2 and parts[0] == "distribution" and _CLOUDFRONT_DIST_RE.fullmatch(parts[1]):
            return _Hit("aws", "cloudfront", parts[1], "", "arn", account=account)
    return None


def _scan_arns(text: str, budget: list, found: list) -> list:
    """Report ARNs; returns the ``(start, end)`` spans of the reported ones, in order."""
    spans: list = []
    for m in _ARN_RE.finditer(text):
        if budget[0] <= 0:
            break
        budget[0] -= 1
        # An encoded delimiter ends an ARN that is nested in a URL parameter.
        raw_resource = _ARN_STOP_RE.split(m.group("res"), 1)[0].rstrip(".,:;-")
        resource = unquote(raw_resource) if "%" in raw_resource else raw_resource
        hit = _arn_hit(m.group("svc"), m.group("region"), m.group("account"), resource)
        if hit is None:
            continue
        end = m.start("res") + len(raw_resource)
        spans.append((m.start(), end))
        found.append(_Found(m.start(), 2, hit, _cut_url(text[m.start():end]), False, "", "", ""))
    return spans


def _inside(spans: list, pos: int) -> bool:
    index = bisect_right(spans, (pos, float("inf"))) - 1
    return index >= 0 and spans[index][0] <= pos < spans[index][1]


def _scan_cognito(text: str, budget: list, found: list, arn_spans: list) -> None:
    for m in _COGNITO_IDENTITY_RE.finditer(text):
        if budget[0] <= 0:
            return
        budget[0] -= 1
        if _inside(arn_spans, m.start()):
            continue                       # the pool id of an ARN that was already reported
        identifier = m.group("region") + ":" + m.group("uuid")
        hit = _Hit("aws", "cognito-identity-pool", identifier, m.group("region"), "id")
        found.append(_Found(m.start(), 3, hit, m.group(), False, "", "", ""))
    for m in _COGNITO_USERPOOL_RE.finditer(text):
        if budget[0] <= 0:
            return
        budget[0] -= 1
        if _inside(arn_spans, m.start()):
            continue
        hit = _Hit("aws", "cognito-user-pool", m.group(), m.group("region"), "id")
        found.append(_Found(m.start(), 4, hit, m.group(), False, "", "", ""))


def _redact_label(value: Any, limit: int) -> str:
    """A caller-supplied URL or label with credentials and signed parameters masked."""
    return _redact_rest(clip(bound(value, limit * 4), limit))[0]


def find_cloud_assets(text: Any, *, source: str = "") -> list[CloudAsset]:
    """Cloud asset references literally present in ``text``, in order of first appearance.

    ``text`` is captured content (``str`` or ``bytes``); only the first
    ``MAX_INPUT_CHARS`` characters are read. ``source`` is a free label copied to
    every asset (credentials in a URL label are masked). References to the same
    asset are folded into the first occurrence and counted in ``occurrences``;
    a signed and an unsigned reference to the same asset stay separate because
    the signed one is a review signal of its own.

    Nothing is requested, resolved or derived: an asset is reported only when
    its name appears in the text, and the result says nothing about whether the
    resource exists or who owns it.
    """
    if text is None:
        return []
    data = bound(text, MAX_INPUT_CHARS)
    if len(data) < 4:
        return []
    label = _redact_label(source, 300) if source else ""
    budget = [MAX_CANDIDATES, _MAX_TAIL_BUDGET]
    found: list = []
    _scan_hosts(data, budget, found)
    _scan_uris(data, budget, found)
    arn_spans = _scan_arns(data, budget, found)
    _scan_cognito(data, budget, found, arn_spans)
    found.sort(key=lambda f: (f.offset, f.order))

    merged: dict = {}
    for item in found:
        hit = item.hit
        key = (hit.provider, hit.service, hit.identifier, hit.region, hit.resource, item.signed)
        entry = merged.get(key)
        if entry is not None:
            entry[1] += 1
        elif len(merged) < MAX_ASSETS:
            merged[key] = [item, 1]

    assets: list = []
    line, last_newline, cursor = 1, -1, 0
    for item, count in merged.values():       # insertion order is offset order
        line += data.count("\n", cursor, item.offset)
        newline = data.rfind("\n", cursor, item.offset)
        if newline != -1:
            last_newline = newline
        cursor = item.offset
        hit = item.hit
        assets.append(CloudAsset(
            provider=hit.provider, service=hit.service, identifier=hit.identifier,
            region=hit.region, url=item.url, line=line, column=item.offset - last_newline,
            source=label, style=hit.style, resource=hit.resource, account=hit.account,
            signed=item.signed, signature_scheme=item.scheme, expires=item.expires,
            permissions=item.permissions, occurrences=count,
        ))
    return assets


# --------------------------------------------------------------------------- response classification

class _XmlRejected(Exception):
    """The XML body uses a construct this module refuses to process."""


_OBJECT_ENTRIES = frozenset({"Contents", "Version", "DeleteMarker", "Blob", "File", "Directory"})
_CONTAINER_ENTRIES = frozenset({"Container", "Queue", "Share", "Bucket"})
_TOP_LEVEL_ENTRIES = frozenset({"Contents", "Version", "DeleteMarker"})
_GROUPED_ENTRIES = frozenset({
    ("Blobs", "Blob"), ("Containers", "Container"), ("Entries", "File"),
    ("Entries", "Directory"), ("Queues", "Queue"), ("Shares", "Share"), ("Buckets", "Bucket"),
})
_TOP_FIELDS = frozenset({
    "Code", "Name", "IsTruncated", "Region", "Endpoint", "Bucket", "BucketName", "NextMarker",
})
_LISTING_ROOTS = frozenset({
    "ListBucketResult", "ListVersionsResult", "EnumerationResults", "ListAllMyBucketsResult",
})


class _XmlFacts:
    """Streaming collector: keeps counts and a few short fields, never the document."""

    def __init__(self) -> None:
        self.root = ""
        self.attrs: dict = {}
        self.fields: dict = {}
        self.counts: dict = {}
        self.names: list = []
        self._stack: list = []
        self._entry_depth = 0
        self._capture: Optional[tuple] = None
        self._buffer: list = []
        self._buffered = 0

    def start(self, name: str, attrs: dict) -> None:
        local = name.rsplit(":", 1)[-1]
        self._stack.append(local)
        depth = len(self._stack)
        if depth > MAX_XML_DEPTH:
            raise _XmlRejected("nesting too deep")
        self._capture = None
        if depth == 1:
            self.root = local[:64]
            for key in ("ContainerName", "ServiceEndpoint"):
                if key in attrs:
                    self.attrs[key] = str(attrs[key])[:512]
            return
        parent = self._stack[-2]
        if (depth == 2 and local in _TOP_LEVEL_ENTRIES) or \
                (depth == 3 and (parent, local) in _GROUPED_ENTRIES):
            self.counts[local] = self.counts.get(local, 0) + 1
            self._entry_depth = depth
        elif depth == 2 and local in _TOP_FIELDS and local not in self.fields:
            self._capture = ("field", local)
        elif self._entry_depth and depth == self._entry_depth + 1 and local in ("Key", "Name") \
                and len(self.names) < MAX_SAMPLE_KEYS:
            self._capture = ("name", local)
        if self._capture is not None:
            self._buffer = []
            self._buffered = 0

    def data(self, chunk: str) -> None:
        if self._capture is not None and self._buffered < 600:
            self._buffer.append(chunk[:600])
            self._buffered += len(chunk)

    def end(self, name: str) -> None:
        if self._capture is not None:
            text = "".join(self._buffer).strip()[:600]
            kind, local = self._capture
            if kind == "field":
                self.fields[local] = text
            elif text:
                self.names.append(text)
            self._capture = None
        if self._entry_depth == len(self._stack):
            self._entry_depth = 0
        if self._stack:
            self._stack.pop()


def _reject_doctype(*_args: Any) -> None:
    raise _XmlRejected("DOCTYPE or ENTITY declaration")


def _parse_xml(text: str) -> tuple:
    """``(facts, problem)``. ``problem`` is "" for a clean parse.

    DOCTYPE and ENTITY declarations are refused before and during parsing, so no
    entity is ever defined or expanded. A truncated or malformed document keeps
    whatever was collected before the error.
    """
    facts = _XmlFacts()
    head = text.lower()
    if "<!doctype" in head or "<!entity" in head:
        return facts, "rejected"
    parser = expat.ParserCreate()
    parser.buffer_text = True
    parser.StartElementHandler = facts.start
    parser.EndElementHandler = facts.end
    parser.CharacterDataHandler = facts.data
    parser.StartDoctypeDeclHandler = _reject_doctype
    parser.EntityDeclHandler = _reject_doctype
    parser.UnparsedEntityDeclHandler = _reject_doctype
    parser.ExternalEntityRefHandler = _reject_doctype
    try:
        parser.Parse(text, True)
    except _XmlRejected:
        return _XmlFacts(), "rejected"
    except (expat.ExpatError, ValueError, TypeError):
        return facts, "malformed"
    return facts, ""


def _clean_status(status: Any) -> Optional[int]:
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
    """Lower-cased ``name -> first value``; anything malformed is ignored."""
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
        key = bound(name, 128).strip().lower()
        if key and key not in cleaned:
            cleaned[key] = bound(value, MAX_HEADER_VALUE_CHARS).strip()
    return cleaned


_ERROR_CODE_RE = re.compile(r"[A-Za-z0-9_.]{1,64}")
_ENDPOINT_RE = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
_LISTED_NAME_RE = re.compile(r"[A-Za-z0-9._$-]{1,222}")
_HTML_CODE_RE = re.compile(r"<li>\s{0,8}Code:\s{0,8}([A-Za-z]{3,64})\s{0,8}</li>")

_NOT_FOUND_CODES = {
    "nosuchbucket": "bucket", "containernotfound": "container", "queuenotfound": "queue",
    "sharenotfound": "share", "tablenotfound": "table",
}
_DENIED_CODES = frozenset({
    "accessdenied", "allaccessdisabled", "authorizationfailure",
    "authorizationpermissionmismatch", "noauthenticationinformation",
    "publicaccessnotpermitted", "insufficientaccountpermissions", "accountisdisabled",
    "keybasedauthenticationnotpermitted", "userprojectaccountproblem",
})
# The supplied credentials were rejected before the resource was looked at.
_CREDENTIAL_CODES = frozenset({
    "signaturedoesnotmatch", "invalidaccesskeyid", "expiredtoken", "invalidtoken",
    "authenticationfailed", "requesttimetooskewed", "invalidauthenticationinfo",
})
_REDIRECT_CODES = frozenset({
    "permanentredirect", "temporaryredirect", "authorizationheadermalformed",
    "illegallocationconstraintexception",
})
_OBJECT_MISSING_CODES = frozenset({"nosuchkey", "blobnotfound", "nosuchversion"})


def _asset_for_url(url: str) -> Optional[CloudAsset]:
    assets = find_cloud_assets(url)
    for asset in assets:
        if (asset.provider, asset.service) in _STORAGE_SERVICES \
                or (asset.provider, asset.service) == ("firebase", "realtime-database"):
            return asset
    return assets[0] if assets else None


def _label_for(provider: str, service: str) -> str:
    return _LABELS.get((provider, service), "cloud resource")


def _body_kind(text: str, content_type: str) -> str:
    if not text:
        return "empty"
    head = text[:512].lower()
    if head.startswith("<"):
        if head.startswith("<!doctype html") or "<html" in head:
            return "html"
        return "html" if "html" in content_type and not head.startswith("<?xml") else "xml"
    if text[0] in "{[":
        return "json"
    if "json" in content_type:
        return "json"
    return "other"


def _is_json_scalar(text: str) -> bool:
    return bool(text) and (text[0] in '"-0123456789' or text[:4] in ("null", "true") or text[:5] == "false")


def _load_json(text: str) -> tuple:
    """``(ok, value)``; hostile nesting and malformed input both give ``(False, None)``."""
    try:
        return True, json.loads(text)
    except (ValueError, RecursionError, MemoryError):
        return False, None


def _lower_text(value: Any, limit: int = 400) -> str:
    return str(value)[:limit].lower() if isinstance(value, (str, int, float)) else ""


def _sample(names: Iterable[Any]) -> tuple:
    out = []
    for name in names:
        if isinstance(name, str) and name.strip():
            out.append(clip(name, MAX_KEY_CHARS))
        if len(out) >= MAX_SAMPLE_KEYS:
            break
    return tuple(out)


def classify_storage_response(url: Any, status: Any, headers: Any, body: Any) -> StorageVerdict:
    """Describe a response RAVEN already holds for a cloud storage URL.

    ``url`` is the request URL (its signature parameters are masked in the
    result), ``status`` the response status, ``headers`` a mapping or an
    iterable of pairs, ``body`` ``str``, ``bytes`` or ``None``. Only the first
    ``MAX_BODY_CHARS`` characters of the body are read.

    The result never states a vulnerability. ``public-listing`` means the
    captured body is a listing; it is the caller's job to make sure the captured
    request carried no credentials, because only URL-borne signatures are visible
    here (those make the result ``inconclusive``). ``not-found`` is a dangling
    reference indicator and a review candidate only; it carries
    :data:`PROOF_GUIDANCE`. XML bodies with a DOCTYPE or ENTITY declaration are
    not parsed and give ``inconclusive``.
    """
    url_text = bound(url if url is not None else "", MAX_URL_INPUT_CHARS).strip()
    asset = _asset_for_url(url_text) if url_text else None
    provider = asset.provider if asset else ""
    service = asset.service if asset else ""
    identifier = asset.identifier if asset else ""
    signed = bool(asset and asset.signed)
    shown_url = _cut_url(_redact_label(url_text, MAX_URL_CHARS)) if url_text else ""
    code_status = _clean_status(status)
    head = _clean_headers(headers)
    label = _label_for(provider, service)
    is_storage = (provider, service) in _STORAGE_SERVICES
    is_rtdb = (provider, service) == ("firebase", "realtime-database")

    raw_length = len(body) if isinstance(body, (str, bytes, bytearray)) else 0
    text = bound(body, MAX_BODY_CHARS).lstrip("\ufeff \t\r\n") if body is not None else ""
    clipped = raw_length > MAX_BODY_CHARS
    content_type = head.get("content-type", "").lower()
    kind = _body_kind(text, content_type)

    def verdict(state: str, severity: str, confidence: float, reason: str, **extra: Any) -> StorageVerdict:
        return StorageVerdict(
            url=shown_url, state=state, provider=provider, service=service,
            identifier=identifier, resource=asset.resource if asset else "",
            status=code_status, severity=severity, confidence=confidence, reason=reason,
            signed_request=signed, **extra,
        )

    def from_code(code: str, source_note: str) -> Optional[StorageVerdict]:
        """Map a provider error code (already validated) to a verdict."""
        low = code.lower()
        if low in _NOT_FOUND_CODES:
            what = _NOT_FOUND_CODES[low]
            return verdict(
                NOT_FOUND, "medium", 0.85 if identifier else 0.6,
                f"{DANGLING_NOTE} The provider answered {code}: the {what} named by this "
                f"URL does not exist ({source_note}).",
                error_code=code, missing_kind=what, guidance=PROOF_GUIDANCE,
            )
        if low in _DENIED_CODES:
            if provider == "azure":
                note = ("The storage account answered and refused anonymous access; this "
                        "does not show whether the container exists.")
            elif signed:
                note = ("The request URL was signed; a refused signed request does not show "
                        "whether the resource exists.")
            else:
                note = "Access was denied, which indicates the resource exists and is not public."
            return verdict(DENIED, "info", 0.5 if signed else 0.85,
                           f"The provider answered {code} ({source_note}). {note}",
                           error_code=code)
        if low in _CREDENTIAL_CODES:
            return verdict(INCONCLUSIVE, "info", 0.6,
                           f"The provider answered {code} ({source_note}): the credentials or "
                           "signature in the request were rejected, which says nothing about "
                           "the resource.", error_code=code)
        if low in _OBJECT_MISSING_CODES:
            note = ""
            if provider == "aws":
                note = (" S3 documents this answer for callers allowed to list the bucket; "
                        "callers without that permission get AccessDenied instead.")
            return verdict(OBJECT_MISSING, "info", 0.8,
                           f"The provider answered {code} ({source_note}): the container "
                           f"answered and the requested object does not exist.{note}",
                           error_code=code)
        return None

    region_header = head.get("x-amz-bucket-region", "").lower()
    if not _AWS_REGION_RE.fullmatch(region_header):
        region_header = ""

    def redirect(code: str, fields: Mapping) -> StorageVerdict:
        region = str(fields.get("Region", "")).strip().lower()
        region = region if _AWS_REGION_RE.fullmatch(region) else region_header
        endpoint = str(fields.get("Endpoint", "")).strip().lower()
        endpoint = endpoint if len(endpoint) <= 253 and _ENDPOINT_RE.fullmatch(endpoint) else ""
        if not region and endpoint:
            located = find_cloud_assets("https://" + endpoint + "/")
            region = located[0].region if located else ""
        if not region and "location" in head:
            located = find_cloud_assets(head["location"][:MAX_URL_INPUT_CHARS])
            region = located[0].region if located else ""
        where = f"region {region}" if region else "another endpoint"
        return verdict(REDIRECT, "info", 0.85 if (region or endpoint) else 0.6,
                       f"The bucket is served from {where}; the request reached a different "
                       "regional endpoint.", error_code=code, redirect_region=region,
                       redirect_endpoint=endpoint)

    header_code = ""
    for name in ("x-amz-error-code", "x-ms-error-code"):
        value = head.get(name, "")
        if value and _ERROR_CODE_RE.fullmatch(value):
            header_code = value
            break

    # ---- XML: S3-compatible and Azure answers --------------------------------------------
    if kind == "xml":
        facts, problem = _parse_xml(text)
        if problem == "rejected":
            return verdict(INCONCLUSIVE, "info", 0.3,
                           "The XML body declares a DOCTYPE or ENTITY, or nests too deeply, "
                           "and was not parsed.")
        root = facts.root
        fields = facts.fields
        if root in _LISTING_ROOTS:
            objects = sum(n for tag, n in facts.counts.items() if tag in _OBJECT_ENTRIES)
            containers = sum(n for tag, n in facts.counts.items() if tag in _CONTAINER_ENTRIES)
            listing_kind = "containers" if containers and not objects else "objects"
            count = containers if listing_kind == "containers" else objects
            truncated = fields.get("IsTruncated", "").strip().lower() == "true" \
                or bool(fields.get("NextMarker", "").strip()) or clipped or problem == "malformed"
            listed = fields.get("Name", "") or facts.attrs.get("ContainerName", "")
            listed = listed if _LISTED_NAME_RE.fullmatch(listed) else ""
            extra = dict(object_count=count, listing_kind=listing_kind,
                         listing_truncated=truncated, sample_keys=_sample(facts.names),
                         listed_name=listed)
            if signed:
                return verdict(INCONCLUSIVE, "low", 0.5,
                               f"A {root} listing with {count} entries was returned to a signed "
                               "URL. That does not show that anonymous listing is enabled.",
                               **extra)
            if code_status is not None and not 200 <= code_status < 300:
                return verdict(LISTING, "medium", 0.6,
                               f"The body is a {root} listing with {count} entries although the "
                               "status is not 2xx. Confirm the captured request carried no "
                               "credentials.", **extra)
            severity = "high" if count and listing_kind == "objects" and identifier else "medium"
            return verdict(LISTING, severity, 0.9 if problem == "" else 0.7,
                           f"Listing enabled: the response is a {root} document with {count} "
                           f"entries ({listing_kind}). Confirm the captured request carried no "
                           "credentials.", **extra)
        if root == "Error" or fields.get("Code"):
            code = fields.get("Code", "").strip()
            code = code if _ERROR_CODE_RE.fullmatch(code) else header_code
            if code.lower() in _REDIRECT_CODES and (
                    code.lower() != "authorizationheadermalformed" or fields.get("Region")):
                return redirect(code, fields)
            mapped = from_code(code, "XML error body") if code else None
            if mapped is not None:
                return mapped
            return verdict(INCONCLUSIVE, "info", 0.4,
                           "The provider returned an error this module does not classify."
                           + (" Azure returns ResourceNotFound both for a private container "
                              "and for a missing one." if code.lower() == "resourcenotfound" else ""),
                           error_code=code)
        if problem == "malformed" and not root:
            return verdict(INCONCLUSIVE, "info", 0.3, "The body looks like XML but is not well formed.")

    # ---- JSON: Firebase, Google JSON API, Backblaze ---------------------------------------
    looks_json = kind == "json" or (is_rtdb and _is_json_scalar(text))
    if looks_json:
        ok, value = _load_json(text)
        if isinstance(value, dict) and "error" in value:
            error = value["error"]
            message = _lower_text(error.get("message") if isinstance(error, dict) else error)
            err_status = error.get("code") if isinstance(error, dict) else None
            err_status = err_status if isinstance(err_status, int) else code_status
            if is_rtdb:
                if "permission denied" in message or code_status in (401, 403):
                    return verdict(FIREBASE_DENIED, "info", 0.9,
                                   "The database answered permission denied: its rules do not "
                                   "allow this read.")
                if code_status == 404:
                    return verdict(NOT_FOUND, "medium", 0.5,
                                   f"{DANGLING_NOTE} The database host answered 404 with an "
                                   "error object; re-check current Firebase behaviour before "
                                   "relying on this.", missing_kind="database",
                                   guidance=PROOF_GUIDANCE)
                return verdict(INCONCLUSIVE, "info", 0.4,
                               "The database returned an error object that is not a "
                               "permission-denied answer (for example a deactivated instance).")
            if "bucket" in message and ("does not exist" in message or "not found" in message):
                return verdict(NOT_FOUND, "medium", 0.8 if identifier else 0.6,
                               f"{DANGLING_NOTE} The JSON error states that the bucket named "
                               "by this URL does not exist.", missing_kind="bucket",
                               guidance=PROOF_GUIDANCE)
            if err_status in (401, 403) or "permission denied" in message \
                    or "does not have" in message or "unauthorized" in message:
                return verdict(DENIED, "info", 0.5 if signed else 0.8,
                               "The JSON error is an authorisation refusal, which indicates "
                               "the resource exists and is not public.")
            return verdict(INCONCLUSIVE, "info", 0.4,
                           "The JSON error does not say whether the bucket or only the "
                           "object is missing.")
        if is_rtdb:
            after_scheme = url_text.split("://", 1)[-1]
            slash = after_scheme.find("/")
            json_path = _path_of(after_scheme[slash:]) if slash != -1 else ""
            is_json_endpoint = json_path.endswith(".json")
            is_root = json_path == "/.json"
            if not ok and not (clipped and text[:1] in "{["):
                return verdict(INCONCLUSIVE, "info", 0.3, "The body is not valid JSON.")
            if code_status is not None and not 200 <= code_status < 300:
                return verdict(INCONCLUSIVE, "info", 0.4,
                               "JSON was returned with a status that is not 2xx.")
            count = len(value) if isinstance(value, (dict, list)) else 0
            keys = _sample(value.keys()) if isinstance(value, dict) else ()
            extra = dict(object_count=count, sample_keys=keys, listing_truncated=clipped,
                         listing_kind="keys" if isinstance(value, dict) else "")
            if signed:
                return verdict(INCONCLUSIVE, "low", 0.5,
                               "The database returned JSON to a URL that carried an auth "
                               "token. That does not show that unauthenticated reads are "
                               "allowed.", **extra)
            if not is_json_endpoint:
                return verdict(INCONCLUSIVE, "info", 0.4,
                               "JSON was returned, but the URL is not a .json REST path.", **extra)
            where = "root" if is_root else "path"
            if ok and value is None:
                return verdict(FIREBASE_READABLE, "medium" if is_root else "low", 0.8,
                               f"The .json {where} was readable and returned null: the rules "
                               "allow this read and there is no data at this location.", **extra)
            severity = "high" if is_root else "medium"
            return verdict(FIREBASE_READABLE, severity, 0.9 if ok else 0.6,
                           f"The .json {where} returned JSON data that is not a "
                           "permission-denied error. Confirm the captured request carried no "
                           "credentials.", **extra)
        if isinstance(value, dict):
            items = value.get("items")
            listing = value.get("kind") in ("storage#objects", "storage#buckets") or (
                (provider, service) == ("firebase", "storage")
                and isinstance(items, list) and "prefixes" in value)
            if listing and (code_status is None or 200 <= code_status < 300):
                entries = items if isinstance(items, list) else []
                names = _sample(e.get("name") for e in entries if isinstance(e, dict))
                listing_kind = "containers" if value.get("kind") == "storage#buckets" else "objects"
                extra = dict(object_count=len(entries), listing_kind=listing_kind,
                             listing_truncated=bool(value.get("nextPageToken")) or clipped,
                             sample_keys=names)
                if signed:
                    return verdict(INCONCLUSIVE, "low", 0.5,
                                   "A JSON listing was returned to a URL that carried a "
                                   "signature or token.", **extra)
                severity = "high" if entries and listing_kind == "objects" and identifier else "medium"
                return verdict(LISTING, severity, 0.85,
                               f"Listing enabled: the JSON response lists {len(entries)} "
                               f"{listing_kind}. Confirm the captured request carried no "
                               "credentials.", **extra)
            b2_code = _lower_text(value.get("code"), 64)
            b2_message = _lower_text(value.get("message"))
            if provider == "backblaze" and b2_code:
                if b2_code == "not_found" and "bucket" in b2_message:
                    return verdict(NOT_FOUND, "medium", 0.6,
                                   f"{DANGLING_NOTE} The JSON error reports the bucket as not "
                                   "found.", missing_kind="bucket", guidance=PROOF_GUIDANCE)
                if b2_code in ("unauthorized", "bad_auth_token", "access_denied") \
                        or code_status in (401, 403):
                    return verdict(DENIED, "info", 0.7,
                                   "The JSON error is an authorisation refusal, which "
                                   "indicates the bucket exists and is not public.")

    # ---- HTML: website endpoints ----------------------------------------------------------
    if kind == "html":
        match = _HTML_CODE_RE.search(text[:8192])
        html_code = match.group(1) if match else header_code
        if html_code:
            if html_code.lower() in _REDIRECT_CODES:
                return redirect(html_code, {})
            mapped = from_code(html_code, "website endpoint error page")
            if mapped is not None:
                return mapped
        if (provider, service) in _WEBSITE_SERVICES and code_status is not None \
                and 200 <= code_status < 300:
            return verdict(WEBSITE, "info", 0.85,
                           "The website endpoint served an HTML document: static website "
                           "hosting is configured for this name.")

    # ---- headers and status only ----------------------------------------------------------
    if header_code:
        if header_code.lower() in _REDIRECT_CODES:
            return redirect(header_code, {})
        mapped = from_code(header_code, "error code response header")
        if mapped is not None:
            return mapped
    if code_status in (301, 302, 307, 308) and is_storage and (region_header or "location" in head):
        candidate = redirect("", {})
        if candidate.redirect_region and candidate.redirect_region != (asset.region if asset else ""):
            return candidate
    if code_status in (401, 403) and is_storage:
        confidence = 0.75 if region_header else 0.55
        return verdict(DENIED, "info", 0.45 if signed else confidence,
                       f"The {label} answered {code_status} without a body this module "
                       "classifies. A refusal usually indicates the name is in use and not "
                       "public.")
    if code_status in (401, 403) and is_rtdb:
        return verdict(FIREBASE_DENIED, "info", 0.6,
                       f"The database answered {code_status}: this read is not allowed.")
    return verdict(INCONCLUSIVE, "info", 0.3,
                   "The response does not match a pattern this module classifies.")


# --------------------------------------------------------------------------- signals

_STYLE_CONFIDENCE = {
    "virtual-hosted": 0.9, "path": 0.85, "uri": 0.85, "arn": 0.9, "host": 0.9, "id": 0.65,
}
_VERDICT_TITLES = {
    LISTING: "Listing enabled on {label} {name}: {count} entries returned",
    DENIED: "Access denied by {label} {name}: the name is in use and not publicly readable",
    NOT_FOUND: "Dangling reference indicator: {missing} {name} does not currently exist",
    REDIRECT: "{label} {name} is served from another region{region}",
    WEBSITE: "Website endpoint index served for {label} {name}",
    FIREBASE_READABLE: "Firebase Realtime Database .json returned data: {name}",
    FIREBASE_DENIED: "Firebase Realtime Database returned permission denied: {name}",
    OBJECT_MISSING: "Object missing while {label} {name} answered",
}


def _asset_location(asset: CloudAsset) -> str:
    return f"{asset.line}:{asset.column}"


def _asset_signals(asset: CloudAsset) -> list:
    label = _label_for(asset.provider, asset.service)
    detail = asset.to_dict()
    detail["ownership_notice"] = OWNERSHIP_NOTICE
    name = clip(asset.identifier, 120)
    references = tuple(r for r in (_REFERENCES.get(asset.provider, ""), _WSTG_REF) if r)
    signals = [Signal(
        analyzer=ANALYZER,
        kind=f"cloud_assets.reference.{asset.provider}.{asset.service}",
        title=clip(f"{label} reference observed: {name}", 240),
        severity="info",
        confidence=_STYLE_CONFIDENCE.get(asset.style, 0.7),
        evidence=asset.url,
        location=_asset_location(asset),
        detail=detail,
        references=references,
    )]
    if asset.signed:
        expiry = f"; expiry parameter {asset.expires}" if asset.expires else "; expiry not readable"
        signed_refs = tuple(
            r for r in (_SIGNED_REFERENCES.get(asset.provider, ""), _WSTG_REF) if r
        )
        signals.append(Signal(
            analyzer=ANALYZER,
            kind="cloud_assets.signed-url",
            title=clip(
                f"Signed URL observed for {label} {name} "
                f"({asset.signature_scheme or 'signed-url'}, signature redacted{expiry})", 240),
            severity="low",
            confidence=0.85,
            evidence=asset.url,
            location=_asset_location(asset),
            detail=dict(detail),
            references=signed_refs,
        ))
    return signals


def _verdict_signal(verdict: StorageVerdict) -> Optional[Signal]:
    template = _VERDICT_TITLES.get(verdict.state)
    if template is None:
        return None
    name = verdict.identifier or verdict.listed_name or "(unidentified host)"
    if verdict.state == NOT_FOUND and verdict.resource \
            and verdict.missing_kind not in ("", "bucket", "database"):
        name = f"{name}/{verdict.resource}"      # the sub-resource is what is missing
    region = f" ({verdict.redirect_region})" if verdict.redirect_region else ""
    title = template.format(
        label=_label_for(verdict.provider, verdict.service), name=clip(name, 160),
        count=verdict.object_count, region=region, missing=verdict.missing_kind or "name",
    )
    detail = verdict.to_dict()
    if verdict.state == NOT_FOUND:
        detail["proof_guidance"] = verdict.guidance or PROOF_GUIDANCE
    references = tuple(r for r in (_REFERENCES.get(verdict.provider, ""), _WSTG_REF) if r)
    return Signal(
        analyzer=ANALYZER,
        kind=f"cloud_assets.response.{verdict.state}",
        title=clip(title, 240),
        severity=verdict.severity,
        confidence=verdict.confidence,
        evidence=verdict.url,
        location=verdict.url[:300],
        detail=detail,
        references=references,
    )


def _iterate(items: Any) -> Iterable:
    if items is None or isinstance(items, (str, bytes, bytearray, Mapping)):
        return ()
    try:
        return iter(items)
    except TypeError:
        return ()


def to_signals(assets: Iterable[CloudAsset], verdicts: Iterable[StorageVerdict] = ()) -> list[Signal]:
    """Review signals for references and classified responses, highest priority first.

    One ``info`` signal per distinct asset, one extra ``low`` signal when the
    reference was a signed URL, and one signal per verdict whose state is not
    ``inconclusive``. Every signal carries ``detail["ownership_notice"]``: the
    researcher must confirm the asset belongs to the program before any testing.
    ``not-found`` signals also carry ``detail["proof_guidance"]``. Items of the
    wrong type are ignored.
    """
    signals: list = []
    seen: set = set()
    for asset in _iterate(assets):
        if not isinstance(asset, CloudAsset):
            continue
        for signal in _asset_signals(asset):
            key = (signal.kind, asset.identifier, asset.region, asset.resource, asset.signed)
            if key not in seen:
                seen.add(key)
                signals.append(signal)
    for verdict in _iterate(verdicts):
        if not isinstance(verdict, StorageVerdict):
            continue
        signal = _verdict_signal(verdict)
        if signal is None:
            continue
        key = (signal.kind, verdict.url, verdict.identifier)
        if key not in seen:
            seen.add(key)
            signals.append(signal)
    return sort_signals(signals)


# --------------------------------------------------------------------------- summaries

def summarize_assets(assets: Iterable[CloudAsset]) -> dict:
    """Counts and identifiers grouped by provider and service (keys sorted).

    ``assets`` counts distinct references as returned by ``find_cloud_assets``;
    ``occurrences`` adds up how often they appeared in the text.
    """
    by_provider: dict = {}
    by_service: dict = {}
    names: dict = {}
    total = occurrences = signed = 0
    for asset in _iterate(assets):
        if not isinstance(asset, CloudAsset):
            continue
        total += 1
        occurrences += max(int(asset.occurrences), 1)
        signed += 1 if asset.signed else 0
        by_provider[asset.provider] = by_provider.get(asset.provider, 0) + 1
        key = f"{asset.provider}/{asset.service}"
        by_service[key] = by_service.get(key, 0) + 1
        names.setdefault(asset.provider, {}).setdefault(asset.service, set()).add(asset.identifier)
    return {
        "assets": total,
        "occurrences": occurrences,
        "signed_urls": signed,
        "by_provider": {name: by_provider[name] for name in sorted(by_provider)},
        "by_service": {name: by_service[name] for name in sorted(by_service)},
        "identifiers": {
            provider: {service: sorted(found) for service, found in sorted(services.items())}
            for provider, services in sorted(names.items())
        },
        "ownership_notice": OWNERSHIP_NOTICE,
    }


# Second-level labels that are part of a public suffix under a two-letter TLD.
_GENERIC_SECOND_LEVEL = frozenset({"co", "com", "org", "net", "gov", "edu", "ac", "or", "ne", "go"})
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


def _scope_tokens(scope: Any) -> list:
    """Organisation labels taken from the scope's include rules (best effort, no suffix list)."""
    tokens: list = []
    rules = getattr(scope, "include", None)
    if rules is None or isinstance(rules, (str, bytes, bytearray)):
        return tokens
    for rule in islice(_iterate(rules), MAX_NAME_TOKENS):
        if not isinstance(rule, str):
            continue
        host = rule[2:] if rule.startswith("*.") else rule
        labels = [part for part in host.lower().strip(".").split(".") if part]
        if len(labels) < 2 or all(part.isdigit() for part in labels) or ":" in host:
            continue
        labels = labels[:-1]
        if len(labels) >= 2 and len(host.rsplit(".", 1)[-1]) == 2 \
                and labels[-1] in _GENERIC_SECOND_LEVEL:
            labels = labels[:-1]
        tokens.append(labels[-1])
    return tokens


def _normalise_tokens(values: Iterable[Any]) -> tuple:
    out: list = []
    for value in values:
        if not isinstance(value, str):
            continue
        token = _NON_ALNUM_RE.sub("", value.lower()[:128])[:63]
        if len(token) >= 3 and token not in out:
            out.append(token)
        if len(out) >= MAX_NAME_TOKENS:
            break
    return tuple(out)


def filter_first_party(assets: Iterable[CloudAsset], *, scope: Any = None,
                       known_names: Iterable[str] = ()) -> FirstPartySplit:
    """Separate assets whose names relate to the in-scope organisation from the rest.

    A name is *related* when the identifier is itself an in-scope hostname
    (``scope.allows_host``), when one of its components equals a token, or when
    a token of at least ``MIN_SUBSTRING_TOKEN`` characters occurs inside it.
    Tokens are the registrable-looking label of each ``scope.include`` rule plus
    ``known_names`` (brand or product names supplied by the caller), compared
    case-insensitively with punctuation removed; tokens shorter than three
    characters are ignored.

    This is a string heuristic and nothing more (see :data:`RELATION_NOTICE`):
    a third party can pick a name that contains the organisation's name, and an
    organisation can own buckets with unrelated names. Ownership still has to be
    confirmed with the program before any testing.
    """
    known = [known_names] if isinstance(known_names, str) else list(islice(_iterate(known_names), 256))
    tokens = _normalise_tokens(list(known) + _scope_tokens(scope))
    allows = getattr(scope, "allows_host", None)
    related: list = []
    unrelated: list = []
    reasons: list = []
    for asset in _iterate(assets):
        if not isinstance(asset, CloudAsset):
            continue
        identifier = asset.identifier.lower()
        reason = ""
        if callable(allows) and "." in identifier:
            try:
                if allows(identifier):
                    reason = "identifier is an in-scope hostname"
            except Exception:  # noqa: BLE001 - a foreign scope object must not break the split
                reason = ""
        if not reason:
            components = set(_NON_ALNUM_RE.split(identifier))
            squeezed = _NON_ALNUM_RE.sub("", identifier)
            for token in tokens:
                if token in components:
                    reason = f"name component equals '{token}'"
                    break
                if len(token) >= MIN_SUBSTRING_TOKEN and token in squeezed:
                    reason = f"name contains '{token}'"
                    break
        if reason:
            related.append(asset)
            reasons.append(reason + " (heuristic, not proof of ownership)")
        else:
            unrelated.append(asset)
    return FirstPartySplit(
        related=tuple(related), unrelated=tuple(unrelated), reasons=tuple(reasons), tokens=tokens,
    )

