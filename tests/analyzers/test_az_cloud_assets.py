"""Passive cloud asset references and captured storage responses: finder, classifier, signals."""
import ast
import json
import time
from pathlib import Path

import pytest

from raven.analyzers import Signal
from raven.analyzers import cloud_assets as ca
from raven.analyzers.cloud_assets import (
    DANGLING_NOTE,
    MAX_ASSETS,
    MAX_SAMPLE_KEYS,
    OWNERSHIP_NOTICE,
    PROOF_GUIDANCE,
    RELATION_NOTICE,
    STATES,
    CloudAsset,
    FirstPartySplit,
    StorageVerdict,
    classify_storage_response,
    filter_first_party,
    find_cloud_assets,
    summarize_assets,
    to_signals,
)
from raven.scope import Scope

# Fake secrets are assembled from pieces so no credential-shaped literal exists in this file.
SIGNATURE = "9f8e7d6c5b4a3928" * 4
SECURITY_TOKEN = "FwoGZXIvYXdz" + "Qm9ndXNUb2tlbg" * 6
ACCESS_KEY_ID = "AK" + "IA" + "1234567890ABCDEF"
SAS_SIGNATURE = "Zm9vYmFyYmF6cXV4" + "c2lnbmF0dXJl" + "MTIzNDU2Nzg5MA%3D%3D"
DOWNLOAD_TOKEN = "0a1b2c3d-" + "4e5f-4a6b-8c7d-" + "9e0f1a2b3c4d"
FUNCTION_KEY = "Q" + "x7" * 20 + "aZ=="
JWT = ".".join(("ey" + "JhbGciOiJIUzI1NiJ9", "ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0", "c2lnbmF0dXJlLXZhbHVlLTEyMw"))
UUID = "12345678-1234-1234-1234-123456789abc"

S3_LISTING = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
    "<Name>media-bucket</Name><Prefix></Prefix><MaxKeys>1000</MaxKeys>"
    "<IsTruncated>false</IsTruncated>"
    "<Contents><Key>index.html</Key><Size>10</Size><Owner><ID>o</ID></Owner></Contents>"
    "<Contents><Key>backups/db.sql</Key><Size>20</Size></Contents>"
    "</ListBucketResult>"
)
AZURE_LISTING = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<EnumerationResults ServiceEndpoint="https://acct123.blob.core.windows.net/" '
    'ContainerName="public"><Blobs>'
    "<Blob><Name>one.pdf</Name><Properties><Etag>e</Etag></Properties></Blob>"
    "<Blob><Name>two.pdf</Name></Blob></Blobs><NextMarker /></EnumerationResults>"
)


def _error(code, extra=""):
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f"<Error><Code>{code}</Code><Message>message text</Message>{extra}"
        "<RequestId>REQ</RequestId><HostId>HOST</HostId></Error>"
    )


def _one(text, **kwargs):
    assets = find_cloud_assets(text, **kwargs)
    assert len(assets) == 1, [(a.provider, a.service, a.identifier) for a in assets]
    return assets[0]


def _triples(text):
    return [(a.provider, a.service, a.identifier) for a in find_cloud_assets(text)]


def _dump(*objects):
    return json.dumps([o.to_dict() for o in objects], ensure_ascii=False, sort_keys=True)


# --------------------------------------------------------------------------- AWS

def test_s3_virtual_hosted_global_endpoint():
    asset = _one('var u = "https://media-bucket.s3.amazonaws.com/img/logo.png";')
    assert (asset.provider, asset.service, asset.identifier) == ("aws", "s3", "media-bucket")
    assert asset.style == "virtual-hosted" and asset.region == ""
    assert asset.url == "https://media-bucket.s3.amazonaws.com/img/logo.png"
    assert not asset.signed


@pytest.mark.parametrize("host,region", [
    ("media-bucket.s3.eu-west-1.amazonaws.com", "eu-west-1"),
    ("media-bucket.s3-ap-southeast-2.amazonaws.com", "ap-southeast-2"),
    ("media-bucket.s3.dualstack.us-west-2.amazonaws.com", "us-west-2"),
    ("media-bucket.s3.cn-north-1.amazonaws.com.cn", "cn-north-1"),
    ("media-bucket.s3.us-gov-west-1.amazonaws.com", "us-gov-west-1"),
    ("media-bucket.s3-accelerate.amazonaws.com", ""),
])
def test_s3_virtual_hosted_regional_forms(host, region):
    asset = _one(f"https://{host}/key")
    assert (asset.service, asset.identifier, asset.region) == ("s3", "media-bucket", region)
    assert asset.style == "virtual-hosted"


@pytest.mark.parametrize("url,region", [
    ("https://s3.amazonaws.com/path-bucket/key.txt", ""),
    ("https://s3.eu-central-1.amazonaws.com/path-bucket/key.txt", "eu-central-1"),
    ("https://s3-us-west-1.amazonaws.com/path-bucket", "us-west-1"),
])
def test_s3_path_style(url, region):
    asset = _one(url)
    assert (asset.service, asset.identifier, asset.region, asset.style) == (
        "s3", "path-bucket", region, "path")


def test_s3_bucket_name_with_dots_is_kept_whole():
    asset = _one("https://assets.example.com.s3.amazonaws.com/a.js")
    assert asset.identifier == "assets.example.com"


@pytest.mark.parametrize("host", [
    "www.example.org.s3-website-us-east-1.amazonaws.com",
    "www.example.org.s3-website.eu-central-1.amazonaws.com",
])
def test_s3_website_endpoints(host):
    asset = _one(f"http://{host}/")
    assert (asset.service, asset.identifier) == ("s3-website", "www.example.org")
    assert asset.region in ("us-east-1", "eu-central-1")


def test_bare_s3_endpoints_without_a_bucket_are_not_assets():
    text = "s3.amazonaws.com s3-website-us-east-1.amazonaws.com https://s3.eu-west-1.amazonaws.com/"
    assert find_cloud_assets(text) == []


def test_s3_uri_and_arn():
    found = find_cloud_assets("copy s3://data-lake-raw/2026/x.parquet to arn:aws:s3:::archive-bucket/k/*")
    assert [(a.identifier, a.style) for a in found] == [("data-lake-raw", "uri"), ("archive-bucket", "arn")]
    assert found[0].url == "s3://data-lake-raw/2026/x.parquet"
    assert found[1].url.startswith("arn:aws:s3:::archive-bucket")


@pytest.mark.parametrize("text", [
    "s3://${BUCKET}/key", "s3://{bucket}/key", "s3://MyBucket/key", "s3://ab", "arn:aws:s3:::*",
    "arn:aws:s3:::", "s3://192.168.10.20/key",
])
def test_s3_uri_placeholders_and_invalid_names_are_ignored(text):
    assert find_cloud_assets(text) == []


def test_cloudfront_api_gateway_lambda_url_appsync():
    text = "\n".join([
        "https://d111111abcdef8.cloudfront.net/app.js",
        "https://abcde12345.execute-api.us-east-2.amazonaws.com/prod/users",
        "https://" + "a1b2" * 8 + ".lambda-url.eu-west-1.on.aws/",
        "https://" + "abcdefghijklm" * 2 + ".appsync-api.ap-south-1.amazonaws.com/graphql",
    ])
    found = find_cloud_assets(text)
    assert [(a.service, a.region) for a in found] == [
        ("cloudfront", ""), ("api-gateway", "us-east-2"), ("lambda-url", "eu-west-1"),
        ("appsync", "ap-south-1"),
    ]
    assert found[0].identifier == "d111111abcdef8"
    assert found[1].identifier == "abcde12345"
    assert [a.line for a in found] == [1, 2, 3, 4]


def test_elastic_beanstalk_with_and_without_region():
    found = find_cloud_assets(
        "http://shop-env.eba-abcd1234.us-east-1.elasticbeanstalk.com legacy-env.elasticbeanstalk.com")
    assert [(a.service, a.identifier, a.region) for a in found] == [
        ("elastic-beanstalk", "shop-env.eba-abcd1234", "us-east-1"),
        ("elastic-beanstalk", "legacy-env", ""),
    ]


def test_cognito_pool_ids_and_hosted_ui():
    text = (
        f'identityPoolId: "us-east-1:{UUID}", userPoolId: "eu-west-2_AbCdEfGhI", '
        'domain: "shop-login.auth.us-east-1.amazoncognito.com"'
    )
    found = find_cloud_assets(text)
    assert [(a.service, a.identifier, a.region, a.style) for a in found] == [
        ("cognito-identity-pool", f"us-east-1:{UUID}", "us-east-1", "id"),
        ("cognito-user-pool", "eu-west-2_AbCdEfGhI", "eu-west-2", "id"),
        ("cognito-hosted-ui", "shop-login", "us-east-1", "host"),
    ]


def test_cognito_issuer_url_and_arn_fold_into_one_pool():
    text = (
        "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_AbCdEfGhI/.well-known/jwks.json "
        "arn:aws:cognito-idp:us-east-1:123456789012:userpool/us-east-1_AbCdEfGhI"
    )
    asset = _one(text)
    assert (asset.service, asset.identifier, asset.occurrences) == (
        "cognito-user-pool", "us-east-1_AbCdEfGhI", 2)


@pytest.mark.parametrize("text", [
    "no-such-thing-1_abcdefghi", "us-east-1_short", "xus-east-1_AbCdEfGhI", "us-east-1_AbCdEfGhIJ",
    "us-east-1:not-a-uuid", f"zz-east-1:{UUID}",
])
def test_cognito_lookalikes_are_ignored(text):
    assert find_cloud_assets(text) == []


def test_sqs_url_legacy_host_and_arns():
    text = (
        "https://sqs.us-east-1.amazonaws.com/123456789012/orders-queue.fifo "
        "https://eu-west-1.queue.amazonaws.com/123456789012/legacy-queue "
        "arn:aws:sqs:ap-south-1:210987654321:jobs arn:aws:sns:us-east-1:123456789012:alerts-topic"
    )
    found = find_cloud_assets(text)
    assert [(a.service, a.identifier, a.region, a.account) for a in found] == [
        ("sqs", "orders-queue.fifo", "us-east-1", "123456789012"),
        ("sqs", "legacy-queue", "eu-west-1", "123456789012"),
        ("sqs", "jobs", "ap-south-1", "210987654321"),
        ("sns", "alerts-topic", "us-east-1", "123456789012"),
    ]


def test_sqs_endpoint_without_queue_path_is_not_an_asset():
    assert find_cloud_assets("https://sqs.us-east-1.amazonaws.com/ sns.us-east-1.amazonaws.com") == []


def test_percent_encoded_arn_in_confirmation_url_does_not_leak_its_token():
    url = (
        "https://sns.us-east-1.amazonaws.com/?Action=ConfirmSubscription"
        "&TopicArn=arn%3Aaws%3Asns%3Aus-east-1%3A123456789012%3Aalerts-topic%26Token%3D" + SIGNATURE
    )
    asset = _one(url)
    assert (asset.service, asset.identifier) == ("sns", "alerts-topic")
    assert SIGNATURE not in _dump(asset)


def test_lambda_and_other_arns():
    text = (
        "arn:aws:lambda:us-east-1:123456789012:function:resize-images:PROD "
        "arn:aws:execute-api:us-east-1:123456789012:abcde12345/prod/GET/users "
        "arn:aws:cloudfront::123456789012:distribution/EDFDVBD6EXAMPLE "
        "arn:aws:s3:us-west-2:123456789012:accesspoint/shared-ap"
    )
    assert _triples(text) == [
        ("aws", "lambda", "resize-images"), ("aws", "api-gateway", "abcde12345"),
        ("aws", "cloudfront", "EDFDVBD6EXAMPLE"), ("aws", "s3-accesspoint", "shared-ap"),
    ]


# --------------------------------------------------------------------------- Google / Firebase

def test_gcs_path_virtual_uri_and_json_api():
    text = "\n".join([
        "https://storage.googleapis.com/gcs-path-bucket/obj.txt",
        "https://gcs-virtual.storage.googleapis.com/obj.txt",
        "gs://gcs-uri_bucket/dir/obj",
        "https://storage.googleapis.com/storage/v1/b/gcs-api-bucket/o?prefix=a",
        "https://www.googleapis.com/download/storage/v1/b/gcs-dl-bucket/o/x?alt=media",
        "https://storage.cloud.google.com/gcs-browser/report.pdf",
    ])
    found = find_cloud_assets(text)
    assert [(a.provider, a.service, a.identifier, a.style) for a in found] == [
        ("gcp", "storage", "gcs-path-bucket", "path"),
        ("gcp", "storage", "gcs-virtual", "virtual-hosted"),
        ("gcp", "storage", "gcs-uri_bucket", "uri"),
        ("gcp", "storage", "gcs-api-bucket", "path"),
        ("gcp", "storage", "gcs-dl-bucket", "path"),
        ("gcp", "storage", "gcs-browser", "path"),
    ]


def test_other_googleapis_hosts_are_not_assets():
    text = "https://www.googleapis.com/oauth2/v3/certs https://maps.googleapis.com/maps/api/js"
    assert find_cloud_assets(text) == []


def test_firebase_realtime_database_hosts():
    text = (
        'databaseURL: "https://shop-app-default-rtdb.firebaseio.com", '
        '"https://shop-app-default-rtdb.europe-west1.firebasedatabase.app/users.json"'
    )
    found = find_cloud_assets(text)
    assert [(a.provider, a.service, a.identifier, a.region) for a in found] == [
        ("firebase", "realtime-database", "shop-app-default-rtdb", ""),
        ("firebase", "realtime-database", "shop-app-default-rtdb", "europe-west1"),
    ]


def test_firebase_internal_shard_host_is_ignored():
    assert find_cloud_assets("wss://s-usc1c-nss-218.firebaseio.com/.ws?v=5") == []


def test_firebase_storage_url_redacts_token_and_reports_one_asset():
    url = (
        "https://firebasestorage.googleapis.com/v0/b/shop-app.appspot.com/o/"
        "avatars%2Fme.png?alt=media&token=" + DOWNLOAD_TOKEN
    )
    asset = _one(url)
    assert (asset.provider, asset.service, asset.identifier) == ("firebase", "storage", "shop-app.appspot.com")
    assert asset.signed and asset.signature_scheme == "firebase-download-token"
    assert DOWNLOAD_TOKEN not in _dump(asset)
    assert "alt=media" in asset.url


def test_appspot_bucket_context_versus_app_engine_host():
    text = (
        'storageBucket: "shop-app.appspot.com", bucket2: "shop-app.firebasestorage.app", '
        'api: "https://v2-dot-api-dot-shop-app.appspot.com/x", "https://shop-app.uc.r.appspot.com/"'
    )
    found = find_cloud_assets(text)
    assert [(a.provider, a.service, a.identifier) for a in found] == [
        ("firebase", "storage", "shop-app.appspot.com"),
        ("firebase", "storage", "shop-app.firebasestorage.app"),
        ("gcp", "app-engine", "shop-app"),
    ]
    assert found[2].occurrences == 2


def test_cloud_functions_and_cloud_run():
    text = (
        "https://us-central1-shop-project.cloudfunctions.net/sendMail?x=1 "
        "https://checkout-abcdefghij-uc.a.run.app/health "
        "https://checkout-123456789012.europe-west1.run.app"
    )
    found = find_cloud_assets(text)
    assert [(a.service, a.identifier, a.region, a.resource) for a in found] == [
        ("cloud-functions", "shop-project", "us-central1", "sendMail"),
        ("cloud-run", "checkout-abcdefghij-uc", "", ""),
        ("cloud-run", "checkout-123456789012", "europe-west1", ""),
    ]


# --------------------------------------------------------------------------- Azure

def test_azure_storage_services_and_containers():
    text = "\n".join([
        "https://acct123.blob.core.windows.net/public-files/a.pdf",
        "https://acct123.blob.core.windows.net/$web/index.html",
        "https://acct123.file.core.windows.net/team-share/dir/f.txt",
        "https://acct123.queue.core.windows.net/jobs-queue/messages",
        "https://acct123.table.core.windows.net/Customers()",
        "https://acct123.dfs.core.windows.net/lake/raw",
        "https://acct123.z13.web.core.windows.net/",
        "https://acct123-secondary.blob.core.windows.net/public-files/a.pdf",
    ])
    found = find_cloud_assets(text)
    assert [(a.service, a.identifier, a.resource) for a in found] == [
        ("blob-storage", "acct123", "public-files"),
        ("blob-storage", "acct123", "$web"),
        ("file-storage", "acct123", "team-share"),
        ("queue-storage", "acct123", "jobs-queue"),
        ("table-storage", "acct123", "Customers"),
        ("data-lake-storage", "acct123", "lake"),
        ("static-website", "acct123", ""),
    ]
    assert found[0].occurrences == 2
    assert found[4].url.endswith("/Customers()")
    assert all(a.provider == "azure" for a in found)


def test_azure_application_hosts():
    text = (
        "https://shop-api.azurewebsites.net/health https://shop-api.scm.azurewebsites.net "
        "https://shop-fd.azurefd.net https://shop-fd-a1b2c3d4.z01.azurefd.net "
        "https://shopcdn.azureedge.net/app.js https://shop-apim.azure-api.net/v1 "
        "https://shop-apim.developer.azure-api.net https://shop-kv.vault.azure.net/secrets/x"
    )
    found = find_cloud_assets(text)
    assert [(a.service, a.identifier, a.occurrences) for a in found] == [
        ("app-service", "shop-api", 2), ("front-door", "shop-fd", 1),
        ("front-door", "shop-fd-a1b2c3d4", 1), ("cdn", "shopcdn", 1),
        ("api-management", "shop-apim", 2), ("key-vault", "shop-kv", 1),
    ]


def test_azure_function_key_marks_functions_and_is_redacted():
    asset = _one(f"https://shop-fn.azurewebsites.net/api/Resize?code={FUNCTION_KEY}&size=2")
    assert (asset.service, asset.identifier) == ("functions", "shop-fn")
    assert asset.signed and asset.signature_scheme == "azure-function-key"
    assert FUNCTION_KEY not in _dump(asset)
    assert "size=2" in asset.url


@pytest.mark.parametrize("text", [
    "https://ab.blob.core.windows.net/c/x",                 # account shorter than three characters
    "https://acct_123.blob.core.windows.net/c/x",           # underscore is not allowed
    "https://" + "a" * 25 + ".blob.core.windows.net/c/x",   # account longer than 24 characters
    "https://blob.core.windows.net/c/x",
])
def test_azure_invalid_account_names_are_ignored(text):
    assert find_cloud_assets(text) == []


# --------------------------------------------------------------------------- other providers

def test_digitalocean_alibaba_backblaze():
    text = "\n".join([
        "https://shop-space.nyc3.digitaloceanspaces.com/a.png",
        "https://shop-space.nyc3.cdn.digitaloceanspaces.com/a.png",
        "https://fra1.digitaloceanspaces.com/path-space/a.png",
        "https://shop-oss.oss-cn-hangzhou.aliyuncs.com/a.png",
        "https://shop-oss.oss-cn-hangzhou-internal.aliyuncs.com/a.png",
        "https://oss-us-west-1.aliyuncs.com/path-oss/a.png",
        "https://f002.backblazeb2.com/file/shop-b2-bucket/a.png",
        "https://shop-b2-bucket.s3.us-west-004.backblazeb2.com/a.png",
    ])
    found = find_cloud_assets(text)
    assert [(a.provider, a.service, a.identifier, a.region, a.style) for a in found] == [
        ("digitalocean", "spaces", "shop-space", "nyc3", "virtual-hosted"),
        ("digitalocean", "spaces", "path-space", "fra1", "path"),
        ("alibaba", "oss", "shop-oss", "cn-hangzhou", "virtual-hosted"),
        ("alibaba", "oss", "path-oss", "us-west-1", "path"),
        ("backblaze", "b2", "shop-b2-bucket", "", "path"),
        ("backblaze", "b2", "shop-b2-bucket", "us-west-004", "virtual-hosted"),
    ]


def test_cloudflare_r2_workers_pages():
    account = "0123456789abcdef" * 2
    text = "\n".join([
        f"https://pub-{account}.r2.dev/a.png",
        f"https://{account}.r2.cloudflarestorage.com/r2-path-bucket/a.png",
        f"https://r2-virtual.{account}.r2.cloudflarestorage.com/a.png",
        "https://api-proxy.shop-team.workers.dev/v1",
        "https://shop-docs.pages.dev https://a1b2c3d4.shop-docs.pages.dev",
    ])
    found = find_cloud_assets(text)
    assert [(a.service, a.identifier, a.account, a.resource) for a in found] == [
        ("r2-public-bucket", f"pub-{account}", "", ""),
        ("r2", "r2-path-bucket", account, ""),
        ("r2", "r2-virtual", account, ""),
        ("workers", "api-proxy.shop-team", "", ""),
        ("pages", "shop-docs", "", ""),
        ("pages", "shop-docs", "", "a1b2c3d4"),
    ]


def test_supabase_project_and_signed_storage_url():
    ref = "abcdefghijklmnopqrst"
    text = (
        f"https://{ref}.supabase.co/rest/v1/profiles "
        f"https://{ref}.supabase.co/storage/v1/object/sign/invoices/2026/a.pdf?token={JWT}"
    )
    found = find_cloud_assets(text)
    assert [(a.service, a.identifier, a.resource, a.signed) for a in found] == [
        ("project", ref, "", False), ("storage", ref, "invoices", True),
    ]
    assert found[1].signature_scheme == "supabase-signed-url"
    assert JWT not in _dump(*found)


def test_heroku_netlify_vercel():
    text = (
        "https://shop-staging.herokuapp.com/ https://deploy-preview-42--shop-site.netlify.app "
        "https://shop-site.netlify.app https://shop-web-git-main-team.vercel.app https://old-shop.now.sh"
    )
    found = find_cloud_assets(text)
    assert [(a.provider, a.service, a.identifier, a.resource) for a in found] == [
        ("heroku", "app", "shop-staging", ""),
        ("netlify", "site", "shop-site", "deploy-preview-42"),
        ("netlify", "site", "shop-site", ""),
        ("vercel", "deployment", "shop-web-git-main-team", ""),
        ("vercel", "deployment", "old-shop", ""),
    ]


@pytest.mark.parametrize("text", [
    "https://media-bucket.s3.amazonaws.com.attacker.example/x",   # suffix is not the host's end
    "https://xs3.amazonaws.com/bucket-name/x",                     # no label boundary before s3
    "https://nots3amazonaws.com/x",
    "https://${bucket}.s3.amazonaws.com/x",                        # templated host
    '"https://" + name + ".blob.core.windows.net/"',
    "https://cloudfront.net/ https://short.cloudfront.net/",
    "https://herokuapp.com/ https://vercel.app https://netlify.app",
    "https://a.b.c.herokuapp.com/",
    "plain words without any host at all, 1.2.3.4 and example.com",
])
def test_lookalikes_and_templates_produce_nothing(text):
    assert find_cloud_assets(text) == []


def test_uppercase_host_is_normalised_but_url_is_kept_as_found():
    asset = _one("HTTPS://Media-Bucket.S3.AmazonAWS.com/Key")
    assert asset.identifier == "media-bucket"
    assert asset.url == "HTTPS://Media-Bucket.S3.AmazonAWS.com/Key"


# --------------------------------------------------------------------------- signed URLs and redaction

def test_presigned_sigv4_url_is_redacted_and_expiry_kept():
    url = (
        "https://media-bucket.s3.eu-west-1.amazonaws.com/report.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256"
        f"&X-Amz-Credential={ACCESS_KEY_ID}%2F20260101%2Feu-west-1%2Fs3%2Faws4_request"
        "&X-Amz-Date=20260101T000000Z&X-Amz-Expires=604800&X-Amz-SignedHeaders=host"
        f"&X-Amz-Security-Token={SECURITY_TOKEN}&X-Amz-Signature={SIGNATURE}"
    )
    asset = _one(f'<a href="{url}">report</a>')
    assert asset.signed and asset.signature_scheme == "aws-sigv4"
    assert asset.expires == "X-Amz-Expires=604800, X-Amz-Date=20260101T000000Z"
    dumped = _dump(asset)
    for secret in (SIGNATURE, SECURITY_TOKEN, ACCESS_KEY_ID):
        assert secret not in dumped
    assert "X-Amz-Algorithm=AWS4-HMAC-SHA256" in asset.url
    assert "X-Amz-Signature=" in asset.url and "redacted" in asset.url


def test_presigned_sigv2_url():
    url = (
        f"https://s3.amazonaws.com/path-bucket/k?AWSAccessKeyId={ACCESS_KEY_ID}"
        f"&Expires=1798761600&Signature={SIGNATURE}"
    )
    asset = _one(url)
    assert (asset.signature_scheme, asset.expires) == ("aws-sigv2", "Expires=1798761600")
    assert SIGNATURE not in asset.url and ACCESS_KEY_ID not in asset.url


def test_azure_sas_token_is_redacted_and_expiry_and_permissions_kept():
    url = (
        "https://acct123.blob.core.windows.net/exports/dump.csv?sv=2022-11-02&ss=b&srt=co"
        f"&sp=rwdl&se=2027-01-01T00%3A00%3A00Z&st=2026-01-01T00%3A00%3A00Z&spr=https&sig={SAS_SIGNATURE}"
    )
    asset = _one(url)
    assert asset.signed and asset.signature_scheme == "azure-sas"
    assert asset.expires == "se=2027-01-01T00:00:00Z, st=2026-01-01T00:00:00Z"
    assert asset.permissions == "rwdl"
    assert SAS_SIGNATURE not in _dump(asset)
    assert "sp=rwdl" in asset.url


def test_gcs_v4_and_cloudfront_signed_urls():
    gcs = (
        "https://storage.googleapis.com/gcs-path-bucket/o.bin?X-Goog-Algorithm=GOOG4-RSA-SHA256"
        "&X-Goog-Credential=svc%40proj.iam.gserviceaccount.com%2F20260101%2Fauto%2Fstorage%2Fgoog4_request"
        f"&X-Goog-Date=20260101T000000Z&X-Goog-Expires=900&X-Goog-Signature={SIGNATURE}"
    )
    cdn = (
        "https://d111111abcdef8.cloudfront.net/video.mp4?Expires=1798761600"
        f"&Signature={SIGNATURE}&Key-Pair-Id=K2JCJMDEHXQW5F"
    )
    found = find_cloud_assets(gcs + "\n" + cdn)
    assert [(a.signature_scheme, a.expires) for a in found] == [
        ("gcs-v4", "X-Goog-Expires=900, X-Goog-Date=20260101T000000Z"),
        ("cloudfront-signed-url", "Expires=1798761600"),
    ]
    dumped = _dump(*found)
    assert SIGNATURE not in dumped and "svc%40proj" not in dumped


def test_json_escaped_url_is_parsed_and_redacted():
    text = (
        '{"download":"https:\\/\\/s3.eu-west-1.amazonaws.com\\/path-bucket\\/k.zip'
        f'?X-Amz-Expires=60\\u0026X-Amz-Signature={SIGNATURE}","next":1}}'
    )
    asset = _one(text)
    assert (asset.identifier, asset.region, asset.style) == ("path-bucket", "eu-west-1", "path")
    assert asset.signed and asset.expires == "X-Amz-Expires=60"
    assert SIGNATURE not in _dump(asset)


def test_percent_encoded_nested_url_is_parsed_and_redacted():
    text = (
        "https://app.example.com/go?next=https%3A%2F%2Fmedia-bucket.s3.amazonaws.com%2Fk.zip"
        f"%3FX-Amz-Expires%3D120%26X-Amz-Signature%3D{SIGNATURE}&utm=1"
    )
    asset = _one(text)
    assert asset.identifier == "media-bucket"
    assert asset.signed and asset.expires == "X-Amz-Expires=120"
    assert SIGNATURE not in _dump(asset)
    assert "utm" not in asset.url


def test_html_escaped_ampersands_are_parameter_delimiters():
    text = (
        '<img src="https://media-bucket.s3.amazonaws.com/a.png?X-Amz-Expires=30'
        f'&amp;X-Amz-Signature={SIGNATURE}&amp;x=1">'
    )
    asset = _one(text)
    assert asset.signed and asset.expires == "X-Amz-Expires=30"
    assert SIGNATURE not in asset.url and asset.url.endswith("&amp;x=1")


def test_unsigned_secret_parameters_and_jwt_path_segments_are_masked():
    google_key = "AI" + "za" + "SyB" + "x" * 32
    text = (
        f"https://shop-app-default-rtdb.firebaseio.com/users.json?auth={SECURITY_TOKEN} "
        f"https://us-central1-shop-project.cloudfunctions.net/fn?key={google_key}&page=2 "
        f"https://shop-api.azurewebsites.net/cb/{JWT}/done#access_token={JWT}"
    )
    found = find_cloud_assets(text)
    dumped = _dump(*found)
    for secret in (SECURITY_TOKEN, google_key, JWT):
        assert secret not in dumped
    assert "page=2" in found[1].url
    assert found[0].signed and found[0].signature_scheme == "firebase-auth-token"


def test_userinfo_before_the_host_is_never_copied():
    password = "hunter2" + "-pa55w0rd-" + "x" * 12
    asset = _one(f"https://deploy:{password}@media-bucket.s3.amazonaws.com/k")
    assert asset.url == "media-bucket.s3.amazonaws.com/k"
    assert password not in _dump(asset)


def test_credentials_of_a_nested_url_are_masked_in_path_and_query():
    password = "Tr0ub4dor" + "-and-" + "c0rrecth0rse" + "9" * 8
    text = (
        f"https://media-bucket.s3.amazonaws.com/proxy/https://svc:{password}@internal.example.com/x "
        f"https://shop-api.azurewebsites.net/go?next=ftp://svc:{password}@files.example.com/a&keep=1 "
        f"https://shop-site.netlify.app/r?u=https%3A%2F%2Fsvc%3A{password}%40h.example.com%2F"
    )
    found = find_cloud_assets(text)
    assert len(found) == 3 and password not in _dump(*found)
    assert found[0].url == "https://media-bucket.s3.amazonaws.com/proxy/https://internal.example.com/x"
    assert found[1].url.endswith("&keep=1")
    verdict = classify_storage_response(
        f"https://svc:{password}@static.example.com/list?marker=1", 200, {}, "plain text")
    assert verdict.url == "https://static.example.com/list?marker=1"


def test_signed_and_unsigned_references_stay_separate_and_occurrences_fold():
    plain = "https://media-bucket.s3.amazonaws.com/a.png"
    signed = f"https://media-bucket.s3.amazonaws.com/b.png?X-Amz-Signature={SIGNATURE}"
    found = find_cloud_assets(" ".join([plain, plain, signed, plain]))
    assert [(a.signed, a.occurrences) for a in found] == [(False, 3), (True, 1)]


# --------------------------------------------------------------------------- positions, shapes, limits

def test_line_and_column_are_one_based():
    text = "first line\n  x = 'https://media-bucket.s3.amazonaws.com/a'\n\nsee gs://gcs-uri-bucket/x"
    found = find_cloud_assets(text)
    assert [(a.line, a.column) for a in found] == [(2, 8), (4, 5)]
    assert text.splitlines()[1][7:].startswith("https://media-bucket")


def test_trailing_punctuation_and_markdown_brackets_are_not_part_of_the_url():
    text = "See [docs](https://media-bucket.s3.amazonaws.com/guide.pdf), or https://shop-site.netlify.app."
    found = find_cloud_assets(text)
    assert [a.url for a in found] == [
        "https://media-bucket.s3.amazonaws.com/guide.pdf", "https://shop-site.netlify.app"]


def test_port_is_kept_in_the_url():
    assert _one("https://media-bucket.s3.amazonaws.com:443/k").url == "https://media-bucket.s3.amazonaws.com:443/k"


def test_source_label_is_copied_and_redacted():
    asset = _one("media-bucket.s3.amazonaws.com", source=f"https://cdn.example.com/app.js?token={SIGNATURE}")
    assert asset.source.startswith("https://cdn.example.com/app.js?token=")
    assert SIGNATURE not in asset.source


def test_to_dict_is_json_serialisable_and_complete():
    asset = _one("https://media-bucket.s3.eu-west-1.amazonaws.com/a", source="bundle.js")
    data = json.loads(json.dumps(asset.to_dict()))
    assert set(data) == {
        "provider", "service", "identifier", "region", "url", "line", "column", "source", "style",
        "resource", "account", "signed", "signature_scheme", "expires", "permissions", "occurrences",
    }
    assert data["region"] == "eu-west-1" and data["source"] == "bundle.js"


@pytest.mark.parametrize("value", [None, "", "abc", b"", 0, 12345, [], {}])
def test_empty_and_odd_inputs_return_an_empty_list(value):
    assert find_cloud_assets(value) == []


def test_bytes_input_with_invalid_utf8_is_accepted():
    data = b"\xff\xfe https://media-bucket.s3.amazonaws.com/a \x80\x81"
    assert _one(data).identifier == "media-bucket"


def test_output_is_deterministic():
    text = "\n".join([
        "https://media-bucket.s3.amazonaws.com/a", "gs://gcs-uri-bucket/x",
        f"us-east-1:{UUID}", "https://acct123.blob.core.windows.net/public-files/a",
        "arn:aws:sqs:us-east-1:123456789012:jobs",
    ])
    first = _dump(*find_cloud_assets(text))
    assert all(_dump(*find_cloud_assets(text)) == first for _ in range(3))
    assert [a.line for a in find_cloud_assets(text)] == [1, 2, 3, 4, 5]


def test_distinct_assets_are_capped():
    text = " ".join(f"https://bucket-{i:05d}.s3.amazonaws.com/k" for i in range(MAX_ASSETS + 50))
    found = find_cloud_assets(text)
    assert len(found) == MAX_ASSETS
    assert found[0].identifier == "bucket-00000"


def test_no_names_are_invented():
    text = "https://media-bucket.s3.amazonaws.com/a https://shop-api.azurewebsites.net/"
    for asset in find_cloud_assets(text):
        assert asset.identifier in text.lower()


def test_overlong_host_run_is_ignored_and_does_not_hide_later_assets():
    text = "a" * 5000 + ".s3.amazonaws.com/x https://media-bucket.s3.amazonaws.com/a"
    assert _one(text).identifier == "media-bucket"


@pytest.mark.parametrize("builder", [
    lambda: "https://abc.s3.amazonaws.com/" * 36_000,
    lambda: "a.s3.amazonaws.com/" * 55_000,
    lambda: "%2F".join(["x.s3.amazonaws.com"] * 45_000),
    lambda: "a." * 520_000,
    lambda: "x" * 1_050_000 + ".blob.core.windows.net",
    lambda: ("acct123.blob.core.windows.net/c?" + "a=b&" * 1000 + " ") * 260,
    lambda: "arn:aws:s3:::" * 80_000 + "us-east-1_" * 10_000,
    lambda: ("shop-api.azurewebsites.net/" + ("ey" + "J") * 1360 + " ") * 250,
    lambda: "s3://" + "a" * 1_050_000,
    lambda: "\n" * 1_000_000 + "https://media-bucket.s3.amazonaws.com/a",
    lambda: ("https://abc.s3.amazonaws.com/" + "://@" * 1000 + " ") * 250,
    lambda: ("https://abc.s3.amazonaws.com/k" + ")" * 4000 + " ") * 250,
])
def test_hostile_megabyte_inputs_finish_quickly(builder):
    text = builder()
    assert len(text) >= 900_000
    started = time.perf_counter()
    found = find_cloud_assets(text)
    assert time.perf_counter() - started < 2.0
    assert len(found) <= MAX_ASSETS


def test_module_imports_only_safe_standard_library_modules():
    tree = ast.parse(Path(ca.__file__).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            imported.add((node.module or "").split(".")[0])
    assert imported <= {
        "__future__", "bisect", "dataclasses", "itertools", "json", "re", "typing", "urllib", "xml"}
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    assert not names & {"eval", "exec", "open", "socket", "subprocess", "pickle", "__import__"}
    assert "ElementTree" not in Path(ca.__file__).read_text(encoding="utf-8")


def test_public_names_are_exported():
    for name in ca.__all__:
        assert hasattr(ca, name), name
    assert {"find_cloud_assets", "classify_storage_response", "to_signals", "summarize_assets",
            "filter_first_party", "CloudAsset", "StorageVerdict"} <= set(ca.__all__)


# --------------------------------------------------------------------------- classify_storage_response

def test_s3_listing_is_reported_with_count_and_sample_keys():
    verdict = classify_storage_response(
        "https://media-bucket.s3.amazonaws.com/", 200, {"Content-Type": "application/xml"}, S3_LISTING)
    assert verdict.state == "public-listing" and verdict.severity == "high"
    assert (verdict.provider, verdict.service, verdict.identifier) == ("aws", "s3", "media-bucket")
    assert verdict.object_count == 2 and verdict.listing_kind == "objects"
    assert verdict.sample_keys == ("index.html", "backups/db.sql")
    assert verdict.listed_name == "media-bucket" and not verdict.listing_truncated
    assert "carried no credentials" in verdict.reason


def test_listing_behind_an_unrecognised_host_keeps_the_stated_bucket_name():
    verdict = classify_storage_response("https://static.example.com/", "200", [], S3_LISTING.encode())
    assert verdict.state == "public-listing" and verdict.severity == "medium"
    assert verdict.identifier == "" and verdict.listed_name == "media-bucket"


def test_listing_keys_are_capped_and_clipped():
    keys = "".join(f"<Contents><Key>{'k' * 400}-{i}</Key></Contents>" for i in range(40))
    body = f"<ListBucketResult><Name>media-bucket</Name><IsTruncated>true</IsTruncated>{keys}</ListBucketResult>"
    verdict = classify_storage_response("https://media-bucket.s3.amazonaws.com/", 200, {}, body)
    assert verdict.object_count == 40 and verdict.listing_truncated
    assert len(verdict.sample_keys) == MAX_SAMPLE_KEYS
    assert all(len(key) <= ca.MAX_KEY_CHARS for key in verdict.sample_keys)


def test_listing_returned_to_a_signed_url_is_inconclusive():
    url = f"https://media-bucket.s3.amazonaws.com/?X-Amz-Signature={SIGNATURE}&X-Amz-Expires=60"
    verdict = classify_storage_response(url, 200, {}, S3_LISTING)
    assert verdict.state == "inconclusive" and verdict.signed_request
    assert verdict.object_count == 2
    assert SIGNATURE not in _dump(verdict)


def test_access_denied_means_the_bucket_exists():
    verdict = classify_storage_response("https://media-bucket.s3.amazonaws.com/", 403, {}, _error("AccessDenied"))
    assert verdict.state == "access-denied" and verdict.severity == "info"
    assert verdict.error_code == "AccessDenied" and "exists" in verdict.reason


def test_no_such_bucket_is_a_dangling_reference_indicator_with_claim_caution():
    verdict = classify_storage_response(
        "https://media-bucket.s3.amazonaws.com/app.js", 404, {},
        _error("NoSuchBucket", "<BucketName>media-bucket</BucketName>"))
    assert verdict.state == "not-found" and verdict.missing_kind == "bucket"
    assert verdict.reason.startswith(DANGLING_NOTE)
    assert "the name does not currently exist" in verdict.reason and "Review candidate only" in verdict.reason
    assert verdict.guidance == PROOF_GUIDANCE
    assert verdict.severity != "high"


def test_claim_caution_wording_is_the_takeover_wording():
    from raven.analyzers.takeover import PROOF_GUIDANCE as takeover_guidance
    assert PROOF_GUIDANCE == takeover_guidance
    assert "do not register or claim" in PROOF_GUIDANCE


def test_region_redirect_from_body_and_header():
    body = _error("PermanentRedirect",
                  "<Endpoint>media-bucket.s3.eu-west-1.amazonaws.com</Endpoint><Bucket>media-bucket</Bucket>")
    verdict = classify_storage_response("https://media-bucket.s3.amazonaws.com/", 301, {}, body)
    assert verdict.state == "region-redirect"
    assert verdict.redirect_region == "eu-west-1"
    assert verdict.redirect_endpoint == "media-bucket.s3.eu-west-1.amazonaws.com"
    header_only = classify_storage_response(
        "https://media-bucket.s3.us-east-2.amazonaws.com/", 301, {"X-Amz-Bucket-Region": "ap-south-1"}, b"")
    assert (header_only.state, header_only.redirect_region) == ("region-redirect", "ap-south-1")


def test_hostile_redirect_fields_are_not_echoed():
    body = _error("PermanentRedirect", "<Endpoint>evil host\"&gt;&lt;script&gt;</Endpoint><Region>not a region</Region>")
    verdict = classify_storage_response("https://media-bucket.s3.amazonaws.com/", 301, {}, body)
    assert verdict.state == "region-redirect"
    assert verdict.redirect_endpoint == "" and verdict.redirect_region == ""
    assert "script" not in _dump(verdict)


def test_website_endpoint_index_and_website_error_page():
    url = "http://www.example.org.s3-website-us-east-1.amazonaws.com/"
    index = classify_storage_response(url, 200, {"content-type": "text/html"},
                                      "<!DOCTYPE html><html><body>home</body></html>")
    assert index.state == "website-index" and index.service == "s3-website"
    missing = classify_storage_response(
        url, 404, {"content-type": "text/html; charset=utf-8"},
        "<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1><ul>"
        "<li>Code: NoSuchBucket</li><li>Message: The specified bucket does not exist</li></ul></body></html>")
    assert missing.state == "not-found" and missing.error_code == "NoSuchBucket"
    assert missing.guidance == PROOF_GUIDANCE


def test_html_from_a_non_website_endpoint_is_not_a_website_index():
    verdict = classify_storage_response(
        "https://media-bucket.s3.amazonaws.com/index.html", 200, {"content-type": "text/html"},
        "<html><body>object</body></html>")
    assert verdict.state == "inconclusive"


def test_no_such_key_is_object_missing():
    verdict = classify_storage_response("https://media-bucket.s3.amazonaws.com/x", 404, {}, _error("NoSuchKey"))
    assert verdict.state == "object-missing" and "AccessDenied" in verdict.reason


def test_rejected_signature_says_nothing_about_the_resource():
    verdict = classify_storage_response(
        f"https://media-bucket.s3.amazonaws.com/x?X-Amz-Signature={SIGNATURE}", 403, {},
        _error("SignatureDoesNotMatch"))
    assert verdict.state == "inconclusive" and verdict.error_code == "SignatureDoesNotMatch"


def test_azure_container_listing_with_bom():
    verdict = classify_storage_response(
        "https://acct123.blob.core.windows.net/public?restype=container&comp=list", 200, {},
        "﻿" + AZURE_LISTING)
    assert verdict.state == "public-listing" and verdict.provider == "azure"
    assert verdict.object_count == 2 and verdict.sample_keys == ("one.pdf", "two.pdf")
    assert verdict.listed_name == "public" and verdict.resource == "public"


def test_azure_account_level_container_listing():
    body = ("<EnumerationResults><Containers><Container><Name>backups</Name></Container>"
            "<Container><Name>logs</Name></Container></Containers><NextMarker>m1</NextMarker>"
            "</EnumerationResults>")
    verdict = classify_storage_response("https://acct123.blob.core.windows.net/?comp=list", 200, {}, body)
    assert (verdict.state, verdict.listing_kind, verdict.object_count) == ("public-listing", "containers", 2)
    assert verdict.listing_truncated and verdict.severity == "medium"


def test_azure_error_codes():
    url = "https://acct123.blob.core.windows.net/public?restype=container&comp=list"
    missing = classify_storage_response(url, 404, {"x-ms-error-code": "ContainerNotFound"}, "")
    assert missing.state == "not-found" and missing.missing_kind == "container"
    ambiguous = classify_storage_response(url, 404, {}, _error("ResourceNotFound"))
    assert ambiguous.state == "inconclusive" and "private container" in ambiguous.reason
    denied = classify_storage_response(url, 409, {}, _error("PublicAccessNotPermitted"))
    assert denied.state == "access-denied" and "does not show whether the container exists" in denied.reason


def test_gcs_json_listing_and_errors():
    url = "https://storage.googleapis.com/storage/v1/b/gcs-api-bucket/o"
    listing = classify_storage_response(
        url, 200, {"content-type": "application/json"},
        json.dumps({"kind": "storage#objects", "nextPageToken": "t",
                    "items": [{"name": "a.txt"}, {"name": "b/c.txt"}, "junk"]}))
    assert listing.state == "public-listing" and listing.object_count == 3
    assert listing.sample_keys == ("a.txt", "b/c.txt") and listing.listing_truncated
    gone = classify_storage_response(url, 404, {}, json.dumps(
        {"error": {"code": 404, "message": "The specified bucket does not exist.",
                   "errors": [{"reason": "notFound"}]}}))
    assert gone.state == "not-found" and gone.guidance == PROOF_GUIDANCE
    denied = classify_storage_response(url, 401, {}, json.dumps(
        {"error": {"code": 401, "message": "Anonymous caller does not have storage.objects.list access."}}))
    assert denied.state == "access-denied"


def test_firebase_root_readable_and_null_root():
    url = "https://shop-app-default-rtdb.firebaseio.com/.json"
    verdict = classify_storage_response(url, 200, {}, '{"users": {"u1": {"email": "a@b.c"}}, "config": 1}')
    assert verdict.state == "firebase-readable" and verdict.severity == "high"
    assert verdict.object_count == 2 and verdict.sample_keys == ("users", "config")
    assert "a@b.c" not in _dump(verdict)
    empty = classify_storage_response(url, 200, {}, "null")
    assert empty.state == "firebase-readable" and empty.severity == "medium"
    assert "null" in empty.reason


def test_firebase_permission_denied_and_sub_path():
    denied = classify_storage_response(
        "https://shop-app-default-rtdb.firebaseio.com/.json", 401, {}, '{\n  "error" : "Permission denied"\n}')
    assert denied.state == "firebase-denied"
    path = classify_storage_response(
        "https://shop-app-default-rtdb.europe-west1.firebasedatabase.app/public/motd.json", 200, {},
        '"hello"')
    assert path.state == "firebase-readable" and path.severity == "medium"


def test_firebase_read_with_auth_token_or_other_shapes_is_inconclusive():
    with_auth = classify_storage_response(
        f"https://shop-app-default-rtdb.firebaseio.com/.json?auth={SECURITY_TOKEN}", 200, {}, '{"a": 1}')
    assert with_auth.state == "inconclusive" and with_auth.signed_request
    assert SECURITY_TOKEN not in _dump(with_auth)
    not_rest = classify_storage_response("https://shop-app-default-rtdb.firebaseio.com/", 200, {}, '{"a": 1}')
    assert not_rest.state == "inconclusive"
    invalid = classify_storage_response("https://shop-app-default-rtdb.firebaseio.com/.json", 200, {}, '{"a": ')
    assert invalid.state == "inconclusive"


@pytest.mark.parametrize("body", [
    '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;">]>'
    "<ListBucketResult><Contents><Key>&lol2;</Key></Contents></ListBucketResult>",
    '<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Error><Code>&xxe;</Code></Error>',
    '<?xml version="1.0"?>\n<!doctype r><Error><Code>NoSuchBucket</Code></Error>',
    "<a>" * 200 + "</a>" * 200,
])
def test_doctype_entity_and_deep_nesting_are_rejected(body):
    verdict = classify_storage_response("https://media-bucket.s3.amazonaws.com/", 200, {}, body)
    assert verdict.state == "inconclusive"
    assert verdict.object_count == 0 and verdict.sample_keys == ()
    assert "not parsed" in verdict.reason
    assert "lol" not in _dump(verdict) and "passwd" not in _dump(verdict)


@pytest.mark.parametrize("url,status,headers,body", [
    (None, None, None, None),
    ("", "abc", "not headers", "<Error><Code>"),
    ("https://media-bucket.s3.amazonaws.com/", 999, [("only-one",), 7, ("a", object())], "<<<>>>"),
    ("https://media-bucket.s3.amazonaws.com/", True, {"Content-Type": None}, "\x00\x01<Error>"),
    ("not a url", 200, {b"X": b"y"}, b"\xff\xfe\x00"),
    ("https://media-bucket.s3.amazonaws.com/", 200, {}, "<Error><Code>Acc\ud800</Code></Error>"),
    ("https://shop-app-default-rtdb.firebaseio.com/.json", 200, {}, "[" * 200_000),
    ("https://storage.googleapis.com/storage/v1/b/gcs-api-bucket/o", 200, {}, '{"error": [1, 2]}'),
    (12345, 200.5, 42, 3.14),
])
def test_malformed_input_gives_a_clean_verdict(url, status, headers, body):
    verdict = classify_storage_response(url, status, headers, body)
    assert isinstance(verdict, StorageVerdict) and verdict.state in STATES
    json.dumps(verdict.to_dict())


def test_truncated_listing_body_still_counts_what_was_seen():
    body = "<ListBucketResult><Name>media-bucket</Name><Contents><Key>a</Key></Contents><Contents><Key>b</Ke"
    verdict = classify_storage_response("https://media-bucket.s3.amazonaws.com/", 200, {}, body)
    assert verdict.state == "public-listing" and verdict.object_count == 2
    assert verdict.listing_truncated and verdict.confidence < 0.9


def test_status_only_forbidden_is_a_low_confidence_denial():
    verdict = classify_storage_response("https://media-bucket.s3.amazonaws.com/", 403, {}, None)
    assert verdict.state == "access-denied" and verdict.confidence < 0.7
    unknown_host = classify_storage_response("https://static.example.com/", 403, {}, None)
    assert unknown_host.state == "inconclusive"


def test_body_text_and_url_secrets_never_reach_the_verdict():
    secret_message = "sk_" "live_" + "c0ffee" * 5
    body = _error("AccessDenied", f"<Detail>{secret_message}</Detail>").replace("message text", secret_message)
    url = f"https://acct123.blob.core.windows.net/exports/d.csv?sv=2022-11-02&se=2027-01-01&sp=r&sig={SAS_SIGNATURE}"
    verdict = classify_storage_response(url, 403, {"Set-Cookie": f"sid={secret_message}"}, body)
    dumped = _dump(verdict)
    assert secret_message not in dumped and SAS_SIGNATURE not in dumped
    assert verdict.state == "access-denied" and verdict.signed_request


def test_verdict_validates_its_fields():
    with pytest.raises(ValueError):
        StorageVerdict(url="u", state="vulnerable")
    with pytest.raises(ValueError):
        StorageVerdict(url="u", severity="critical")
    with pytest.raises(ValueError):
        StorageVerdict(url="u", confidence=2)
    assert StorageVerdict(url="u").to_dict()["ownership_notice"] == OWNERSHIP_NOTICE


def test_large_listing_body_is_classified_quickly():
    body = "<ListBucketResult><Name>media-bucket</Name>" + \
        "<Contents><Key>object-key</Key><Size>1</Size></Contents>" * 40_000 + "</ListBucketResult>"
    assert len(body) > 2_000_000
    started = time.perf_counter()
    verdict = classify_storage_response("https://media-bucket.s3.amazonaws.com/", 200, {}, body)
    assert time.perf_counter() - started < 2.0
    assert verdict.state == "public-listing" and verdict.listing_truncated
    assert 0 < verdict.object_count < 40_000


# --------------------------------------------------------------------------- to_signals

def test_reference_signals_are_info_and_carry_the_ownership_notice():
    assets = find_cloud_assets(
        "https://media-bucket.s3.amazonaws.com/a\nhttps://acct123.blob.core.windows.net/public-files/a")
    signals = to_signals(assets)
    assert len(signals) == 2 and all(isinstance(s, Signal) for s in signals)
    assert {s.kind for s in signals} == {
        "cloud_assets.reference.aws.s3", "cloud_assets.reference.azure.blob-storage"}
    for signal in signals:
        assert signal.analyzer == "cloud_assets" and signal.severity == "info"
        assert signal.detail["ownership_notice"] == OWNERSHIP_NOTICE
        assert "belongs to the program" in signal.detail["ownership_notice"]
        assert "before any testing" in signal.detail["ownership_notice"]
    s3 = next(s for s in signals if s.kind.endswith("aws.s3"))
    assert s3.title == "AWS S3 bucket reference observed: media-bucket" and s3.location == "1:1"


def test_signed_url_signal_is_low_priority_and_redacted():
    url = (f"https://media-bucket.s3.amazonaws.com/a?X-Amz-Expires=604800&X-Amz-Signature={SIGNATURE}"
           f"&X-Amz-Security-Token={SECURITY_TOKEN}")
    signals = to_signals(find_cloud_assets(url))
    assert [s.kind for s in signals] == ["cloud_assets.signed-url", "cloud_assets.reference.aws.s3"]
    signed = signals[0]
    assert signed.severity == "low" and "X-Amz-Expires=604800" in signed.title
    assert "signature redacted" in signed.title
    dumped = json.dumps([s.to_dict() for s in signals])
    assert SIGNATURE not in dumped and SECURITY_TOKEN not in dumped
    assert all(s.detail["ownership_notice"] == OWNERSHIP_NOTICE for s in signals)


def test_verdict_signals_wording_guidance_and_order():
    listing = classify_storage_response("https://media-bucket.s3.amazonaws.com/", 200, {}, S3_LISTING)
    gone = classify_storage_response("https://old-assets.s3.amazonaws.com/", 404, {}, _error("NoSuchBucket"))
    denied = classify_storage_response("https://private-b.s3.amazonaws.com/", 403, {}, _error("AccessDenied"))
    unknown = classify_storage_response("https://static.example.com/", 200, {}, "hello")
    signals = to_signals([], [denied, unknown, gone, listing])
    assert [s.kind for s in signals] == [
        "cloud_assets.response.public-listing", "cloud_assets.response.not-found",
        "cloud_assets.response.access-denied",
    ]
    assert signals[0].severity == "high" and "2 entries returned" in signals[0].title
    assert signals[1].title == "Dangling reference indicator: bucket old-assets does not currently exist"
    assert signals[1].detail["proof_guidance"] == PROOF_GUIDANCE
    assert "proof_guidance" not in signals[2].detail
    for signal in signals:
        assert signal.detail["ownership_notice"] == OWNERSHIP_NOTICE
        assert "vulnerable" not in signal.title.lower()


def test_azure_missing_container_title_names_the_container():
    verdict = classify_storage_response(
        "https://acct123.blob.core.windows.net/public?restype=container&comp=list", 404,
        {"x-ms-error-code": "ContainerNotFound"}, "")
    (signal,) = to_signals((), (verdict,))
    assert signal.title == "Dangling reference indicator: container acct123/public does not currently exist"


def test_to_signals_ignores_wrong_types_and_deduplicates():
    asset = _one("https://media-bucket.s3.amazonaws.com/a")
    assert to_signals(None) == [] and to_signals("text", 5) == []
    assert to_signals([None, 3, "x", {"a": 1}], [None, asset]) == []
    assert len(to_signals([asset, asset])) == 1


# --------------------------------------------------------------------------- summaries and first-party split

def test_summarize_assets_groups_by_provider_and_service():
    text = (
        "https://media-bucket.s3.amazonaws.com/a https://media-bucket.s3.amazonaws.com/b "
        f"https://other-bucket.s3.amazonaws.com/c?X-Amz-Signature={SIGNATURE} "
        "https://d111111abcdef8.cloudfront.net/x gs://gcs-uri-bucket/y "
        "https://acct123.blob.core.windows.net/public-files/z"
    )
    summary = summarize_assets(find_cloud_assets(text) + [None, "junk"])
    assert summary["assets"] == 5 and summary["occurrences"] == 6 and summary["signed_urls"] == 1
    assert summary["by_provider"] == {"aws": 3, "azure": 1, "gcp": 1}
    assert list(summary["by_provider"]) == sorted(summary["by_provider"])
    assert summary["by_service"] == {
        "aws/cloudfront": 1, "aws/s3": 2, "azure/blob-storage": 1, "gcp/storage": 1}
    assert summary["identifiers"]["aws"]["s3"] == ["media-bucket", "other-bucket"]
    assert summary["ownership_notice"] == OWNERSHIP_NOTICE
    json.dumps(summary)
    assert summarize_assets(None)["assets"] == 0


def test_filter_first_party_uses_scope_labels_and_known_names():
    scope = Scope(include=["*.acme.com", "shop.acme-pay.co.uk"], exclude=[], ports=[443])
    assets = find_cloud_assets(" ".join([
        "https://acme-prod-assets.s3.amazonaws.com/a",        # component equals 'acme'
        "https://cdn.acme.com.s3.amazonaws.com/a",            # identifier is an in-scope hostname
        "https://acmepaystatic.blob.core.windows.net/c/a",    # contains 'acmepay'
        "https://rocketshop-api.azurewebsites.net/",          # caller supplied brand
        "https://jquery-cdn.s3.amazonaws.com/a",              # unrelated
        "https://d111111abcdef8.cloudfront.net/a",            # unrelated
    ]))
    split = filter_first_party(assets, scope=scope, known_names=["RocketShop"])
    assert isinstance(split, FirstPartySplit)
    assert [a.identifier for a in split.related] == [
        "acme-prod-assets", "cdn.acme.com", "acmepaystatic", "rocketshop-api"]
    assert [a.identifier for a in split.unrelated] == ["jquery-cdn", "d111111abcdef8"]
    assert len(split.reasons) == len(split.related)
    assert split.reasons[1].startswith("identifier is an in-scope hostname")
    assert set(split.tokens) == {"rocketshop", "acme", "acmepay"}


def test_filter_first_party_says_it_is_a_heuristic():
    split = filter_first_party(find_cloud_assets("https://acme-files.s3.amazonaws.com/"), known_names="acme")
    assert split.note == RELATION_NOTICE and "heuristic" in split.note
    assert "not proof of ownership" in split.note
    assert all("heuristic" in reason for reason in split.reasons)
    data = split.to_dict()
    assert data["note"] == RELATION_NOTICE and data["ownership_notice"] == OWNERSHIP_NOTICE
    assert [a["identifier"] for a in data["related"]] == ["acme-files"]
    json.dumps(data)


def test_short_tokens_must_match_a_whole_name_component():
    assets = find_cloud_assets(
        "https://abc-uploads.s3.amazonaws.com/ https://fabcorp-data.s3.amazonaws.com/ "
        "https://zz-bucket.s3.amazonaws.com/")
    split = filter_first_party(assets, known_names=["ABC", "zz", ""])
    assert [a.identifier for a in split.related] == ["abc-uploads"]
    assert split.tokens == ("abc",)


def test_filter_first_party_without_hints_or_with_odd_arguments():
    assets = find_cloud_assets("https://media-bucket.s3.amazonaws.com/ https://shop-site.netlify.app")
    split = filter_first_party(assets)
    assert split.related == () and len(split.unrelated) == 2 and split.tokens == ()

    class BrokenScope:
        include = ["*.example.com", 7, "localhost", "10.0.0.1"]

        def allows_host(self, host):
            raise RuntimeError("boom")

    odd = filter_first_party(assets + [None, "x"], scope=BrokenScope(), known_names=[None, 5, "media"])
    assert [a.identifier for a in odd.related] == ["media-bucket"]
    assert set(odd.tokens) == {"media", "example"}
    assert filter_first_party(None, scope=object(), known_names=None).unrelated == ()
