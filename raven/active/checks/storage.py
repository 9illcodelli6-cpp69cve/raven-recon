"""Cloud storage and hosted databases that list or return data to anybody.

``storage.public`` takes the cloud links that occur in a scanned response (pages, scripts, JSON) and the scanned host itself
when its answers carry a storage service's headers. **Only links whose host is inside the scope are asked**; the others
are left alone, and no bucket, project or table name is ever guessed. All requests are anonymous GETs without the
operator's session:

* S3, Google Cloud Storage, DigitalOcean Spaces and other S3-compatible buckets, Azure Blob containers and Firebase
  Storage: the listing, limited to one entry;
* Firebase Realtime Database: the key names of the root (``shallow=true``), no values;
* Firestore: one document of a collection whose address is in the page (the list of collections is never public);
* Supabase: one row of up to three tables named in the page, with the public ``anon`` / publishable key from the same page,
  as every visitor's browser does. A ``service_role`` key is never used.

Proof: the listing or data repeats, and the same request for a random sibling name does not give it. Object names, document
values and rows are counted, never shown, and the body is not kept. Nothing is written.

Public storage is often meant to be public (static files, open data, Supabase tables with a read policy), so severity is
"medium" for content that answers, "low" for an empty one, and the finding asks for the judgement. Writing is not tested: it
would change data.

Requests per scanned response: one per link (at most ``MAX_LINKS``) without a finding, 2 more for each hit. Each address is asked
once per scan. The root of a storage host that is itself scanned belongs to ``exposure.files``.
"""
from __future__ import annotations

import base64
import json
import re
import secrets
from dataclasses import replace
from typing import NamedTuple, Optional
from urllib.parse import quote, urlsplit

from ...analyzers.cloud_assets import FIREBASE_READABLE, LISTING, classify_storage_response, find_cloud_assets
from ..http import Req, Resp, is_credential
from ..model import Check, CheckInfo
from ..registry import register

MAX_TEXT = 1_000_000
MAX_LINKS = 8
MAX_TABLES = 3
_S3 = {("aws", "s3"), ("digitalocean", "spaces"), ("gcp", "storage"), ("alibaba", "oss"), ("backblaze", "b2")}
_BUCKET_HEADERS = re.compile(r"x-amz-(?:request-id|bucket-region)|x-goog-(?:generation|stored-content-length)|x-ms-blob-type")
_FIRESTORE = re.compile(r"https://firestore\.googleapis\.com/v1(?:beta1)?/projects/([\w-]{4,40})/databases/(\(default\)|[\w-]{1,63})"
                        r"/documents/([\w-]{1,100})")
_SUPABASE = re.compile(r"https://([a-z0-9]{20})\.supabase\.(co|in)\b")
_JWT = re.compile(r"\beyJ[\w-]{10,400}\.(eyJ[\w-]{10,2000})\.[\w-]{20,200}")
_PUBLISHABLE = re.compile(r"\bsb_publishable_[\w-]{10,100}")
_TABLE = re.compile(r"/rest/v1/([A-Za-z_]\w{0,62})|\.from\(\s{0,5}[\"'`]([A-Za-z_]\w{0,62})[\"'`]")


class Link(NamedTuple):
    """One address to ask, a random sibling for the control, and what an open answer means."""

    what: str
    name: str
    url: str
    control: str
    headers: tuple = ()
    kind: str = "listing"            # listing | keys | documents | rows


def _rand() -> str:
    return "rvn" + secrets.token_hex(5)


def bucket_links(text: str) -> list:
    out = []
    for a in find_cloud_assets(text[:MAX_TEXT]):
        host = (urlsplit(a.url if "://" in a.url else "https://" + a.url).hostname or "").lower()
        kind, bucket, other = (a.provider, a.service), quote(a.identifier, safe=""), _rand()
        if kind == ("backblaze", "b2") and ".s3." not in f".{host}":
            continue                                           # the download host has no listing
        if kind in _S3 and a.style in ("virtual-hosted", "path") and bucket:
            query = "max-keys=1" if a.provider == "gcp" else "list-type=2&max-keys=1"
            # The JSON API and the console name the same bucket on hosts that cannot list it anonymously.
            base = "https://storage.googleapis.com" if a.provider == "gcp" and a.style == "path" else f"https://{host}"
            if a.style == "path":
                out.append(Link("Storage bucket", a.identifier, f"{base}/{bucket}?{query}", f"{base}/{bucket}-{other}?{query}"))
            else:
                out.append(Link("Storage bucket", a.identifier, f"{base}/?{query}", f"{base}/{other}?{query}"))
        elif kind == ("azure", "blob-storage") and a.resource:
            query, container = "restype=container&comp=list&maxresults=1", quote(a.resource, safe="$")
            out.append(Link("Azure Blob container", f"{a.identifier}/{a.resource}", f"https://{host}/{container}?{query}",
                            f"https://{host}/{container}{other}?{query}"))
        elif kind == ("firebase", "storage") and host == "firebasestorage.googleapis.com":
            base = f"https://{host}/v0/b"
            out.append(Link("Firebase Storage bucket", a.identifier, f"{base}/{bucket}/o?maxResults=1",
                            f"{base}/{other}-{bucket}/o?maxResults=1"))
        elif kind == ("firebase", "realtime-database"):
            out.append(Link("Firebase Realtime Database", a.identifier, f"https://{host}/.json?shallow=true",
                            f"https://{host}/{other}.json?shallow=true", kind="keys"))
    return out


def firestore_links(text: str) -> list:
    out = []
    for project, database, collection in dict.fromkeys(_FIRESTORE.findall(text[:MAX_TEXT])):
        base = f"https://firestore.googleapis.com/v1/projects/{project}/databases/{database}/documents/"
        out.append(Link("Firestore collection", f"{project}/{collection}", f"{base}{collection}?pageSize=1",
                        f"{base}{collection}{_rand()}?pageSize=1", kind="documents"))
    return out


def public_key(text: str) -> str:
    """The key Supabase makes for browsers, found in ``text``; never one with more rights."""
    m = _PUBLISHABLE.search(text)
    if m:
        return m[0]
    for token in _JWT.finditer(text):
        try:
            claims = json.loads(base64.urlsafe_b64decode(token[1] + "=" * (-len(token[1]) % 4)))
        except (ValueError, RecursionError):
            continue
        if isinstance(claims, dict) and claims.get("role") == "anon":
            return token[0]
    return ""


def supabase_links(text: str) -> list:
    text = text[:MAX_TEXT]
    projects = list(dict.fromkeys(_SUPABASE.findall(text)))
    key = public_key(text) if len(projects) == 1 else ""       # with two projects it is unclear whose key it is
    if not key:
        return []
    base = f"https://{projects[0][0]}.supabase.{projects[0][1]}/rest/v1/"
    tables = list(dict.fromkeys(a or b for a, b in _TABLE.findall(text) if (a or b) != "rpc"))[:MAX_TABLES]
    return [Link("Supabase table", t, f"{base}{t}?select=*&limit=1", f"{base}{t}_{_rand()}?select=*&limit=1",
                 (("apikey", key),), "rows") for t in tables]


def opened(link: Link, resp: Resp) -> Optional[int]:
    """Number of entries in an open answer (0 = open but empty), None when nothing is open."""
    if not resp.ok or not 200 <= resp.status < 300:
        return None
    if link.kind in ("listing", "keys"):
        verdict = classify_storage_response(link.url, resp.status, resp.headers, resp.body[:MAX_TEXT])
        return verdict.object_count if verdict.state in (LISTING, FIREBASE_READABLE) else None
    try:
        doc = json.loads(resp.body[:MAX_TEXT])
    except (ValueError, RecursionError):
        return None
    if link.kind == "rows":
        # An empty list is also what a table without a read policy answers.
        return len(doc) if isinstance(doc, list) and doc and all(isinstance(row, dict) for row in doc) else None
    rows = doc.get("documents") if isinstance(doc, dict) else None
    return len(rows) if isinstance(rows, list) and rows and all(isinstance(r, dict) and "name" in r for r in rows) else None


_MEANS = {"listing": "the listing is readable", "keys": "the key names at the root are readable",
          "documents": "a document is readable", "rows": "a row is readable with the public key from the page"}


@register
class PublicStorage(Check):
    info = CheckInfo(
        id="storage.public", title="Cloud storage readable without sign-in", scope="request", severity="medium", cwe="CWE-732",
        tags=("exposure", "cloud", "misconfiguration"), model="nuclei, S3Scanner, cloud_enum",
        remediation="If the content is not meant for everybody, remove the anonymous list and read permission (bucket policy and ACL, "
                    "Azure container access level, Firebase security rules, Supabase row level security). If it is, allow reading "
                    "single objects but not listing.",
        references=("https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
                    "https://firebase.google.com/docs/rules/insecure-rules",
                    "https://supabase.com/docs/guides/database/postgres/row-level-security"))

    def run_request(self, ctx, req, baseline):
        own = (urlsplit(req.url).hostname or "").lower()
        text = baseline.body
        links = bucket_links(text) + firestore_links(text) + supabase_links(text)
        if any(_BUCKET_HEADERS.fullmatch(name) for name in baseline.headers):
            u = urlsplit(req.url)
            base = f"{u.scheme}://{u.netloc}/"
            links.insert(0, Link("Storage bucket behind this host", u.netloc, f"{base}?list-type=2&max-keys=1",
                                 f"{base}{_rand()}?list-type=2&max-keys=1"))
        asked = 0
        for link in links:
            if asked >= MAX_LINKS:
                return
            at_root = urlsplit(link.url).path in ("/", "/.json")
            if not ctx.client.allows(link.url) or not self._first_time(ctx, link.url):
                continue
            if at_root and urlsplit(link.url).hostname == own and link.kind == "keys":
                continue                                       # exposure.files reads the root of a scanned database host
            asked += 1
            yield from self._ask(ctx, link, at_root and urlsplit(link.url).hostname == own, req)

    @staticmethod
    def _first_time(ctx, url: str) -> bool:
        with ctx._lock:
            seen = ctx.__dict__.setdefault("_storage_seen", set())
            fresh = url not in seen
            seen.add(url)
        return fresh

    def _ask(self, ctx, link: Link, own_root: bool, source: Req):
        headers = tuple((k, v) for k, v in ctx.client.headers if not is_credential(k)) + link.headers

        def get(url: str) -> Resp:
            return ctx.send(Req(url, headers=headers), identity=False)

        resp = get(link.url)
        count = opened(link, resp)
        if count is None:
            return
        # Only the root of a bucket host lists the bucket, and no random name has data. (An open Firebase
        # database answers null for a name that does not exist.)
        other = opened(link, get(link.control))
        if other is not None and (link.kind != "keys" or other):
            return
        if own_root and opened(link, get(link.url.partition("?")[0])) is not None:
            return                                             # exposure.files reports the plain listing at the root
        again = opened(link, get(link.url)) is not None
        shown = f"{count} entr{'y' if count == 1 else 'ies'} returned" if count else "it is empty"
        yield self.finding(
            url=link.url, request=Req(link.url, headers=headers), response=replace(resp, body="", raw=b""),
            steps=[Req(link.control, headers=headers)], severity="medium" if count else "low", confidence="confirmed" if again else "firm",
            title=f"{link.what} readable without sign-in", param=link.name, point_kind="cloud",
            evidence=f"{link.what} {link.name}: {_MEANS[link.kind]} without a session ({shown}; names and values are not shown). "
                     f"A random sibling name gives nothing" + ("; the answer repeated." if again else "."),
            description="Anybody can read this. That can be intended (static files, open data, a table with a public read policy): "
                        "look at what is stored before you report it, and check that the resource belongs to the programme. "
                        "Only one entry was requested and nothing was written.",
            detail={"kind": link.kind, "resource": link.name, "entries_seen": count, "found_in": source.url.partition("?")[0][:300]})
