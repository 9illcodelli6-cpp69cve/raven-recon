"""Passive public sources: names and historical URLs of a domain, without touching the target.

This module opens HTTPS connections, but only to the hosts in ``ALLOWED_HOSTS`` (certificate
transparency logs, web archives, public scan indexes). The only thing they learn is the domain
that was asked about. No API key, cookie, target header or personal data is ever sent.

Every source is isolated: one that is down, slow or rate limited is listed in ``errors`` and the
others still count. What a source returns is hostile text: names are validated and everything
outside the asked domain is dropped. Callers apply the engagement scope themselves.

RapidDNS is left out on purpose: it only offers an HTML page, not a stable machine format.
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional
from urllib.parse import quote, urlencode, urljoin, urlsplit, urlunsplit

from ..analysis import family
from ..scope import hostname
from .http import StopScan

ALLOWED_HOSTS = frozenset({
    "crt.sh", "api.certspotter.com", "web.archive.org", "index.commoncrawl.org",
    "otx.alienvault.com", "urlscan.io", "api.hackertarget.com",
})
USER_AGENT = "Mozilla/5.0 (compatible; passive-research-client)"
MAX_BYTES = 20 * 1024 * 1024
TIMEOUT = 25.0          # connect, and the longest silence while reading
MAX_SECONDS = 75.0      # whole download; what arrived by then is used
MAX_URL = 2048
_PAGES = 3              # for sources that page their answer

# Never interesting as an endpoint. Scripts, maps and documents stay in.
_STATIC = re.compile(r"\.(?:png|jpe?g|gif|svg|ico|webp|avif|bmp|tiff?|css|woff2?|ttf|otf|eot|"
                     r"mp[34]|m4[av]|webm|og[gv]|wav|avi|mov|flv|swf)$", re.I)

Fetch = Callable[[str], tuple]


class SourceError(Exception):
    """A source did not give a usable answer."""


@dataclass
class NameResult:
    names: list = field(default_factory=list)
    sources: dict = field(default_factory=dict)     # source -> usable names it returned
    errors: dict = field(default_factory=dict)      # source -> reason


@dataclass
class ArchiveResult:
    urls: list = field(default_factory=list)
    sources: dict = field(default_factory=dict)     # source -> usable URLs before merging
    errors: dict = field(default_factory=dict)


# ── transport ────────────────────────────────────────────────────────────────

def _check(url: str) -> str:
    u = urlsplit(url)
    if u.scheme != "https" or u.hostname not in ALLOWED_HOSTS or u.port not in (None, 443) or "@" in u.netloc:
        raise ValueError("not an allowed passive source")
    return u.hostname


class _SameHost(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to the same allowed host over https."""
    max_redirections = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urljoin(req.full_url, newurl)
        if _check(target) != urlsplit(req.full_url).hostname:
            raise ValueError("redirect to another host refused")
        return super().redirect_request(req, fp, code, msg, headers, target)


def fetch(url: str) -> tuple:
    """``(status, text)`` of a public source. Raises ``ValueError`` for any other address
    and ``OSError`` when the source cannot be reached."""
    _check(url)
    opener = urllib.request.build_opener(_SameHost())
    opener.addheaders = []
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json, text/plain"})
    deadline = time.monotonic() + MAX_SECONDS
    try:
        resp = opener.open(request, timeout=TIMEOUT)
    except urllib.error.HTTPError as exc:
        resp = exc
    with resp:
        chunks, size = [], 0
        while size < MAX_BYTES and time.monotonic() < deadline:
            try:
                chunk = resp.read1(min(65536, MAX_BYTES - size))
            except OSError:
                if not chunks:
                    raise
                break                       # keep what already arrived
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        return resp.status, b"".join(chunks).decode("utf-8", "replace")


def _get(fetch_: Fetch, url: str, *, missing_ok: bool = False) -> str:
    status, text = fetch_(url)
    if status == 200:
        return text
    if status == 404 and missing_ok:
        return ""
    raise SourceError("rate limited (HTTP 429)" if status == 429 else f"HTTP {status}")


def _rows(text: str) -> list:
    """Objects of a JSON array or of JSON lines. A cut-off answer keeps every complete row.

    Same idea as ``raven.recon.collectors._crtsh_rows``, which cannot be imported on its own
    (it pulls in the whole API server).
    """
    try:
        data = json.loads(text or "[]")
        return [r for r in (data if isinstance(data, list) else [data]) if isinstance(r, dict)]
    except (ValueError, RecursionError):
        pass
    decoder, out, i, n = json.JSONDecoder(), [], 0, len(text)
    while i < n and text[i] in " \r\n\t[":
        i += 1
    while i < n and text[i] == "{":
        try:
            row, i = decoder.raw_decode(text, i)
        except (ValueError, RecursionError):
            break
        out.append(row)
        while i < n and text[i] in " \r\n\t,":
            i += 1
    if not out:
        raise SourceError("unreadable answer")
    return out


def _object(text: str) -> dict:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        raise SourceError("unreadable answer") from None
    if not isinstance(data, dict):
        raise SourceError("unexpected answer")
    return data


def _dicts(value) -> list:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


# ── sources: each yields raw strings ─────────────────────────────────────────
# Page loops yield as they go, so a failure on page 2 keeps page 1.

def crtsh(domain: str, fetch_: Fetch) -> Iterable[str]:
    for row in _rows(_get(fetch_, f"https://crt.sh/?q=%25.{domain}&output=json")):
        for key in ("name_value", "common_name"):
            yield from str(row.get(key) or "").splitlines()


def certspotter(domain: str, fetch_: Fetch) -> Iterable[str]:
    after = ""
    for _ in range(_PAGES):
        rows = _rows(_get(fetch_, "https://api.certspotter.com/v1/issuances?" + urlencode(
            [("domain", domain), ("include_subdomains", "true"), ("expand", "dns_names")]
            + ([("after", after)] if after else []))))
        for row in rows:
            names = row.get("dns_names")
            yield from (str(n) for n in (names if isinstance(names, list) else ()))
        after = str(rows[-1].get("id") or "") if rows else ""
        if not after:
            return


def hackertarget(domain: str, fetch_: Fetch) -> Iterable[str]:
    text = _get(fetch_, f"https://api.hackertarget.com/hostsearch/?q={domain}")
    lines = text.splitlines()
    if not any("," in ln for ln in lines):      # errors and quota notices come as HTTP 200 text
        if "no records" in text.lower() or not text.strip():
            return
        raise SourceError("refused (quota or bad request)")
    for line in lines:
        yield line.split(",", 1)[0]


def otx_names(domain: str, fetch_: Fetch) -> Iterable[str]:
    data = _object(_get(fetch_, f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"))
    for row in _dicts(data.get("passive_dns")):
        yield str(row.get("hostname") or "")


def otx_urls(domain: str, fetch_: Fetch, *, subdomains: bool = True, limit: int = 20000) -> Iterable[str]:
    kind = "domain" if subdomains else "hostname"
    for page in range(1, _PAGES + 1):
        data = _object(_get(
            fetch_, f"https://otx.alienvault.com/api/v1/indicators/{kind}/{domain}/url_list?limit=500&page={page}"))
        for row in _dicts(data.get("url_list")):
            yield str(row.get("url") or "")
        if not data.get("has_next"):
            return


def urlscan(domain: str, fetch_: Fetch, *, subdomains: bool = True, limit: int = 20000) -> Iterable[str]:
    after = ""
    for _ in range(_PAGES):
        # page.domain is indexed with all its parent domains, so this finds subdomains too
        data = _object(_get(fetch_, "https://urlscan.io/api/v1/search/?" + urlencode(
            [("q", f"page.domain:{domain}"), ("size", "100")] + ([("search_after", after)] if after else []))))
        rows = _dicts(data.get("results"))
        for row in rows:
            for part in ("page", "task"):
                if isinstance(row.get(part), dict):
                    yield str(row[part].get("url") or "")
        sort = rows[-1].get("sort") if rows else None
        if not data.get("has_more") or not isinstance(sort, list):
            return
        after = ",".join(str(s) for s in sort)


def wayback(domain: str, fetch_: Fetch, *, subdomains: bool = True, limit: int = 20000) -> Iterable[str]:
    yield from _get(fetch_, "https://web.archive.org/cdx/search/cdx?" + urlencode([
        ("url", domain), ("matchType", "domain" if subdomains else "host"), ("fl", "original"),
        ("gzip", "false"), ("collapse", "urlkey"), ("filter", "!mimetype:(image|font|audio|video)/.*|text/css"),
        # over-ask: many rows merge into one family later
        ("limit", str(min(limit * 5, 150_000)))])).splitlines()


def commoncrawl(domain: str, fetch_: Fetch, *, subdomains: bool = True, limit: int = 20000) -> Iterable[str]:
    """Newest crawl only."""
    crawls = _rows(_get(fetch_, "https://index.commoncrawl.org/collinfo.json"))
    api = str(crawls[0].get("cdx-api") or "") if crawls else ""
    if urlsplit(api).netloc != "index.commoncrawl.org":
        raise SourceError("no usable index")
    text = _get(fetch_, api.replace("http://", "https://", 1) + "?" + urlencode([
        ("url", domain), ("matchType", "domain" if subdomains else "host"), ("fl", "url"),
        ("output", "json"), ("limit", str(min(limit * 2, 50_000)))]), missing_ok=True)
    for row in _rows(text):
        yield str(row.get("url") or "")


_NAME_SOURCES = {"crt.sh": crtsh, "certspotter": certspotter, "hackertarget": hackertarget, "otx": otx_names}
_URL_SOURCES = {"wayback": wayback, "commoncrawl": commoncrawl, "otx": otx_urls, "urlscan": urlscan}


# ── merging ──────────────────────────────────────────────────────────────────

def _domain(value: str) -> str:
    name = hostname(value.strip().removeprefix("*."))
    if "." not in name or ":" in name or name.rsplit(".", 1)[1].isdigit():
        raise ValueError("expected a domain name")
    return name


def clean_name(value: str, domain: str) -> str:
    """``value`` as a plain host name inside ``domain``, or an empty string."""
    try:
        name = hostname(str(value).strip().lower().removeprefix("*."))
    except (ValueError, UnicodeError):
        return ""
    return name if name == domain or name.endswith("." + domain) else ""


def clean_url(value: str, domain: str, *, subdomains: bool = True) -> str:
    """Normalised http(s) URL inside ``domain``, or "" for static files, junk and other hosts."""
    value = value.strip()
    if not value or len(value) > MAX_URL or not value.isprintable() or "\\" in value:
        return ""
    try:
        u = urlsplit(value)
        port = u.port
        host = clean_name(u.hostname or "", domain)
    except ValueError:
        return ""
    if u.scheme not in ("http", "https") or not host or "@" in u.netloc or _STATIC.search(u.path) \
            or (host != domain and not subdomains):
        return ""
    netloc = host if port in (None, 80, 443) and not (u.scheme == "http" and port == 443) else f"{host}:{port}"
    if u.scheme == "https" and port == 80:
        netloc = f"{host}:80"
    return urlunsplit((u.scheme, netloc, quote(u.path or "/", safe="/%:@!$&'()*+,;=~-._"), u.query.replace(" ", "%20"), ""))


def _run(sources: dict, clean: Callable[[str], str]) -> tuple:
    """Run the sources side by side; returns ``({source: [clean values]}, errors)``."""
    got: dict = {name: {} for name in sources}
    errors: dict = {}

    def one(name, rows):
        try:
            for raw in rows():
                value = clean(raw)
                if value:
                    got[name][value] = True
        except StopScan:
            raise
        except Exception as exc:                # one bad source never stops the others
            errors[name] = (str(exc) if isinstance(exc, SourceError) else f"{type(exc).__name__}: {exc}")[:200]

    with ThreadPoolExecutor(max_workers=max(len(sources), 1), thread_name_prefix="raven-osint") as pool:
        for job in [pool.submit(one, name, rows) for name, rows in sources.items()]:
            job.result()
    return {name: list(values) for name, values in got.items()}, errors


def subdomains(domain: str, *, fetch: Optional[Fetch] = None) -> NameResult:
    """Names under ``domain`` known to the public sources (sorted, validated, unique)."""
    domain, fetch_ = _domain(domain), fetch or globals()["fetch"]

    def host_of(raw: str) -> str:
        if "://" in raw:
            try:
                raw = urlsplit(raw.strip()).hostname or ""
            except ValueError:
                return ""
        return clean_name(raw, domain)

    jobs = {name: (lambda fn=fn: fn(domain, fetch_)) for name, fn in _NAME_SOURCES.items()}
    jobs |= {name: (lambda fn=fn: fn(domain, fetch_)) for name, fn in _URL_SOURCES.items() if name not in jobs}
    got, errors = _run(jobs, host_of)
    return NameResult(sorted({n for names in got.values() for n in names}),
                      {k: len(v) for k, v in got.items()}, errors)


def archived_urls(domain: str, *, subdomains: bool = True, limit: int = 20000,
                  fetch: Optional[Fetch] = None) -> ArchiveResult:
    """Historical URLs of ``domain``: one per endpoint family (path shape + parameter names),
    static files dropped, parameters kept. URLs with parameters come first, so ``limit`` cuts
    the least useful ones. Nothing is sent to the target."""
    domain, fetch_ = _domain(domain), fetch or globals()["fetch"]
    limit = max(1, int(limit))
    got, errors = _run(
        {name: (lambda fn=fn: fn(domain, fetch_, subdomains=subdomains, limit=limit)) for name, fn in _URL_SOURCES.items()},
        lambda raw: clean_url(raw, domain, subdomains=subdomains))
    best: dict = {}
    for values in got.values():
        for url in values:
            try:
                key = family(url).split("://", 1)[1]
            except ValueError:
                continue
            if key not in best or (url.startswith("https:") and best[key].startswith("http:")):
                best[key] = url
    urls = sorted(best.values(), key=lambda u: ("?" not in u, u))[:limit]
    return ArchiveResult(urls, {k: len(v) for k, v in got.items()}, errors)
