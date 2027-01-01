"""Archived URLs of a domain, cut down to a short list worth testing.

Reads public web archives (no traffic to the target), keeps what is in scope, and folds the
thousands of near-identical URLs into one example per page shape: identifiers, dates, languages,
article slugs, tracking parameters and static files are collapsed. Parameters are sorted by the
weakness they are worth reviewing for, and backups, old API versions and credentials left in URLs
are listed. Models: gau, waymore, urless and the gf pattern idea.

What to know
------------
* An archived URL may contain somebody's reset link or session id. Such values are replaced by
  ``redacted`` in everything this tool returns, and those URLs are never requested.
* With ``check_live`` a bounded sample is requested with HEAD (GET when HEAD is refused). URLs whose
  path or parameters suggest an action (logout, delete, confirm ...) are never requested.
* Requests to the target: 0 by default; with ``check_live`` at most 2 x 60 URLs + 1 control per
  host (20 hosts). A host that answers a random path the same way is reported as "unclear".
* Results are leads. Nothing here is a finding.
"""
from __future__ import annotations

import re
import secrets
from collections import Counter, defaultdict
from urllib.parse import parse_qsl, unquote, urlsplit, urlunsplit

from ...analysis import clean, priority
from ...analyzers.param_miner import collect_params, rank_params
from ...scope import canonical_url, hostname
from ..http import Req
from ..model import encode_pairs
from ..osint import archived_urls
from ..session import Param, ToolResult

NAME = "history"
HELP = "archived URLs of a domain, de-duplicated and sorted by what is worth testing"
PARAMS = (
    Param("domain", "in-scope domain to look up in public web archives", required=True),
    Param("subdomains", "include subdomains (only in-scope ones are kept)", kind="bool", default=True),
    Param("check_live", "request a small sample to see what still answers", kind="bool", default=False),
    Param("limit", "maximum archived URLs to read (1-100000)", kind="int", default=20000),
)

MAX_SEEDS = 2000
MAX_LIVE = 60
MAX_LIVE_HOSTS = 20
EXAMPLES = 15
MANY_SIBLINGS = 50          # so many pages in one folder are one kind of page ...
KEPT_SIBLINGS = 10          # ... of which these stay as examples

STATIC = frozenset("css less scss png jpg jpeg gif svg ico webp avif bmp tif tiff woff woff2 ttf eot otf mp3 mp4 "
                   "m4a m4v webm ogg ogv wav avi mov flv swf".split())
# What a leftover file of this type may hold.
EXTENSIONS = {ext: group for group, exts in {
    "backup": "bak backup old orig save swp swo tmp copy",
    "archive": "zip tar gz tgz bz2 7z rar xz jar war ear apk ipa",
    "database": "sql sqlite sqlite3 db mdb dump dmp",
    "config": "env ini conf config cfg cnf yml yaml toml properties htaccess htpasswd pem key p12 pfx",
    "log": "log",
    "document": "pdf doc docx xls xlsx csv ppt pptx",
    "data": "xml json wsdl wadl map txt",
    "server-side": "php php3 php5 phtml asp aspx ashx asmx svc jsp jspx do action cgi pl cfm",
}.items() for ext in exts.split()}
LEFTOVERS = ("backup", "archive", "database", "config", "log")

_TRACKING = re.compile(r"utm_\w+|fbclid|gclid|gclsrc|dclid|msclkid|yclid|igshid|mc_[ce]id|_ga|_gl|_hs\w+|"
                       r"ref_src|ver|cachebuster|_|PHPSESSID|JSESSIONID|ASPSESSIONID\w*|CFID|CFTOKEN", re.I)
_PATH_SESSION = re.compile(r";(?:jsessionid|phpsessid|sid)=[^/;]*", re.I)
_HEX_ID = re.compile(r"[0-9a-f]{12,}")
_API = re.compile(r"/(?:api|rest|rpc|graphql|services?|v\d{1,2})(?:/|$)", re.I)
_LANGS = frozenset("ar bg cs da de el en es et fa fi fr he hi hr hu id it ja ko lt lv ms nb nl no pl pt ro ru "
                   "sk sl sr sv th tr uk vi zh".split())
_LANG = re.compile(r"([a-z]{2})(?:[-_]([a-z]{2}|hans|hant))?", re.I)
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
_DATE = re.compile(r"(?:19|20)\d\d[-_.]?[01]\d[-_.]?[0-3]\d")
_VERSION = re.compile(r"v(\d{1,2})(?:\.\d{1,3})?", re.I)
# Parameters whose *value* selects the page: index.php?page=admin is not index.php?page=home.
_ROUTING = frozenset("page p action act do op cmd module mod controller task option view route method func".split())
_JWT = re.compile(r"(?<![\w-])eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*")
_OPAQUE = re.compile(r"(?=[^/]{0,200}\d)[A-Za-z0-9_-]{20,200}")
_TOKEN_PAGE = re.compile(r"reset|recover|invit|verif|confirm|activat|magic|unsubscrib|token|passwor", re.I)
_EMAIL = re.compile(r"[^@/\s=&]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,6}")
_TRIVIAL = frozenset(("", "true", "false", "null", "undefined", "redacted"))
# Broken links and payloads other people left in the archives.
_JUNK = re.compile(r"[<>\"'`{}|^\\]|\.\./|/\*|\b(?:sleep|concat|alert|extractvalue)\(|\bunion\W{1,5}(?:all\W{1,5})?select\b", re.I)
_ACTION = re.compile(r"log[-_]?(?:out|off)|sign[-_]?(?:out|off)|delet|remov|destroy|unsubscrib|cancel|confirm|activat|"
                     r"approv|revok|reset|purchase|checkout|subscrib|disable|enable|add[-_]?to|vote|send|update|"
                     r"install|clear|flush|restart|shutdown", re.I)


def _extension(path: str) -> str:
    name = path.rsplit("/", 1)[-1]
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def _segment_shape(seg: str, index: int) -> str:
    if not seg:
        return seg
    low = unquote(seg).lower()
    if low.isdigit():
        return "{n}"
    if _UUID.fullmatch(low):
        return "{uuid}"
    m = _LANG.fullmatch(low)
    if index <= 2 and m and m.group(1) in _LANGS:
        return "{lang}"
    if _VERSION.fullmatch(low):
        return low
    if _DATE.search(low):
        low = _DATE.sub("{date}", low)
    if _EMAIL.fullmatch(low):
        return "{email}"
    if _HEX_ID.fullmatch(low) or _OPAQUE.fullmatch(low) and low.count("-") < 3 or _JWT.fullmatch(seg):
        return "{token}"
    stem, dot, ext = low.rpartition(".") if re.search(r"\.[a-z0-9]{1,5}$", low) else (low, "", "")
    if stem.count("-") + stem.count("_") >= 3:      # article titles, product names
        stem = "{slug}"
    return re.sub(r"\d+", "{n}", stem) + dot + ext


def shape(url: str) -> tuple:
    """Key shared by URLs that reach the same page with other values."""
    u = urlsplit(url)
    plain = re.sub(r"/{2,}", "/", _PATH_SESSION.sub("", u.path))
    path = "/".join(_segment_shape(s, i) for i, s in enumerate(plain.split("/")))
    keys = set()
    for name, value in parse_qsl(u.query, keep_blank_values=True):
        if _TRACKING.fullmatch(name):
            continue
        routed = name.lower() in _ROUTING and re.fullmatch(r"[A-Za-z][A-Za-z_./-]{0,24}", value)
        keys.add(f"{name}={value.lower()}" if routed else re.sub(r"\[\d+\]", "[]", name))
    return u.netloc, path.rstrip("/") or "/", tuple(sorted(keys))


def redact_url(url: str, secret_names=frozenset()) -> tuple:
    """(url with credentials, one-time tokens and e-mail addresses replaced, kinds that were replaced)."""
    u = urlsplit(url)
    kinds, pairs, segments = [], [], u.path.split("/")
    for i, seg in enumerate(segments):
        plain = unquote(seg)
        if _JWT.search(plain) or (_OPAQUE.fullmatch(plain) and _TOKEN_PAGE.search("/".join(segments[:i]))):
            segments[i] = "redacted"
            kinds.append("token in path")
        elif _EMAIL.search(plain):
            segments[i] = "redacted"
            kinds.append("e-mail address")
    raw = parse_qsl(u.query, keep_blank_values=True)
    for name, value in raw:
        kind = ""
        if value.lower() in _TRIVIAL:
            pass
        elif name in secret_names and len(value) >= 6 or _JWT.search(value):
            kind = name.lower()[:40]
        elif _EMAIL.search(value):
            kind = "e-mail address"
        if kind:
            kinds.append(kind)
        pairs.append((name, "redacted" if kind else value))
    if not kinds:
        return url, []
    query = encode_pairs(pairs) if pairs != raw else u.query
    return urlunsplit((u.scheme, u.netloc, "/".join(segments), query, "")), kinds


def _quality(url: str) -> tuple:
    """Smaller is the better example of its shape: https, every value filled in, short."""
    values = [v for _, v in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
    return not url.startswith("https:"), sum(not v for v in values), len(url), url


def declutter(urls) -> tuple:
    """(one example URL per shape -> how many it stands for, counts of what was dropped)."""
    best, count, dropped = {}, Counter(), Counter()
    for url in urls:
        u = urlsplit(url)
        if _extension(u.path) in STATIC:
            dropped["static files"] += 1
            continue
        if _extension(u.path) in ("js", "mjs"):
            dropped["scripts (listed apart)"] += 1
            continue
        if _JUNK.search(unquote(unquote(u.path + "?" + u.query))):
            dropped["broken or payload-like"] += 1
            continue
        key = shape(url)
        count[key] += 1
        if key not in best or _quality(url) < _quality(best[key]):
            best[key] = url
    # /user/alice, /user/bob ...: a name in the last place has no shape of its own, only many siblings.
    folders = defaultdict(list)
    for key in best:
        host, path, keys = key
        parent, _, leaf = path.rpartition("/")
        if parent and not keys and "." not in leaf and not _API.search(parent):
            folders[host, parent].append(key)
    for siblings in folders.values():
        if len(siblings) < MANY_SIBLINGS:
            continue
        siblings.sort(key=lambda k: (-priority(best[k])[0], _quality(best[k])))
        keep, rest = siblings[:KEPT_SIBLINGS], siblings[KEPT_SIBLINGS:]
        count[keep[-1]] += sum(count[k] for k in rest)
        for k in rest:
            del best[k]
    dropped["same page, other values"] = sum(count[k] for k in best) - len(best)
    return {best[k]: count[k] for k in best}, dict(dropped)


def old_versions(urls) -> list:
    """API paths seen in several versions, or only in a version older than the host's newest."""
    seen, newest = defaultdict(set), defaultdict(int)
    for url in urls:
        u = urlsplit(url)
        parts = u.path.split("/")
        for i, seg in enumerate(parts):
            m = _VERSION.fullmatch(seg)
            if m:
                prefix = "/".join(parts[:i])
                rest = "/".join(_segment_shape(s, 9) for s in parts[i + 1:])
                n = int(m.group(1))
                seen[(u.netloc, prefix, rest)].add(n)
                newest[(u.netloc, prefix)] = max(newest[(u.netloc, prefix)], n)
                break
    out = []
    for (host, prefix, rest), versions in sorted(seen.items()):
        if min(versions) < newest[(host, prefix)]:
            out.append({"host": host, "path": f"{prefix}/v{{n}}/{rest}", "versions": sorted(versions),
                        "newest_on_host": newest[(host, prefix)]})
    return out


def _live_sample(ranked: list, unsafe: set) -> list:
    """Best URLs first, spread over hosts."""
    by_host = defaultdict(list)
    for url in ranked:
        u = urlsplit(url)
        if url not in unsafe and not _ACTION.search(unquote(u.path + "?" + u.query)):
            by_host[u.netloc].append(url)
    queues = [iter(v) for v in list(by_host.values())[:MAX_LIVE_HOSTS]]
    out = []
    while queues and len(out) < MAX_LIVE:
        for q in list(queues):
            url = next(q, None)
            if url is None:
                queues.remove(q)
            elif len(out) < MAX_LIVE:
                out.append(url)
    return out


def _probe(session, url: str):
    resp = session.send(Req(url, "HEAD"))
    if resp.ok and resp.status in (400, 403, 404, 405, 501):    # some servers answer HEAD differently
        resp = session.send(Req(url))
    return resp


def _answer(resp) -> tuple:
    return resp.status, resp.header("location").split("?")[0], resp.content_type


def check_live(session, urls: list) -> list:
    """``state``: live, moved, denied, gone, unclear (a random path gets the same answer) or no answer."""
    control, out = {}, []
    for url in urls:
        u = urlsplit(url)
        if u.netloc not in control:
            control[u.netloc] = _probe(session, f"{u.scheme}://{u.netloc}/{secrets.token_hex(8)}")
        resp, ctl = _probe(session, url), control[u.netloc]
        if not resp.ok:
            state = "no answer"
        elif resp.status in (404, 410):
            state = "gone"
        elif ctl.ok and _answer(resp) == _answer(ctl):
            state = "unclear"
        elif resp.status in (401, 403):
            state = "denied"
        elif 300 <= resp.status < 400:
            state = "moved"
        else:
            state = "live" if resp.status < 300 else "error"
        out.append({"url": url, "status": resp.status, "state": state, "content_type": resp.content_type})
    return out


def analyze(urls, allows) -> tuple:
    """(everything except the live check, URLs that must not be requested). ``allows`` is the scope test."""
    scoped, dropped = {}, Counter()
    for raw in urls:
        try:
            url = canonical_url(str(raw))
        except (ValueError, UnicodeError):
            dropped["unusable"] += 1
            continue
        if len(url) > 2000:
            dropped["unusable"] += 1
        elif allows(url):
            scoped[url] = None
        else:
            dropped["out of scope"] += 1
    ranked = [r for r in rank_params(collect_params(list(scoped))) if r.param.location == "query"]
    secret_names = frozenset(r.param.name for r in ranked if "secret-in-url" in r.classes)

    leaks, leak_examples, cleaned, unsafe = Counter(), {}, {}, set()
    for url in scoped:
        safe, kinds = redact_url(url, secret_names)
        cleaned[safe] = None
        if kinds:
            unsafe.add(safe)
            leaks.update(set(kinds))
            for kind in kinds:
                leak_examples.setdefault(kind, safe)
    examples, more = declutter(cleaned)
    dropped.update(more)

    score_of = {r.param.name: r.score for r in ranked}
    def score(url):
        names = [n for n, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
        group = EXTENSIONS.get(_extension(urlsplit(url).path), "")
        return max([score_of.get(n, 0) for n in names], default=0) + priority(url)[0] + (40 if group in LEFTOVERS else 0)
    seeds = sorted(examples, key=lambda u: (-score(u), len(u), u))

    classes = defaultdict(lambda: {"params": [], "urls": []})
    by_name = defaultdict(list)
    for url in seeds:
        for name in {n for n, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)}:
            by_name[name].append(url)
    for r in ranked:
        for cls in r.classes:
            entry = classes[cls]
            if len(entry["params"]) < 30:
                entry["params"].append({"name": r.param.name, "seen": r.param.count, "score": r.score})
            for url in by_name[r.param.name][:3]:
                if url not in entry["urls"] and len(entry["urls"]) < EXAMPLES:
                    entry["urls"].append(url)

    files, file_count, scripts = defaultdict(list), Counter(), []
    for url in cleaned:
        ext = _extension(urlsplit(url).path)
        if ext in ("js", "mjs"):
            scripts.append(url)
        group = EXTENSIONS.get(ext)
        if group:
            file_count[group] += 1
            if len(files[group]) < EXAMPLES:
                files[group].append(url)
    return {
        "archived_in_scope": len(scoped), "distinct_pages": len(examples), "dropped": dict(dropped),
        "hosts": dict(Counter(urlsplit(u).netloc for u in scoped).most_common(200)),
        "parameters": dict(classes),
        "files": {g: {"count": file_count[g], "examples": files[g]} for g in sorted(files)},
        "old_api_versions": old_versions(cleaned)[:100],
        "secrets_in_urls": {k: {"count": n, "example": leak_examples[k]} for k, n in leaks.most_common(30)},
        "scripts": scripts[:200],
        "seeds": seeds[:MAX_SEEDS],
    }, unsafe


def run(session, params: dict) -> ToolResult:
    domain, subs = hostname(params["domain"].removeprefix("*.")), params["subdomains"]
    allowed = session.scope.allows_host(domain) or (subs and session.scope.allows_host("x." + domain))
    if not allowed:
        raise ValueError(f"{domain} is outside the scope")
    limit = min(max(params["limit"], 1), 100_000)
    session.log(f"reading web archives for {domain}")
    got = archived_urls(domain, subdomains=subs, limit=limit)
    data, unsafe = analyze(list(got.urls)[:limit], session.client.allows)
    seeds = data["seeds"]
    data = {"domain": domain, "archives": dict(got.sources),
            "archive_errors": {k: clean(v, 200) for k, v in got.errors.items()}, **data}

    lines = [f"{data['archived_in_scope']} archived URLs in scope, {data['distinct_pages']} distinct pages on "
             f"{len(data['hosts'])} hosts"]
    if len(seeds) < data["distinct_pages"]:
        lines.append(f"only the best {len(seeds)} pages are returned")
    lines += [f"archive not read: {name} ({why})" for name, why in data["archive_errors"].items()]
    for cls, entry in sorted(data["parameters"].items(), key=lambda kv: -max(p["score"] for p in kv[1]["params"])):
        lines.append(f"{cls}: " + ", ".join(p["name"] for p in entry["params"][:10]))
    for group in LEFTOVERS:
        if group in data["files"]:
            f = data["files"][group]
            lines.append(f"{f['count']} {group} files, e.g. {f['examples'][0]}")
    for v in data["old_api_versions"][:5]:
        lines.append(f"older API version: {v['host']}{v['path']} seen as v{', v'.join(map(str, v['versions']))} "
                     f"(newest on host v{v['newest_on_host']})")
    for kind, s in data["secrets_in_urls"].items():
        lines.append(f"{s['count']} URLs carry a value for '{kind}' (redacted, never requested)")
    if params["check_live"]:
        data["live"] = live = check_live(session, _live_sample(seeds, unsafe))
        states = Counter(r["state"] for r in live)
        lines.append(f"live check of {len(live)}: " + ", ".join(f"{n} {s}" for s, n in states.most_common()))
        lines.append("not requested: URLs that carried tokens or look like actions (logout, delete, confirm ...)")
    return ToolResult(data=data, lines=lines, urls=list(seeds),
                      hosts=sorted({urlsplit(u).hostname for u in seeds}))
