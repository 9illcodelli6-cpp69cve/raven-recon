"""What runs on each host: technology, WAF, favicon and error page, and what to test next.

For every URL it reads the page, one page that cannot exist, the favicon and security.txt, runs
RAVEN's technology and WAF detectors on them, groups hosts that look like the same application,
and maps what it found to the RAVEN checks, tools and template tags worth running. Models: httpx,
Wappalyzer, favirecon and wafw00f (without its attack strings: only normal requests are sent).

What to know
------------
* ``favicon.mmh3`` is the number Shodan calls ``http.favicon.hash``. It needs the exact bytes of the
  icon. The HTTP client hands bodies over as decoded text, which is exact for SVG and inline
  (``data:``) icons; for a binary icon the field is empty unless the response carries ``raw``
  bytes. Grouping works either way.
* No WAF recognised does not mean that there is none.
* Requests: per URL 1 page plus at most 3 in-scope redirects (and one http:// retry for a bare host
  name); once per origin 1 error page, 1 favicon and 1 security.txt.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import secrets
from collections import defaultdict
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import unquote_to_bytes, urljoin, urlsplit

from ...analysis import clean, inspect_body
from ...analyzers.security_txt import CapturedResource, analyze_security_txt
from ...analyzers.tech_fingerprint import fingerprint, implied
from ...analyzers.waf_detect import classify_block, detect_waf
from ...scope import canonical_url
from .. import registry
from ..compare import normalise
from ..http import Req, Resp
from ..session import Param, ToolResult

NAME = "fingerprint"
HELP = "technology, WAF, favicon hash and error page of hosts, with the next tests to run"
PARAMS = (Param("urls", "URLs or host names to look at (up to 500)", kind="list", required=True),)

MAX_URLS = 500

# ── favicon hash ─────────────────────────────────────────────────────────────


def murmur3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86 32-bit (public domain algorithm by Austin Appleby), unsigned."""
    mask = 0xFFFFFFFF

    def mix(k):
        k = k * 0xCC9E2D51 & mask
        return ((k << 15 | k >> 17) & mask) * 0x1B873593 & mask
    h, whole = seed & mask, len(data) & ~3
    for i in range(0, whole, 4):
        h ^= mix(int.from_bytes(data[i:i + 4], "little"))
        h = ((h << 13 | h >> 19) & mask) * 5 + 0xE6546B64 & mask
    if whole < len(data):
        h ^= mix(int.from_bytes(data[whole:], "little"))
    h ^= len(data)
    h = (h ^ h >> 16) * 0x85EBCA6B & mask
    h = (h ^ h >> 13) * 0xC2B2AE35 & mask
    return h ^ h >> 16


def favicon_hash(icon: bytes) -> int:
    """Shodan's favicon number: signed murmur3 of the icon's base64 text, line breaks included."""
    h = murmur3_32(base64.encodebytes(icon))
    return h - (1 << 32) if h >> 31 else h


class _Icons(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.base, self.found = "", []

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag == "base" and not self.base:
            self.base = a.get("href", "")
        elif tag == "link" and "icon" in a.get("rel", "").lower().split() and a.get("href"):
            self.found.append(a["href"].strip())


def _icon_url(resp: Resp, page_url: str) -> str:
    parser = _Icons()
    if resp.is_html:
        try:
            parser.feed(resp.body[:300_000])
        except Exception:       # malformed markup: use what was read
            pass
    href = parser.found[0] if parser.found else "/favicon.ico"
    return href if href[:5].lower() == "data:" else urljoin(urljoin(page_url, parser.base), href)


def _data_icon(uri: str) -> bytes:
    head, _, payload = uri.partition(",")
    raw = unquote_to_bytes(payload)
    if not head.lower().endswith(";base64"):
        return raw
    try:
        return base64.b64decode(raw + b"=" * (-len(raw) % 4))
    except binascii.Error:
        return b""


def favicon(session, resp: Resp, page_url: str) -> dict:
    """``{}`` without an icon, else its address, Shodan number (None when unknown) and a group key."""
    where = _icon_url(resp, page_url)
    if where[:5].lower() == "data:":
        icon, exact, shown = _data_icon(where), True, "inline"
    else:
        try:
            shown = canonical_url(where.split("#", 1)[0])
        except (ValueError, UnicodeError):
            return {}
        if not session.client.allows(shown):
            return {"url": shown, "mmh3": None, "group": "", "note": "on an out-of-scope host, not fetched"}
        got = session.send(Req(shown))
        if not got.ok or got.status != 200 or got.is_html or not got.body:
            return {}
        raw = getattr(got, "raw", b"")
        icon = raw or got.body.encode("utf-8", "surrogatepass")
        exact = bool(raw) or "\ufffd" not in got.body       # U+FFFD: bytes were lost in decoding
    if not icon:
        return {}
    out = {"url": shown, "mmh3": favicon_hash(icon) if exact else None, "group": hashlib.sha256(icon).hexdigest()[:16]}
    if not exact:
        out["note"] = "binary icon: exact bytes not available, group key only"
    return out


# ── what to do with it ───────────────────────────────────────────────────────
# (technologies, why, checks or check tags, tools, template tags)

HINTS = (
    (("WordPress", "WooCommerce"),
     "look at plugins, themes and /wp-json/ routes",
     ("exposure", "access-control"), ("discover", "apitest"), ("wordpress", "wp-plugin")),
    (("Drupal", "Joomla", "TYPO3", "Magento", "PrestaShop", "Moodle", "Bitrix", "MediaWiki"),
     "check the version and installed modules against advisories",
     ("exposure",), ("discover",), ("cms",)),
    (("Adobe Experience Manager", "Sitecore", "Umbraco", "DNN", "Microsoft SharePoint", "Liferay"),
     "check exposed author, console and service paths",
     ("exposure", "access.bypass_403"), ("discover",), ("cms",)),
    (("PHP",),
     "file inclusion, left-over files and debug pages",
     ("lfi", "file", "exposure", "sqli"), ("params",), ("php",)),
    (("Laravel", "Laravel Ignition", "Symfony", "Symfony Profiler", "Whoops", "Yii", "CodeIgniter"),
     "debug mode, .env and profiler",
     ("exposure",), ("discover",), ("debug", "config")),
    (("Spring Boot", "Spring Boot Actuator"),
     "actuator endpoints and expression injection",
     ("exposure", "ssti", "access.bypass_403"), ("discover",), ("springboot", "actuator")),
    (("Java", "Apache Tomcat", "JavaServer Faces", "Oracle WebLogic", "WildFly", "Jetty"),
     "path normalisation between proxy and application, consoles, XML input",
     ("access.bypass_403", "lfi.normalisation", "xxe"), ("discover",), ("java", "tomcat")),
    (("ASP.NET", "ASP.NET MVC", "Microsoft IIS", "Telerik UI for ASP.NET AJAX"),
     "trace and error pages, backup files, XML input",
     ("exposure", "xxe", "sqli"), ("discover",), ("iis", "aspnet")),
    (("Node.js", "Express"),
     "operator injection and prototype pollution in JSON input",
     ("nosqli", "sspp.json"), ("params", "apitest"), ("nodejs",)),
    (("Next.js", "Nuxt", "Remix", "SvelteKit"),
     "chunks and routes the page does not load, data endpoints, cache behaviour",
     ("cache", "sspp.json"), ("jsrecon",), ("nextjs",)),
    (("React", "Vue.js", "Angular", "Svelte", "Webpack", "Vite"),
     "endpoints and routes in the JavaScript",
     ("xss.dom_params",), ("jsrecon",), ()),
    (("AngularJS",),
     "client-side template injection; the framework is end of life",
     ("csti", "xss"), ("jsrecon",), ()),
    (("Django", "Flask", "Ruby on Rails", "Werkzeug debugger", "Django debug page", "Rails error page", "FastAPI"),
     "debug pages, template injection, API schema",
     ("ssti", "exposure"), ("params", "apitest"), ("debug",)),
    (("GraphQL", "GraphiQL", "GraphQL Playground", "Apollo Server", "Hasura"),
     "introspection, suggestions and per-field authorization",
     (), ("graphql",), ("graphql",)),
    (("Swagger UI", "OpenAPI document", "Redoc", "WSDL service description"),
     "import the API description and test every operation",
     ("access-control",), ("apitest",), ("swagger",)),
    (("Keycloak", "Okta", "Auth0", "Microsoft Entra ID", "Amazon Cognito", "IdentityServer", "NextAuth.js",
      "Shibboleth"),
     "redirect handling and token validation",
     ("redirect", "jwt"), (), ("oauth",)),
    (("Socket.IO",),
     "cross-origin WebSocket handshakes",
     ("websocket",), (), ()),
    (("Varnish", "Cloudflare", "Fastly", "Akamai", "Amazon CloudFront", "Azure Front Door"),
     "cache key and cache rule mistakes",
     ("cache",), (), ()),
    (("nginx", "HAProxy", "Envoy", "Apache Traffic Server", "Kong", "Apache APISIX"),
     "proxy path rules and host handling",
     ("access.bypass_403", "host", "lfi.normalisation"), (), ("proxy",)),
    (("Amazon S3", "Azure Blob Storage", "Google Cloud Storage", "Firebase", "Supabase"),
     "storage and database access rules",
     (), ("jsrecon",), ("cloud", "bucket")),
    (("phpMyAdmin", "Adminer", "Kibana", "Elasticsearch", "Grafana", "Jenkins", "GitLab", "Jira", "Confluence",
      "Prometheus", "Kubernetes API", "Argo CD", "Apache Airflow", "Jupyter", "RabbitMQ Management", "MinIO",
      "phpinfo"),
     "exposed service: check version and anonymous access, no logins",
     ("exposure",), (), ("panel", "unauth")),
)


def next_steps(names) -> list:
    """Hints for the technologies in ``names``. Only checks and tools that exist are named."""
    checks, tools = registry.load(), registry.tools()
    tags = {t for c in checks.values() for t in c.info.tags}
    out = []
    for techs, why, wanted, use, templates in HINTS:
        seen = [t for t in techs if t in names]
        if seen:
            out.append({"because": seen, "do": why,
                        "checks": [w for w in wanted if w in checks],
                        "check_tags": [w for w in wanted if w in tags],
                        "tools": [t for t in use if t in tools],
                        "template_tags": list(templates)})
    return out


# ── one host ─────────────────────────────────────────────────────────────────

def _digest(text: str, remove=()) -> str:
    body = normalise(text, remove).strip()
    return hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()[:16] if len(body) >= 32 else ""


def _title(resp: Resp, url: str) -> str:
    return inspect_body(resp.body[:300_000].encode("utf-8", "replace"), resp.headers, url)["title"] if resp.is_html else ""


def _merge(*groups) -> list:
    """Technologies of several responses, the strongest observation of each, with what they imply."""
    best = {}
    for tech in (t for g in groups for t in g):
        old = best.get(tech.name)
        if old is None or (tech.version is not None, tech.confidence) > (old.version is not None, old.confidence):
            best[tech.name] = tech
    return implied(best.values())


def security_txt(session, origin: str) -> dict:
    resp = session.send(Req(origin + "/.well-known/security.txt"))
    fields = re.findall(r"^([A-Za-z-]{3,30}):[ \t]*(\S[^\r\n]{0,300})", resp.body[:20_000], re.M) if resp.status == 200 else []
    if resp.is_html or not any(k.lower() == "contact" for k, _ in fields):
        return {}
    found = defaultdict(list)
    for name, value in fields:
        if name.lower() in ("contact", "policy", "expires", "canonical", "hiring", "acknowledgments", "preferred-languages"):
            found[name.lower()].append(clean(value, 300))
    notes = analyze_security_txt(CapturedResource(url=origin, body=resp.body[:20_000], content_type=resp.content_type,
                                                  as_of=datetime.now(timezone.utc)))
    return {**found, "notes": [s.title for s in notes if s.severity != "info"]}


def _fetch(session, url: str) -> tuple:
    chain = []
    while True:
        resp = session.send(Req(url, headers={"Accept": "text/html,*/*;q=0.8"}))
        where = resp.header("location")
        if not (resp.ok and 300 <= resp.status < 400 and where):
            return url, resp, chain
        try:
            target = canonical_url(urljoin(url, where))
        except (ValueError, UnicodeError):
            return url, resp, chain
        chain.append({"status": resp.status, "to": target})
        if len(chain) > 3 or not session.client.allows(target):
            return url, resp, chain
        url = target


def _origin_facts(session, page_url: str, resp: Resp) -> dict:
    u = urlsplit(page_url)
    origin = f"{u.scheme}://{u.netloc}"
    token = secrets.token_hex(8)
    error = session.send(Req(f"{origin}/{token}"))
    return {"error": error, "error_url": f"{origin}/{token}", "token": token,
            "favicon": favicon(session, resp, page_url), "security_txt": security_txt(session, origin)}


def look(session, url: str, cache: dict) -> dict:
    """Everything about one URL. ``cache`` keeps the per-origin requests to one set."""
    final, resp, chain = _fetch(session, url)
    if not resp.ok:
        return {"url": url, "ok": False, "error": resp.error}
    origin = "/".join(final.split("/")[:3])
    if origin not in cache:
        cache[origin] = _origin_facts(session, final, resp)
    facts = cache[origin]
    error = facts["error"]
    tech = _merge(fingerprint(resp.headers, resp.body, url=final),
                  fingerprint(error.headers, error.body, url=origin) if error.ok else ())
    waf = {}
    for r in (resp, error):
        for m in detect_waf(r.status, r.headers, r.body) if r.ok else ():
            if m.label not in waf or m.confidence > waf[m.label]["confidence"]:
                waf[m.label] = m.to_dict()
    verdict = classify_block(resp.status, resp.headers, resp.body)
    order = list(resp.headers)[:60]
    return {
        "url": url, "ok": True, "final_url": final, "origin": origin, "redirects": chain, "status": resp.status,
        "title": _title(resp, final), "server": clean(resp.header("server"), 120), "content_type": resp.content_type,
        "bytes": len(resp.body), "technologies": [t.to_dict() for t in tech], "waf": list(waf.values()),
        "blocked": {"verdict": verdict.verdict, "reason": verdict.reason} if verdict.is_blocking else None,
        "favicon": facts["favicon"], "security_txt": facts["security_txt"], "header_order": order,
        "error_page": {"status": error.status, "title": _title(error, facts["error_url"]),
                       "hash": _digest(error.body, [facts["token"]])} if error.ok else {},
        "body_hash": _digest(resp.body, [urlsplit(final).netloc]),
        "header_order_hash": hashlib.sha256("\n".join(order).encode()).hexdigest()[:16],
        "next_steps": next_steps({t.name for t in tech}),
    }


def groups(hosts: list) -> dict:
    """Origins that share a favicon, page, or error page, when there is more than one."""
    out = {}
    for name, key in (("favicon", lambda h: h["favicon"].get("group")), ("body", lambda h: h["body_hash"]),
                      ("error_page", lambda h: h["error_page"].get("hash"))):
        by = defaultdict(list)
        for h in hosts:
            if key(h) and h["origin"] not in by[key(h)]:
                by[key(h)].append(h["origin"])
        out[name] = [{"hash": k, "origins": v} for k, v in sorted(by.items(), key=lambda kv: -len(kv[1])) if len(v) > 1]
    return out


def run(session, params: dict) -> ToolResult:
    rows, skipped, cache = [], [], {}
    for item in list(dict.fromkeys(params["urls"]))[:MAX_URLS]:
        row = None
        for candidate in ([item] if "://" in item else ["https://" + item, "http://" + item]):
            try:
                url = canonical_url(candidate)
            except (ValueError, UnicodeError):
                continue
            if not session.client.allows(url):
                continue
            row = look(session, url, cache)
            if row["ok"]:
                break
        if row is None:
            skipped.append(clean(item, 200))
        else:
            rows.append(row)
            session.log(f"{row['url']}: " + (str(row["status"]) if row["ok"] else row["error"]))
    live = [r for r in rows if r["ok"]]
    shared = groups(live)
    lines = []
    for r in rows:
        if not r["ok"]:
            lines.append(f"{r['url']}: no answer ({r['error']})")
            continue
        tech = ", ".join(t["name"] + (f" {t['version']}" if t["version"] else "") for t in r["technologies"][:12])
        lines.append(f"{r['final_url']} [{r['status']}] {r['title']}".rstrip() + (f" | {tech}" if tech else ""))
        if r["waf"]:
            lines.append("  in front: " + ", ".join(f"{w['vendor']} {w['product']} ({w['kind']})" for w in r["waf"][:4]))
        if r["blocked"]:
            lines.append(f"  this answer is not the application: {r['blocked']['reason']}")
        if r["favicon"].get("mmh3") is not None:
            lines.append(f"  favicon http.favicon.hash:{r['favicon']['mmh3']}")
        for hint in r["next_steps"][:6]:
            run_ = ", ".join(["check " + c for c in hint["checks"]] + ["tag " + t for t in hint["check_tags"]]
                             + ["tool " + t for t in hint["tools"]] + ["templates " + t for t in hint["template_tags"]])
            lines.append(f"  next ({', '.join(hint['because'][:3])}): {hint['do']}" + (f" -> {run_}" if run_ else ""))
    for kind, found in shared.items():
        lines += [f"same {kind.replace('_', ' ')}: " + ", ".join(g["origins"][:10]) for g in found[:5]]
    if skipped:
        lines.append(f"out of scope or unreadable, not contacted: {', '.join(skipped[:10])}")
    return ToolResult(data={"results": rows, "groups": shared, "skipped": skipped}, lines=lines,
                      urls=list(dict.fromkeys(r["final_url"] for r in live)),
                      hosts=sorted({urlsplit(r["final_url"]).hostname for r in live}))
