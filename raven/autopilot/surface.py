"""What recon saw, as facts that select skills (the vocabulary of ``raven.claude.skill_schema``).

``Surface`` keeps the distinct requests found so far and which facts hold for each of them (``has:json``,
``param:redirect_uri``, ``path:/api/v1/orders``) or for a whole origin (``tech:next.js``, ``header:x-cache``).
``select`` returns, per skill, why it applies and to which requests. It also keeps what an answer points at: API
descriptions (the address a Swagger UI, Redoc, Scalar or RapiDoc page is set up with, too), the roots of APIs, and
hosts that headers name. Reading only: nothing here sends, and whether a name may be visited is for the scope to say.
"""
from __future__ import annotations

import json
import re
import threading
from collections import Counter
from fnmatch import fnmatchcase
from typing import Dict, Iterable, List
from urllib.parse import parse_qsl, urljoin, urlsplit

from ..active.engine import origin_of, request_key
from ..active.http import Req, Resp, is_credential
from ..claude import skill_schema as schema, skills

MAX_REQUESTS, MAX_FACTS, MAX_BODY = 5000, 2000, 300_000      # facts: per origin
_WORD = re.compile(r"[^a-z0-9_.-]+")


def slug(name: str) -> str:
    """``"Ruby on Rails"`` -> ``"ruby-on-rails"``, as the ``tech:`` conditions are written."""
    return _WORD.sub("-", str(name).lower().strip()).strip("-")[:60]


_PATH_FACTS = tuple((re.compile(rx, re.I), facts) for rx, facts in (
    (r"/(?:log-?in|sign-?in|auth|session|account/login)(?:/|$|\.)", ("has:login",)),
    (r"/(?:sign-?up|register|join)(?:/|$|\.)", ("has:login", "has:email-flow")),
    (r"/(?:forgot|reset|recover|verify|confirm|invite|magic)[\w-]*(?:/|$|\.)", ("has:email-flow",)),
    (r"/(?:oauth2?|authorize|openid|oidc|connect/(?:auth|token))(?:/|$)|openid-configuration", ("has:oauth",)),
    (r"/(?:saml2?|sso|acs)(?:/|$)|\.saml", ("has:saml",)),
    (r"/(?:graphql|gql|graphiql)(?:/|$)", ("has:graphql", "has:api")),
    (r"/(?:api|rest|v\d{1,2}|rpc|json)(?:/|$)", ("has:api",)),
    (r"(?:swagger|openapi|api-docs)[\w.-]*(?:/|$)", ("has:openapi", "has:api")),
    (r"/(?:admin\w*|administrator|manage(?:ment|r)?|backoffice|console|dashboard|staff|internal)(?:/|$|\.)", ("has:admin",)),
    (r"/(?:checkout|cart|basket|payments?|pay|billing|orders?|invoices?|subscriptions?|plans?|pricing)(?:/|$|\.)", ("has:payment",)),
    (r"/(?:webhooks?|hooks?|callbacks?)(?:/|$)", ("has:webhook",)),
    (r"/(?:upload|import|attachments?|files?/new|media/new)(?:/|$|\.)", ("has:upload",)),
    (r"/(?:download|export|attachment|files?)(?:/|$|\.)", ("has:download",)),
    (r"/(?:search|find|query|lookup|autocomplete|suggest)(?:/|$|\.)", ("has:search",)),
    (r"/(?:chat|assistant|copilot|completions?|prompt|ask-?ai|ai)(?:/|$)", ("has:llm",)),
    (r"/mcp(?:/|$)", ("has:mcp",)),
    (r"/(?:ws|wss|websocket|socket\.io|sockjs|cable|signalr)(?:/|$)", ("has:websocket",)),
    (r"\.pdf$|/pdf(?:/|$)|/(?:render|print|screenshot)(?:/|$)", ("has:pdf",)),
    (r"/(?:image|img|thumb|thumbnail|avatar|resize|_next/image|_ipx)(?:/|$)", ("has:image",)),
    (r"\.m?js$", ("has:js",)), (r"\.map$", ("has:sourcemap",)), (r"\.(?:xml|wsdl|asmx|svc)$|/(?:soap|xmlrpc)", ("has:xml",)),
))
_PARAM_FACTS = tuple((re.compile(rx, re.I), fact) for rx, fact in (
    (r"(?:redirect\w*|return\w*|next|continue|goto|dest\w*|callback_?url|r?url|forward|back_?to)", "has:redirect"),
    (r"(?:q|s|query|search|keyword|term|filter)", "has:search"), (r"(?:file|filename|path|doc|document|attachment|download)", "has:download"),
    (r"(?:access_token|id_token|jwt)", "has:jwt"), (r"(?:code_challenge|redirect_uri|client_id|response_type)", "has:oauth"),
    (r"(?:samlrequest|samlresponse|relaystate)", "has:saml"), (r"(?:prompt|messages|model)", "has:llm"),
))
_HEADER_FACTS = {"access-control-allow-origin": "has:cors", "age": "has:cache", "x-cache": "has:cache", "cf-cache-status": "has:cache",
                 "x-cache-hits": "has:cache", "x-served-by": "has:cdn", "cf-ray": "has:cdn", "x-amz-cf-id": "has:cdn",
                 "sourcemap": "has:sourcemap", "x-sourcemap": "has:sourcemap", "set-cookie": "has:cookie"}
_CTYPE_FACTS = (("json", ("has:json", "has:api")), ("xml", ("has:xml",)), ("html", ("has:html",)), ("javascript", ("has:js",)),
                ("application/pdf", ("has:pdf",)), ("image/", ("has:image",)), ("application/grpc", ("has:grpc", "has:api")),
                ("event-stream", ("has:api",)))
_BODY_FACTS = tuple((re.compile(rx, re.I), fact) for rx, fact in (
    (r"<input[^>]{0,300}type=[\"']?password", "has:login"), (r"<input[^>]{0,300}type=[\"']?file", "has:upload"),
    (r"<form[\s>]", "has:form"), (r"<script[\s>]", "has:js"), (r"(?<![\w-])eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.", "has:jwt"),
    (r"new WebSocket\(|wss://", "has:websocket"), (r"sourceMappingURL=", "has:sourcemap"),
    (r"<div id=[\"'](?:root|app|__next|__nuxt)[\"']", "has:spa"), (r"\"openapi\"\s*:\s*\"3|\"swagger\"\s*:\s*\"2", "has:openapi"),
    (r"Traceback \(most recent|Exception in thread|stack trace|at [\w.$]+\([\w]+\.java:\d+\)|Warning: \w+\(\)", "has:error"),
    (r"redirect_uri=|response_type=code", "has:oauth"), (r"SAMLRequest|SAMLResponse", "has:saml"),
    (r"\"jsonrpc\"\s*:\s*\"2\.0\"", "has:mcp"), (r"__schema|graphql", "has:graphql"),
))

# ── what an answer points at ─────────────────────────────────────────────────
MAX_POINTERS, MAX_NAMES = 20, 300
_YAML_SPEC = re.compile(r"(?m)^(?:openapi|swagger)[ \t]*:[ \t]*[\"']?[23]")
_DOCS_PAGE = re.compile(r"SwaggerUIBundle|SwaggerUi\b|swagger-ui|\bRedoc\.init|<redoc\b|<rapi-doc\b|<elements-api\b|@scalar/|id=[\"']api-reference", re.I)
_SPEC_ADDRESS = tuple(re.compile(rx, re.I) for rx in (
    r"<(?:redoc|rapi-doc)\b[^<>]{0,1000}?\sspec-url\s{0,3}=\s{0,3}[\"']([^\"'<>\s]{1,500})",
    r"<(?:script|div)\b[^<>]{0,1000}?\sdata-url\s{0,3}=\s{0,3}[\"']([^\"'<>\s]{1,500})",
    r"<elements-api\b[^<>]{0,1000}?\sapiDescriptionUrl\s{0,3}=\s{0,3}[\"']([^\"'<>\s]{1,500})",
    r"\bRedoc\.init\(\s{0,20}[\"'`]([^\"'`<>\s]{1,500})"))
_SPEC_KEY = re.compile(r"(?<![\w$.])[\"']?(?:url|configUrl)[\"']?\s{0,5}:\s{0,5}[\"'`]([^\"'`<>{}\s]{1,500})[\"'`]")       # SwaggerUIBundle({url: ...})
_INLINE_SPEC = re.compile(r"[\"']?swaggerDoc[\"']?\s{0,5}:\s{0,5}(?=\{)")                                                # swagger-ui-express
_API_ROOT = re.compile(r"(/(?:[\w.~-]+/){0,3}?(?:api|rest|v\d{1,2}(?:\.\d{1,2})?)(?:/v\d{1,2}(?:\.\d{1,2})?)?)(?:/|$)", re.I)
_NAMING = {"content-security-policy": "its Content-Security-Policy", "content-security-policy-report-only": "its Content-Security-Policy",
           "link": "a Link header", "report-to": "a Report-To header", "reporting-endpoints": "a Reporting-Endpoints header",
           "access-control-allow-origin": "a CORS header", "location": "a redirect"}
_NAMED = re.compile(r"(?<![\w.*@-])(?:(https?|wss?)://)?((?:[a-z0-9_-]{1,63}\.){1,8}[a-z][a-z0-9-]{1,62}|localhost)(:\d{1,5})?(?![\w.@-])", re.I)
# Header names an ordinary browser sends with everything; any other one is part of what the request means.
_ORDINARY = frozenset("""accept accept-language accept-encoding user-agent referer origin priority dnt pragma cache-control connection te
content-type content-length host upgrade-insecure-requests if-none-match if-modified-since range x-requested-with""".split())


def own_headers(req: Req) -> frozenset:
    """Names of the headers that say what is asked for (``X-Tenant-Id``), not who asks or with which browser."""
    return frozenset(k.lower() for k, _ in req.headers if k.lower() not in _ORDINARY and not k.lower().startswith("sec-")
                     and not is_credential(k))


def is_description(text: str) -> bool:
    """An OpenAPI or Swagger document, JSON or YAML."""
    head = text[:4000].lstrip("\ufeff \t\r\n")
    if head[:1] == "{":
        return bool(re.search(r"\"(?:openapi|swagger)\"\s{0,5}:\s{0,5}\"[23]", text[:200_000])) and '"paths"' in text
    return bool(_YAML_SPEC.search(head))


class Surface:
    def __init__(self):
        self.descriptions: Dict[str, str] = {}        # address of an API description -> its text when a page carried it
        self.docs: Dict[str, None] = {}               # pages that show one
        self.names: Dict[str, str] = {}               # "host" or "scheme://host:port" that an answer named -> where
        self.over = 0                                 # requests beyond MAX_REQUESTS: never kept, so never tested
        self.richer: set = set()                      # keys whose request was replaced by one that says more
        self._lock = threading.RLock()
        self.requests: Dict[tuple, Req] = {}
        self._facts: Dict[tuple, set] = {}            # request key -> facts
        self._origin: Dict[str, set] = {}             # origin -> facts
        self.given: set = set()                       # true for the whole run (operator input)

    # ── filling ──────────────────────────────────────────────────────────────
    def add(self, req: Req, better: bool = False) -> bool:
        """Remember a request worth testing. True when it is new, or says more than the one that stood for its
        endpoint (a header such as ``X-Tenant-Id``, without which the endpoint only answers 400). ``better``: it is for an
        object that exists, the one before was not."""
        key = request_key(req)
        with self._lock:
            old = self.requests.get(key)
            if old is not None and (better and own_headers(req) >= own_headers(old) or own_headers(req) > own_headers(old)):
                self.requests[key] = req
                self.richer.add(key)
                return True
            if old is not None or len(self.requests) >= MAX_REQUESTS:
                self.over += old is None
                return False
            self.requests[key] = req
            self._facts.setdefault(key, set()).update(self._request_facts(req))
            return True

    def forget(self, url: str) -> None:
        """Take out what is at ``url``'s origin: it gave no usable answer."""
        base = origin_of(url)
        with self._lock:
            for key in [k for k, r in self.requests.items() if origin_of(r.url) == base]:
                del self.requests[key]
                self._facts.pop(key, None)
            self._origin.pop(base, None)

    def origin_fact(self, url: str, *facts: str) -> None:
        with self._lock:
            bag = self._origin.setdefault(origin_of(url), set())
            if len(bag) < MAX_FACTS:
                bag.update(facts)

    @staticmethod
    def _request_facts(req: Req) -> set:
        u = urlsplit(req.url)
        path = (u.path or "/").lower()[:300]
        out = {f"path:{path}"}
        names = [k for k, _ in parse_qsl(u.query, keep_blank_values=True)]
        if names:
            out.add("has:params")
        body, ctype = req.body, req.content_type
        if body and ("json" in ctype or body.lstrip()[:1] in "{["):
            out |= {"has:json", "has:api"}
            try:
                data = json.loads(body[:MAX_BODY])
                names += [str(k) for k in data] if isinstance(data, dict) else []
            except (ValueError, RecursionError):
                pass
        elif body and "xml" in ctype:
            out.add("has:xml")
        elif body:
            out.add("has:form")
            names += [k for k, _ in parse_qsl(body[:MAX_BODY], keep_blank_values=True)]
        if "multipart" in ctype:
            out.add("has:upload")
        for name in names[:200]:
            out.add(f"param:{name.lower()[:60]}")
            out.update(fact for rx, fact in _PARAM_FACTS if rx.fullmatch(name))
        for rx, facts in _PATH_FACTS:
            if rx.search(path):
                out.update(facts)
        return out

    def observe(self, req: Req, resp: Resp) -> None:
        """A client observer, used while recon (not attack probes) is running. It keeps facts only: which requests
        are worth testing is for the crawler to say, it leaves out soft 404s, scripts and duplicates."""
        if not resp.ok:
            return
        self.notice(req, resp)
        origin, here = set(), set()
        for name in list(resp.headers)[:100]:
            origin.add(f"header:{name[:60]}")
            if name in _HEADER_FACTS:
                (origin if name in ("x-served-by", "cf-ray", "x-amz-cf-id") else here).add(_HEADER_FACTS[name])
        ctype = resp.content_type
        if ctype:
            here.add(f"ctype:{ctype[:60]}")
            for word, facts in _CTYPE_FACTS:
                if word in ctype:
                    here.update(facts)
        if resp.status in (401, 403):
            here.add("has:forbidden")
        elif resp.status >= 500:
            here.add("has:error")
        elif 300 <= resp.status < 400:
            here.add("has:redirect")
        body = resp.body[:MAX_BODY]
        here.update(fact for rx, fact in _BODY_FACTS if rx.search(body))
        # A statement about the application as a whole helps its siblings: a login form on / matters for /account.
        origin.update(here & {"has:login", "has:jwt", "has:spa", "has:js", "has:oauth", "has:saml", "has:websocket", "has:cookie",
                              "has:graphql", "has:openapi", "has:sourcemap", "has:api"})
        key = request_key(req)
        with self._lock:
            self.origin_fact(req.url, *origin)
            if key in self._facts or len(self._facts) < 2 * MAX_REQUESTS:
                self._facts.setdefault(key, self._request_facts(req)).update(here)

    def notice(self, req: Req, resp: Resp) -> None:
        """Descriptions and hosts that a recon answer points at."""
        if not resp.ok:
            return
        for name, where in _NAMING.items():
            for scheme, host, port in _NAMED.findall(resp.header(name)[:20_000]):
                scheme = {"ws": "http", "wss": "https"}.get(scheme.lower(), scheme.lower())
                if scheme == "http" and resp.header(name) and name.startswith("content-security"):
                    scheme = "" if not port else scheme          # a policy often still says http for an https host
                self.name(f"{scheme}://{host}{port}/" if scheme else host, f"{where} ({urlsplit(req.url).netloc})")
        body = resp.body
        if not 200 <= resp.status < 300 or not body:
            return
        found: dict = {}
        if is_description(body):
            found[req.url] = ""
        elif len(body) <= MAX_BODY and _DOCS_PAGE.search(body):
            if resp.is_html and len(self.docs) < MAX_POINTERS:
                self.docs[req.url] = None
            inline = _INLINE_SPEC.search(body)
            if inline:
                try:
                    found[req.url] = json.dumps(json.JSONDecoder().raw_decode(body, inline.end())[0])
                except (ValueError, RecursionError):
                    pass
            # Some servers write the settings as a JSON string inside the script.
            text = body.replace("\\u0022", '"').replace('\\"', '"').replace("\\/", "/")
            for rx in (*_SPEC_ADDRESS, *(() if inline else (_SPEC_KEY,))):
                for raw in rx.findall(text)[:MAX_POINTERS]:
                    found.update(dict.fromkeys(self._joined(req.url, raw), ""))
        self.describe(found)

    @staticmethod
    def _joined(base: str, raw: str) -> list:
        try:
            url = urljoin(base, raw.strip())
        except ValueError:
            return []
        return [url.partition("#")[0]] if url.startswith(("http://", "https://")) else []

    def describe(self, found: Dict[str, str]) -> None:
        with self._lock:
            for url, text in found.items():
                if url in self.descriptions or len(self.descriptions) >= MAX_POINTERS:
                    continue
                self.descriptions[url] = text
                self.origin_fact(url, "has:openapi", "has:api")

    def settings(self, url: str, text: str) -> None:
        """The separate settings file of a Swagger UI (``configUrl``): JSON with ``url`` or ``urls``."""
        try:
            doc = json.loads(text[:MAX_BODY])
        except (ValueError, RecursionError):
            return
        rows = [doc, *(doc["urls"][:MAX_POINTERS] if isinstance(doc.get("urls"), list) else ())] if isinstance(doc, dict) else []
        for row in rows:
            if isinstance(row, dict) and isinstance(row.get("url"), str):
                self.describe(dict.fromkeys(self._joined(url, row["url"]), ""))

    def name(self, host: str, where: str) -> None:
        with self._lock:
            if len(self.names) < MAX_NAMES:
                self.names.setdefault(host.lower(), where)

    def api_roots(self, limit: int = 3) -> List[str]:
        """The addresses below which most API requests were seen: ``/api/v2/``, ``/gw/v1/``."""
        seen = Counter()
        with self._lock:
            for req in self.requests.values():
                u = urlsplit(req.url)
                m = _API_ROOT.match(u.path)
                if m and not re.search(r"\.(?:m?js|css|map|png|svg|html?)$", u.path, re.I):
                    seen[f"{u.scheme}://{u.netloc}{m[1]}/"] += 1
        return [root for root, _ in seen.most_common(limit)]

    def technologies(self, rows: Iterable[dict]) -> None:
        """Results of the ``fingerprint`` tool."""
        for row in rows:
            if row.get("ok"):
                names = [slug(t["name"]) for t in row.get("technologies", ())]
                facts = [f"tech:{n}" for n in names] + (["has:waf"] if row.get("waf") else [])
                self.origin_fact(row["final_url"], *facts)

    def identity(self, client, identities) -> None:
        if any(is_credential(k) for k, _ in client.headers) or client.keeper is not None:
            self.given.add("has:session")
            if any("eyJ" in v for _, v in client.headers):
                self.given.add("has:jwt")
        if identities:
            self.given.add("has:two-accounts")

    # ── reading ──────────────────────────────────────────────────────────────
    def facts(self) -> set:
        with self._lock:
            return set(self.given).union(*self._facts.values(), *self._origin.values()) if self._facts or self._origin else set(self.given)

    def origins(self) -> List[str]:
        with self._lock:
            return list(dict.fromkeys([*self._origin, *(origin_of(r.url) for r in self.requests.values())]))

    def origins_with(self, fact: str) -> List[str]:
        with self._lock:
            return [o for o in self.origins() if fact in self._origin.get(o, ())
                    or any(fact in self._facts.get(k, ()) for k, r in self.requests.items() if origin_of(r.url) == o)]

    def requests_with(self, fact: str) -> List[Req]:
        with self._lock:
            return [r for k, r in self.requests.items() if fact in self._facts.get(k, ())]

    def select(self) -> List[dict]:
        """Library skills that apply now: the skill's row plus ``because`` and ``keys`` (the requests it is about)."""
        rows = [r for r in skills.index() if r["pack"] != "core" and r["when"] and r["mode"] in ("auto", "guided")]
        everything, hits = sorted(self.facts()), {}

        def having(term: str) -> list:
            """The facts that make ``term`` true: looked up once, not for each of thousands of requests."""
            if term not in hits:
                hits[term] = [f for f in everything if f == term or any(c in term for c in "*?[") and fnmatchcase(f, term)]
            return hits[term]
        out = []
        with self._lock:
            origins = {key: origin_of(r.url) for key, r in self.requests.items()}
            for row in rows:
                try:
                    groups = [g for g in schema.parse_when(row["when"]) if all(t == "always" or having(t) for t in g)]
                except ValueError:
                    continue
                if not groups:
                    continue
                why = [t if t == "always" else having(t)[0] for t in groups[0]]
                wanted = [[set(having(t)) for t in g if t != "always"] for g in groups]
                keys = []
                for key, req in self.requests.items():
                    bags = (self._facts.get(key, ()), self._origin.get(origins[key], ()), self.given)
                    if any(all(any(not facts.isdisjoint(b) for b in bags) for facts in g) for g in wanted):
                        keys.append(key)
                if keys or "always" in why:
                    out.append({**row, "because": why, "keys": keys or list(self.requests)})
        return out
