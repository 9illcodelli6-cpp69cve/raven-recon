"""What recon saw, as facts that select skills (the vocabulary of ``raven.claude.skill_schema``).

``Surface`` keeps the distinct requests found so far and which facts hold for each of them (``has:json``,
``param:redirect_uri``, ``path:/api/v1/orders``) or for a whole origin (``tech:next.js``, ``header:x-cache``).
``select`` returns, per skill, why it applies and to which requests. Reading only: nothing here sends.
"""
from __future__ import annotations

import json
import re
import threading
from fnmatch import fnmatchcase
from typing import Dict, Iterable, List
from urllib.parse import parse_qsl, urlsplit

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


class Surface:
    def __init__(self):
        self._lock = threading.RLock()
        self.requests: Dict[tuple, Req] = {}
        self._facts: Dict[tuple, set] = {}            # request key -> facts
        self._origin: Dict[str, set] = {}             # origin -> facts
        self.given: set = set()                       # true for the whole run (operator input)

    # ── filling ──────────────────────────────────────────────────────────────
    def add(self, req: Req) -> bool:
        """Remember a request worth testing. True when it is new."""
        key = request_key(req)
        with self._lock:
            if key in self.requests or len(self.requests) >= MAX_REQUESTS:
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
