"""Chain suggestions: every rule must fire on its evidence and stay silent when a piece, a relation or the scope is missing."""
from __future__ import annotations

import json
import random
import re
import time

import pytest

from raven.active.engine import ScanOptions, Scanner
from raven.active.graph import MAX_FACTS, Graph, facts, mermaid, mermaid_text, parse, shown_url, site_of, split
from raven.active.model import Finding
from raven.active.session import coerce_params
from raven.active.tools import chains as tool
from raven.active.tools.chains import RULES, evaluate, suggest, to_markdown
from raven.analyzers.pipeline import Exchange, analyze_exchange
from raven.scope import Scope

from .lab import Lab

APP = "https://app.example.com"
UUID = "8c9d1f0e-4b1a-4c0a-9f6a-3a1a8d8b8b11"


# ── builders: one piece of evidence each ─────────────────────────────────────

def F(check, url=APP + "/p", severity="medium", confidence="confirmed", **kw):
    return {"check_id": check, "title": kw.pop("title", check), "severity": severity, "confidence": confidence, "url": url,
            "method": kw.pop("method", "GET"), "param": kw.pop("param", ""), "point": kw.pop("point", ""), "evidence": "",
            "cwe": kw.pop("cwe", ""), "detail": kw}


def S(kind, url=APP + "/p", severity="low", confidence=0.85, location="", title="", **detail):
    return {"analyzer": kind.partition(".")[0], "kind": kind, "title": title or kind, "severity": severity, "confidence": confidence,
            "evidence": "", "location": location, "detail": detail, "url": url, "count": 1}


def T(name, url=APP + "/"):
    return S("tech.detected", url, "info", 0.9, f"x:{name}", name=name)


def U(*urls):
    return {"urls": list(urls)}


def form(page, action, *fields, method="POST"):
    return {"forms": [{"page": page, "action": action, "method": method,
                       "fields": [dict(zip(("name", "type"), f.split(":"))) for f in fields]}]}


def chains_of(pieces, scope=None):
    found = [p for p in pieces if "check_id" in p]
    signals = [p for p in pieces if "kind" in p and "check_id" not in p]
    return suggest(found, signals, [p for p in pieces if "kind" not in p and "check_id" not in p], scope=scope)


def rules_of(pieces, scope=None):
    return {c.rule for c in chains_of(pieces, scope)}


XSS = F("xss.reflected", APP + "/search?q=1", "high", param="q", point="query")
REDIRECT = F("redirect.open", APP + "/go?next=/", param="next", point="query", mechanism="Location header", variant="absolute URL")
OLD = "https://old.example.com/"
TAKEOVER = F("takeover.unclaimed_service", OLD, "high")
LOOSE = F("oauth.redirect_uri", "https://login.example.net/authorize", "low", param="redirect_uri", variant="any path on the registered host",
          registered=APP + "/cb", also_accepted=[])
AUTHORIZE = U("https://login.example.net/authorize?client_id=abc&response_type=code&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb")


def cookie(kind, host=APP, name="sid", **kw):
    return S("cookies." + kind, host + "/account", "low", 0.7, f"set-cookie[0]:{name}", cookie=name, **{"class": "session", **kw})


PARENT = cookie("domain-broad", domain="example.com")
READABLE = cookie("httponly-missing")
CROSS = cookie("samesite-none")
CACHE = S("waf.layer.cdn", APP + "/")
HOST = F("host.reflection", APP + "/", param="X-Forwarded-Host", point="header")
STORE = S("dom.sink.storage-sensitive-write", APP + "/app.js", confidence=0.45, matched="token")
SECRET = S("api_schema.sensitive-field.credentials", APP + "/api/me", "medium", 0.6, path="$.api_key", term="api_key")
ROLE = S("api_schema.sensitive-field.internal", APP + "/api/me", "low", 0.6, path="$.role", term="role")
BLOCKED = F("xss.reflected", APP + "/find?q=1", "medium", param="q", point="query", csp="script-src blocks inline script")
LFI = F("lfi.read", APP + "/file?name=a", "high", param="name", point="query")
UPLOAD = F("upload.active_content", APP + "/upload", method="POST", stored_url=APP + "/files/a.html", same_origin=True)
SELF = F("stored.xss", APP + "/profile", "medium", param="form:bio", point="stored", audience="writer only")
MSG_FLOW = S("dom.flow.inner-html", APP + "/app.js", "medium", 0.6, source_kind="message.data", category="html-injection")
MSG_OPEN = S("dom.sink.message-listener-no-origin-check", APP + "/app.js", confidence=0.5)
FRAME = S("security_headers.framing.missing", APP + "/account/close")
CLOSE = form(APP + "/account/close", "/account/delete", "csrf:hidden", "go:submit")
GQL = APP + "/graphql"
ACCOUNT = form(APP + "/settings", "/account/email", "email:email", "csrf:hidden")
OPEN_ACCOUNT = S("html_forms.csrf-token-missing", APP + "/settings", "medium", 0.5, "form[0]", method="POST", action=APP + "/account/email",
                 fields=["email"])
SIBLING_XSS = F("xss.reflected", "https://blog.example.com/?s=1", "high", param="s", point="query")


def but(piece, **kw):
    """The same piece with top-level fields or details changed."""
    out = {**piece, "detail": dict(piece.get("detail", {}))}
    for k, v in kw.items():
        (out if k in piece else out["detail"])[k] = v
    return out


def cors(*origins, creds=True):
    return S("cors.same-site-origin-allowed", "https://api.example.com/me", request_origins=list(origins), allow_credentials=creds)


SECRET_JS = F("js.secret", APP + "/app.js", "high", "firm", param="ab12", rule="generic-api-key")
JS_CALL = S("js_endpoints.endpoint", APP + "/app.js", "info", resolved_url=APP + "/api/v1/orders/{param}", method="GET")

# rule -> (pieces that form it, [evidence that looks alike and must not form it])
CASES = {
    "oauth.redirect-path": ([LOOSE, REDIRECT], [
        [but(LOOSE, variant="plain http"), REDIRECT],                                             # paths are compared
        [but(LOOSE, variant="anything below the registered path", severity="info"), REDIRECT],    # /go is not below /cb
        [LOOSE, but(REDIRECT, mechanism="script")],                                               # the fragment is lost
        [LOOSE, but(REDIRECT, method="POST", point="form")],
        [but(LOOSE, registered="https://other.example.com/cb"), REDIRECT]]),
    "oauth.redirect-untested": ([AUTHORIZE, REDIRECT], [
        [AUTHORIZE, but(LOOSE, variant="plain http"), REDIRECT],                                  # tested: only the scheme is loose
        [U("https://login.example.net/authorize?client_id=abc"), REDIRECT],
        [AUTHORIZE, but(REDIRECT, variant="javascript: URL")]]),
    "oauth.redirect-host-takeover": ([U("https://login.example.net/authorize?client_id=a&redirect_uri=https%3A%2F%2Fold.example.com%2Fcb"), TAKEOVER],
                                     [[AUTHORIZE, TAKEOVER]]),
    "oauth.redirect-subdomain": ([but(LOOSE, url="https://login.example.net/v2/authorize", variant="any subdomain", severity="medium"), F("takeover.dangling_cname", "https://x.app.example.com/")], [
        [LOOSE, F("takeover.dangling_cname", "https://x.app.example.com/")],
        [but(LOOSE, variant="any subdomain"), TAKEOVER]]),                                        # a sibling, not a subdomain
    "cors.sibling-control": ([cors("https://blog.example.com"), SIBLING_XSS], [
        [cors("https://www.example.com"), SIBLING_XSS],                                           # another host is trusted
        [cors("https://blog.example.com", creds=False), SIBLING_XSS],
        [cors("http://blog.example.com"), SIBLING_XSS],                                           # another scheme
        [cors("https://blog.example.com"), but(SIBLING_XSS, point="header")]]),
    "cors.secret-response": ([F("cors.misconfig", APP + "/api/me", "high", bypass="null-origin"), SECRET], [
        [F("cors.misconfig", APP + "/api/news", "high", bypass="null-origin"), SECRET],
        [F("cors.misconfig", APP + "/api/me", "low", bypass="arbitrary-origin"), SECRET],         # header token: browsers do not attach it
        [F("cors.misconfig", APP + "/api/me", "medium", bypass="http-downgrade"), SECRET]]),
    "cookie.parent-takeover": ([PARENT, TAKEOVER], [
        [but(PARENT, domain="app.example.com"), TAKEOVER],
        [but(PARENT, **{"class": "other"}), TAKEOVER],
        [READABLE, TAKEOVER]]),                                                                   # a host-only cookie
    "cookie.parent-script": ([PARENT, READABLE, SIBLING_XSS], [
        [PARENT, but(READABLE, cookie="theme"), SIBLING_XSS],
        [PARENT, READABLE, but(SIBLING_XSS, csp="blocked")]]),
    "cookie.fixation-script": ([but(XSS, point="cookie", param="lang"), F("crlf.header", "https://www.example.com/r?u=1", param="u", point="query")], [
        [but(XSS, point="header"), F("crlf.header", "https://www.example.com/r?u=1")]]),
    "script.host-takeover": ([{"js_files": [OLD + "w.js"]}, TAKEOVER], [[{"js_files": [APP + "/w.js"]}, TAKEOVER], [U(OLD + "w.html"), TAKEOVER]]),
    "cache.stored-xss": ([F("cache.unkeyed_param", APP + "/search", param="q", point="query"), XSS], [
        [F("cache.unkeyed_param", APP + "/search", param="utm_source", point="query"), XSS],      # q itself is in the key
        [F("cache.unkeyed_param", APP + "/home", param="q", point="query"), XSS]]),
    "cache.header-xss": ([but(XSS, point="header", param="User-Agent"), CACHE], [
        [XSS, CACHE], [but(XSS, point="header"), S("waf.layer.waf", APP + "/")],
        [but(XSS, point="header"), S("cache.deception-candidate", APP + "/x", observed={"cache_state": "miss"})]]),
    "cache.crlf": ([F("crlf.path", APP + "/%0d%0a"), T("Varnish")], [[F("crlf.path", APP + "/"), T("nginx")]]),
    "cache.host-links": ([HOST, S("cache.deception-candidate", APP + "/x", observed={"cache_state": "hit"})], [[HOST, T("nginx")]]),
    "cache.deception-secret": ([F("cache.deception", APP + "/api/me", "high"), SECRET], [[F("cache.deception", APP + "/news", "high"), SECRET]]),
    "reset.host-header": ([HOST, U(APP + "/forgot-password")], [[HOST, U(APP + "/reset-filters")], [HOST, U(APP + "/js/password-reset.css")]]),
    "smuggling.script": ([F("smuggling.timing", APP + "/", "high", "firm"), XSS], [[F("smuggling.timing", APP + "/"), SELF]]),
    "xss.self-login": ([SELF, F("oauth.missing_state_pkce", APP + "/login", "low")], [
        [XSS, F("oauth.missing_state_pkce", APP + "/login", "low")],
        [SELF, S("html_forms.csrf-token-missing", APP + "/contact", method="POST", action=APP + "/contact", fields=["email"])]]),
    "xss.session-cookie": ([XSS, READABLE], [
        [XSS, but(READABLE, **{"class": "other"})], [BLOCKED, READABLE], [SELF, READABLE], [SIBLING_XSS, READABLE],
        [but(XSS, severity="info"), READABLE]]),
    "xss.stored-token": ([XSS, STORE], [[SIBLING_XSS, STORE], [but(XSS, point="cookie"), STORE]]),
    "xss.account-change": ([XSS, ACCOUNT], [
        [XSS, form(APP + "/settings", "/account/email", "email:email", "current_password:password")],
        [XSS, form(APP + "/", "/account/register", "email:email")], [XSS, form(APP + "/", "/newsletter", "email:email")],
        [XSS, form(APP + "/settings", "/account/email", "email:email", method="GET")]]),
    "xss.httponly-echo": ([XSS, F("exposure.files", APP + "/phpinfo.php", "low", family="phpinfo")],
                          [[XSS, F("exposure.files", APP + "/metrics", "low", family="metrics")]]),
    "xss.csp-gap": ([BLOCKED, S("csp.wildcard-source", APP + "/find", location="content-security-policy[0]:script-src")], [
        [BLOCKED, S("csp.wildcard-source", APP + "/find", location="content-security-policy[0]:img-src")],
        [BLOCKED, S("csp.missing-base-uri", APP + "/find", script_policy_uses_nonce_or_strict_dynamic=False)],
        [XSS, S("csp.wildcard-source", APP + "/find", location="content-security-policy[0]:script-src")]]),
    "postmessage.token": ([MSG_FLOW, MSG_OPEN, STORE], [
        [but(MSG_FLOW, source_kind="location.hash"), MSG_OPEN, STORE],
        [MSG_FLOW, but(MSG_OPEN, url=APP + "/other.js"), STORE]]),
    "pollution.client-gadget": ([S("dom.flow.deep-merge-call", APP + "/app.js", "medium", 0.6, category="prototype-pollution"), T("jQuery")], [
        [S("dom.flow.deep-merge-call", APP + "/app.js", category="prototype-pollution"), T("Bootstrap")]]),
    "framing.one-click": ([FRAME, CLOSE], [
        [FRAME, form(APP + "/account/close", "/account/delete", "reason:text", "go:submit")],
        [FRAME, form(APP + "/account/close", "/search", "go:submit")],
        [but(FRAME, url=APP + "/"), CLOSE]]),
    "csrf.account-change": ([OPEN_ACCOUNT, CROSS], [
        [OPEN_ACCOUNT, cookie("samesite-missing")], [but(OPEN_ACCOUNT, fields=["email", "password"]), CROSS],
        [but(OPEN_ACCOUNT, method="GET"), CROSS]]),
    "csrf.graphql": ([F("graphql.csrf", GQL, cookie_authentication=True), S("graphql.sensitive-mutation", GQL, location="Mutation.updatePassword"), CROSS], [
        [F("graphql.csrf", GQL, cookie_authentication=False), S("graphql.sensitive-mutation", GQL), CROSS]]),
    "websocket.hijack": ([F("ws.cross_origin", APP + "/ws"), CROSS], [[F("ws.cross_origin", APP + "/ws"), READABLE]]),
    "upload.inline-session": ([UPLOAD, READABLE], [[but(UPLOAD, stored_url="https://cdn.example-files.net/a.html"), READABLE]]),
    "lfi.include-upload": ([F("lfi.php_filter", APP + "/?page=a", "high"), UPLOAD], [[LFI, UPLOAD]]),
    "lfi.debug-pin": ([LFI, F("exposure.files", APP + "/console", "high", title="Werkzeug interactive console exposed", family="console")],
                      [[LFI, F("exposure.files", APP + "/h2-console/", title="H2 database console exposed", family="console")]]),
    "lfi.session-secret": ([LFI, T("Laravel")], [[LFI, T("nginx")]]),
    "xxe.session-secret": ([F("xxe.external_file", APP + "/xml", "high"), T("Django")], [[F("xxe.internal_entity", APP + "/xml", "low", cwe="CWE-611"), T("Django")]]),
    "ssrf.cloud": ([F("ssrf.oob", APP + "/fetch?url=a", "high"), T("Amazon Web Services")], [
        [F("ssrf.inband", APP + "/fetch?url=a", any_host=False), T("Amazon Web Services")],
        [F("ssrf.oob", APP + "/fetch?url=a", "high"), T("Amazon CloudFront")]]),                  # a CDN in front says nothing about the host
    "ssrf.redirect": ([F("ssrf.inband", APP + "/fetch?url=a", any_host=False), REDIRECT], [
        [F("ssrf.inband", APP + "/fetch?url=a", any_host=True), REDIRECT],                        # no filter to get round
        [F("ssrf.inband", APP + "/fetch?url=a", any_host=False), but(REDIRECT, mechanism="meta refresh")]]),
    "leak.session-secret": ([F("exposure.files", APP + "/.git/config", "high", family="git"), T("Ruby on Rails")], [
        [F("exposure.files", APP + "/.DS_Store", "low", family="dsstore"), T("Ruby on Rails")],
        [F("exposure.files", APP + "/", "info", title="Host looks like a honeypot", decoy=[]), T("Ruby on Rails")]]),
    "leak.js-secret-endpoint": ([SECRET_JS, JS_CALL], [
        [but(SECRET_JS, rule="stripe-live-secret-key"), JS_CALL],                                 # not a key of this API
        [SECRET_JS, but(JS_CALL, url=APP + "/other.js")]]),
    "bola.leaked-id": ([F("authz.bola", f"{APP}/api/docs/{UUID}", "high"), S("api_schema.user-identifier-in-list", APP + "/api/members", confidence=0.4)], [
        [F("authz.bola", APP + "/api/docs/1002", "high"), S("api_schema.user-identifier-in-list", APP + "/api/members")]]),   # no leak needed
    "jwt.role": ([F("jwt.weak_secret", APP + "/api/me", "critical"), S("jwt.authz-claim", APP + "/api/me")], [
        [F("jwt.expired_accepted", APP + "/api/me"), S("jwt.authz-claim", APP + "/api/me")]]),
    "graphql.node-access": ([F("graphql.introspection", GQL, "info"), S("graphql.id-argument", GQL, location="Query.node", confidence=0.5)],
                            [[F("graphql.ide", GQL, "low"), S("graphql.id-argument", GQL, location="Query.node")],
                             [F("graphql.introspection", GQL, "info"), S("graphql.id-argument", GQL, location="Query.country")]]),
    "massassign.role": ([F("massassign.reflected", APP + "/api/me", method="PATCH"), ROLE], [
        [F("massassign.reflected", APP + "/api/me"), but(ROLE, path="$.internal_note", term="internal")]]),
    "pollution.server-gadget": ([F("sspp.json", APP + "/api/x", "high"), T("Express")], [[F("sspp.json", APP + "/api/x", "high"), T("PHP")]]),
    "access.admin-area": ([F("access.bypass_403", APP + "/admin", "high"), U(APP + "/admin/users")], [
        [F("access.bypass_403", APP + "/admin", "high"), U(APP + "/admin")],
        [F("access.bypass_403", APP + "/admin", "high"), U(APP + "/shop/admin/users")],
        [F("access.bypass_403", APP + "/status", "medium"), U(APP + "/admin/users")]]),
    "race.spend": ([F("race.limit_overrun", APP + "/api/coupon/redeem", "high", method="POST"), U(APP + "/checkout")], [
        [F("race.limit_overrun", APP + "/api/vote", "high"), U(APP + "/checkout")]]),
}


def moved(piece):
    """The same evidence on an unrelated site."""
    return json.loads(json.dumps(piece).replace("example.com", "elsewhere.org"))


def test_every_rule_has_cases_and_the_table_is_sound():
    assert set(CASES) == {r.id for r in RULES} and len(RULES) == len(CASES)
    assert 30 <= len(RULES) <= 45
    for rule in RULES:
        assert CASES[rule.id][1], f"{rule.id} has no lookalike"
        assert {t for n in rule.needs for t in n.split("|")} <= set(tool.TRAITS)
        assert all(a < b and r in tool.RELATIONS for a, b, r in rule.links)
        assert {b for _, b, _ in rule.links} == set(range(1, len(rule.needs))), "every link must be tied to an earlier one"
        assert rule.cap in ("firm", "tentative") and rule.gives and rule.prove and rule.refute


@pytest.mark.parametrize("rule", sorted(CASES))
def test_rule_fires(rule):
    pieces = CASES[rule][0]
    chain = next(c for c in chains_of(pieces) if c.rule == rule)
    assert len(chain.links) == len(next(r for r in RULES if r.id == rule).needs) == len({f.id for f in chain.links})
    d = chain.to_dict()
    assert d["status"] == "suggestion" and "SUGGESTION" in d["note"] and d["confidence"] in ("tentative", "firm")
    assert all(link["id"] and link["where"] and link["check"] for link in d["links"])
    assert "{" not in d["gives"] + d["prove"] + d["refute"]
    assert d["gain"] >= 0 and json.dumps(d)
    levels = ("tentative", "firm", "confirmed")
    assert levels.index(d["confidence"]) <= min(levels.index(link["confidence"]) for link in d["links"])


@pytest.mark.parametrize("rule", sorted(CASES))
def test_rule_needs_every_piece_and_the_relation(rule):
    pieces = CASES[rule][0]
    for i in range(len(pieces)):
        assert rule not in rules_of(pieces[:i] + pieces[i + 1:]), f"fires without piece {i}"
        assert rule not in rules_of([*pieces[:i], moved(pieces[i]), *pieces[i + 1:]]), f"fires with piece {i} on an unrelated site"
    assert rule not in rules_of(pieces, scope=["elsewhere.org"])


@pytest.mark.parametrize("rule,pieces", [(r, p) for r in sorted(CASES) for p in CASES[r][1]])
def test_rule_stays_silent_on_lookalikes(rule, pieces):
    assert rule not in rules_of(pieces)


def test_a_link_on_an_out_of_scope_host_breaks_the_chain():
    scope = Scope(include=["*.example.com"], exclude=["old.example.com"], ports=[443])
    pieces = CASES["cookie.parent-takeover"][0]
    assert "cookie.parent-takeover" in rules_of(pieces, scope=["*.example.com"])
    assert chains_of(pieces, scope) == []
    assert chains_of(pieces, lambda url: "old." not in url) == []
    _, notes = facts([TAKEOVER], scope=scope)
    assert notes == ["1 out-of-scope host(s) left out: old.example.com"]


@pytest.mark.parametrize("a,b", [("https://alice.github.io", "https://bob.github.io"), ("https://a.run.app", "https://b.run.app"),
                                 ("https://a.co.il", "https://b.co.il"), ("https://10.0.0.1", "https://10.0.0.2")])
def test_neighbours_on_shared_names_are_not_one_site(a, b):
    domain = a.partition(".")[2]
    pieces = [cookie("domain-broad", a, domain=domain), F("takeover.unclaimed_service", b + "/", "high")]
    assert chains_of(pieces) == [] and site_of(a[8:]) != site_of(b[8:])


def test_same_host_other_port_shares_cookies_but_not_storage():
    xss = but(XSS, url=APP + ":8443/search?q=1")
    assert rules_of([xss, READABLE]) == {"xss.session-cookie"} and rules_of([xss, STORE]) == set()


def test_cors_trust_in_an_invented_subdomain_covers_every_subdomain():
    assert rules_of([cors("https://raven-probe.example.com"), TAKEOVER]) == {"cors.sibling-control"}
    assert rules_of([cors("https://raven-probe.eu.example.com"), TAKEOVER]) == set()


def test_redirect_below_the_registered_path():
    loose = but(LOOSE, variant="anything below the registered path", severity="info")
    assert rules_of([loose, but(REDIRECT, url=APP + "/cb/go?next=/")]) == {"oauth.redirect-path"}
    assert rules_of([loose, but(REDIRECT, url=APP + "/cbx/go?next=/")]) == set()


def test_confidence_is_the_weakest_link_and_never_confirmed():
    def confidence(*pieces):
        return [c.confidence for c in chains_of(pieces)]
    sure = but(READABLE, confidence=0.9)
    assert confidence(XSS, sure) == ["firm"] and confidence(XSS, READABLE) == ["tentative"]
    assert confidence(but(XSS, confidence="tentative"), sure) == ["tentative"]
    hole = CASES["xss.csp-gap"][0][1]
    near = chains_of([BLOCKED, but(hole, url=APP + "/")])[0]
    assert confidence(BLOCKED, hole) == ["firm"] and near.confidence == "tentative" and "proximity" in near.weakest


def test_findings_of_other_tools_match_by_cwe_only_when_the_class_is_clear():
    foreign = F("template.some-xss", APP + "/a?x=1", "high", cwe="CWE-79")
    assert rules_of([foreign, READABLE]) == {"xss.session-cookie"}
    assert rules_of([but(foreign, severity="info"), READABLE]) == set()
    assert rules_of([F("cmdi.echo", APP + "/a", "critical", cwe="CWE-79"), READABLE]) == set()      # a known check means what its id says


def test_sorted_by_gain_then_confidence_and_independent_of_input_order():
    pieces = [p for c in CASES.values() for p in c[0]]
    first = chains_of(pieces)
    assert [c.rank for c in first] == sorted(c.rank for c in first) and first[0].gain >= first[-1].gain
    assert {c.rule for c in first} >= set(CASES) - {"oauth.redirect-untested"}         # the tested server settles that one
    want = [json.dumps(c.to_dict()) for c in first]
    for seed in range(3):
        random.Random(seed).shuffle(pieces)
        assert [json.dumps(c.to_dict()) for c in chains_of(pieces)] == want


def test_many_similar_starting_points_give_few_suggestions():
    many = [but(XSS, url=f"{APP}/page{chr(97 + i)}?q=1") for i in range(20)]
    got = chains_of([*many, READABLE])
    assert len(got) == tool.MAX_PER_ORIGIN and got[0].more + got[1].more == 20 - tool.MAX_PER_ORIGIN


def test_accepts_finding_objects_and_an_empty_input():
    f = Finding("xss.reflected", "XSS", "high", "confirmed", APP + "/search?q=1", "e", param="q", point="query")
    assert [c.rule for c in suggest([f], [READABLE])] == ["xss.session-cookie"]
    assert suggest([]) == [] and suggest(None, None, None) == [] and "does not mean" in to_markdown([])


# ── graph and output ─────────────────────────────────────────────────────────

def test_graph_places_facts_on_the_surface():
    items, _ = facts([XSS, TAKEOVER], [T("Laravel")], U(APP + "/api/users/17/orders"))
    graph = Graph(items)
    kinds = {v["kind"] for v in graph.nodes.values()}
    assert kinds == {"host", "origin", "endpoint", "parameter", "finding", "technology"}
    labels = {v["label"] for v in graph.nodes.values()}
    assert "/api/users/{id}/orders" in labels and "query q" in labels
    xss = next(f for f in items if f.name == "xss.reflected")
    assert graph.place[xss.id] == ["host:app.example.com", APP, f"endpoint:{APP}/search", f"param:{APP}/search:query:q", xss.id]
    assert all(a in graph.nodes and b in graph.nodes for a, b in graph.edges)
    parents = Graph(facts(surface=["https://example.com/", "https://a.b.example.com/", "https://b.example.com/"])[0])
    assert parents.edges[("host:b.example.com", "host:a.b.example.com")] == "parent domain of"
    assert ("host:example.com", "host:a.b.example.com") not in parents.edges
    small = Graph(items, limit=5)
    assert len(small.nodes) <= 5 and small.left_out > 0


HOSTILE = 'x"]; click n0 "javascript:alert(1)" \n``` <img src=x onerror=alert(1)> %%{init: {}}%% [a](http://e.vil) | # & ` \u202e é'


def test_target_text_cannot_leave_the_label_or_the_fence():
    assert re.fullmatch(r"(?:[A-Za-z0-9 \-_./:=,+()']|#\d+;)*", mermaid_text(HOSTILE, 500))
    evil = but(XSS, title=HOSTILE, param=HOSTILE[:60])
    chain = chains_of([evil, but(READABLE, title=HOSTILE, cookie=HOSTILE)])[0]
    drawing = chain.mermaid()
    line = re.compile(r'flowchart LR|  n\d+(?:\(\[|\[\[|\[|\()"[^"`<>\[\]|&\n]*"(?:\]\)|\]\]|\]|\))|  n\d+ (?:-->|-\.->)\|"[^"`<>|\n]*"\| n\d+|'
                      r'  goal\{\{"SUGGESTION, not proven: [^"\n]*"\}\}|  n\d+ ==> goal')
    assert all(line.fullmatch(x) for x in drawing.split("\n")), drawing
    text = to_markdown([chain], [HOSTILE])
    assert text.count("```") == 2
    text = re.sub(r"(?<!\\)`[^`\n]+`", "", text)            # inside a code span nothing is special
    assert "<img" not in text and "[a](" not in text
    assert "(suggestion)" in text and "not a finding" in text and "Refuted if" in text


def test_secrets_and_query_values_are_not_printed():
    xss = but(XSS, url=APP + "/search?q=1&session_token=verysecretvalue123456")
    out = json.dumps([c.to_dict() for c in chains_of([xss, READABLE])]) + to_markdown(chains_of([xss, READABLE]))
    assert "verysecret" not in out and "session_token=" in out
    assert shown_url("https://h.example/a?x=1&x=2&y=3") == "https://h.example/a?x=&y="


def test_mermaid_is_small():
    items, _ = facts(surface=[f"https://h{i}.example.com/a" for i in range(200)])
    assert len(mermaid(items).split("\n")) < 90


# ── input ────────────────────────────────────────────────────────────────────

def test_reads_scan_reports_tool_results_and_concatenated_files():
    scan = {"findings": [XSS], "signals": [READABLE], "stats": {}}
    crawl = {"data": {"forms": ACCOUNT["forms"], "urls": [], "requests": [{"url": APP + "/a", "method": "GET"}]}, "findings": [], "urls": [APP + "/b"]}
    prints = {"data": {"results": [{"url": APP + "/", "origin": APP, "technologies": [{"name": "Laravel", "confidence": 0.95}]}]}, "findings": [LFI]}
    text = json.dumps(scan) + "\n" + json.dumps([crawl, prints])
    items, _ = facts(*split(parse(text)))
    assert {c.rule for c in evaluate(items)[0]} == {"xss.session-cookie", "xss.account-change", "lfi.session-secret"}
    with pytest.raises(ValueError):
        parse("{nope")
    with pytest.raises(ValueError):
        parse("[" * 200_000)


def test_tool_run(tmp_path):
    other = tmp_path / "more.json"
    other.write_text(json.dumps({"signals": [READABLE, PARENT]}), encoding="utf-8")
    params = coerce_params(tool, {"findings": json.dumps({"findings": [XSS, TAKEOVER]}), "more": [str(other)], "scope_hosts": ["*.example.com"],
                                  "graph": True})
    result = tool.run(None, params)
    assert [c["rule"] for c in result.data["chains"]] == ["cookie.parent-takeover", "xss.session-cookie"]
    assert result.findings == [] and "not findings" in result.lines[0] and result.data["graph"]["nodes"]
    assert json.loads(json.dumps(result.to_dict()))["data"]["markdown"].startswith("# Suggested attack chains")
    params["exclude_hosts"], params["report"] = ["old.example.com"], True
    result = tool.run(None, params)
    assert [c["rule"] for c in result.data["chains"]] == ["xss.session-cookie"] and result.lines[0].startswith("# ")
    with pytest.raises(ValueError):
        tool.run(None, {"findings": "[]", "exclude_hosts": ["a.example.com"]})


def test_hostile_types_do_not_crash():
    junk = [None, 1, "x", [], {}, {"a": 1}, float("nan"), True, "https://[::1", "http://a@b/", "\ud800", "javascript:1", {"url": 5}, [[[]]], 10 ** 40]
    rng = random.Random(7)
    findings, signals = [], []
    for base, out in ((XSS, findings), (LOOSE, findings), (UPLOAD, findings), (READABLE, signals), (cors("a"), signals), (OPEN_ACCOUNT, signals),
                      (T("x"), signals), (JS_CALL, signals)):
        for key in [*base, *base["detail"]]:
            out += [but(base, **{key: rng.choice(junk)}) for _ in range(6)]
        out += [{**base, "detail": j} for j in junk]
    suggest([*findings, *junk], [*signals, *junk], [*junk, {"forms": junk, "urls": junk, "technologies": junk, "js_files": junk, "results": junk},
                                                    {"forms": [{"page": j, "action": k, "fields": [j, k]} for j in junk for k in junk]}])
    nested = []
    for _ in range(5000):
        nested = [nested]
    assert suggest([], [], nested) == [] and split([nested]) == ([], [], [])


def test_large_input_stays_bounded():
    rng = random.Random(1)
    pieces = [p for c in CASES.values() for p in c[0] if "check_id" in p or "kind" in p]
    many = []
    for i in range(12_000):
        p = rng.choice(pieces)
        many.append(json.loads(json.dumps(p).replace("app.example.com/", f"app.example.com/w{i % 3000}x/")))
    started = time.monotonic()
    items, notes = facts([p for p in many if "check_id" in p], [p for p in many if "kind" in p], [APP + f"/z{i}q" for i in range(20_000)])
    chains, _ = evaluate(items)
    assert len(items) <= MAX_FACTS and any("limit" in n for n in notes) and 0 < len(chains) <= tool.MAX_CHAINS
    assert time.monotonic() - started < 10


# ── real producers: the shapes this module relies on ─────────────────────────

def test_signals_of_the_real_pipeline_are_understood():
    def signals(url, headers, body, **request):
        ex = Exchange(url=url, method="GET", status=200, response_headers=headers, body=body, request_headers=request)
        return [{**s.to_dict(), "url": url} for s in analyze_exchange(ex).signals]
    page = signals(APP + "/settings", [("Content-Type", "text/html"), ("Set-Cookie", "session=abc123def456ghi; Domain=example.com; Path=/"),
                                       ("Set-Cookie", "auth=0123456789abcdef; Secure; HttpOnly; SameSite=None")],
                   '<html><form method="post" action="/account/email"><input name="email"></form>'
                   '<form method="post" action="/login"><input name="user"><input type="password" name="password"></form></html>')
    script = signals(APP + "/app.js", [("Content-Type", "application/javascript")],
                     'window.addEventListener("message",function(e){document.getElementById("x").innerHTML=e.data});'
                     'localStorage.setItem("token",t);fetch("/api/v1/users/"+id);')
    api = signals(APP + "/api/me", [("Content-Type", "application/json"), ("Access-Control-Allow-Origin", "https://blog.example.com"),
                                    ("Access-Control-Allow-Credentials", "true")],
                  '{"id":1,"role":"user","api_key":"x"}', Origin="https://blog.example.com")
    findings = [XSS, TAKEOVER, SELF, SIBLING_XSS, F("massassign.reflected", APP + "/api/me"), F("cache.deception", APP + "/api/me", "high")]
    got = {c.rule for c in suggest(findings, page + script + api)}
    assert got == {"xss.session-cookie", "xss.stored-token", "xss.account-change", "cookie.parent-takeover", "cookie.parent-script", "xss.self-login",
                   "postmessage.token", "csrf.account-change", "cors.sibling-control", "massassign.role", "cache.deception-secret"}


def test_scan_of_a_local_lab_leads_to_a_chain_and_its_fixed_twin_does_not():
    def site(flags):
        def page(r):
            return 200, {"Content-Type": "text/html", "Set-Cookie": "session=0123456789abcdef0123; Path=/" + flags}, \
                f"<html><body><h1>Search</h1><p>{r.query.get('q', '')}</p></body></html>"
        return {"/search": page}
    rules = []
    for flags in ("", "; HttpOnly"):
        lab = Lab(site(flags))
        with lab.session() as session:
            report = Scanner(session, ScanOptions(checks=("xss.reflected",))).run([lab.url("/search?q=abc")])
            assert [f.check_id for f in report.findings] == ["xss.reflected"]
            rules.append([c.rule for c in suggest(report.findings, report.signals, scope=session.scope)])
    assert rules == [["xss.session-cookie"], []]
