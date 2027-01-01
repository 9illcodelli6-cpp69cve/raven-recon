"""Find subdomains: public sources, learned permutations and a word list, checked by DNS.

Names seen in certificates, archives and scan indexes are resolved first. Their naming pattern
(``api-dev-01`` -> ``api-stg-01``, ``api-dev-02`` ...) then yields new guesses, next to a short
word list. Wildcard zones are detected level by level, so a made-up name never counts as found.
Names outside the scope are only counted: they are neither resolved nor contacted.

CNAMEs whose target no longer exists are reported as ``takeover.dangling_cname`` candidates.
Claiming such a resource is never done here; whether that is allowed is the operator's decision
under the program's rules.

Cost: 1-2 DNS queries per name (``max_names``), 3-32 per zone for wildcards, about 10 per dangling
target, all to the configured resolver. No HTTP request to the target unless ``probe=true``: then
one GET per live host, and one more only for a host that shows an unclaimed-service page.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from html import unescape
from itertools import islice, product
from typing import Iterable, Iterator

from ...analysis import priority
from ...analyzers.takeover import FINGERPRINTS, KNOWN, SAFE, match_takeover
from ...scope import hostname
from ..dns import Resolved, Resolver
from ..http import Req, StopScan
from ..model import Finding
from ..session import Param, ToolResult

NAME = "subs"
HELP = "Find live subdomains (passive sources, permutations, word list) and dangling CNAMEs"
PARAMS = (
    Param("domain", "Domain to enumerate; must be covered by the scope", required=True),
    Param("passive", "Ask public sources (crt.sh, archives ...); they learn the domain name", "bool", True),
    Param("permute", "Guess names from the observed naming pattern", "bool", True),
    Param("brute", "Guess names from the built-in word list", "bool", True),
    Param("max_names", "Most names to resolve (1-20000)", "int", 3000),
    Param("probe", "One GET per live host for status, title and technology", "bool", False),
)

REFERENCES = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
    "02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover",
    "https://www.rfc-editor.org/rfc/rfc8020",
)
CLAIM_NOTE = ("Nothing was registered or claimed. Whether a claim-based proof is allowed is your decision under the "
              "program's rules; DNS evidence alone is the safe proof.")
REMEDIATION = "Remove the DNS record, or recreate the resource it points to. Delete DNS records before the resource."

# ── permutations ─────────────────────────────────────────────────────────────

ENVIRONMENTS = ("dev", "stg", "staging", "test", "qa", "uat", "prod", "preprod", "stage", "sandbox", "beta", "demo", "int")
REGIONS = (("us", "eu", "ap", "uk", "de", "ca", "au", "in", "sg", "jp", "br"), ("east", "west", "north", "south", "central"))
_REGION_GROUP = {r: group for group in REGIONS for r in group}
_TOKEN = re.compile(r"[a-z]+|\d+|[.-]")
_PER_SLOT = 12


def _tokens(rel: str) -> list:
    """Parts of the name left of the domain, or nothing for machine-made labels."""
    if any(len(lb) > 30 or re.fullmatch(r"[0-9a-f]{12,}", lb) for lb in rel.split(".")) or rel.count(".") > 3:
        return []
    parts = _TOKEN.findall(rel)
    return parts if "".join(parts) == rel and len(parts) <= 15 else []


def _kind(token: str) -> str:
    if token in "-.":
        return token
    if token.isdigit():
        return "0"
    return "E" if token in ENVIRONMENTS else "R" if token in _REGION_GROUP else "w"


def _swaps(rows: list, envs: list) -> Iterator[str]:
    """One token changed: other environment, other region, neighbouring number."""
    for parts in rows:
        for i, token in enumerate(parts):
            kind, others = _kind(token), ()
            if kind == "E":
                others = envs
            elif kind == "R":
                others = _REGION_GROUP[token]
            elif kind == "0" and len(token) <= 4:
                others = [str(n).zfill(len(token)) for n in (int(token) + 1, int(token) - 1, int(token) + 2) if n >= 0]
            for other in others:
                yield "".join((*parts[:i], other, *parts[i + 1:]))


def _templates(rows: list) -> Iterator[str]:
    """Same shape, other observed words: from api-dev, api-stg and web-dev comes web-stg."""
    shapes: dict = defaultdict(list)
    for parts in rows:
        shapes[tuple(map(_kind, parts))].append(parts)
    for shape, members in sorted(shapes.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        if len(members) < 2 or len(shape) < 2:
            continue
        slots = [[t for t, _ in Counter(m[i] for m in members).most_common(_PER_SLOT)] for i in range(len(shape))]
        yield from ("".join(combo) for combo in islice(product(*slots), 5000))


def _joins(rows: list, envs: list) -> Iterator[str]:
    """Observed words combined with an environment, using the separators seen here."""
    dashes, dots = sum("-" in p for p in rows), sum("." in p for p in rows)
    seps = ("-", ".") if dashes >= dots else (".", "-")
    plain = [p for p in rows if not any(_kind(t) == "E" for t in p)]
    for env in envs[:6]:
        for parts in plain:
            first = "".join(parts)
            for sep in seps:
                yield f"{env}{sep}{first}"
                if sep == "-":
                    head, dot, rest = first.partition(".")
                    yield f"{head}-{env}{dot}{rest}"


def permutations(names: Iterable[str], domain: str, limit: int = 1000) -> list:
    """Likely siblings of the observed ``names``, best guesses first, never an observed name."""
    seen = set(names)
    rows = [p for p in (_tokens(n[:-len(domain) - 1]) for n in sorted(seen) if n.endswith("." + domain)) if p]
    used = [t for t, _ in Counter(t for p in rows for t in p if t in ENVIRONMENTS).most_common()]
    envs = used + [e for e in ENVIRONMENTS if e not in used]
    sources = [_swaps(rows, envs), _templates(rows), _joins(rows, envs)]
    out: dict = {}
    while sources and len(out) < limit:
        for source in list(sources):
            rel = next(source, None)
            if rel is None:
                sources.remove(source)
                continue
            name = f"{rel}.{domain}"
            if name in seen or name in out:
                continue
            try:
                hostname(name)
            except ValueError:
                continue
            out[name] = True
            if len(out) >= limit:
                break
    return list(out)


# ── DNS: filtering and dangling records ──────────────────────────────────────

def split_wildcards(resolver: Resolver, found: Iterable[Resolved], domain: str, allows, stop=None) -> tuple:
    """``(real, covered)``. ``covered`` names answer exactly like made-up ones do. A name whose
    siblings are out of scope was named by the operator, so it is kept without probing them."""
    real, covered = [], []
    for r in found:
        _check_stop(stop)
        parent = r.name.partition(".")[2]
        if r.name == domain or not allows(f"raven-probe.{parent}"):
            real.append(r)
            continue
        wild = resolver.wildcard(parent)
        (covered if wild and wild.covers(r) else real).append(r)
    return real, covered


_SECOND_LEVEL = {"co", "com", "org", "net", "ac", "gov", "edu", "or", "ne", "gob", "go"}


def missing_from(resolver: Resolver, target: str) -> str:
    """Highest ancestor of ``target`` that does not exist ("" when the target does exist)."""
    missing, name = "", target
    while name:
        if not resolver.query(name, "NS").nxdomain:
            break
        missing, name = name, name.partition(".")[2]
    return missing


def _registrable(name: str) -> bool:
    """Is ``name`` itself a domain one registers? (rule of thumb, no public suffix list)"""
    labels = name.split(".")
    return len(labels) == 2 or (len(labels) == 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL)


def dangling(resolver: Resolver, r: Resolved, domain: str, *, zone: str = "") -> dict:
    """Re-check a CNAME chain that ends in NXDOMAIN and say what it points to."""
    target = r.cname_chain[-1]
    row = {"name": r.name, "cname": list(r.cname_chain), "target": target, "service": "", "wildcard_zone": zone,
           "confidence": "", "severity": "", "reason": ""}
    again, missing = resolver.query(r.name, "A"), missing_from(resolver, target)
    if not (again.nxdomain and again.cname_chain and again.cname_chain[-1] == target and missing):
        return {**row, "reason": "not reproducible"}
    if target == domain or target.endswith("." + domain):
        return {**row, "reason": "target is in the same domain: a leftover, not claimable by others"}
    if "." not in missing:
        return {**row, "reason": "target uses a private top-level domain"}
    if _registrable(missing):
        return {**row, "confidence": "firm", "severity": "high",
                "reason": f"the whole domain {missing} does not exist and may be open for registration"}
    best = next((c for c in match_takeover(r.name, cnames=r.cname_chain, nxdomain=True) if c.matched_cname), None)
    if best is None:
        return {**row, "confidence": "tentative", "severity": "low",
                "reason": "the target host does not exist; no known self-service provider"}
    row |= {"service": best.service, "reason": best.note}
    if best.fingerprint_status == SAFE:
        return row
    strong = best.fingerprint_status == KNOWN and best.severity == "medium"
    return {**row, "confidence": "firm" if strong else "tentative", "severity": best.severity}


def _dangling_finding(row: dict) -> Finding:
    where = f"every unused name under {row['wildcard_zone']} (wildcard record)" if row["wildcard_zone"] else row["name"]
    return Finding(
        check_id="takeover.dangling_cname", url=f"https://{row['name']}/", severity=row["severity"],
        confidence=row["confidence"], cwe="CWE-672", references=REFERENCES, remediation=REMEDIATION,
        title="Dangling CNAME" + (f" to {row['service']}" if row["service"] else ""),
        evidence=f"{where}: CNAME {' -> '.join(row['cname'])}; the last name answers NXDOMAIN (asked twice, and directly). "
                 f"{row['reason']}",
        description="Whoever can create the missing resource could serve content under this name. " + CLAIM_NOTE,
        detail={k: row[k] for k in ("cname", "target", "service", "wildcard_zone")})


# ── HTTP probe ───────────────────────────────────────────────────────────────

_ERROR_STATUS = frozenset(f.service for f in FINGERPRINTS if f.status_codes)     # the error page's status is known
_TITLE = re.compile(r"<title[^>]{0,200}>([^<]{0,300})", re.I)


def _probe_url(host: str, scope) -> str:
    for url in (f"https://{host}/", f"http://{host}/",
                *(f"{'https' if str(p).endswith('443') else 'http'}://{host}:{p}/" for p in sorted(scope.ports))):
        if scope.allows_url(url):
            return url
    return ""


def probe_host(session, host: dict) -> list:
    """One GET; adds ``url``, ``status``, ``title`` and ``tech`` to ``host``, returns findings."""
    from ...analyzers.tech_fingerprint import fingerprint
    url = _probe_url(host["name"], session.scope)
    if not url:
        return []
    resp = session.client.get(url)
    if not resp.ok:
        host["error"] = resp.error[:120]
        return []
    title = _TITLE.search(resp.body[:200_000])
    host |= {"url": url, "status": resp.status, "title": " ".join(unescape(title[1]).split())[:120] if title else "",
             "tech": [t.name for t in fingerprint(resp.headers, resp.body, url=url)][:15]}

    def quoted(r, c):       # a live page may quote the error text; the provider's own error page is an error
        return r.status < 400 and not {"status", "header"} & set(c.indicators)

    def unclaimed(r):
        return next((c for c in match_takeover(host["name"], cnames=host["cname"], status=r.status, headers=r.headers,
                                               body=r.body, nxdomain=False)
                     if c.matched_cname and c.fingerprint_status != SAFE and {"body", "header"} & set(c.indicators)
                     and not (quoted(r, c) and c.service in _ERROR_STATUS)), None)

    if not host["cname"] or not unclaimed(resp):
        return []
    again = session.client.get(url)
    hit = unclaimed(again) if again.ok else None
    if hit is None:
        return []
    return [Finding(
        check_id="takeover.unclaimed_service", url=url, severity=hit.severity, request=Req(url), response=again,
        confidence="firm" if hit.fingerprint_status == KNOWN and not quoted(again, hit) else "tentative",
        title=f"Host points to an unclaimed {hit.service} resource", cwe="CWE-672", references=REFERENCES,
        remediation=REMEDIATION,
        evidence=f"{host['name']}: CNAME {' -> '.join(host['cname'])}; twice answered HTTP {again.status} with the "
                 f"provider's missing-resource page ({hit.matched_marker or 'error header'}). {hit.note}",
        description=CLAIM_NOTE, detail={"cname": host["cname"], "service": hit.service})]


# ── pipeline ─────────────────────────────────────────────────────────────────

def _check_stop(stop) -> None:
    if stop is not None and stop.is_set():
        raise StopScan("stopped")


def _ancestors(name: str) -> Iterator[str]:
    while name := name.partition(".")[2]:
        yield name


def _covered(scope, domain: str) -> bool:
    return scope.allows_host(domain) or scope.allows_host(f"raven-probe.{domain}")


def run(session, params) -> ToolResult:
    from .. import osint
    from ..wordlists import subdomains as words
    scope, stop = session.scope, session.client.stop
    domain = hostname(params["domain"].strip().removeprefix("*."))
    if "." not in domain or domain.rsplit(".", 1)[1].isdigit() or ":" in domain:
        raise ValueError("domain must be a domain name")
    if not _covered(scope, domain):
        raise ValueError(f"{domain} is not covered by the scope")
    budget = params["max_names"]
    if not 1 <= budget <= 20_000:
        raise ValueError("max_names must be between 1 and 20000")
    resolver = session.dns or Resolver()
    lines, origin = [], {domain: "given"}

    passive, outside = osint.NameResult(), 0
    if params["passive"]:
        session.log(f"asking public sources about {domain}")
        passive = osint.subdomains(domain)
        _check_stop(stop)
        for name in passive.names:
            if scope.allows_host(name):
                origin.setdefault(name, "passive")
            else:
                outside += 1
        for name in [n for n in origin if n != domain]:     # a.dev.x implies dev.x
            for up in _ancestors(name):
                if up.endswith("." + domain) and scope.allows_host(up):
                    origin.setdefault(up, "parent")
        lines.append("passive: " + ", ".join(f"{k} {v}" for k, v in sorted(passive.sources.items())))
        lines += [f"source failed: {k}: {v}" for k, v in sorted(passive.errors.items())]

    known = sorted(origin, key=lambda n: (n.count("."), len(n), n))
    if len(known) > budget:
        lines.append(f"{len(known) - budget} passive names not resolved (max_names {budget})")
    resolver_up = resolver.query(domain, "A").rcode in ("NOERROR", "NXDOMAIN")
    found: dict = {}

    def resolve(names, label) -> None:
        batch = [n for n in names if n not in found and scope.allows_host(n)][:budget - len(found)]
        session.log(f"resolving {len(batch)} names ({label})")
        for name, r in resolver.resolve_many(batch, stop=stop).items():
            origin.setdefault(name, label)
            found[name] = r

    if resolver_up:
        resolve(known, "passive")
        if params["brute"]:
            room = budget - len(found)
            resolve([f"{w}.{domain}" for w in words()][:room // 2 if params["permute"] else room], "wordlist")
    else:
        lines.append("the DNS resolver does not answer for this domain: names are listed unverified, no guessing done")

    allows = scope.allows_host
    interesting = [r for r in found.values() if r.live or r.dangling]
    real, covered = split_wildcards(resolver, interesting, domain, allows, stop)
    if resolver_up and params["permute"] and len(found) < budget:
        # Learn from what was published and from what really exists. Guesses below a name that is
        # only a wildcard echo would echo too, and cost wildcard probes of their own.
        learned = {n for n, o in origin.items() if o == "passive"} | {r.name for r in real}
        before, echoes = set(found), {r.name for r in covered}
        guesses = permutations(learned, domain, 2 * (budget - len(found)))
        resolve([g for g in guesses if g.partition(".")[2] not in echoes], "permutation")
        more = split_wildcards(resolver, [r for n, r in found.items() if n not in before and (r.live or r.dangling)],
                               domain, allows, stop)
        real, covered = real + more[0], covered + more[1]

    # Many guesses live in one zone: probe it again, an address pool may have hidden the wildcard.
    guessed = Counter(r.name.partition(".")[2] for r in real if origin[r.name] in ("wordlist", "permutation"))
    for zone in (z for z, n in guessed.items() if n >= 5):
        wild = resolver.wildcard(zone, refresh=True)
        late = [r for r in real if r.name.partition(".")[2] == zone and wild and wild.covers(r)]
        real, covered = [r for r in real if r not in late], covered + late

    rows, done = [], set()
    for r in sorted((r for r in real if r.dangling), key=lambda r: r.name):
        _check_stop(stop)
        rows.append(dangling(resolver, r, domain))
    for r in sorted((r for r in covered if r.dangling), key=lambda r: r.name):
        zone = r.name.partition(".")[2]         # one wildcard record, one row
        if (zone, r.cname_chain) not in done:
            done.add((zone, r.cname_chain))
            rows.append(dangling(resolver, r, domain, zone=zone))
    findings = [_dangling_finding(row) for row in rows if row["confidence"]]

    hosts = [{"name": r.name, "addresses": list(r.addresses), "cname": list(r.cname_chain), "source": origin[r.name]}
             for r in sorted(real, key=lambda r: r.name) if r.live]
    urls = []
    if params["probe"]:
        for host in hosts:
            findings += probe_host(session, host)
            if host.get("url"):
                urls.append(host["url"])

    unverified = sorted({r.name for r in covered if r.live and origin[r.name] == "passive"}
                        | (set() if resolver_up else set(known)))
    servfail = sorted(n for n, r in found.items() if r.rcode == "SERVFAIL" and origin[n] != "wordlist")
    wild_zones = [w for w in (resolver.wildcard(z) for z in sorted({r.name.partition(".")[2] for r in covered})) if w]
    same = {(w.zone, w.addresses, w.targets) for w in wild_zones}
    wild_zones = [w for w in wild_zones if not any(     # implied by the same wildcard further up
        (up, w.addresses, w.targets) in same for up in _ancestors(w.zone))]
    hosted = [h["name"] for h in hosts if h["cname"] and any(
        c.matched_cname and c.fingerprint_status == KNOWN for c in match_takeover(h["name"], cnames=h["cname"]))]

    by = Counter(h["source"] for h in hosts)
    lines.insert(0, f"{domain}: {len(hosts)} live names ({', '.join(f'{k} {v}' for k, v in sorted(by.items())) or 'none'}), "
                    f"{len(found)} resolved, {outside} passive names out of scope (not contacted)")
    lines += [f"wildcard: *.{w.zone} -> {', '.join(sorted(w.targets or w.addresses)[:4]) or 'no answer to the probes'}"
              for w in wild_zones]
    if unverified:
        lines.append(f"{len(unverified)} published names cannot be told apart from a wildcard or were not resolved")
    if servfail:
        lines.append(f"{len(servfail)} names answer SERVFAIL (a delegation to a name server without the zone? check by hand)")
    if hosted and not params["probe"]:
        lines.append(f"{len(hosted)} names point to services with a known takeover pattern; probe=true looks at the page")
    lines += [f"  [{f.severity}/{f.confidence}] {f.title}: {f.evidence[:160]}" for f in findings]
    top = sorted(hosts, key=lambda h: (-priority(h["name"])[0], h["name"]))
    lines += [f"  {h['name']}  {h.get('status', '')} {h.get('title', '')}".rstrip()
              + ("  -> " + h["cname"][-1] if h["cname"] else "") for h in top[:40]]
    if len(hosts) > 40:
        lines.append(f"  ... {len(hosts) - 40} more in the data")
    return ToolResult(
        data={"domain": domain, "hosts": hosts, "dangling": rows, "unverified": unverified, "servfail": servfail,
              "service_cnames": hosted,
              "wildcards": [{"zone": w.zone, "addresses": sorted(w.addresses), "targets": sorted(w.targets),
                             "undetermined": w.undetermined} for w in wild_zones],
              "sources": passive.sources, "source_errors": passive.errors,
              "counts": {"resolved": len(found), "live": len(hosts), "out_of_scope": outside,
                         "dns_queries": resolver.sent}},
        lines=lines, findings=findings, urls=urls, hosts=[h["name"] for h in hosts])
