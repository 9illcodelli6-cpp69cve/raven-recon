---
name: dangling-dns-takeover
description: Load when a CNAME, NS, MX or A record of an in-scope name may point at a cloud resource or domain nobody holds any more. Covers provider signs, what raises severity, and proof without claiming anything.
pack: recon
mode: auto
when: has:wildcard-scope, has:subdomains
cwe: CWE-672
tools: subs
ops: analyzers.takeover_match
---
# Dangling DNS and Subdomain Takeover

## Purpose
Decide whether a record of the company still points at something a stranger could register, and describe what that stranger would gain. DNS evidence comes first, the web page second.

## Boundaries
- Never register, create or claim the resource, not even "for a minute to prove it". A claimed name receives other people's traffic and cookies. If the program asks for a claim, the operator decides and does it under its rules.
- Test the in-scope name. The provider's own host is a third party: read its public answer, send it nothing else.

## Workflow
1. `raven-active subs example.com --scope '*.example.com' --json subs.json` lists `dangling` records and `service_cnames`. The autopilot runs the same tool.
2. For each row write the whole chain, `a.example.com -> b.provider.net -> NXDOMAIN`. Only the last hop matters for the claim.
3. Fetch the page of the in-scope name once with `http_request` and give chain, status, headers and body to `toolkit_run("analyzers.takeover_match", {"hostname": ..., "cnames": [...], "status": ..., "body": ..., "nxdomain": ...})`.
4. Look up the provider's present rules with `search_trusted`. Most large providers now bind a name to an account or demand a TXT record; fingerprint lists are older than those changes.
5. Judge impact: is the parent domain used for cookies (`Domain=example.com`), is the name listed in a CORS allow list, a CSP, an OAuth redirect list or a script tag? `list_traffic` and saved scripts answer this without a new request.
6. `record_finding` with the words "indicator, resource not claimed".

## Reading the answers
| Record | Sign | Weight |
|---|---|---|
| CNAME to a customer-chosen name (S3 website, older Azure names, region-qualified Beanstalk) | target missing | strong |
| CNAME to a generated name (ELB, CloudFront, API Gateway) | target missing | leftover only: the name cannot be chosen |
| CNAME to a domain that is itself unregistered | WHOIS/RDAP shows no holder | strongest: no provider rule protects it |
| NS delegation, all servers answer REFUSED or SERVFAIL | zone absent at the DNS host | high where that host lets any customer create the zone on those same servers: control of every name below. A broken or retired server gives the same answer |
| MX to a lapsed mail service | service does not know the domain | mail for that name could be read |
| A record to a released cloud address | other tenant's certificate or page | weak: addresses are assigned at random |

## Evidence to keep
- Resolver output for every hop with time and resolver used, and the same lookup from a second resolver.
- The unclaimed-page response, and a link to the provider document that says the name can be chosen.
- One line on reach: which cookies or trust lists include the host.

## When to stop
Stop at the indicator. If the page shows content that belongs to neither the company nor the provider, somebody else may have claimed it already: tell the operator immediately and do not interact with it.

## Common mistakes
- Calling every provider 404 a takeover. A live customer with no index page looks the same.
- Missing the NS case because only CNAMEs were collected.
- Claiming session theft when the session cookie is host-only.
