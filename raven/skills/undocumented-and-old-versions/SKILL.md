---
name: undocumented-and-old-versions
description: Load when an API shows a version in its path, header or host, or when observed routes differ from the documentation. Finds older, beta, internal and mobile variants of an operation and compares their controls with the current one.
pack: api
mode: auto
when: path:*/v[0-9]/*, path:*/api/v[0-9]*, has:api+has:openapi, header:api-version
cwe: CWE-1059, CWE-288, CWE-285
checks: apiver.weaker_sibling
tools: discover, jsrecon
ops: analyzers.shadow_api_compare, analyzers.shadow_api_collapse, reqlab.textdiff_responses
---
# Undocumented and Old API Versions

## Purpose
A fix usually lands in the current version. The older route, the mobile host or the partner prefix keeps the previous code and its missing checks. The job is to find a second way to the same operation and show that it is weaker.

## Boundaries
- A version on another host (`api-old.`, `m-api.`, `partner-api.`) needs its own scope check.
- Old versions are less robust. Keep discovery slow and send only GET, HEAD and OPTIONS while mapping.
- Deprecated write routes may reach live billing or mail systems: try them on your own objects, after the operator agrees.

## Workflow
1. Collect what you have: `list_endpoints(contains="/v")`, `list_traffic`, script bundles and the mobile client if its traffic is available. Collapse to templates with `analyzers.shadow_api_collapse`.
2. Work out how the version is selected:
   - path: `/v1/`, `/api/2/`, `/2023-10/`
   - header: `Accept: application/vnd.vendor.v1+json`, `Api-Version`, `X-API-Version`, `Accept-Version`
   - query: `api-version=`, `v=`
   - a prefix by audience: `/internal/`, `/mobile/`, `/partner/`, `/beta/`, `/private/`
3. Choose three operations you know well: a private read, an operation that returned 403, and one that returns a list. For each, change only the version selector with `http_request`. A different 404 body (framework page instead of gateway JSON) is a sign that another backend answered.
   For version numbers in the path of a GET, `active_scan(urls, checks=["apiver.weaker_sibling"])` asks the neighbours (`v1`, `v0`, `beta`, `internal`) with controls. It speaks only when a sibling answers what the current version refuses: the 403 operation above works without a session, the private read needs the operator's own session in the scan.
4. Let `discover` in API mode work on the live older prefix: `raven-active discover https://api.example.com/v1/ --api --scope api.example.com`.
5. Diff the same object across versions with `reqlab.textdiff_responses`: extra fields, missing masking, missing second factor, missing rate-limit headers, other error texts.
6. Repeat the access-control test on the old route with two accounts, even where the new route passed it.

## What tends to differ
| In the old version | Worth |
|---|---|
| Accepts a session or key the new one refuses | high, name the revoked credential type |
| Returns email, phone or internal ids now removed | data exposure, show both answers side by side |
| No lockout or MFA step on login | high, prove with a handful of tries on your own account |
| Same behaviour, older number | nothing to report |

## Evidence to keep
- Two exchanges for the same object and account which differ only in the version selector.
- The vendor's own sunset notice or `Deprecation` / `Sunset` response header, if present: it proves the version should be gone.

## When to stop
Two versions back with identical behaviour on your three sample operations is enough. Stop when the older prefix redirects or proxies to the current code.

## Common mistakes
- Reporting that `/v1` exists. Existence alone is an inventory note.
- Guessing dozens of numbers: vendors with date versions list them in their changelog.
- Comparing an anonymous call on v1 with an authenticated one on v2.
