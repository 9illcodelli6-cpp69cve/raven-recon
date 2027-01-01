---
name: jira-confluence-exposure
description: Load when a host runs Jira, Jira Service Management, Confluence or an Atlassian Cloud site of the target, to check anonymous projects, filters, spaces, portals and patch level.
pack: stack
mode: guided
when: tech:jira, tech:confluence, path:*/servicedesk/customer/*, path:*/rest/api/2/*
cwe: CWE-862, CWE-200, CWE-284
tools: fingerprint
---
# Jira and Confluence Exposure

## Purpose
Show what a stranger can read in an Atlassian instance: tickets, pages, user names, internal host names. Then place the server version against known flaws. Group "Anyone" in a permission scheme is the usual cause, and it is set per project or space, so one open project among hundreds is the normal find.

## Boundaries
- Open at most one issue or page that looks internal, and quote its title, not its body.
- On Atlassian Cloud only the customer's permission settings are theirs; the product belongs to Atlassian's program.
- Creating portal tickets or an account through public signup reaches support staff. Ask the operator first.

## Workflow
1. Data Center or Server: `/rest/api/2/serverInfo` gives `version`, `buildNumber` and `deploymentType`; Confluence prints `ajs-version-number` in the page head. Under a context path, repeat with `/jira` or `/confluence`.
2. `X-AUSERNAME: anonymous` in the answer proves who you are.
3. Jira, signed out:
   - `/rest/api/2/project` for visible projects;
   - `/rest/api/2/search?jql=order+by+created&maxResults=1&fields=summary`, using `/rest/api/3/search/jql` with a bounded query on Cloud;
   - `/secure/ManageFilters.jspa?filterView=popular` and `/rest/api/2/dashboard` for shared filters and boards;
   - `/rest/api/2/user/picker?query=a&maxResults=1`, which should refuse.
4. Confluence, signed out: `/rest/api/space?limit=5`, `/rest/api/content?limit=1`, `/rest/api/search?cql=type=attachment&limit=1`. Attachments and old page versions count as well as pages.
5. Service Management: `/servicedesk/customer/portals`. Open registration can give a customer account, and with it request types, the organisation's other customers in the share field, and knowledge-base spaces.
6. Version review with `search_trusted`. Flaws worth checking on old self-hosted builds: Confluence CVE-2022-26134, CVE-2023-22515, CVE-2023-22518 and CVE-2023-22527; Jira CVE-2022-0540, CVE-2020-14179 and CVE-2020-14181. The first four end in full compromise: report version and reachability only.
7. Marketplace apps add `/plugins/servlet/<name>` and `/rest/<app>/1.0/`. These carry their own access checks and are less examined than the core.

## Reading the answers
| Answer | Meaning |
|---|---|
| `[]` from `/project` | nothing is public |
| `total` above 0 in search | public issues; read one summary to judge whether that is intended |
| "You do not have permission to view this issue" against "Issue does not exist" | key oracle, low value |
| Dashboard named "System Dashboard" only | default, no finding |

## Evidence to keep
- Anonymous header, project or space key, number reported by the API, one redacted title.
- Version string with its URL, and the fixed release from the vendor advisory.

## When to stop
When you can name the open projects or spaces and one clearly internal item. Do not search the content for passwords: that is use of the leak, and the organisation can do it.

## Common mistakes
- Open-source projects run public trackers on purpose. Check the program page and the project description.
- Claiming an old CVE from a Cloud site, where `deploymentType` is `Cloud` and version numbers do not apply.
