---
name: servicenow-widget-access
description: Load when a host is a ServiceNow instance or portal, to check anonymous access to widgets, knowledge articles, tables and scripted APIs, and ACL gaps for a plain user.
pack: stack
mode: guided
when: path:*/api/now/*, path:*/navpage.do*, path:*/login_with_sso.do*, path:*/kb_view.do*
cwe: CWE-862, CWE-863, CWE-200
---
# ServiceNow Widget and Table Access

## Purpose
ServiceNow checks access in several layers: public page, widget flag, table ACL, field ACL, and user criteria on knowledge bases. A page marked public with a widget that queries as the system gives data to everybody. Find the layer that was left open.

## Boundaries
- The instance holds incidents, employee data and sometimes credentials in tickets. Use `sysparm_limit=1` and stop at the first private row.
- Counting rows with long condition chains to infer hidden values is extraction; show the difference for a row of your own account only.
- Template-injection payloads for the 2024 pre-auth flaws are not for live instances. Report from version evidence.

## Workflow
1. Recognise it: `glide_user_route` and `glide_session_store` cookies, `*.service-now.com` behind a CNAME, `X-UserToken`/`g_ck` in the page.
2. Anonymous tour: portals at `/sp`, `/csm`, `/esc`; `/kb_home.do`; `/kb_view.do?sysparm_article=KB0010001` with two or three numbers that search engines or the portal already show; `/api/now/table/incident?sysparm_limit=1`, which should be 401.
3. Get `g_ck` from the public portal page's HTML. Requests to `/api/now/sp/...` need the guest session cookie together with that value in `X-UserToken`; without it a 401 proves nothing.
4. Simple List widget: `POST /api/now/sp/widget/widget-simple-list?t=<table>` with an empty JSON body. The result's `data.list` and `data.count` tell whether rows are readable. Try tables that should be internal: `incident`, `sc_req_item`, `cmdb_ci`, `sys_user`, `kb_knowledge`, `sys_attachment`, `oauth_entity`.
5. Compare field by field: a row with empty `display_field` values is filtered by field ACLs even though the table ACL let it through.
6. Scripted REST under `/api/<vendor_scope>/...`: collect the routes from portal scripts. Each resource has its own "requires authentication" and "requires ACL" switches.
7. With a plain employee or customer account: request tables and records outside the portal with the Table API, `.do?XML` or `?CSV` list exports, and `sys_attachment.do?sys_id=` of a file on your second account's ticket.

## Reading the answers
| Sign | Meaning |
|---|---|
| `"User Not Authenticated"` 401 | endpoint wants a login, or the token pair is missing |
| `"User Not Authorized"` 403 | ACL denied |
| `data.count` above 0 but empty list | rows exist, hidden by ACL: weak alone |
| "Number of rows removed from this list by Security constraints" | same, in the classic view |
| `isValid: false` in widget data | table not readable for guests |

## Evidence to keep
- Table name, widget id or API path, and one masked row.
- The guest session context: no login, and the time.
- For field gaps, the same row seen by an account that is entitled to it.

## When to stop
After one internal row per table, and after five to ten tables in total: more tables do not change the severity.

## Common mistakes
- Reporting public knowledge articles. Look for the words internal, VPN, password or runbook in an article that only staff should see.
- Concluding "secure" from a 401 on `/api/now/table` while the widget route was never tried with a token.
