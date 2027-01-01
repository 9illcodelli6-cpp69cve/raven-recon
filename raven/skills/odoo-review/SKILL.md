---
name: odoo-review
description: Load when a host runs Odoo or you hold Odoo addons, to check the database manager, portal tokens, RPC access rules and public controllers that use sudo.
pack: stack
mode: guided
when: path:*/web/database/*, path:*/web/session/*, path:*/web/dataset/*, path:/web/assets/*, path:/jsonrpc
cwe: CWE-862, CWE-639, CWE-284
tools: authz, routes
---
# Odoo Review

## Purpose
Odoo's ORM enforces model access and record rules for the current user, until a controller or method calls `sudo()`. Find the public or portal entry points where that happens, and the configuration pages that should not face the Internet.

## Boundaries
- `/web/database/manager` can back up, duplicate and drop the whole database behind one master password. Look at the page; submit nothing.
- Never call `create`, `write`, `unlink` or an `action_*` method on a production company system without the operator's consent and an own record.
- Portal documents show prices, addresses and bank details: own orders only.

## Workflow
1. Version: POST `/web/webclient/version_info` with `{"jsonrpc":"2.0","params":{}}`, or the `version()` call on `/xmlrpc/2/common`. A suffix `+e` marks Enterprise. `/website/info`, where enabled, lists installed applications.
2. `/web/database/selector` and `/web/database/list`: names of databases mean that `list_db` is not switched off. A manager page that warns about a missing master password is urgent.
3. Portal links: `/my/orders/<id>?access_token=<uuid>`, `/my/invoices/<id>`, `/my/tickets/<id>`, `/my/tasks/<id>`. Test on two own accounts: no token, the other document's token, and `report_type=pdf&download=true`, which may take another path.
4. Files: `/web/content/<attachment_id>` and `/web/image/<model>/<id>/<field>`. Attachments follow the access of the record they hang on, and `public=True` ones do not. Check an attachment of your own ticket while signed out.
5. Portal user over RPC: `/web/dataset/call_kw` with `model`, `method`, `args`, `kwargs`. Use `check_access_rights` style questions first, then `search_read` with `limit: 1` and named fields on `res.partner`, `sale.order`, `mail.message`, `project.task`, and custom models. Any method without a leading underscore can be called from outside.
6. Mail thread: portal chatter accepts a record `token`, `hash` and `pid`. See whether internal notes (`subtype` Note) appear for the portal user.
7. With addon source: `raven-active routes ./addons` lists controllers with their `auth` value and marks `sudo_by_id`, a `sudo()` on a record that the caller chooses. Then `grep -rnE "auth=['\"](public|none)['\"]|csrf=False|\.sudo\(\)|t-raw|safe_eval|cr\.execute\(" .` For each public route, ask which record id comes from the request and what stands between it and `sudo().browse(id)`. Then read `ir.model.access.csv` for lines with an empty group and read permission.

## Reading the answers
| Answer | Meaning |
|---|---|
| `odoo.exceptions.AccessError` naming the model | model or rule blocks it |
| `SessionExpiredException` | route needs a login |
| `MissingError` | the id passed the access check but no record exists |
| `"debug"` with a traceback | normal for JSON-RPC errors; not a finding alone |

## Evidence to keep
- Version and edition, route or model with method, and both portal accounts' ids.
- In source: module, file, line of `sudo()`, and the missing token or rule.

## When to stop
At the first foreign field value. In a source audit, when all `public` and `user` routes of custom addons are classified.

## Common mistakes
- Reporting that an administrator can run Python in server actions: that is a feature.
- Testing with an internal user when the claim is about portal users.
