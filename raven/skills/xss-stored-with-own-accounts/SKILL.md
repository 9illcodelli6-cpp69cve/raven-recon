---
name: xss-stored-with-own-accounts
description: Load when a field you can save (profile, comment, ticket, file label) is shown later on another page. Finds every page that displays it and proves stored XSS between two accounts you own.
pack: client
mode: guided
when: has:form+has:login, has:two-accounts+has:html, has:cookie+has:form
cwe: CWE-79
tools: stored, crawl
ops: analyzers.reflection_map_markers, analyzers.reflection_map_find
---
# Stored XSS with Your Own Accounts

## Purpose
Map where saved text is displayed, by whom it is seen, and which of those views forgets to encode it. The saving form is rarely the weak page; the weak one is a notification, an export preview, an old mobile view or an admin list.

## Boundaries
- The writer and the reader are both the operator's accounts, in a workspace, team or private thread with nobody else inside.
- Never save a live payload in a public profile, review, forum or support queue. Use the inert marker there, and only if the program allows test posts.
- Writing needs the state-changing permission, so the operator starts it. Remove every entry afterwards.

## Workflow
1. List the write requests from `list_traffic` and the forms in `list_endpoints`. Mark fields with free text: display name, company, address line, file label, tag, webhook name, custom field, calendar title.
2. Derive one marker per field with `toolkit_run("analyzers.reflection_map_markers")`, so that a hit on a distant page names its field.
3. Hand over the command, with the captured request in `write.http`:
   `raven-active stored --request write.http --read-urls https://app.example.com/team --crawl --scope app.example.com -H 'Cookie: A' --identity reader='Cookie: B' --allow state-changing`
   It writes markers, then special characters, then one inert breakout per context, and restores updates.
4. While the markers are live, ask the operator to open views the crawler misses: mail notifications, PDF or print view, CSV export, activity log, search suggestions, mobile site, and the page shown when the object is deleted.
5. For a JSON API behind a single-page app the server answer looks harmless. Search the bundle for `dangerouslySetInnerHTML`, `v-html`, `innerHTML` and `[innerHTML]` near the field name, then let the operator look at the rendered page.
6. Confirm once in a browser as account B with `alert(document.domain)`, in the private space only.

## Reading the answers
- Encoded in the list but raw in the tooltip or `data-` attribute: look for code that reads the attribute back and writes it as HTML.
- Encoded twice (`&amp;lt;`): that view is safe, and another consumer may decode one layer.
- Field limited by the browser form only: the API often accepts longer text and markup.
- Name fields that B sees without opening anything are worth more than a page B must visit.

## Evidence to keep
- The write request, the page URL where it fires, and which role sees it.
- Proof that account B, not only the author, runs it.
- The list of entries created and removed.

## When to stop
Stop a field after its first proven view and note the others as also affected. Stop everything if a marker shows up in a place other customers can see, and have it removed at once.

## Common mistakes
- Reporting self-XSS: text only its author can ever see needs a second step, such as login CSRF or a shared object.
- Testing one field at a time with the same marker and losing track of the source.
- Forgetting the update path: creation may be filtered while the edit call is not.
