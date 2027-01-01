---
name: aspnet-webforms-viewstate
description: Load for .aspx pages with __VIEWSTATE fields. Covers ViewState protection and published machine keys checked offline, page methods, redirects that keep running, and axd handlers.
pack: stack
mode: guided
when: path:*.aspx, path:*.asmx*, param:__viewstate, tech:asp.net+path:*.axd*, tech:telerik-ui-for-asp.net-ajax
cwe: CWE-502, CWE-321, CWE-862, CWE-698
checks: exposure.files, access.bypass_403
ops: analyzers.viewstate_review, analyzers.html_forms_extract, importers.wsdl_inventory
---
# ASP.NET Web Forms and ViewState

## Purpose
Web Forms keeps page state in the browser, protected only by the site's `machineKey`. Determine how that state is protected without sending anything dangerous, then test the page model's own authorization gaps.

## Boundaries
- A known `machineKey` equals remote code execution. Matching it offline is the proof; never send a generated serialised object.
- The `WebResource.axd` padding test needs thousands of requests. Skip it on live sites.
- Telerik upload and dialog handlers are judged from version and presence.

## Workflow
1. Save a page and run `toolkit_run("analyzers.viewstate_review", ...)`. Keep `__VIEWSTATE`, `__VIEWSTATEGENERATOR`, `__EVENTVALIDATION` and `__VIEWSTATEENCRYPTED`.
2. Decode the value in `run_command` and read the first bytes.

| Start of the value | Meaning |
|---|---|
| `/wE` (bytes FF 01) | readable state, probably signed; the last 20 or 32 bytes are the signature |
| no FF 01, field `__VIEWSTATEENCRYPTED` present | encrypted |
| very short, same on each load | session-stored or trimmed |

3. Readable state: list the strings. Connection details, internal ids, hidden prices and column names occur. Values there are only as safe as the signature.
4. Signature: patched .NET enforces it since 2014, whatever the page says, so a missing signature means an old server. Published machine keys are the live risk: Microsoft warned in February 2025 of more than 3,000 keys copied from documentation. Have the operator compare offline with a public key list (tools such as Blacklist3r or badsecrets work from page, generator and field).
5. Execution after redirect: request protected `.aspx` pages anonymously and read the body of the 302. `Response.Redirect(url, false)` lets the page finish, and the HTML follows the header.
6. Page methods: search scripts for `PageMethods.` and `.aspx/`. Call `POST /Page.aspx/GetItems`, `Content-Type: application/json; charset=utf-8`, body `{}`. Static `[WebMethod]` functions do not run `Page_Load`, so checks written there or in the master page are absent. An error names the missing parameter.
7. `.asmx` pages list their operations; `?WSDL` gives the types. Load `soap-wsdl-testing` for the calls.
8. Hidden controls: event validation blocks posts to controls that were not rendered, unless the page sets `EnableEventValidation="false"`. If the field is absent, a `__EVENTTARGET` for an admin button is worth one test on your own object.
9. Addresses: `/(S(abc))/admin/page.aspx` inserts a cookieless session segment that IIS path rules and proxies may not expect. `access.bypass_403` handles the general forms, so add this one by hand.
10. Handlers: `/trace.axd`, `/elmah.axd`, `/Telerik.Web.UI.WebResource.axd?type=rau`. An answer naming the RadAsyncUpload handler, with a Telerik version before 2020.1.114, points to CVE-2019-18935.

## Evidence to keep
- Generator, the first 20 characters and the length of the state, and the algorithm that matched. The key itself goes to the program through its secure channel only.
- The 302 with the content that followed it.
- Page method request and an answer limited to one masked record.

## When to stop
An unknown key after the public list is a dead end: do not brute-force it. After a key match, stop all testing of that site.

## Common mistakes
- Reporting readable ViewState alone as critical.
- Following redirects automatically and losing the leaked body.
- Sending page method calls as form data, which returns the page instead of JSON.
