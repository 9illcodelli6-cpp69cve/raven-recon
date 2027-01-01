---
name: sap-web-surface
description: Load when paths such as /sap/bc/, /sap/opu/odata/ or /irj/portal appear, to inventory SAP web services, test OData authorization with own accounts and judge patch exposure safely.
pack: stack
mode: guided
when: path:*/sap/bc/*, path:*/sap/opu/*, path:*/irj/*, header:sap-server, header:sap-system
cwe: CWE-862, CWE-200, CWE-284
tools: authz
ops: analyzers.shadow_api_compare
---
# SAP Web Surface

## Purpose
SAP systems publish hundreds of ICF services, and a company usually knows only the few it built. List which answer without a login, then examine the OData services behind Fiori apps, where missing authorization checks on key fields are the realistic finding.

## Boundaries
- SAP users lock after a few wrong passwords, and locking a technical user stops business processes. No login attempt with any guessed or default user.
- Java-side deploy endpoints (`/developmentserver/metadatauploader`, `/CTCWebService/CTCWebServiceBean`) run code when used. A plain GET to see that the path exists is the limit.
- This is a system of record: no POST, PUT, MERGE or function import that changes a document.

## Workflow
1. Identify the stack. `sap-server: true`, the cookies `sap-usercontext`, `SAP_SESSIONID_<SID>_<client>` mean ABAP; `/irj/portal`, `/webdynpro/`, `saplb_*` cookies mean Java. The SID and client number in a cookie name also help to match hosts.
2. Small anonymous tour for ABAP: `/sap/public/info` (release, host, database), `/sap/public/ping`, `/sap/bc/ping`, `/sap/bc/gui/sap/its/webgui`, `/sap/bc/soap/wsdl`, `/sap/bc/webdynpro/sap/...`, `/sap/bc/ui2/flp`. For Java: `/nwa`, `/startPage`, `/webdynpro/dispatcher/`.
3. Sort by response: 200, 401 with `Basic realm="SAP NetWeaver Application Server [SID/client]"`, 403 "Service cannot be reached", 404. Only 200 and 401 services are active.
4. OData: with the operator's own portal or Fiori login, take service roots from `list_traffic` such as `/sap/opu/odata/sap/<SERVICE>_SRV/`. Save `$metadata` with `write_file`. The catalogue `/sap/opu/odata/iwfnd/catalogservice;v=2/ServiceCollection` shows more than the app uses.
5. Compare `$metadata` with traffic. Entity sets the app never calls, and properties it never displays, are the candidates.
6. Key change: `OrderSet('4500000001')` to the number of your second account; then navigation `/ToItems`, and `$expand` from an object you own to one you do not. A check on the header entity is frequently missing on the item or attachment entity (`.../$value`).
7. `$filter` on `Customer`, `Supplier` or `Plant`: leave the filter out once with `$top=1`. If the back end relied on the app to send it, a foreign row returns.
8. Place the release with `search_trusted`. Points that changed SAP exposure: CVE-2020-6287 (Java, LM configuration wizard), CVE-2022-22536 (ICM request handling), CVE-2025-31324 (Visual Composer uploader).

## Reading the answers
| Answer | Meaning |
|---|---|
| `/IWFND/CM_CONSUMER/...`, "No authorization to access Service" | start authorization missing: correct |
| `/IWBEP/CX_MGW_BUSI_EXCEPTION` | your key reached the business code |
| `x-csrf-token: Required` | write is protected against CSRF, not against wrong owners |
| `/sap/public/info` with data | low; some programs exclude it |

## Evidence to keep
- SID, client, service name, entity and key, with amounts and names masked.
- The same entity from both own accounts.

## When to stop
After one foreign business object, or when a path is known to be exploitable only by uploading or configuring something.

## Common mistakes
- Sending a request without `sap-client` and reading the default client's login page as "blocked".
- Claiming code execution from a 200 on the uploader path: patch and workaround are not visible that way.
