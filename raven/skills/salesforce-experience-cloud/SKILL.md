---
name: salesforce-experience-cloud
description: Load when a portal runs on Salesforce Experience Cloud (paths with /s/ and sfsites/aura), to test what the guest user and a self-registered user can read through Aura and Apex.
pack: stack
mode: guided
when: path:*/s/sfsites/*, path:*/sfsites/aura*, path:*/services/apexrest/*
cwe: CWE-862, CWE-863
tools: crawl, jsrecon
---
# Salesforce Experience Cloud

## Purpose
A public Salesforce site runs as a real user called the guest user. Its object permissions, sharing rules and the Apex classes open to it decide what the Internet can read. Find objects or Apex methods that answer with records the page never shows.

## Boundaries
- One record of one object is enough. Request a page size of 1 and never walk through pages.
- Salesforce's own infrastructure is Salesforce's program; the customer's sharing settings and Apex are the target here.
- Create, update and file-upload actions stay with the operator and use their own record.

## Workflow
1. Open the site and take the Aura call from `list_traffic`: a POST to `/s/sfsites/aura` (or `/<site>/s/sfsites/aura`, `/aura`) with form fields `message`, `aura.context` and `aura.token`. For a guest the token is `null` or `undefined`.
2. Keep `aura.context` from the real request. It holds `fwuid` and `loaded` hashes; a stale one is answered with `clientOutOfSync` and the right `fwuid`.
3. List objects: the action `serviceComponent://ui.force.components.controllers.hostConfig.HostConfigController/ACTION$getConfigData` returns `apiNamesToKeyPrefixes`. Names ending in `__c` are custom; write them down with `write_file`.
4. Ask for one row: `.../lists.selectableListDataProvider.SelectableListDataProviderController/ACTION$getItems` with `entityNameOrId`, `pageSize: 1`, `currentPage: 0`, `getCount: false`. Start with custom objects, then `Case`, `Contact`, `Account`, `ContentDocument`, `User`.
5. Apex: search the page's scripts for `apex://<Class>/ACTION$<method>` and for `ApexActionController`. Each method takes named parameters, often a record id. `@AuraEnabled` code runs without object and field checks unless the author added them, and `without sharing` drops record rules too.
6. Repeat with a self-registered account if the site allows registration and the program agrees: the authenticated profile commonly sees more, including accounts of other external users.
7. Look also at `/s/recordlist/<Object>/Default`, `/services/apexrest/<name>` and older Visualforce pages with `/apexremote`.

Id prefixes help to read results: `001` Account, `003` Contact, `005` User, `500` Case, `069` ContentDocument, `068` ContentVersion, `a0X` style for custom objects.

## Reading the answers
| Answer | Meaning |
|---|---|
| `"state":"SUCCESS"` with an empty `result` | object allowed, no shared records |
| `"state":"SUCCESS"` with a record | compare each field with the public page |
| `INSUFFICIENT_ACCESS` or "You do not have access" | permission is set correctly |
| `"state":"ERROR"` naming a missing parameter | Apex method is reachable: read the script for its signature |

## Evidence to keep
- The decoded `message` JSON, object or class name, and one redacted record.
- Proof that the caller is the guest: no session cookie `sid` in the request.
- Why the record is private: a field such as internal comment, phone, or another person's case.

## When to stop
At the first private record per object type. If it is a large object, say that the count was not taken.

## Common mistakes
- Reporting Knowledge articles, topics or product lists that the site shows anyway.
- Calling object names from `getConfigData` a data leak.
- Testing only standard objects; the serious leaks are usually custom ones and Apex.
