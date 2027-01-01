---
name: file-import-api-review
description: Load when an application imports CSV, XLSX, JSON, XML, ICS or ZIP data, or migrates data from a URL. Tests what the import job trusts that the normal form does not, using tiny files in your own workspace.
pack: api
mode: guided
when: path:*import*+has:session, has:upload+has:api, path:*migrat*
cwe: CWE-915, CWE-639, CWE-611, CWE-918
checks: xxe.internal_entity, ssrf.oob
ops: analyzers.csv_injection_review, analyzers.mass_assignment_fields
---
# File Import API Review

## Purpose
Import runs in a background worker, with a service identity, over its own code path. Validation, ownership and plan limits which the form enforces are frequently missing. The file is just a carrier; what matters is the record it creates.

## Boundaries
- Files have two to five rows. Large files, deep archives and high compression ratios are off the table.
- Import into an empty test workspace, since a bad mapping may overwrite existing entries.
- Imported contacts or users can trigger invitations: use only addresses that you own.

## Workflow
1. Record a full cycle: upload, mapping, preview, start, status, error report, undo. Note the endpoint and ids of each step; most of them accept an id that can be tested for ownership.
2. Download the template and an export of the same object type. The export usually shows more columns than the template offers; an importer shared with the exporter accepts them all.
3. Add columns one at a time to an own record: `id`, `owner_email`, `org_id`, `role`, `status`, `created_at`, `price`, `is_verified`. Read the stored object afterwards.
4. References: a row whose `project_id`, `parent_id` or `assignee` belongs to your second workspace. Look for a link across the boundary, or for the referenced object's name in the preview or the error report. "Project 'Secret plan' is archived" leaks just as well.
5. Update by key: many importers update when `id` or `email` exists. Use the id of an object of your other account, with approval, and one harmless column.
6. Mapping step: the client sends `{"column":"Name","field":"name"}`. Put a model field that the selection box does not offer in `field`.
7. Format-specific trust:
   | Format | Test |
   |---|---|
   | XLSX, ODS, XML, ICS with XML parts | external entity by `xxe-in-documents` |
   | ZIP | entry names, by `zip-and-archive-extraction` |
   | YAML | a harmless language-specific tag, which should be refused |
   | JSON export re-imported | edited internal fields, signatures, embedded file paths |
   | CSV | formula text which reaches a later export, by `csv-formula-injection` |
8. Import by URL: give your callback host and proceed with `webhook-sender-ssrf` or `ssrf-url-parameters`. Attachments referenced by `image_url` columns are fetched as well, and often by another component than the main file.
9. Limits: does the import create entries beyond the plan's maximum, or values the form rejects (negative price, past date)? One extra record shows it.

## Evidence to keep
- The file itself, as text, with the decisive cell marked.
- The refusal of the same value by the form or API, and the record after import.

## When to stop
When one column or one reference breaks a rule that the normal path enforces. Undo the import and check that the records are gone.

## Common mistakes
- Trusting the preview: validation may happen only there, and the start request can carry different data.
- Judging before the worker finished.
- Presenting self-inflicted damage in your own workspace as impact.
