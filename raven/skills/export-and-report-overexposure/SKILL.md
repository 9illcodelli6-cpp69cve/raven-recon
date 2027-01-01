---
name: export-and-report-overexposure
description: Load when the product produces CSV, XLSX, PDF or scheduled reports. Compares columns and rows of the export with what the same user may see on screen.
pack: access-logic
mode: guided
when: path:*export*, path:*report*, param:format, param:columns, param:fields+has:download
cwe: CWE-213, CWE-863
tools: authz
ops: analyzers.json_diff_compare, analyzers.pii_scan, reqlab.http_raw_diff_requests
---
# Exports That Say Too Much

## Purpose
Reports are usually built by a separate service with a broad database user and its own query. Check three things that the screen does right and the report may not: which rows, which columns, which reader.

## Boundaries
- Fill your own organisation with 5 to 10 dummy records, so that every export is small and every row known.
- One export per question. Generation costs the target real work and can queue behind other customers.
- If a file contains people you did not create, keep only the header line and the row count.

## Workflow
1. Give the restricted account a clear limit: a role without salary, a team member who sees only their own customers, a field marked as private.
2. Export as that account and compare with the screen:
   - **Rows:** archived, deleted, other teams', drafts, hidden by filter
   - **Columns:** internal ids, notes, cost price, e-mail, IP address, last login, token fields
   - **Extras:** hidden sheets, cell comments and document properties in XLSX; text beneath black bars in PDF; raw data inside an embedded chart
   For saved files `run_command` can unzip the XLSX offline and list the sheets with `state="hidden"`.
3. Examine the request. Parameters such as `columns`, `fields`, `template_id`, `filters`, `team_id` and `all=true` are trusted more often than in the list route. Add one column that the interface does not offer, named as in the administrator's export.
4. Replace the filter: remove it, or give the identifier of your other team. An empty filter that means "everything" is the most common row failure.
5. Report definitions are objects: may B open, run or edit A's saved report? With whose rights does it run, those of the author or of the reader? A report shared by an administrator and run with the author's rights hands data to the viewer.
6. Scheduled delivery: can the recipient field hold any address, and does delivery continue after the author has left? Use your own mailbox.
7. Dashboards and public report links: does the embedded chart request accept other dimensions? Test one extra dimension.
8. Access to the finished file by another account is a question for `idor-file-downloads-and-exports`; formulas in cells are for `csv-formula-injection`.

## Reading the answers
| In the file, not on the screen | Weight |
|---|---|
| columns of a role above | as severe as the field |
| rows of other teams | high |
| own data in more detail | none or low |
| internal numeric ids | low, useful for other tests |

## Evidence to keep
- Screen and file side by side, with the surplus column or row marked, values of dummy data only.
- The line from the role description that excludes the field.

## When to stop
One surplus column group and one surplus row group are the maximum needed. Delete saved reports and schedules afterwards, especially those that send mail.

## Common mistakes
- Comparing an administrator's export with a member's screen.
- Ignoring that the detail page shows the same column to the same user.
- Opening downloaded workbooks with macros or external links enabled.
