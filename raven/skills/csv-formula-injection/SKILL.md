---
name: csv-formula-injection
description: Load when user-supplied text ends up in a CSV or spreadsheet export that somebody else opens. Covers checking program rules first, the characters that start a formula, delimiter breakouts and showing a realistic victim.
pack: injection
mode: guided
when: path:*export*, path:*.csv, ctype:text/csv, param:format+has:download, path:*report*+has:download
cwe: CWE-1236
tools: stored
ops: analyzers.csv_injection_review
---
# Formula Injection in Exports

## Purpose
Text that begins with `=` becomes a formula once a spreadsheet opens the file. The flaw is genuine, but heavily discounted: many programs list it as not accepted. Decide early whether it is worth anything here, then prove it with arithmetic.

## Boundaries
- `=7*6` and nothing stronger. No `HYPERLINK` to collect clicks, no `WEBSERVICE`, no DDE command.
- Plant text only in your own records, and remove it. Staff exports are opened by real employees, so tell the operator where the value may surface.
- The export is fetched with your own accounts.

## Workflow
1. Read the policy. If "CSV injection" is excluded, stop, unless step 5 turns up something else.
2. Map writer and reader. Worth testing: a low-privileged or outside person writes, a manager or support agent exports. Names, order notes, ticket subjects, user agents, referral codes.
3. The operator runs `raven-active stored --request profile.curl --read-urls https://HOST/export.csv --allow state-changing --scope HOST`. It writes an inert `=` value, and reports a hit only when a cell of the file *starts* with the character.
4. Inspect the raw bytes, not the spreadsheet view:

| Raw cell | Verdict |
|---|---|
| `=7*6` or `"=7*6"` | vulnerable; CSV quoting does not prevent a formula |
| `'=7*6`, or a leading space | neutralised, though an import wizard may trim it |
| a tab or carriage return first | OWASP counts both as formula starts: settle it in the spreadsheet program |
| `"Name: =7*6"` | harmless |
| `+`, `-` or `@` allowed, `=` blocked | incomplete filter, same effect |

5. Look for a stronger sibling: does a double quote, a newline or the separator escape the cell? `a","=7*6` that creates a new column means broken CSV encoding, so you can forge whole rows. An imported forged row (payout list, user import) is a data integrity flaw and outranks the formula.
6. Separators vary. Excel in many European locales splits at `;`, so a value `x;=7*6` opens a new cell although the file uses commas.
7. XLSX exports: a cell typed as string (`t="s"` or `t="inlineStr"`) is safe; an `<f>` element holding your text is not.

## Evidence to keep
- The write request, and the line of the export as text, and who can trigger the export.
- A picture of the cell showing 42 from the operator's own spreadsheet program.

## When to stop
When the raw file settles it. If your account can only export its own data, the victim is yourself: close it.

## Common mistakes
- Promising command execution. Current Excel disables DDE launch by default and warns several times before external content.
- Omitting the fix trade-off: prefixing a quote changes negative numbers and phone numbers such as `+49...`; suggest typed XLSX cells where that matters.
- Reporting Google Sheets behaviour for a file that is always opened in Excel, or the reverse.
