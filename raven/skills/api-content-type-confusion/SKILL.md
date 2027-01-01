---
name: api-content-type-confusion
description: Load when an API endpoint accepts bodies and you want to know whether another Content-Type reaches a different parser or skips a validation, CSRF or gateway rule. Covers JSON, form, XML, multipart, YAML and charset variants.
pack: api
mode: guided
when: has:api+has:json, ctype:application/xml, ctype:application/x-yaml
cwe: CWE-436, CWE-20
checks: xxe.internal_entity
ops: reqlab.textdiff_responses
---
# API Content-Type Confusion

## Purpose
Frameworks register several body readers, but the schema check, the WAF rule or the CSRF assumption was written for one. Learn which parsers are live behind a route and whether an alternative one has different consequences.

## Boundaries
- Convert an existing harmless request; do not combine the format change with an attack payload in the same step.
- On write endpoints each accepted variant creates a real object. Use an update that sets the same value again.
- If a body format is refused by a protection layer, that is the answer. This skill looks for parser differences in the application, not for ways around a firewall.

## Workflow
1. Baseline: one valid JSON request with `http_request`, save status, body and timing.
2. Send the same data, changing the header and body together:
   - `application/x-www-form-urlencoded`: `a=1&user[id]=2`
   - `multipart/form-data` with the same field names
   - `application/xml` or `text/xml`: root element named like the model, children named like the keys
   - `application/yaml`
   - `application/json` variants: `text/json`, `application/vnd.api+json`, `application/problem+json`
3. Then mismatch them: JSON body with `text/plain`, and JSON body with no `Content-Type`. Acceptance removes the preflight and matters to `csrf-json-endpoints`.
4. Distinguish "parsed" from "ignored". Change a value in the new format and see it change in the response. A 200 with default values means that the body was not read.
5. Where XML is parsed, load `xxe-inband`, or run `xxe.internal_entity` from the Active scan page on that saved request.
6. Where form is parsed, types change: everything becomes a string, `a[]=` becomes an array and `a[$ne]=` an object in some stacks. Retry the validation rule that held for JSON (length, enum, number range).
7. Compare the response side too: `Accept: application/xml`, `text/html` or `text/csv` can select a serializer that forgot to hide fields.

## Status codes
| Answer | Reading |
|---|---|
| 415 | no reader for the type, done |
| 400 naming an XML, YAML or form parser | a reader exists, fix the syntax and go on |
| 422 listing missing fields | the body was read but names did not map |
| 500 only for one type | reader exists and is not handled, look at the error text |

## Evidence to keep
- Two requests with equal meaning and different encoding, and the rule that applied to only one.
- The value that proves the body was parsed.

## When to stop
Two or three endpoints per service are representative, because readers are registered globally. Go back to single routes only when they sit on another backend.

## Common mistakes
- Changing the header but leaving a JSON body, and concluding that XML is supported.
- Claiming impact from format flexibility alone.
- Sending `multipart` without a matching `boundary`.
