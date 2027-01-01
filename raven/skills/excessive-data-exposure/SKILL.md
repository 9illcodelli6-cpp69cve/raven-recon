---
name: excessive-data-exposure
description: Load when API responses carry more fields than the interface shows, especially in lists, nested user objects and search results. Separates a reportable leak from harmless extra data with one redacted record.
pack: api
mode: guided
when: has:api+has:json, has:json+has:session, has:json+has:search
cwe: CWE-213, CWE-200
ops: analyzers.api_schema_infer, analyzers.api_schema_signals, analyzers.mass_assignment_fields, reqlab.json_flatten
---
# Excessive Data Exposure

## Purpose
Serializers often return the whole database row and leave filtering to the front end. Find the field that the caller has no business seeing, and say whose data it is and who can read it.

## Boundaries
- Judge with your own two accounts first. If another customer's record comes back, one record is the proof; mask it before it is stored and do not open the next page.
- A leaked password hash, token or key is recorded by type and length, never cracked or tried.

## Workflow
1. Pick endpoints where one person's data is shown to another: comments with an `author`, member lists, search and autocomplete, public profiles, order tracking, reviews, shared documents, activity feeds.
2. Fetch each once with `http_request` and flatten it with `reqlab.json_flatten`. Use `analyzers.api_schema_signals` on saved samples to sort field names by sensitivity.
3. Compare the field list with the screen that uses it. Fields nobody renders are candidates; fields that the other user knowingly published are not.
4. Look one level deeper than the object you asked for: `order.customer.addresses`, `comment.author.email`, `project.owner.settings`, `team.members[].last_login_ip`.
5. Ask for more: `expand=`, `include=`, `fields=*`, `embed=`, `view=full`, `verbose=1` change the serializer in many APIs. Use names seen in scripts or docs, not guesses in bulk.
6. Check less obvious carriers: the JSON state embedded in HTML (`__NEXT_DATA__`, `window.__INITIAL_STATE__`), create and update responses (often the unfiltered model), error bodies that echo the record, and export files.
7. Confirm from the perspective that matters. Put a marker in account B's private field (a phone number you own, for example) and read it back from account A or anonymously.

## Is it reportable
| Field of another user | Usual verdict |
|---|---|
| reset token, session id, API key, MFA secret | critical or high, exploitable directly |
| email, phone, address, birth date, precise location | medium to high, depends on how many can be reached |
| hash of a password | high, even without a crack |
| internal numeric id, creation time, feature flags | informational, useful for chaining |
| `is_admin`, role, plan | informational unless it targets attacks |

Your own data returned to you is not a leak, whatever the field is called.

## Evidence to keep
- The path of the JSON field, one masked value, and the account that read it.
- A screenshot or note of the interface showing that the field is not displayed.
- An honest statement of reach: which ids an attacker can supply, without having tried them.

## When to stop
One field, one foreign test record, one confirmation from the reading account. Counting affected users is the vendor's work.

## Common mistakes
- Listing twenty harmless fields and burying the one that matters.
- Missing that a mobile or older endpoint returns a richer object than the web one.
- Calling a documented public attribute private because it looked personal.
