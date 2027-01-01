---
name: api-key-lifecycle
description: Load when users can create API keys, personal access tokens or service accounts. Follows a key from creation to removal and compares its rights with those of its owner.
pack: identity
mode: guided
when: path:*api-key*, path:*apikey*, path:*access-token*+has:session, path:*service-account*, param:api_key
cwe: CWE-613, CWE-269, CWE-522, CWE-598
tools: authz
ops: reqlab.sequencer_analyze, analyzers.authz_matrix_build, analyzers.mass_assignment_review
---
# API Key Lifecycle

## Purpose
Keys are written once by a product team and then bypass MFA, SSO, session limits and device lists. Check creation, scope, display, binding to the owner, and the end of life. Keys *found* in public places are a different subject and are never tried.

## Boundaries
- All keys belong to the operator's organisation; give them a name with `raven-check` and delete them.
- Requests with a foreign key id use the id of account B's own test key.

## Workflow
1. **Creation.** Which role may create one, and is the password asked for? Send the creation request as the lowest role. Add undocumented fields to the body: `scopes`, `role`, `user_id`, `organization_id`, `expires_at: null`. A key made for `user_id` of a colleague is privilege escalation.
2. **Rights.** Make a key with the smallest scope. Let the operator run `authz` with the owner's recorded requests and the key as second identity:
   `raven-active authz --requests owner.har --scope api.example.com -H 'Cookie: session=OWNER' --identity key='X-Api-Key: TEST_KEY'`.
   Anything beyond the scope appears in the list. Pay attention to key management itself: may a read-only key list or create keys?
3. **Display.** Does `GET /api-keys` return full keys, or only the last characters? Do audit logs, exports, webhooks or the GraphQL type contain them?
4. **Form.** Compare three or four keys. A constant prefix is good practice. A time part, a user id or only few changing characters is worth `reqlab.sequencer_analyze`.
5. **Owner changes.** After each event send one private read with the key:

| Event | Expected |
|---|---|
| owner demoted | rights shrink at once |
| owner removed from the organisation | key dead, or handed to the organisation visibly |
| owner deactivated by SSO or SCIM | dead |
| key deleted | dead within seconds to a minute |
| key rotated | old one dead after the announced overlap |
| plan downgraded, organisation deleted | dead |

6. **Places.** Is the key also taken as a URL parameter, such as `?api_key=`? Then it ends up in logs and referrers. Is a server key taken with browser CORS from any origin?
7. **Limits.** IP allow-list, environment (test or live) and expiry are promises to be checked once each. A test-mode key that reads live data is a strong result.
8. **Foreign id.** `DELETE` and `PATCH /api-keys/{id}` with B's key id.

## Evidence to keep
- Key name, id and last four characters, never the key.
- Time line for the surviving key: event, request, data returned that was created later.

## When to stop
One confirmed escalation or one surviving key after removal of the owner. Fill the other rows once, no repeats.

## Common mistakes
- Reading "key survives password change" as a bug. Keys are independent of passwords by design; survival after *removal of the person* is the issue.
- Testing revocation against a cached answer. Use a route that changes with each call.
