---
name: idempotency-key-misuse
description: Load when requests carry an Idempotency-Key, request id or client-generated transaction reference. Tests key scope, changed payloads, reuse across users and replies replayed to the wrong caller.
pack: access-logic
mode: guided
when: header:idempotency-key, header:x-idempotency-key, header:x-request-id+has:payment, param:idempotency_key, param:transaction_id+has:json
cwe: CWE-837, CWE-639
ops: analyzers.race_conditions_review, reqlab.textdiff_responses
---
# Idempotency Keys

## Purpose
An idempotency layer stores "this key gave this answer". That makes it a cache of private responses and a gate in front of valuable actions. Both roles can be wrong: the cache may answer a stranger, and the gate may open when the key changes.

## Boundaries
- Choose a cheap object as payload, such as a draft invoice, test order or note.
- Keys used in the cross-account test come from your own two accounts. Never try key values that you did not create.
- All steps write. Plan five or six requests in total and hand them to the operator as a numbered list.

## Workflow
1. Find the key: `Idempotency-Key`, `X-Idempotency-Key`, `X-Request-Id`, or body fields such as `client_reference`, `nonce`, `transactionId`, `clientMutationId`. Is it random per attempt, or derived from something like the cart id?
2. Base case: same key, same body, twice. Expected: one object and the same answer. If two objects exist, the key is decorative; continue with `limited-action-race`.
3. Same key, different body (another amount or another recipient). The correct reaction is an error, commonly 422 or 409. An old success for a changed request is dangerous to integrators: the client believes that payment 2 happened.
4. Scope of the key. B sends A's key with a body of B's own:
   - B receives A's stored answer → disclosure across accounts
   - B's request is not executed → B can be blocked by someone who can predict keys
   - B gets an object of their own → scoped correctly
   Repeat across endpoints: does a key used on `/orders` suppress a call to `/refunds`?
5. Errors: first request fails on validation, second has the same key and a repaired body. Stored failures make a user unable to pay; stored successes of a failed charge are worse.
6. Parallel pair with one key: a proper layer answers the second with 409 while the first is running. Two objects mean that the key is stored only after the work.
7. Gate role: an action is limited to once "because" the client sends a fixed key. Send a new one, or none at all, and watch whether the limit disappears.
8. Lifetime: keys usually expire, 24 hours being a common choice. If a captured request can be sent again after expiry with effect, the real replay protection is missing.

## Reading the answers
| Header or field in the second reply | Hint |
|---|---|
| `Idempotent-Replayed: true` or similar | answered from the store |
| the same object id and creation time | replay |
| new id | executed again |
| the same id, other user's session | scope error |

## Evidence to keep
- A small grid: key, account, body hash, returned object id, time.
- For disclosure: the field in B's reply that only A had.

## When to stop
When one of the three properties (single execution, payload binding, account binding) is broken. A missing key on its own is a robustness remark, so do not test further just to lengthen the list.

## Common mistakes
- `X-Request-Id` is often only for tracing. Show that it changes behaviour before you build on it.
- Judging scope with two users of one merchant account, where sharing is intended.
- Overlooking the gateway: the payment provider has its own key, which your request never touches.
