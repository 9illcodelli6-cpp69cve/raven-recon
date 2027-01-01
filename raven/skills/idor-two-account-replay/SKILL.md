---
name: idor-two-account-replay
description: Load as the first access-control pass when the operator has two own accounts of equal rank and captured traffic. Replays account A's reads as B and anonymously, then sorts the answers.
pack: access-logic
mode: auto
when: has:two-accounts, has:login+has:api, has:session+has:json
cwe: CWE-639, CWE-862
tools: authz
ops: analyzers.authz_matrix_build, analyzers.json_diff_classify_access
---
# Two-Account Replay

## Purpose
Cover the whole captured surface once, mechanically, before any clever testing. The output is a matrix of endpoint against identity that tells you which of the narrower access skills is worth loading.

## Boundaries
- Both accounts belong to the operator and hold seeded, recognisable data.
- Keep the run read-only. Replaying writes belongs to `idor-write-operations` and needs the state-changing permission.
- Session values stay with the operator; you only refer to the accounts as A and B.

## Workflow
1. Ask the operator to prepare the accounts so that they cannot legitimately share anything: different workspaces, no mutual invitation, no common team. Every private field of A gets a unique word, such as `ravenA-invoice-7f3`.
2. A clicks through every feature once with capture on: list, detail, edit form, export, settings, billing, notifications. Coverage of the capture is coverage of the test. Single-page apps load some calls only on hover or scroll. Without a capture tool at hand: `raven-active proxy ./rec --scope app.example.com --browser`, then `raven-active proxy ./rec --seeds a.har`.
3. Collect A's own identifiers (user id, e-mail, object ids) with `toolkit_run("analyzers.id_patterns_extract", ...)` on a few responses. They are the evidence that an answer belongs to A.
4. Hand over the run:
   `raven-active authz --requests a.har --scope app.example.com -H 'Cookie: SESSION_A' --identity b='Cookie: SESSION_B' --owner-ids A_USER_ID --owner-ids A_ORDER_ID --json authz.json`
   Add `--other-ids` with a few ids of B for the reverse direction, and `--variants` to try the neighbouring API version on refused reads.
   If sessions end during the run, `--login recipe.json` renews A's and `--identity-login b=b.json` B's; `--identity-file b=state.json` takes a browser state or HAR of B instead.
5. Sort the rows by the table below, and replay each candidate once by hand with a fresh session of B.
6. For responses saved outside the tool, build the same picture offline with `analyzers.authz_matrix_build`.

## Reading the answers
| B's answer compared with A's | Meaning |
|---|---|
| contains A's unique word or A's id-linked fields | object-level failure, continue with the matching skill |
| same status and length, B's own data | the route ignores the id and uses the session, fine |
| 200 with an empty list or `null` | soft denial, fine |
| reduced object (name, avatar) | maybe a public profile by design, check the interface |
| anonymous gets it too | missing authentication, higher severity, or a public resource |
| cell `csrf-refused` | refused for the token only, so the access check is not tested |
| cell `not-signed-in`, `session-ended` | no live session, nothing learned |
| 500 for B, 403 elsewhere | the check runs late; try sibling routes of that controller |

## Evidence to keep
- A's answer, B's answer and B's answer for a random id of the same shape: three captures per claim.
- The account setup, in one line, that shows no sharing relation existed.

## When to stop
- After one proven object per controller. Ten routes served by the same missing check are one report.
- When B's session has expired in the middle of the run: discard the rows after that point and repeat them.

## Common mistakes
- Accounts in one organisation, where colleagues are supposed to see each other.
- An `Authorization` header of A left in place while only the cookie was swapped.
- Trusting a CDN hit: a response with `Age` or `X-Cache: HIT` may be A's copy and not an access decision. That is `web-cache-deception`.
