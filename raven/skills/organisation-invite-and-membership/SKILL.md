---
name: organisation-invite-and-membership
description: Load when users join teams by invitation, link, domain or request. Covers role choice in the invite, token binding, acceptance by another identity, seat rules and owner takeover.
pack: access-logic
mode: guided
when: param:invite, param:invite_token, param:invitation_id, path:*invite*, path:*invitation*, path:*/members*
cwe: CWE-269, CWE-863
tools: authz
ops: reqlab.sequencer_analyze, importers.eml_import
---
# Invitations and Membership

## Purpose
An invitation is a stored permission waiting to be picked up. Check who may write it, what it says, who may pick it up and how long it lives.

## Boundaries
- Invite only mailboxes that the operator controls. A typing error in an address sends mail to a stranger.
- A few invitations are enough; hundreds are mail abuse even when the limit is missing.
- Do not try out tokens. Judge their strength from several that you received.

## Workflow
1. Record the life cycle once: create, mail, preview page, accept, list of pending invitations, resend, revoke.
2. Creation:
   - As a member without invitation rights, send the create request captured from the administrator.
   - As an administrator, ask for a role above your own: `"role":"owner"`, a numeric role id, a custom role from another organisation.
   - Look at the answer: does it return the token or the full link to the inviter? Then the inviter can accept in the name of the invited address.
3. Binding: open the link while signed in with another e-mail. Three designs exist: refuse, ask, or silently attach the current account. Silent attachment is a finding only when the product promises that the invitation is personal.
4. Changing the pending invitation: can the invited person alter `role` or `organization_id` in the accept request? Does `PATCH /invitations/9` check that invitation 9 belongs to your organisation?
5. End of life: use the link after revocation, after acceptance, after the inviter was removed, after the address was changed. Each must fail.
6. Address tricks with your own mailboxes: upper case, plus tags, an unverified account registered under the invited address. An unverified account that receives the membership is `email-verification-bypass` with a bigger effect.
7. Join by domain: does an account count as `@company.example` before the address is confirmed?
8. Membership rules: remove the last owner, demote yourself while another demotion is in progress, leave and rejoin by an old link, and move an owner with a route intended for members (`PUT /members/{id}`).

## Reading the answers
| Finding | Typical weight |
|---|---|
| member invites an administrator | high, privilege escalation |
| foreign organisation's invitation readable or editable | high, tenant border crossed |
| revoked link works | medium to high, depends on the role |
| link is reusable by several people | medium unless documented as a team link |
| invitation preview shows organisation and member names | low |

## Evidence to keep
- The mail as received (`importers.eml_import`), token masked.
- The member list before and after, with the role column.
- The rule from the product's help that says who may invite whom.

## When to stop
After one unwanted membership in your own test organisation. Remove it and note the removal.

## Common mistakes
- Reporting that a user can be added without consent, in products where administrators manage accounts by design.
- Overlooking that the token alone is the credential: a token in a `Referer` or an analytics request belongs in `referrer-token-leak`.
- Testing roles by their label while the request uses an id that maps to something else.
