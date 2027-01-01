---
name: oauth-account-linking
description: Load when users can connect or disconnect social, SSO or partner identities in their settings. Tests who can start a link, how accounts are matched, and what stays after unlinking.
pack: identity
mode: guided
when: has:oauth+has:session, path:*connect*+has:oauth, path:*link-account*, path:*unlink*
cwe: CWE-352, CWE-287, CWE-639
checks: oauth.missing_state_pkce
ops: analyzers.csrf_review, analyzers.oauth_oidc_callback
---
# OAuth Account Linking

## Purpose
A linked identity is a full login. Look for three errors: linking by a request the user did not intend, matching on something that is not proof of identity, and links that outlive their removal.

## Boundaries
- Needed are two accounts at the target (A, B) and two social accounts (SA, SB), all of the operator.
- Write actions are limited to linking and unlinking these. Remove all links at the end.

## Workflow
1. Record a normal link of SA to A. Separate the start (`POST /connect/google`) from the callback (`/connect/google/callback?code=...`). They fail independently.
2. **Forced link.** Get a callback URL for SB with an unused code, then open it in A's browser. If SB is now on A, whoever owns SB can log in to A. Test the start request too: a plain GET that begins linking, with a provider session already open, links without any click on the provider's page.
3. **Matching at login.** Log in to the site with a social account whose address equals A's address and that was never linked. Four behaviours are seen:

| Behaviour | Assessment |
|---|---|
| asks for A's password, then links | sound |
| logs in when the provider says `email_verified: true` and is authoritative for the domain | commonly accepted |
| logs in without looking at the flag | takeover with a provider that allows unproven addresses |
| creates a second account with the same address | confusion, see `registration-duplicate-identity` |

4. **Key.** The stable key is the pair issuer plus `sub`. Change the e-mail address of SA at the provider and log in again. Ending up in another account means that the site uses the address as key.
5. **Identifier in the body.** Mobile-style links send `{"provider":"facebook","provider_user_id":"..."}`. Put SB's id with SA's token. The server has to take the id from the token.
6. **Already linked.** Try to link SA, which belongs to A, to B. Silent moving is a bug in itself.
7. **Unlink.** After removing SA from A: does login by SA still work? Can the unlink request name a link id of B? Can the last login method be removed, leaving an account nobody can enter?
8. Was the owner asked for the password, and is there a mail about the new link? Note it, as this decides severity.

## Evidence to keep
- "Connected accounts" of A before and after, and a login through the added identity showing A's profile.

## When to stop
Once an identity that A never approved opens A. Skip remaining providers, and mention that they share the code.

## Common mistakes
- Testing in a browser that holds the sessions of A and B at once.
- Calling login with a *verified* same address takeover. The mailbox owner could have reset the password anyway.
