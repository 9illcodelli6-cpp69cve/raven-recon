---
name: aws-cognito-review
description: Load when an application uses Amazon Cognito (cognito-idp hosts, amazoncognito.com login, userPoolId or identityPoolId in JavaScript). Covers open sign-up, writable attributes, token mix-ups and guest identity pools.
pack: cloud-supply
mode: guided
when: tech:amazon*cognito, path:*cognito*, param:cognito*, param:identitypoolid
cwe: CWE-287, CWE-269, CWE-915
checks: jwt.signature_not_verified, jwt.expired_accepted
tools: jsrecon
ops: analyzers.cloud_assets_find, analyzers.jwt_inspect
---
# Amazon Cognito Review

## Purpose
Cognito exposes its own public API next to the application's screens. What the interface hides (sign-up, attribute edits, other login flows) is often still open there, because it is set per app client and not by the front end.

## Boundaries
- Everything here runs on accounts you created. Do not submit other people's addresses to `SignUp` or `ForgotPassword`: they receive a message.
- Cognito endpoints are AWS hosts. Check that the program covers its user pool, and leave AWS's own service alone.
- Temporary AWS credentials from an identity pool are credentials. Show that they are issued and to which role; do not enumerate the account with them.

## Workflow
1. Recover the identifiers with the `jsrecon` tool or from saved scripts: region, `userPoolId` (`eu-west-1_xxxx`), app client ids, `identityPoolId` (`region:uuid`), hosted login domain. Several client ids usually mean an old or administrative client is still active.
2. The user pool API is `POST https://cognito-idp.<region>.amazonaws.com/` with `Content-Type: application/x-amz-json-1.1` and `X-Amz-Target: AWSCognitoIdentityProviderService.<Action>`. Hand the operator ready `curl` commands for their own account.
3. **Sign-up.** If the product is invite-only, try `SignUp` with your own address. `NotAuthorizedException: SignUp is not permitted for this user pool` closes the question. A confirmed user is only a finding if the application then lets that user in.
4. **Attributes.** `GetUser` with your own access token lists attributes. Look for `custom:role`, `custom:tenant_id`, `custom:plan`. Try `UpdateUserAttributes` on your own record, renew the tokens, and see whether the ID token and the application accept the new value.
5. **Email as identity.** Change your own `email` to a second address you control. Without `AttributesRequireVerificationBeforeUpdate` the new value is live at once with `email_verified` false. If the backend matches users by email and ignores that flag, this is account takeover. Prove it between your two accounts.
6. **Token type.** Send the ID token where the access token is expected, and the reverse. Access tokens carry `token_use: access`, `client_id` and `scope`; ID tokens carry `aud` and `token_use: id`. Repeat with a token from a different app client of the same pool.
7. **Identity pool.** `GetId` and then `GetCredentialsForIdentity` without a login shows whether guests get a role. Record the issuance and hand the question of the role's rights to the operator; `aws-iam-policy-reading` helps if the policy is in source you hold.

## Evidence to keep
Client id, action name, your user's `sub`, attribute value before and after, and the decoded token claims with the signature removed. For step 5, both of your accounts and the moment the session switched.

## When to stop
- An attribute change that the application ignores ends that branch; put the value back.
- Stop after the first privileged page opened by an altered attribute, before using what it offers.
- `TooManyRequestsException` means wait, not a faster client.

## Common mistakes
- Calling a visible pool id or client id a leak. They are public configuration.
- Reporting guest credentials as such: that is a feature, and the finding is an excessive role behind them.
- Reading old ID tokens after an attribute change; the claims only move with a new token.
