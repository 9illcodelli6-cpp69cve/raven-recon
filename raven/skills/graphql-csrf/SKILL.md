---
name: graphql-csrf
description: Load when a GraphQL endpoint authenticates with a cookie. Checks whether it executes mutations sent as GET, form, text/plain or multipart requests, which another site can issue without a preflight.
pack: api
mode: auto
when: has:graphql+has:cookie, has:graphql+has:session
cwe: CWE-352
tools: graphql
ops: analyzers.cookies, analyzers.graphql_security_review
---
# GraphQL Cross-Site Request Forgery

## Purpose
JSON bodies force a preflight, and many GraphQL servers rely on that without knowing it. If the server also takes simple encodings, a foreign page can run mutations with the visitor's cookie. Three conditions must hold together: cookie authentication, a simple request that executes, and a cookie that is sent cross-site.

## Boundaries
- The transport is proven with `mutation{__typename}`, which changes nothing.
- The browser demonstration uses your own logged-in test account and a page on your machine, with a reversible mutation such as a changed display name.

## Workflow
1. Run `raven-active graphql https://app.example.com/graphql --scope app.example.com -H 'Cookie: OWN'`. It sends the no-op over GET, form and `text/plain` with a foreign `Origin` and reports `get_mutation` or `csrf` together with whether a cookie was in use.
2. No cookie, no issue: a token in `Authorization` cannot be attached by another site. Check that the cookie alone authenticates by leaving out every other header, including `X-CSRF-Token`.
3. Examine the cookie with `analyzers.cookies`.
   | SameSite | Consequence |
   |---|---|
   | `None` | all simple forms work |
   | `Lax` | only top-level GET navigation works, so GET mutations are decisive |
   | absent | treated as Lax by Chromium, with a two-minute allowance for POST after the cookie is set |
   | `Strict` | needs a position on the same site, such as a subdomain |
4. If form and text are refused, check `multipart/form-data` where the schema has an `Upload` scalar. The upload convention uses the fields `operations` and `map`; the body is a simple request.
5. Recognise the defences. Apollo Server 4 blocks by default with "This operation has been blocked as a potential Cross-Site Request Forgery (CSRF)" unless a header such as `Apollo-Require-Preflight` or `X-Apollo-Operation-Name` is present. Since these headers themselves need a preflight, that is effective.
6. Choose the mutation that gives the finding its value: change email, add a member, create a key, link an identity. Confirm from the schema that it needs no password or second factor.
7. Write the demonstration: an auto-submitting form with one hidden field `query`, or a link for GET. The operator opens it in the browser where the test account is signed in.

## Evidence to keep
- The simple request with its foreign `Origin`, and the changed state of the test account.
- `Set-Cookie` line with its attributes, browser name and version.

## When to stop
One working encoding with one meaningful mutation. Queries over GET are not CSRF, since the foreign page cannot read the answer.

## Common mistakes
- Claiming CSRF from a command-line request in which you set the cookie yourself.
- Ignoring `SameSite` and being closed for it.
- Testing in a browser with third-party cookies blocked, then concluding that the server is safe.
