---
name: aws-api-gateway-and-lambda-urls
description: Load when a host answers with x-amz-apigw-id or x-amzn-requestid, or is an execute-api or lambda-url address. Covers stages, missing authorizers, API keys used as login and default endpoints that go round the front door.
pack: cloud-supply
mode: auto
when: header:x-amz-apigw-id, header:x-amzn-errortype, tech:amazon*api*gateway, header:x-amzn-requestid+has:api
cwe: CWE-306, CWE-862
checks: access.bypass_403, cors.misconfig
tools: discover, params
ops: analyzers.cloud_assets_find, importers.openapi_import
---
# API Gateway and Lambda URLs

## Purpose
Each route of an API Gateway has its own authorization setting, so one forgotten route is open while its neighbours are locked. Find those, and find second addresses of the same function that skip the protection in front of the official one.

## Boundaries
- A function call costs the owner money and may scale without limit. Keep discovery small, and never use it to probe concurrency.
- The `execute-api` or `lambda-url` host needs to be in scope itself; that the custom domain is listed does not settle it.
- POST routes of unknown purpose may send mail or start jobs. Use GET and OPTIONS until you know what one does.

## Workflow
1. Identify the product from a path that cannot exist (table below).
2. Learn stages and routes. The first path segment of an `execute-api` address is the stage (`prod`, `dev`, `v1`), unless the API uses `$default`. Take real segments from JavaScript, API descriptions and archives; let the `discover` tool test API-style names from that vocabulary.
3. Run `active_scan(urls, checks=["access.bypass_403", "cors.misconfig"])` on routes that answer 401 or 403.
4. Compare siblings: same resource with another method, `/orders` against `/orders/{id}`, and the explicit route against a greedy `{proxy+}` parent. An `ANY` method without an authorizer next to a protected `GET` is the classic gap.
5. Compare addresses. If the custom domain sits behind a WAF, CloudFront or a mutual-TLS listener, ask the default `https://<id>.execute-api.<region>.amazonaws.com/<stage>/` for the same route. Equal data means the front layer can be avoided; the setting that prevents it is `disableExecuteApiEndpoint`.
6. A Lambda URL with auth type `NONE` is public by design, so authentication has to be in the code. Look for a secret header that CloudFront adds and the function forgets to check.
7. API keys (`x-api-key`) meter usage. If a key from public JavaScript is the only thing between you and account data, the finding is missing authentication.

## Reading the answers
| Answer | Meaning |
|---|---|
| 403 `Missing Authentication Token` | REST API: no such route and method, **or** a route with IAM authorization called unsigned. The two look the same; compare with a path that cannot exist and do not count it as open or absent |
| 404 `{"message":"Not Found"}` | HTTP API: no matching route |
| 403 `{"message":"Forbidden"}` | API key missing or wrong, or WAF |
| 403 `User: anonymous is not authorized to perform: execute-api:Invoke` | resource policy |
| 401 `{"message":"Unauthorized"}` | an authorizer exists and its identity source was absent |
| 403 `User is not authorized to access this resource` | the authorizer ran and denied |
| 500 `Internal server error` with `AuthorizerConfigurationException` | the authorizer failed on your input; find out which input, do not repeat it in bulk |

An authorizer result may be cached per token (up to an hour, five minutes by default). A policy written with a wildcard resource for the first route is then reused for every other route, so call a low-value route first and the restricted one second with the same token. Repeat after the cache time before you draw conclusions.

## Evidence to keep
The open route and its protected sibling side by side, response headers included, plus the page or script in which the address appears.

## When to stop
Stop a route after one unauthenticated record. Stop the whole host on `Limit Exceeded` or repeated 429, since the account's other functions share the same quota.

## Common mistakes
- Taking `Missing Authentication Token` as proof that a route exists.
- Calling every 200 from a Lambda URL a bug: read what it returns first.
