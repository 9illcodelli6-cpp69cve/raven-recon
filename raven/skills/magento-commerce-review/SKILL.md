---
name: magento-commerce-review
description: Load when a shop runs Magento or Adobe Commerce, to check anonymous REST and GraphQL services, guest cart ids, custom modules and patch level without exploiting a live store.
pack: stack
mode: auto
when: tech:magento
cwe: CWE-862, CWE-639, CWE-538
checks: exposure.files
tools: graphql, fingerprint
---
# Magento and Adobe Commerce

## Purpose
Separate three things on a Magento 2 store: the patch state of the core, the services that are anonymous by design, and the custom modules whose `webapi.xml` or resolvers forgot the customer check. The third group is where a new finding is realistic.

## Boundaries
- Stores hold card and address data. One foreign cart, quote or order is the end of the test.
- Pre-auth core flaws of recent years lead to code execution and were mass-exploited; establish exposure by version and patch evidence, not by firing an exploit.
- Keep away from `/admin_*` sign-in and from the order button.

## Workflow
1. Read `active_result` of `exposure.files` and the `graphql` tool. Then ask by hand for `/magento_version` (edition and minor version), `/pub/health_check.php`, `/setup/` and, on Magento 1, `/downloader/` and `/app/etc/local.xml`.
2. A path starting `/pub/static/` or a readable `/app/etc/` means that the web root is the project root instead of `pub/`. Test one harmless file such as `/composer.json`, not `env.php`.
3. REST: `/rest/V1/` and per store view `/rest/<store_code>/V1/`. `/rest/all/schema?services=all` returns a Swagger document limited to what the caller may use, so the anonymous copy lists every anonymous service. Save it with `write_file` and mark the routes that are not Adobe's.
4. Masked ids: guest carts use a 32-character id, customer carts a number. Look for modules that accept the numeric `quote_id` on a guest route; that turns a random id into a counter. Test with two own carts.
5. GraphQL: `customer`, `customerOrders`, `cart(cart_id:)` need a bearer token. Try custom root fields without one, and `cart` with your second account's id.
6. Customer token routes use the resource `self`. Any route with `%customer_id%` forced by the server is safe; one that takes `customerId` in the body is a candidate.
7. Use `search_trusted` with the version found. Adobe ships isolated patches, so the reported number may not change after a fix.

## Reading the answers
| Answer | Meaning |
|---|---|
| `The consumer isn't authorized to access %resources.` | ACL works, the resource name tells which module |
| `No such entity with %fieldName = %fieldValue` | the call passed the ACL: compare own and foreign id |
| `"trace"` in the JSON error | developer mode, path leak |

## Evidence to keep
- Edition, version, and the security patch evidence or its absence.
- Route, module vendor name from the schema, and both carts' ids.
- The anonymous schema file, hashed.

## When to stop
When the custom routes have a verdict, or when only a known core flaw remains: report version, missing patch and reachability, and let the program confirm.

## Common mistakes
- Reporting `/rest/V1/guest-carts` or `directory/countries` as missing authentication.
- Claiming an unpatched store from `/magento_version` alone: it never shows the `-p` level.
- Reading a cached page (`X-Magento-Cache-Debug: HIT`) as another user's data.
