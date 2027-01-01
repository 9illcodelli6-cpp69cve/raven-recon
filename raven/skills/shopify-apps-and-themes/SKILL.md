---
name: shopify-apps-and-themes
description: Load when the target is a Shopify storefront, theme or third-party app, to test app proxies, embedded app sessions, webhooks and Liquid output that the merchant or app vendor owns.
pack: stack
mode: guided
when: tech:shopify, param:shop+param:hmac
cwe: CWE-347, CWE-639, CWE-79
ops: analyzers.jwt_inspect, analyzers.webhook_security_review
---
# Shopify Apps and Themes

## Purpose
Most of a Shopify store is run by Shopify and cannot be changed by the merchant. What remains is the theme's Liquid and JavaScript, the apps installed in the shop, and any back end behind an app. Find which of these belongs to the program, then test there.

## Boundaries
- Shopify's own platform (`checkout`, `admin.shopify.com`, `*.myshopify.com` core pages) belongs to Shopify's program with its own rules. Ask `get_scope()` before you touch it.
- App testing happens in a development store created by the operator, never in a customer's shop.
- A found `shpat_` (Admin API) or `shpss_` (app secret) value is reported, not tried.

## Workflow
1. Separate the owners: theme files come from `/cdn/shop/t/<n>/assets/`, app code from foreign script hosts, app proxies from `/apps/...`, `/a/...`, `/community/...` or `/tools/...` on the shop's domain.
2. Public by design: `/products.json`, `/collections.json`, `/cart.js`, and a Storefront API token in page source. Check only whether the storefront token has scopes beyond the catalogue, such as customer or metaobject fields with internal data.
3. **App proxy.** Shopify forwards the request to the app with `shop`, `path_prefix`, `timestamp`, `logged_in_customer_id` and `signature`. Find the app's direct host (script URL, error text) and, if it is in scope, send the same path there:
   - without `signature`, or with a changed one;
   - with an old `timestamp` and its valid signature from your own traffic;
   - with `logged_in_customer_id` of your second customer.
   The signature joins sorted `key=value` pairs with no separator, so an app that parses leniently may read `a=1b=2` in two ways.
4. **Embedded admin app.** The session token is a JWT signed with the app secret (HS256), valid for about one minute, with `aud` = client id and `dest` = shop. Check that the back end reads the shop from `dest` and not from a `shop` query parameter or header. Two development stores give the proof.
5. **Install flow.** `hmac` over the query, `state` bound to the browser, and a `shop` value strictly ending in `.myshopify.com`. `shop=own.example/.myshopify.com` is the classic slip.
6. **Webhooks** to the app: `X-Shopify-Hmac-Sha256` is computed on the raw body. Send a copy of your own store's event with one byte changed.
7. **Theme.** Liquid does not escape by itself. Look for `{{ ... }}` without `| escape` or `| json` that prints `search.terms`, line item `properties`, cart `attributes` or customer names.

## Reading the answers
| Observation | Verdict |
|---|---|
| Direct app host answers without a signature | anyone can act as any customer: strong |
| App returns store B's data for token of store A | cross-tenant, critical for the app vendor |
| Line item property unescaped only in your own cart | self-XSS, unless a cart link or draft order carries it |

## Evidence to keep
- Which party owns the faulty code, with the URL that proves it.
- Proxy request through the shop and the direct one next to each other, signatures shortened.
- Domains of both development stores.

## When to stop
When the remaining surface is Shopify's, or after one cross-store record.

## Common mistakes
- Reporting `/products.json` or the public storefront token.
- Forgetting that `password` pages and bot checks change answers for non-browser clients.
