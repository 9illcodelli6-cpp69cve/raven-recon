---
name: woocommerce-logic
description: Load when a shop runs WooCommerce, to test cart arithmetic, guest order keys, coupons, download links and the Store API with your own orders.
pack: stack
mode: guided
when: tech:woocommerce, path:*/wc/store/*, param:wc-ajax
cwe: CWE-639, CWE-840, CWE-862
tools: authz
---
# WooCommerce Logic

## Purpose
Check the places where WooCommerce relies on a key in a link or on a plugin's own arithmetic: guest orders, payable orders, downloadable files, add-on prices, subscriptions and gift cards. The core is well tested; extensions that touch price or order status are where the mistakes live.

## Boundaries
- Real shops ship real goods. Unless the program offers a test gateway, stop at the order review page and do not place the order.
- If a wrong total is accepted and an order exists, ask the operator to tell the shop at once so that nothing is sent out.
- Order keys of other customers are personal data. Never iterate over them.

## Workflow
1. Identify extensions from `/wp-content/plugins/` paths and from namespaces in `/wp-json/` beyond `wc/store`, `wc/v3` and `wc-admin`.
2. Store API, no login needed: `GET /wp-json/wc/store/v1/cart` returns totals plus the `Nonce` and `Cart-Token` headers. The token is a signed JWT that names the cart session and opens it for whoever holds it, so test only whether an edited `user_id` claim is refused and whether the token ever appears in a cached or shared page.
3. Cart arithmetic through `/?wc-ajax=add_to_cart` and the Store API: quantity 0, negative, decimal (`0.01`), very large. Product add-ons, bookings, name-your-price and bundles send extra fields such as `nyp` or an add-on price; change those rather than `price`, which core ignores.
4. Coupons: same code twice with different case, a code after the cart drops below the minimum, and removal of the qualifying item after the coupon was applied. Recheck the total at `/?wc-ajax=update_order_review`.
5. Own guest order: `/checkout/order-received/<id>/?key=wc_order_...` and `/checkout/order-pay/<id>/?pay_for_order=true&key=...`. Remove the key, use the key of your second own order, and change only the id.
6. Downloads: links carry `download_file`, `order`, `email` and `key`. Test them signed out, after a refund, and after the file's limit is reached.
7. Account area with two own customers: `/my-account/view-order/<id>/`, saved addresses, payment tokens, subscriptions. Hand captured requests to the operator for `raven-active authz`.
8. `/wp-json/wc/v3/orders` must answer 401 with `woocommerce_rest_cannot_view`. Any data there without a consumer key is a serious leak: one record, stop.

## Reading the answers
| Result | Verdict |
|---|---|
| Line total negative, order total clamped to 0 | test whether it offsets another item |
| Total wrong in the fragment, right on the review page | display only |
| Wrong amount sent to the payment provider | proven without paying |
| Order opens by id without the key | disclosure of name, address and items |

## Evidence to keep
- Cart state before and after, with currency and tax lines.
- Extension slug and version that computes the changed field.
- Your own two order ids, with address fields masked.

## When to stop
At the first wrong amount on the review page, or as soon as a step would charge, refund or ship.

## Common mistakes
- Editing a `price` parameter that no code reads and reporting the reflected value.
- Calling the order key link a weakness by itself: it is a bearer link by design, so show a leak or a way round it.
