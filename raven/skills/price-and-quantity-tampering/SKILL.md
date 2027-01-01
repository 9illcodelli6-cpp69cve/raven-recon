---
name: price-and-quantity-tampering
description: Load when a shop, booking or billing flow sends amounts, quantities, currencies or plan ids from the browser. Tests whether the server recomputes the total, stopping before a real order exists.
pack: access-logic
mode: guided
when: has:payment, param:price, param:amount, param:quantity, param:qty, param:currency
cwe: CWE-472, CWE-682
ops: reqlab.http_raw_diff_requests, analyzers.param_miner_rank
---
# Amounts Sent by the Client

## Purpose
Find the moment at which the total is fixed and check who supplies its parts. The finding is a server-side total that is wrong, not a wrong number on your own screen.

## Boundaries
- Work in the cart, quote or draft stage, where nothing is binding. Completing a manipulated order with real goods is fraud, also in a test, unless the program describes how to do it.
- Payment pages of a third party are usually out of scope; only the data handed over to them is yours to look at.
- Remove manipulated carts at the end.

## Workflow
1. Capture add to cart, change quantity, choose delivery, apply tax region, create the payment session. Rank the fields with `analyzers.param_miner_rank`.
2. Classify each: reference (`sku`, `price_id`), amount (`unit_price`, `total`, `shipping_cost`, `discount`), modifier (`currency`, `qty`, `plan`, `interval`, `country`).
3. Change one field and read the total that the server calculates afterwards:
   - amount fields: a lower value, then the field removed
   - quantity: `0`, `-1`, `0.5`, `1e0`, an integer just beyond 32 bits; a negative line that reduces a positive one is the classic case
   - currency: the same number in a weaker currency; currencies without decimals (JPY) and with three (KWD) expose mistakes in minor units
   - reference: `price_id` of a retired, regional, staff or trial price seen in the scripts
   - options: a paid extra sent as `included: true`, a parent item removed after its free accessory was added
4. Rounding: many lines of a tiny amount against one line of the sum. Calculate on paper first; report only a gain that survives a realistic order.
5. Hand-over: does the payment session contain the server's total? Compare `amount` and `currency` there with the cart. On return, is the paid amount compared with the order, or only `status=success`?
6. Change after agreement: create the payment session, then alter the cart in a second tab. The order should keep what was paid for.
7. Anything that needs a completed payment: the operator repeats it in the provider's test mode if the program offers a test shop, otherwise the proof ends with the payment session.

## Reading the answers
| Observation | Meaning |
|---|---|
| response shows your price, the next page shows the real one | display only |
| payment session carries the altered total | proven without paying |
| negative line accepted, sum refused below zero | partial; combine it with a positive line |
| order accepted, later "price verification" | a manual control exists, mention it |

## Evidence to keep
- Catalogue price, changed request, server total and payment session: four captures, one story.
- A diff with the single changed field.

## When to stop
When the amount in the payment session is wrong. Do not pay a cent to make the point stronger, and do not try further products.

## Common mistakes
- Editing the confirmation page in the browser and reporting the picture.
- Forgetting that the card network or an anti-fraud step would stop the order: say that you did not test it.
- Confusing a regional price that is open to everybody with manipulation.
