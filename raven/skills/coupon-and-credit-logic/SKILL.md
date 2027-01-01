---
name: coupon-and-credit-logic
description: Load when vouchers, referral rewards, loyalty points, gift cards or trial credits exist. Tests stacking, reuse, self-referral, expiry and refund effects with your own accounts.
pack: access-logic
mode: guided
when: param:coupon, param:promo, param:voucher, param:promo_code, param:referral, path:*coupon*, path:*referral*, path:*giftcard*
cwe: CWE-841, CWE-837
ops: analyzers.race_conditions_review
---
# Vouchers, Referrals and Credit

## Purpose
Promotions are small programs with conditions: once per person, new customers only, not together, until Sunday, above fifty euros. Test the conditions one by one, and describe the loss per abuser.

## Boundaries
- Codes that you were given, that are published for everyone, or that you create as an administrator of your own test shop. Guessing codes is not testing logic.
- Gift cards are money. Do not buy, convert or spend them without the program's written consent.
- Two or three own accounts are enough for referral tests.

## Workflow
1. Write the terms down as separate rules, each with the sentence it comes from. Anything not promised is not a violation.
2. Test the conditions in a cart that will never be ordered:

| Rule | Probe |
|---|---|
| once per order | same code twice; upper and lower case; trailing space; `codes: ["X","X"]` |
| not combinable | second code through another field: `coupon` and `promotion_id`, or cart and payment step |
| minimum value | apply, then remove items down to one |
| only product P | apply, then replace P |
| new customers | account that cancelled an earlier order; same person with a plus address |
| until a date | code applied before the end, cart finished later; see `time-and-timezone-logic` |
| one per person | apply in two open carts before either is completed |

3. Order of calculation: percentage before or after the fixed amount, discount on shipping and tax, discount above the total. A negative total that becomes credit is the strongest result.
4. Referral: invite yourself by your own link, invite an existing account, have B accept after registering by another route, change `referrer_id` in the registration request, then check when the reward becomes valid (registration, first order, after the return period).
5. Life of credit: does a cancelled order return both the money and the voucher? Does a partial refund pay out the price before discount? Does credit survive a currency change of the account?
6. Loyalty points: negative redemption amounts, transfer to yourself, and points for an order that was returned.
7. Two requests in the same instant are a separate technique with its own tools (`race`, `h2race`): `limited-action-race`.

## Evidence to keep
- The rule in the terms, beside the cart total that breaks it.
- A short calculation of gain per account, and whether it can be repeated without limit.
- Which accounts and carts were used, and that the credit was left unused.

## When to stop
- The server shows a wrong total or a credit that should not exist. Spending it adds nothing.
- Manual review by staff becomes visible ("your reward is being checked"): stop and mention it, because it lowers the impact.

## Common mistakes
- Several accounts with several mailboxes: nearly every shop accepts that risk, and most programs exclude it.
- Reporting that a public code is public.
- Overlooking the cap: a maximum discount or a cost limit per campaign changes the severity, so look for it in the terms first.
